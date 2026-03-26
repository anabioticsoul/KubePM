"""
Core privilege minimization logic for KubePM.

Given a :class:`~kubepm.models.ContainerPrivileges` object (produced by an
analyzer), this module computes the smallest set of Linux capabilities and
security context settings that the container actually needs.
"""

from __future__ import annotations

import logging
from typing import List, Optional, Set

from kubepm.models import (
    AnalysisResult,
    ContainerPrivileges,
    DEFAULT_CAPABILITIES,
    LinuxCapability,
    PodSecurityContext,
    SeccompProfile,
    SecurityContext,
)

logger = logging.getLogger(__name__)

# Capabilities that are almost never legitimately required.
# KubePM will warn loudly if these appear in the required set.
_HIGH_RISK_CAPABILITIES: Set[LinuxCapability] = {
    LinuxCapability.SYS_ADMIN,
    LinuxCapability.SYS_MODULE,
    LinuxCapability.SYS_RAWIO,
    LinuxCapability.SYS_PTRACE,
    LinuxCapability.NET_ADMIN,
    LinuxCapability.MAC_ADMIN,
    LinuxCapability.MAC_OVERRIDE,
}

# Default user ID used when the container must not run as root but no
# explicit UID was determined by analysis.
_NOBODY_UID = 65534
_NOBODY_GID = 65534


class PrivilegeMinimizer:
    """Precompute the minimized privilege set for a container.

    Parameters
    ----------
    enable_seccomp:
        When True (default), recommend ``RuntimeDefault`` seccomp profile.
    default_non_root_uid:
        UID to suggest when switching a root container to non-root.
    """

    def __init__(
        self,
        enable_seccomp: bool = True,
        default_non_root_uid: int = _NOBODY_UID,
        default_non_root_gid: int = _NOBODY_GID,
    ) -> None:
        self.enable_seccomp = enable_seccomp
        self.default_non_root_uid = default_non_root_uid
        self.default_non_root_gid = default_non_root_gid

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def minimize(
        self,
        container_name: str,
        privileges: ContainerPrivileges,
    ) -> AnalysisResult:
        """Compute minimized security contexts for the given *privileges*.

        Returns an :class:`~kubepm.models.AnalysisResult` with recommended
        container-level and pod-level security contexts.
        """
        warnings: List[str] = []
        container_sc = self._build_container_sc(privileges, warnings)
        pod_sc = self._build_pod_sc(privileges)
        score = self._compute_score(container_sc, privileges, warnings)

        return AnalysisResult(
            container_name=container_name,
            image=privileges.image,
            privileges=privileges,
            recommended_security_context=container_sc,
            recommended_pod_security_context=pod_sc,
            warnings=warnings,
            score=score,
        )

    # ------------------------------------------------------------------
    # Security context construction
    # ------------------------------------------------------------------

    def _build_container_sc(
        self, privileges: ContainerPrivileges, warnings: List[str]
    ) -> SecurityContext:
        sc = SecurityContext()

        # --- Privilege escalation ---
        # Disable unless setuid binaries are detected or the container
        # explicitly requires SETUID/SETGID.
        needs_ape = (
            bool(privileges.setuid_binaries)
            or LinuxCapability.SETUID in privileges.required_capabilities
            or LinuxCapability.SETGID in privileges.required_capabilities
        )
        sc.allow_privilege_escalation = needs_ape
        if needs_ape:
            warnings.append(
                "allowPrivilegeEscalation cannot be disabled: "
                "setuid/setgid binaries or SETUID/SETGID capability detected"
            )

        # --- Privileged mode ---
        sc.privileged = privileges.needs_privileged
        if privileges.needs_privileged:
            warnings.append(
                "Container requires privileged mode — this grants full host access"
            )

        # --- Root filesystem ---
        sc.read_only_root_filesystem = not privileges.writable_root_filesystem

        # --- RunAsNonRoot / RunAsUser ---
        if privileges.runs_as_root and not privileges.needs_privileged:
            warnings.append(
                "Container appears to run as root; KubePM recommends a non-root UID"
            )
            sc.run_as_non_root = False
        else:
            sc.run_as_non_root = True
            if privileges.run_as_user is not None:
                sc.run_as_user = privileges.run_as_user
            elif not privileges.runs_as_root:
                sc.run_as_user = self.default_non_root_uid

        if privileges.run_as_group is not None:
            sc.run_as_group = privileges.run_as_group
        elif sc.run_as_non_root:
            sc.run_as_group = self.default_non_root_gid

        # --- Capabilities ---
        caps_to_add, caps_to_drop = self._minimize_capabilities(
            privileges.required_capabilities, warnings
        )
        sc.capabilities_add = [c.value for c in sorted(caps_to_add, key=lambda x: x.value)]
        sc.capabilities_drop = caps_to_drop

        # --- Seccomp ---
        if self.enable_seccomp and not privileges.needs_privileged:
            sc.seccomp_profile = SeccompProfile.RUNTIME_DEFAULT

        return sc

    def _build_pod_sc(self, privileges: ContainerPrivileges) -> PodSecurityContext:
        psc = PodSecurityContext()

        if not privileges.runs_as_root:
            psc.run_as_non_root = True
            if privileges.run_as_user is not None:
                psc.run_as_user = privileges.run_as_user
            if privileges.run_as_group is not None:
                psc.run_as_group = privileges.run_as_group
                psc.fs_group = privileges.run_as_group

        if self.enable_seccomp and not privileges.needs_privileged:
            psc.seccomp_profile = SeccompProfile.RUNTIME_DEFAULT

        return psc

    # ------------------------------------------------------------------
    # Capability minimization
    # ------------------------------------------------------------------

    def _minimize_capabilities(
        self,
        required: Set[LinuxCapability],
        warnings: List[str],
    ) -> tuple[Set[LinuxCapability], List[str]]:
        """Return (caps_to_add, caps_to_drop_list) for the minimized set.

        The strategy is:
        1. Start from the set of *required* capabilities.
        2. Warn about any high-risk capabilities.
        3. Compute the delta against the runtime default set:
           - Caps in required but NOT in defaults → add
           - Caps in defaults but NOT in required → drop
        4. Always emit "drop: ALL" and explicitly add back what is needed
           so the final effective set equals *required*.
        """
        for cap in required:
            if cap in _HIGH_RISK_CAPABILITIES:
                warnings.append(
                    f"High-risk capability required: {cap.value} — "
                    "consider whether this is truly necessary"
                )

        caps_to_add: Set[LinuxCapability] = required - DEFAULT_CAPABILITIES
        # We always drop ALL and re-add the minimal set
        # (required ∩ defaults) are added back explicitly after drop-all
        all_needed_after_drop_all = set(required)

        drop_list = ["ALL"]
        return all_needed_after_drop_all, drop_list

    # ------------------------------------------------------------------
    # Scoring
    # ------------------------------------------------------------------

    def _compute_score(
        self,
        sc: SecurityContext,
        privileges: ContainerPrivileges,
        warnings: List[str],
    ) -> int:
        """Compute a 0-100 security hardening score.

        Higher is better. Deductions applied for each unsafe setting.
        """
        score = 100

        if privileges.needs_privileged:
            score -= 40
        if sc.allow_privilege_escalation:
            score -= 15
        if privileges.runs_as_root:
            score -= 15
        if privileges.writable_root_filesystem:
            score -= 10
        if privileges.needs_host_network:
            score -= 10
        if privileges.needs_host_pid:
            score -= 10
        if privileges.needs_host_ipc:
            score -= 5
        if not self.enable_seccomp:
            score -= 5
        # Deduct 2 for each high-risk capability
        for cap in privileges.required_capabilities:
            if cap in _HIGH_RISK_CAPABILITIES:
                score -= 2

        return max(score, 0)
