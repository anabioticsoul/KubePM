"""
Kubernetes manifest analyzer for KubePM.

Parses Kubernetes Pod/Deployment/StatefulSet manifests and extracts
existing security context settings, flagging missing best-practice controls.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import yaml

from kubepm.models import (
    ContainerPrivileges,
    LinuxCapability,
    SecurityContext,
    PodSecurityContext,
    SeccompProfile,
)

logger = logging.getLogger(__name__)


# Kubernetes kinds that contain pod templates or pod specs.
_POD_BEARING_KINDS = {
    "Pod",
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}


class ManifestAnalyzer:
    """Parse and evaluate Kubernetes manifests for security context completeness.

    Parameters
    ----------
    strict:
        When True, treat missing ``readOnlyRootFilesystem`` and missing
        ``seccompProfile`` as warnings.
    """

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze_file(self, path: str) -> List[Dict[str, Any]]:
        """Analyze all Kubernetes resource documents in *path*.

        Returns a list of per-container analysis dicts, each containing:
        ``container_name``, ``image``, ``existing_sc``, ``missing_fields``,
        ``warnings``, ``pod_sc``.
        """
        content = Path(path).read_text(encoding="utf-8")
        return self.analyze_string(content)

    def analyze_string(self, content: str) -> List[Dict[str, Any]]:
        """Analyze raw YAML *content* (may contain multiple documents)."""
        results: List[Dict[str, Any]] = []
        for doc in yaml.safe_load_all(content):
            if doc is None:
                continue
            results.extend(self._analyze_document(doc))
        return results

    def extract_privileges(self, container_spec: Dict[str, Any], image: str) -> ContainerPrivileges:
        """Build a :class:`ContainerPrivileges` from a Kubernetes container spec dict."""
        privileges = ContainerPrivileges(image=image)
        sc = container_spec.get("securityContext", {}) or {}

        if sc.get("privileged"):
            privileges.needs_privileged = True

        user = sc.get("runAsUser")
        if user is not None:
            privileges.run_as_user = int(user)
            privileges.runs_as_root = (user == 0)

        group = sc.get("runAsGroup")
        if group is not None:
            privileges.run_as_group = int(group)

        ape = sc.get("allowPrivilegeEscalation")
        if ape is not None:
            privileges.allows_privilege_escalation = bool(ape)

        rorf = sc.get("readOnlyRootFilesystem")
        if rorf is not None:
            privileges.writable_root_filesystem = not bool(rorf)

        caps = sc.get("capabilities", {}) or {}
        for cap_name in caps.get("add", []):
            try:
                privileges.required_capabilities.add(LinuxCapability(cap_name))
            except ValueError:
                logger.warning("Unknown capability: %s", cap_name)

        # Port-based capability inference
        for port_spec in container_spec.get("ports", []):
            port = port_spec.get("containerPort", 0)
            if port and int(port) < 1024:
                privileges.required_capabilities.add(LinuxCapability.NET_BIND_SERVICE)
                privileges.detected_ports.append(int(port))

        return privileges

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _analyze_document(self, doc: Dict[str, Any]) -> List[Dict[str, Any]]:
        kind = doc.get("kind", "")
        if kind not in _POD_BEARING_KINDS:
            return []

        pod_spec = self._extract_pod_spec(doc)
        if pod_spec is None:
            return []

        results: List[Dict[str, Any]] = []
        pod_sc_raw = pod_spec.get("securityContext", {}) or {}
        pod_sc = self._parse_pod_security_context(pod_sc_raw)

        for container in self._iter_containers(pod_spec):
            result = self._analyze_container(container, pod_sc, doc)
            results.append(result)

        return results

    def _extract_pod_spec(self, doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        kind = doc.get("kind", "")
        if kind == "Pod":
            return doc.get("spec")
        if kind == "CronJob":
            return (
                doc.get("spec", {})
                .get("jobTemplate", {})
                .get("spec", {})
                .get("template", {})
                .get("spec")
            )
        return (
            doc.get("spec", {})
            .get("template", {})
            .get("spec")
        )

    def _iter_containers(self, pod_spec: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        for c in pod_spec.get("containers", []):
            yield c
        for c in pod_spec.get("initContainers", []):
            yield c

    def _analyze_container(
        self,
        container: Dict[str, Any],
        pod_sc: Optional[PodSecurityContext],
        doc: Dict[str, Any],
    ) -> Dict[str, Any]:
        name = container.get("name", "unknown")
        image = container.get("image", "unknown")
        sc_raw = container.get("securityContext", {}) or {}
        existing_sc = self._parse_container_security_context(sc_raw)
        missing, warnings = self._evaluate_security_context(
            existing_sc, pod_sc, container
        )
        privileges = self.extract_privileges(container, image)

        return {
            "kind": doc.get("kind"),
            "name": doc.get("metadata", {}).get("name"),
            "namespace": doc.get("metadata", {}).get("namespace", "default"),
            "container_name": name,
            "image": image,
            "existing_sc": existing_sc,
            "pod_sc": pod_sc,
            "privileges": privileges,
            "missing_fields": missing,
            "warnings": warnings,
        }

    def _evaluate_security_context(
        self,
        sc: SecurityContext,
        pod_sc: Optional[PodSecurityContext],
        container: Dict[str, Any],
    ) -> Tuple[List[str], List[str]]:
        """Return (missing_fields, warnings) for *sc*."""
        missing: List[str] = []
        warnings: List[str] = []

        if sc.allow_privilege_escalation is None:
            missing.append("allowPrivilegeEscalation")
        elif sc.allow_privilege_escalation:
            warnings.append("allowPrivilegeEscalation is set to true")

        if sc.run_as_non_root is None and (
            pod_sc is None or pod_sc.run_as_non_root is None
        ):
            missing.append("runAsNonRoot")

        if sc.privileged:
            warnings.append("Container is running in privileged mode")

        if self.strict:
            if sc.read_only_root_filesystem is None:
                missing.append("readOnlyRootFilesystem")
            if sc.seccomp_profile is None and (
                pod_sc is None or pod_sc.seccomp_profile is None
            ):
                missing.append("seccompProfile")

        # Check for excessive capabilities
        dangerous_caps = {
            LinuxCapability.SYS_ADMIN,
            LinuxCapability.NET_ADMIN,
            LinuxCapability.SYS_PTRACE,
            LinuxCapability.SYS_MODULE,
        }
        for cap in sc.capabilities_add:
            try:
                if LinuxCapability(cap) in dangerous_caps:
                    warnings.append(f"Dangerous capability added: {cap}")
            except ValueError:
                pass

        # Warn if capabilities are not dropped
        if "ALL" not in sc.capabilities_drop and not sc.capabilities_drop:
            if self.strict:
                missing.append("capabilities.drop")

        return missing, warnings

    @staticmethod
    def _parse_container_security_context(raw: Dict[str, Any]) -> SecurityContext:
        sc = SecurityContext()
        sc.allow_privilege_escalation = raw.get("allowPrivilegeEscalation")
        sc.privileged = raw.get("privileged")
        sc.read_only_root_filesystem = raw.get("readOnlyRootFilesystem")
        sc.run_as_non_root = raw.get("runAsNonRoot")
        sc.run_as_user = raw.get("runAsUser")
        sc.run_as_group = raw.get("runAsGroup")
        caps = raw.get("capabilities", {}) or {}
        sc.capabilities_add = caps.get("add", []) or []
        sc.capabilities_drop = caps.get("drop", []) or []
        sp = raw.get("seccompProfile", {}) or {}
        if sp:
            try:
                sc.seccomp_profile = SeccompProfile(sp.get("type", ""))
            except ValueError:
                pass
            sc.seccomp_profile_localhost_path = sp.get("localhostProfile")
        return sc

    @staticmethod
    def _parse_pod_security_context(raw: Dict[str, Any]) -> PodSecurityContext:
        psc = PodSecurityContext()
        psc.run_as_non_root = raw.get("runAsNonRoot")
        psc.run_as_user = raw.get("runAsUser")
        psc.run_as_group = raw.get("runAsGroup")
        psc.fs_group = raw.get("fsGroup")
        psc.supplemental_groups = raw.get("supplementalGroups", []) or []
        psc.sysctls = raw.get("sysctls", []) or []
        sp = raw.get("seccompProfile", {}) or {}
        if sp:
            try:
                psc.seccomp_profile = SeccompProfile(sp.get("type", ""))
            except ValueError:
                pass
            psc.seccomp_profile_localhost_path = sp.get("localhostProfile")
        return psc
