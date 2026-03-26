"""
Kubernetes SecurityContext data model and minimal-privilege generator.

Generates a :class:`SecurityContext` that drops all unnecessary Linux
capabilities and enforces safe defaults such as ``runAsNonRoot``,
``allowPrivilegeEscalation: false``, and ``readOnlyRootFilesystem``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .capabilities import (
    Capability,
    DEFAULT_CAPABILITIES,
    capabilities_droppable_from_default,
)


@dataclass
class Capabilities:
    """Mirrors the Kubernetes ``v1.Capabilities`` struct."""

    add: list[str] = field(default_factory=list)
    drop: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {}
        if self.add:
            result["add"] = sorted(self.add)
        if self.drop:
            result["drop"] = sorted(self.drop)
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Capabilities":
        return cls(
            add=list(data.get("add") or []),
            drop=list(data.get("drop") or []),
        )


@dataclass
class SecurityContext:
    """Container-level Kubernetes SecurityContext."""

    capabilities: Optional[Capabilities] = None
    privileged: Optional[bool] = None
    run_as_user: Optional[int] = None
    run_as_group: Optional[int] = None
    run_as_non_root: Optional[bool] = None
    allow_privilege_escalation: Optional[bool] = None
    read_only_root_filesystem: Optional[bool] = None
    seccomp_profile: Optional[dict[str, str]] = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.capabilities is not None:
            caps = self.capabilities.to_dict()
            if caps:
                result["capabilities"] = caps
        if self.privileged is not None:
            result["privileged"] = self.privileged
        if self.run_as_user is not None:
            result["runAsUser"] = self.run_as_user
        if self.run_as_group is not None:
            result["runAsGroup"] = self.run_as_group
        if self.run_as_non_root is not None:
            result["runAsNonRoot"] = self.run_as_non_root
        if self.allow_privilege_escalation is not None:
            result["allowPrivilegeEscalation"] = self.allow_privilege_escalation
        if self.read_only_root_filesystem is not None:
            result["readOnlyRootFilesystem"] = self.read_only_root_filesystem
        if self.seccomp_profile is not None:
            result["seccompProfile"] = self.seccomp_profile
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityContext":
        caps_raw = data.get("capabilities")
        caps = Capabilities.from_dict(caps_raw) if caps_raw else None
        return cls(
            capabilities=caps,
            privileged=data.get("privileged"),
            run_as_user=data.get("runAsUser"),
            run_as_group=data.get("runAsGroup"),
            run_as_non_root=data.get("runAsNonRoot"),
            allow_privilege_escalation=data.get("allowPrivilegeEscalation"),
            read_only_root_filesystem=data.get("readOnlyRootFilesystem"),
            seccomp_profile=data.get("seccompProfile"),
        )


@dataclass
class PodSecurityContext:
    """Pod-level Kubernetes SecurityContext."""

    run_as_user: Optional[int] = None
    run_as_group: Optional[int] = None
    run_as_non_root: Optional[bool] = None
    fs_group: Optional[int] = None
    supplemental_groups: Optional[list[int]] = None
    seccomp_profile: Optional[dict[str, str]] = None
    sysctls: Optional[list[dict[str, str]]] = None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.run_as_user is not None:
            result["runAsUser"] = self.run_as_user
        if self.run_as_group is not None:
            result["runAsGroup"] = self.run_as_group
        if self.run_as_non_root is not None:
            result["runAsNonRoot"] = self.run_as_non_root
        if self.fs_group is not None:
            result["fsGroup"] = self.fs_group
        if self.supplemental_groups is not None:
            result["supplementalGroups"] = self.supplemental_groups
        if self.seccomp_profile is not None:
            result["seccompProfile"] = self.seccomp_profile
        if self.sysctls is not None:
            result["sysctls"] = self.sysctls
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PodSecurityContext":
        return cls(
            run_as_user=data.get("runAsUser"),
            run_as_group=data.get("runAsGroup"),
            run_as_non_root=data.get("runAsNonRoot"),
            fs_group=data.get("fsGroup"),
            supplemental_groups=data.get("supplementalGroups"),
            seccomp_profile=data.get("seccompProfile"),
            sysctls=data.get("sysctls"),
        )


def build_minimal_security_context(
    required_caps: set[Capability],
    *,
    run_as_user: Optional[int] = None,
    run_as_group: Optional[int] = None,
    run_as_non_root: bool = True,
    allow_privilege_escalation: bool = False,
    read_only_root_filesystem: bool = True,
    add_seccomp_runtime_default: bool = True,
) -> SecurityContext:
    """Build a :class:`SecurityContext` that grants only *required_caps*.

    The strategy is:
    1. Drop ``ALL`` capabilities.
    2. Add back only what is in *required_caps*.
    3. Enforce ``allowPrivilegeEscalation: false``.
    4. Enforce ``runAsNonRoot: true`` (overridable).
    5. Enforce ``readOnlyRootFilesystem: true`` (overridable).
    6. Optionally apply the runtime/default seccomp profile.

    Args:
        required_caps: Set of capabilities the container actually needs.
        run_as_user: UID for the container process (optional).
        run_as_group: GID for the container process (optional).
        run_as_non_root: Whether to set ``runAsNonRoot: true``.
        allow_privilege_escalation: Whether to allow privilege escalation
            (defaults to ``False`` for security).
        read_only_root_filesystem: Whether to set ``readOnlyRootFilesystem``.
        add_seccomp_runtime_default: Whether to add the ``RuntimeDefault``
            seccomp profile.

    Returns:
        A :class:`SecurityContext` with the minimal privilege configuration.
    """
    add_caps = sorted(cap.value for cap in required_caps)
    caps = Capabilities(
        add=add_caps,
        drop=["ALL"],
    )

    seccomp: Optional[dict[str, str]] = None
    if add_seccomp_runtime_default:
        seccomp = {"type": "RuntimeDefault"}

    return SecurityContext(
        capabilities=caps,
        privileged=False,
        run_as_user=run_as_user,
        run_as_group=run_as_group,
        run_as_non_root=run_as_non_root if run_as_user is None else None,
        allow_privilege_escalation=allow_privilege_escalation,
        read_only_root_filesystem=read_only_root_filesystem,
        seccomp_profile=seccomp,
    )


def diff_security_context(
    current: SecurityContext,
    proposed: SecurityContext,
) -> dict[str, Any]:
    """Compare *current* and *proposed* security contexts.

    Returns a dict describing which fields change and how.

    Returns:
        Dict with keys ``added``, ``removed``, ``changed`` describing
        capability and field differences.
    """
    current_dict = current.to_dict()
    proposed_dict = proposed.to_dict()

    # Capabilities diff
    current_add: set[str] = set(
        (current.capabilities.add if current.capabilities else [])
    )
    current_drop: set[str] = set(
        (current.capabilities.drop if current.capabilities else [])
    )
    proposed_add: set[str] = set(
        (proposed.capabilities.add if proposed.capabilities else [])
    )
    proposed_drop: set[str] = set(
        (proposed.capabilities.drop if proposed.capabilities else [])
    )

    caps_gained = proposed_add - current_add
    caps_lost = current_add - proposed_add
    newly_dropped = proposed_drop - current_drop
    no_longer_dropped = current_drop - proposed_drop

    field_changes: dict[str, dict[str, Any]] = {}
    all_keys = set(current_dict.keys()) | set(proposed_dict.keys()) - {"capabilities"}
    for key in all_keys:
        if current_dict.get(key) != proposed_dict.get(key):
            field_changes[key] = {
                "from": current_dict.get(key),
                "to": proposed_dict.get(key),
            }

    return {
        "capabilities": {
            "gained": sorted(caps_gained),
            "lost": sorted(caps_lost),
            "newly_dropped": sorted(newly_dropped),
            "no_longer_dropped": sorted(no_longer_dropped),
        },
        "fields": field_changes,
    }


def score_security_context(sc: SecurityContext) -> int:
    """Return a numeric security score for *sc* (higher is better).

    The score is a rough heuristic on a 0–100 scale:
    - Each unnecessary default capability that is not dropped costs points.
    - Each dangerous capability that is added costs points.
    - Bonus points for ``runAsNonRoot``, ``allowPrivilegeEscalation: false``,
      ``readOnlyRootFilesystem``, and a seccomp profile.
    """
    score = 50  # baseline

    add_set: set[str] = set(sc.capabilities.add if sc.capabilities else [])
    drop_set: set[str] = set(sc.capabilities.drop if sc.capabilities else [])

    all_dropped = "ALL" in drop_set

    if all_dropped:
        score += 15

    # Penalize for dangerous capabilities that are explicitly added
    from .capabilities import DANGEROUS_CAPABILITIES

    for cap in DANGEROUS_CAPABILITIES:
        if cap.value in add_set:
            score -= 10

    # Penalize for default capabilities not dropped
    if not all_dropped:
        for cap in DEFAULT_CAPABILITIES:
            if cap.value not in drop_set:
                score -= 2

    # Bonus for safe settings
    if sc.run_as_non_root is True:
        score += 10
    if sc.allow_privilege_escalation is False:
        score += 10
    if sc.read_only_root_filesystem is True:
        score += 10
    if sc.seccomp_profile:
        score += 5
    if sc.privileged is False:
        score += 0  # expected — no bonus, but no penalty
    if sc.privileged is True:
        score -= 25

    return max(0, min(100, score))
