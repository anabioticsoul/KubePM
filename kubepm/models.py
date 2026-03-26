"""
Data models for KubePM privilege representation and analysis results.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Set


class LinuxCapability(str, Enum):
    """Linux capabilities relevant to Kubernetes security contexts."""

    AUDIT_CONTROL = "AUDIT_CONTROL"
    AUDIT_READ = "AUDIT_READ"
    AUDIT_WRITE = "AUDIT_WRITE"
    BLOCK_SUSPEND = "BLOCK_SUSPEND"
    CHOWN = "CHOWN"
    DAC_OVERRIDE = "DAC_OVERRIDE"
    DAC_READ_SEARCH = "DAC_READ_SEARCH"
    FOWNER = "FOWNER"
    FSETID = "FSETID"
    IPC_LOCK = "IPC_LOCK"
    IPC_OWNER = "IPC_OWNER"
    KILL = "KILL"
    LEASE = "LEASE"
    LINUX_IMMUTABLE = "LINUX_IMMUTABLE"
    MAC_ADMIN = "MAC_ADMIN"
    MAC_OVERRIDE = "MAC_OVERRIDE"
    MKNOD = "MKNOD"
    NET_ADMIN = "NET_ADMIN"
    NET_BIND_SERVICE = "NET_BIND_SERVICE"
    NET_BROADCAST = "NET_BROADCAST"
    NET_RAW = "NET_RAW"
    SETGID = "SETGID"
    SETFCAP = "SETFCAP"
    SETPCAP = "SETPCAP"
    SETUID = "SETUID"
    SYSLOG = "SYSLOG"
    SYS_ADMIN = "SYS_ADMIN"
    SYS_BOOT = "SYS_BOOT"
    SYS_CHROOT = "SYS_CHROOT"
    SYS_MODULE = "SYS_MODULE"
    SYS_NICE = "SYS_NICE"
    SYS_PACCT = "SYS_PACCT"
    SYS_PTRACE = "SYS_PTRACE"
    SYS_RAWIO = "SYS_RAWIO"
    SYS_RESOURCE = "SYS_RESOURCE"
    SYS_TIME = "SYS_TIME"
    SYS_TTY_CONFIG = "SYS_TTY_CONFIG"
    WAKE_ALARM = "WAKE_ALARM"


# Capabilities granted by the default Docker/containerd runtime.
# These are present in containers unless explicitly dropped.
DEFAULT_CAPABILITIES: Set[LinuxCapability] = {
    LinuxCapability.AUDIT_WRITE,
    LinuxCapability.CHOWN,
    LinuxCapability.DAC_OVERRIDE,
    LinuxCapability.FOWNER,
    LinuxCapability.FSETID,
    LinuxCapability.KILL,
    LinuxCapability.MKNOD,
    LinuxCapability.NET_BIND_SERVICE,
    LinuxCapability.NET_RAW,
    LinuxCapability.SETGID,
    LinuxCapability.SETFCAP,
    LinuxCapability.SETPCAP,
    LinuxCapability.SETUID,
    LinuxCapability.SYS_CHROOT,
}


class SeccompProfile(str, Enum):
    """Seccomp profile types for Kubernetes."""

    RUNTIME_DEFAULT = "RuntimeDefault"
    LOCALHOST = "Localhost"
    UNCONFINED = "Unconfined"


@dataclass
class ContainerPrivileges:
    """Represents the detected privilege requirements for a container."""

    image: str
    required_capabilities: Set[LinuxCapability] = field(default_factory=set)
    runs_as_root: bool = False
    run_as_user: Optional[int] = None
    run_as_group: Optional[int] = None
    needs_privileged: bool = False
    needs_host_network: bool = False
    needs_host_pid: bool = False
    needs_host_ipc: bool = False
    writable_root_filesystem: bool = True
    allows_privilege_escalation: bool = True
    privileged_binaries: List[str] = field(default_factory=list)
    setuid_binaries: List[str] = field(default_factory=list)
    detected_ports: List[int] = field(default_factory=list)
    detection_notes: List[str] = field(default_factory=list)


@dataclass
class SecurityContext:
    """Container-level Kubernetes security context."""

    allow_privilege_escalation: Optional[bool] = None
    capabilities_add: List[str] = field(default_factory=list)
    capabilities_drop: List[str] = field(default_factory=list)
    privileged: Optional[bool] = None
    read_only_root_filesystem: Optional[bool] = None
    run_as_non_root: Optional[bool] = None
    run_as_user: Optional[int] = None
    run_as_group: Optional[int] = None
    seccomp_profile: Optional[SeccompProfile] = None
    seccomp_profile_localhost_path: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialize to a Kubernetes security context dict."""
        result: dict = {}
        if self.allow_privilege_escalation is not None:
            result["allowPrivilegeEscalation"] = self.allow_privilege_escalation
        caps: dict = {}
        if self.capabilities_add:
            caps["add"] = self.capabilities_add
        if self.capabilities_drop:
            caps["drop"] = self.capabilities_drop
        if caps:
            result["capabilities"] = caps
        if self.privileged is not None:
            result["privileged"] = self.privileged
        if self.read_only_root_filesystem is not None:
            result["readOnlyRootFilesystem"] = self.read_only_root_filesystem
        if self.run_as_non_root is not None:
            result["runAsNonRoot"] = self.run_as_non_root
        if self.run_as_user is not None:
            result["runAsUser"] = self.run_as_user
        if self.run_as_group is not None:
            result["runAsGroup"] = self.run_as_group
        if self.seccomp_profile is not None:
            profile: dict = {"type": self.seccomp_profile.value}
            if (
                self.seccomp_profile == SeccompProfile.LOCALHOST
                and self.seccomp_profile_localhost_path
            ):
                profile["localhostProfile"] = self.seccomp_profile_localhost_path
            result["seccompProfile"] = profile
        return result


@dataclass
class PodSecurityContext:
    """Pod-level Kubernetes security context."""

    run_as_non_root: Optional[bool] = None
    run_as_user: Optional[int] = None
    run_as_group: Optional[int] = None
    fs_group: Optional[int] = None
    supplemental_groups: List[int] = field(default_factory=list)
    sysctls: List[dict] = field(default_factory=list)
    seccomp_profile: Optional[SeccompProfile] = None
    seccomp_profile_localhost_path: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialize to a Kubernetes pod security context dict."""
        result: dict = {}
        if self.run_as_non_root is not None:
            result["runAsNonRoot"] = self.run_as_non_root
        if self.run_as_user is not None:
            result["runAsUser"] = self.run_as_user
        if self.run_as_group is not None:
            result["runAsGroup"] = self.run_as_group
        if self.fs_group is not None:
            result["fsGroup"] = self.fs_group
        if self.supplemental_groups:
            result["supplementalGroups"] = self.supplemental_groups
        if self.sysctls:
            result["sysctls"] = self.sysctls
        if self.seccomp_profile is not None:
            profile: dict = {"type": self.seccomp_profile.value}
            if (
                self.seccomp_profile == SeccompProfile.LOCALHOST
                and self.seccomp_profile_localhost_path
            ):
                profile["localhostProfile"] = self.seccomp_profile_localhost_path
            result["seccompProfile"] = profile
        return result


@dataclass
class AnalysisResult:
    """The result of analyzing one or more container specifications."""

    container_name: str
    image: str
    privileges: ContainerPrivileges
    recommended_security_context: Optional[SecurityContext] = None
    recommended_pod_security_context: Optional[PodSecurityContext] = None
    warnings: List[str] = field(default_factory=list)
    score: int = 0

    def is_compliant(self) -> bool:
        """Return True when no high-risk privileges are detected."""
        return not (
            self.privileges.needs_privileged
            or self.privileges.needs_host_network
            or self.privileges.needs_host_pid
            or self.privileges.needs_host_ipc
            or (LinuxCapability.SYS_ADMIN in self.privileges.required_capabilities)
        )
