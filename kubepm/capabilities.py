"""
Linux capability definitions and syscall-to-capability mapping.

References:
  - https://man7.org/linux/man-pages/man7/capabilities.7.html
  - https://github.com/torvalds/linux/blob/master/include/uapi/linux/capability.h
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import FrozenSet


class Capability(str, Enum):
    """Linux capabilities as defined in include/uapi/linux/capability.h."""

    CHOWN = "CAP_CHOWN"
    DAC_OVERRIDE = "CAP_DAC_OVERRIDE"
    DAC_READ_SEARCH = "CAP_DAC_READ_SEARCH"
    FOWNER = "CAP_FOWNER"
    FSETID = "CAP_FSETID"
    KILL = "CAP_KILL"
    SETGID = "CAP_SETGID"
    SETUID = "CAP_SETUID"
    SETPCAP = "CAP_SETPCAP"
    LINUX_IMMUTABLE = "CAP_LINUX_IMMUTABLE"
    NET_BIND_SERVICE = "CAP_NET_BIND_SERVICE"
    NET_BROADCAST = "CAP_NET_BROADCAST"
    NET_ADMIN = "CAP_NET_ADMIN"
    NET_RAW = "CAP_NET_RAW"
    IPC_LOCK = "CAP_IPC_LOCK"
    IPC_OWNER = "CAP_IPC_OWNER"
    SYS_MODULE = "CAP_SYS_MODULE"
    SYS_RAWIO = "CAP_SYS_RAWIO"
    SYS_CHROOT = "CAP_SYS_CHROOT"
    SYS_PTRACE = "CAP_SYS_PTRACE"
    SYS_PACCT = "CAP_SYS_PACCT"
    SYS_ADMIN = "CAP_SYS_ADMIN"
    SYS_BOOT = "CAP_SYS_BOOT"
    SYS_NICE = "CAP_SYS_NICE"
    SYS_RESOURCE = "CAP_SYS_RESOURCE"
    SYS_TIME = "CAP_SYS_TIME"
    SYS_TTY_CONFIG = "CAP_SYS_TTY_CONFIG"
    MKNOD = "CAP_MKNOD"
    LEASE = "CAP_LEASE"
    AUDIT_WRITE = "CAP_AUDIT_WRITE"
    AUDIT_CONTROL = "CAP_AUDIT_CONTROL"
    SETFCAP = "CAP_SETFCAP"
    MAC_OVERRIDE = "CAP_MAC_OVERRIDE"
    MAC_ADMIN = "CAP_MAC_ADMIN"
    SYSLOG = "CAP_SYSLOG"
    WAKE_ALARM = "CAP_WAKE_ALARM"
    BLOCK_SUSPEND = "CAP_BLOCK_SUSPEND"
    AUDIT_READ = "CAP_AUDIT_READ"
    PERFMON = "CAP_PERFMON"
    BPF = "CAP_BPF"
    CHECKPOINT_RESTORE = "CAP_CHECKPOINT_RESTORE"


# All capabilities that Docker / Kubernetes grant by default.
# Source: https://docs.docker.com/engine/reference/run/#runtime-privilege-and-linux-capabilities
DEFAULT_CAPABILITIES: FrozenSet[Capability] = frozenset(
    {
        Capability.CHOWN,
        Capability.DAC_OVERRIDE,
        Capability.FOWNER,
        Capability.FSETID,
        Capability.KILL,
        Capability.SETGID,
        Capability.SETUID,
        Capability.SETPCAP,
        Capability.NET_BIND_SERVICE,
        Capability.NET_RAW,
        Capability.SYS_CHROOT,
        Capability.MKNOD,
        Capability.AUDIT_WRITE,
        Capability.SETFCAP,
    }
)

# Dangerous capabilities that should almost never be granted.
DANGEROUS_CAPABILITIES: FrozenSet[Capability] = frozenset(
    {
        Capability.SYS_ADMIN,
        Capability.SYS_MODULE,
        Capability.SYS_RAWIO,
        Capability.SYS_PTRACE,
        Capability.SYS_BOOT,
        Capability.NET_ADMIN,
        Capability.MAC_ADMIN,
        Capability.MAC_OVERRIDE,
        Capability.DAC_READ_SEARCH,
        Capability.DAC_OVERRIDE,
        Capability.IPC_LOCK,
        Capability.IPC_OWNER,
        Capability.LINUX_IMMUTABLE,
    }
)

# Mapping from Linux syscall names to the capabilities they require.
# A syscall may require any one of the listed capabilities depending on context.
SYSCALL_TO_CAPABILITIES: dict[str, list[Capability]] = {
    # --- process / uid / gid ---
    "chown": [Capability.CHOWN],
    "fchown": [Capability.CHOWN],
    "lchown": [Capability.CHOWN],
    "fchownat": [Capability.CHOWN],
    "setuid": [Capability.SETUID],
    "setreuid": [Capability.SETUID],
    "setresuid": [Capability.SETUID],
    "setfsuid": [Capability.SETUID],
    "setgid": [Capability.SETGID],
    "setregid": [Capability.SETGID],
    "setresgid": [Capability.SETGID],
    "setfsgid": [Capability.SETGID],
    "setgroups": [Capability.SETGID],
    "capset": [Capability.SETPCAP],
    # --- signals ---
    "kill": [Capability.KILL],
    "tkill": [Capability.KILL],
    "tgkill": [Capability.KILL],
    "rt_sigqueueinfo": [Capability.KILL],
    "rt_tgsigqueueinfo": [Capability.KILL],
    # --- networking ---
    "bind": [Capability.NET_BIND_SERVICE],
    "socket": [Capability.NET_RAW],
    "setsockopt": [Capability.NET_ADMIN, Capability.NET_BROADCAST],
    # --- IPC / memory locking ---
    "mlock": [Capability.IPC_LOCK],
    "mlock2": [Capability.IPC_LOCK],
    "mlockall": [Capability.IPC_LOCK],
    "shmctl": [Capability.IPC_LOCK],
    "semctl": [Capability.IPC_OWNER],
    # --- modules ---
    "init_module": [Capability.SYS_MODULE],
    "finit_module": [Capability.SYS_MODULE],
    "delete_module": [Capability.SYS_MODULE],
    # --- raw I/O ---
    "iopl": [Capability.SYS_RAWIO],
    "ioperm": [Capability.SYS_RAWIO],
    # --- chroot ---
    "chroot": [Capability.SYS_CHROOT],
    # --- ptrace ---
    "ptrace": [Capability.SYS_PTRACE],
    "process_vm_readv": [Capability.SYS_PTRACE, Capability.CHECKPOINT_RESTORE],
    "process_vm_writev": [Capability.SYS_PTRACE, Capability.CHECKPOINT_RESTORE],
    # --- accounting ---
    "acct": [Capability.SYS_PACCT],
    # --- admin / privileged ---
    "mount": [Capability.SYS_ADMIN],
    "umount2": [Capability.SYS_ADMIN],
    "pivot_root": [Capability.SYS_ADMIN],
    "setdomainname": [Capability.SYS_ADMIN],
    "sethostname": [Capability.SYS_ADMIN],
    "quotactl": [Capability.SYS_ADMIN],
    "swapon": [Capability.SYS_ADMIN],
    "swapoff": [Capability.SYS_ADMIN],
    "unshare": [Capability.SYS_ADMIN],
    "clone": [Capability.SYS_ADMIN],
    "keyctl": [Capability.SYS_ADMIN],
    # --- reboot ---
    "reboot": [Capability.SYS_BOOT],
    # --- scheduling / priority ---
    "nice": [Capability.SYS_NICE],
    "setpriority": [Capability.SYS_NICE],
    "sched_setparam": [Capability.SYS_NICE],
    "sched_setscheduler": [Capability.SYS_NICE],
    "sched_setattr": [Capability.SYS_NICE],
    # --- resource limits ---
    "setrlimit": [Capability.SYS_RESOURCE],
    "prlimit64": [Capability.SYS_RESOURCE],
    # --- time ---
    "settimeofday": [Capability.SYS_TIME],
    "stime": [Capability.SYS_TIME],
    "adjtimex": [Capability.SYS_TIME],
    "clock_adjtime": [Capability.SYS_TIME],
    # --- tty ---
    "vhangup": [Capability.SYS_TTY_CONFIG],
    # --- mknod ---
    "mknod": [Capability.MKNOD],
    "mknodat": [Capability.MKNOD],
    # --- file leases ---
    "fcntl": [Capability.LEASE],
    # --- audit ---
    "audit_log_acct_message": [Capability.AUDIT_WRITE],
    # --- capabilities on files ---
    "setxattr": [Capability.SETFCAP],
    # --- syslog ---
    "syslog": [Capability.SYSLOG],
    # --- BPF ---
    "bpf": [Capability.BPF],
    # --- perf ---
    "perf_event_open": [Capability.PERFMON],
    # --- immutable files ---
    "ioctl": [Capability.LINUX_IMMUTABLE, Capability.SYS_ADMIN],
}


@dataclass
class CapabilityInfo:
    """Descriptive metadata for a single Linux capability."""

    name: Capability
    description: str
    risky: bool = False
    syscalls: list[str] = field(default_factory=list)


CAPABILITY_METADATA: dict[Capability, CapabilityInfo] = {
    Capability.CHOWN: CapabilityInfo(
        name=Capability.CHOWN,
        description="Make arbitrary changes to file UIDs and GIDs.",
        risky=False,
        syscalls=["chown", "fchown", "lchown", "fchownat"],
    ),
    Capability.DAC_OVERRIDE: CapabilityInfo(
        name=Capability.DAC_OVERRIDE,
        description="Bypass file read, write, and execute permission checks.",
        risky=True,
    ),
    Capability.DAC_READ_SEARCH: CapabilityInfo(
        name=Capability.DAC_READ_SEARCH,
        description="Bypass file read permission checks and directory read/execute.",
        risky=True,
    ),
    Capability.FOWNER: CapabilityInfo(
        name=Capability.FOWNER,
        description="Bypass permission checks on operations that require FS UID match.",
        risky=False,
    ),
    Capability.FSETID: CapabilityInfo(
        name=Capability.FSETID,
        description="Don't clear set-user-ID and set-group-ID mode bits when a file is modified.",
        risky=False,
    ),
    Capability.KILL: CapabilityInfo(
        name=Capability.KILL,
        description="Bypass permission checks for sending signals.",
        risky=False,
        syscalls=["kill", "tkill", "tgkill"],
    ),
    Capability.SETGID: CapabilityInfo(
        name=Capability.SETGID,
        description="Make arbitrary manipulations of process GIDs and supplementary GID list.",
        risky=False,
        syscalls=["setgid", "setregid", "setresgid", "setfsgid", "setgroups"],
    ),
    Capability.SETUID: CapabilityInfo(
        name=Capability.SETUID,
        description="Make arbitrary manipulations of process UIDs.",
        risky=False,
        syscalls=["setuid", "setreuid", "setresuid", "setfsuid"],
    ),
    Capability.SETPCAP: CapabilityInfo(
        name=Capability.SETPCAP,
        description="Transfer any capability in the calling thread's bounding set to any other process.",
        risky=True,
        syscalls=["capset"],
    ),
    Capability.LINUX_IMMUTABLE: CapabilityInfo(
        name=Capability.LINUX_IMMUTABLE,
        description="Set the FS_APPEND_FL and FS_IMMUTABLE_FL inode flags.",
        risky=True,
    ),
    Capability.NET_BIND_SERVICE: CapabilityInfo(
        name=Capability.NET_BIND_SERVICE,
        description="Bind a socket to internet domain privileged ports (port numbers < 1024).",
        risky=False,
        syscalls=["bind"],
    ),
    Capability.NET_BROADCAST: CapabilityInfo(
        name=Capability.NET_BROADCAST,
        description="Make socket broadcasts, and listen to multicasts.",
        risky=False,
        syscalls=["setsockopt"],
    ),
    Capability.NET_ADMIN: CapabilityInfo(
        name=Capability.NET_ADMIN,
        description="Perform various network-related operations (e.g., interface config, routing).",
        risky=True,
        syscalls=["setsockopt"],
    ),
    Capability.NET_RAW: CapabilityInfo(
        name=Capability.NET_RAW,
        description="Use RAW and PACKET sockets.",
        risky=False,
        syscalls=["socket"],
    ),
    Capability.IPC_LOCK: CapabilityInfo(
        name=Capability.IPC_LOCK,
        description="Lock memory (mlock, mlockall, mmap, shmctl).",
        risky=True,
        syscalls=["mlock", "mlockall", "shmctl"],
    ),
    Capability.IPC_OWNER: CapabilityInfo(
        name=Capability.IPC_OWNER,
        description="Bypass permission checks for operations on System V IPC objects.",
        risky=True,
        syscalls=["semctl"],
    ),
    Capability.SYS_MODULE: CapabilityInfo(
        name=Capability.SYS_MODULE,
        description="Load and unload kernel modules.",
        risky=True,
        syscalls=["init_module", "finit_module", "delete_module"],
    ),
    Capability.SYS_RAWIO: CapabilityInfo(
        name=Capability.SYS_RAWIO,
        description="Perform I/O port operations (iopl, ioperm).",
        risky=True,
        syscalls=["iopl", "ioperm"],
    ),
    Capability.SYS_CHROOT: CapabilityInfo(
        name=Capability.SYS_CHROOT,
        description="Use chroot.",
        risky=False,
        syscalls=["chroot"],
    ),
    Capability.SYS_PTRACE: CapabilityInfo(
        name=Capability.SYS_PTRACE,
        description="Trace arbitrary processes using ptrace.",
        risky=True,
        syscalls=["ptrace", "process_vm_readv", "process_vm_writev"],
    ),
    Capability.SYS_PACCT: CapabilityInfo(
        name=Capability.SYS_PACCT,
        description="Use acct(2).",
        risky=False,
        syscalls=["acct"],
    ),
    Capability.SYS_ADMIN: CapabilityInfo(
        name=Capability.SYS_ADMIN,
        description=(
            "Perform a range of system administration operations "
            "(mount, sethostname, setdomainname, etc.)."
        ),
        risky=True,
        syscalls=["mount", "umount2", "pivot_root", "setdomainname", "sethostname"],
    ),
    Capability.SYS_BOOT: CapabilityInfo(
        name=Capability.SYS_BOOT,
        description="Use reboot(2) and kexec_load(2).",
        risky=True,
        syscalls=["reboot"],
    ),
    Capability.SYS_NICE: CapabilityInfo(
        name=Capability.SYS_NICE,
        description="Raise process nice value and change the scheduling policy.",
        risky=False,
        syscalls=["nice", "setpriority", "sched_setparam"],
    ),
    Capability.SYS_RESOURCE: CapabilityInfo(
        name=Capability.SYS_RESOURCE,
        description="Override resource limits.",
        risky=False,
        syscalls=["setrlimit", "prlimit64"],
    ),
    Capability.SYS_TIME: CapabilityInfo(
        name=Capability.SYS_TIME,
        description="Set system clock; set real-time (hardware) clock.",
        risky=False,
        syscalls=["settimeofday", "adjtimex"],
    ),
    Capability.SYS_TTY_CONFIG: CapabilityInfo(
        name=Capability.SYS_TTY_CONFIG,
        description="Use vhangup(2); employ various privileged ioctl(2) operations on virtual terminals.",
        risky=False,
        syscalls=["vhangup"],
    ),
    Capability.MKNOD: CapabilityInfo(
        name=Capability.MKNOD,
        description="Create special files using mknod.",
        risky=False,
        syscalls=["mknod", "mknodat"],
    ),
    Capability.LEASE: CapabilityInfo(
        name=Capability.LEASE,
        description="Establish leases on arbitrary files.",
        risky=False,
        syscalls=["fcntl"],
    ),
    Capability.AUDIT_WRITE: CapabilityInfo(
        name=Capability.AUDIT_WRITE,
        description="Write records to kernel auditing log.",
        risky=False,
    ),
    Capability.AUDIT_CONTROL: CapabilityInfo(
        name=Capability.AUDIT_CONTROL,
        description="Enable and disable kernel auditing; change auditing filter rules.",
        risky=True,
    ),
    Capability.SETFCAP: CapabilityInfo(
        name=Capability.SETFCAP,
        description="Set arbitrary capabilities on a file.",
        risky=False,
        syscalls=["setxattr"],
    ),
    Capability.MAC_OVERRIDE: CapabilityInfo(
        name=Capability.MAC_OVERRIDE,
        description="Override Mandatory Access Control (MAC) policy.",
        risky=True,
    ),
    Capability.MAC_ADMIN: CapabilityInfo(
        name=Capability.MAC_ADMIN,
        description="Allow MAC configuration or state changes.",
        risky=True,
    ),
    Capability.SYSLOG: CapabilityInfo(
        name=Capability.SYSLOG,
        description="Perform privileged syslog(2) operations.",
        risky=False,
        syscalls=["syslog"],
    ),
    Capability.WAKE_ALARM: CapabilityInfo(
        name=Capability.WAKE_ALARM,
        description="Trigger something that will wake up the system.",
        risky=False,
    ),
    Capability.BLOCK_SUSPEND: CapabilityInfo(
        name=Capability.BLOCK_SUSPEND,
        description="Employ features that can block system suspend.",
        risky=False,
    ),
    Capability.AUDIT_READ: CapabilityInfo(
        name=Capability.AUDIT_READ,
        description="Allow reading the audit log via a multicast netlink socket.",
        risky=False,
    ),
    Capability.PERFMON: CapabilityInfo(
        name=Capability.PERFMON,
        description="Allow system performance and observability privileged operations.",
        risky=False,
        syscalls=["perf_event_open"],
    ),
    Capability.BPF: CapabilityInfo(
        name=Capability.BPF,
        description="Allow privileged BPF operations.",
        risky=True,
        syscalls=["bpf"],
    ),
    Capability.CHECKPOINT_RESTORE: CapabilityInfo(
        name=Capability.CHECKPOINT_RESTORE,
        description="Allow checkpoint/restore related operations.",
        risky=False,
        syscalls=["process_vm_readv", "process_vm_writev"],
    ),
}


def syscalls_to_capabilities(syscalls: list[str]) -> set[Capability]:
    """Return the set of capabilities required by *syscalls*.

    Args:
        syscalls: Iterable of Linux syscall names (e.g. ``["bind", "chown"]``).

    Returns:
        Set of :class:`Capability` values needed to execute those syscalls.
    """
    result: set[Capability] = set()
    for syscall in syscalls:
        caps = SYSCALL_TO_CAPABILITIES.get(syscall.lower())
        if caps:
            result.update(caps)
    return result


def capabilities_above_default(
    required: set[Capability],
) -> set[Capability]:
    """Return capabilities in *required* that are not in the default set."""
    return required - DEFAULT_CAPABILITIES


def capabilities_droppable_from_default(
    required: set[Capability],
) -> set[Capability]:
    """Return default capabilities that are *not* needed by *required*."""
    return DEFAULT_CAPABILITIES - required


def normalize_capability_name(name: str) -> str:
    """Normalize a capability name to the ``CAP_*`` upper-case format.

    Accepts both ``NET_BIND_SERVICE`` and ``CAP_NET_BIND_SERVICE`` forms.
    """
    name = name.upper().strip()
    if not name.startswith("CAP_"):
        name = "CAP_" + name
    return name
