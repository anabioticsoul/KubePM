"""
Dynamic privilege profiler.

Parses ``strace`` output (or a pre-captured syscall log) to build the set of
Linux capabilities that a container workload actually uses at runtime.

Typical workflow
----------------
1. Run your container under strace::

       strace -f -e trace=all -o /tmp/trace.log <command>

2. Feed the output to :func:`profile_from_strace`::

       from kubepm.profiler import profile_from_strace
       caps = profile_from_strace("/tmp/trace.log")

3. Pass *caps* to :func:`~kubepm.analyzer.analyze_container` as
   ``extra_caps`` to generate an accurate minimal SecurityContext.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Union

from .capabilities import (
    Capability,
    SYSCALL_TO_CAPABILITIES,
    syscalls_to_capabilities,
)

# Regex to extract the syscall name from a single strace output line.
# Handles both regular calls and those prefixed with a PID/TID.
# Examples:
#   bind(3, ...) = 0
#   12345 bind(3, ...) = 0
#   [pid 12345] bind(3, ...) = 0
_STRACE_LINE_RE = re.compile(
    r"(?:^\[pid\s+\d+\]\s+|\d+\s+)?(?P<syscall>[a-zA-Z_][a-zA-Z0-9_]*)\(",
    re.MULTILINE,
)


@dataclass
class ProfileResult:
    """Result of a syscall profiling run."""

    syscalls_observed: set[str] = field(default_factory=set)
    capabilities_required: set[Capability] = field(default_factory=set)
    source: str = ""

    def summary(self) -> dict[str, list[str]]:
        return {
            "syscalls_observed": sorted(self.syscalls_observed),
            "capabilities_required": sorted(
                cap.value for cap in self.capabilities_required
            ),
        }


def profile_from_strace(
    path: Union[str, Path],
    *,
    filter_unknown: bool = True,
) -> ProfileResult:
    """Parse an strace log file and return the required capabilities.

    Args:
        path: Path to the strace output file.
        filter_unknown: If ``True``, ignore syscalls that are not present in the
            :data:`~kubepm.capabilities.SYSCALL_TO_CAPABILITIES` mapping
            (i.e. those that need no special capability).

    Returns:
        A :class:`ProfileResult` containing the observed syscalls and the
        capabilities they require.
    """
    path = Path(path)
    content = path.read_text(encoding="utf-8", errors="replace")
    return profile_from_strace_string(content, filter_unknown=filter_unknown, source=str(path))


def profile_from_strace_string(
    content: str,
    *,
    filter_unknown: bool = True,
    source: str = "<string>",
) -> ProfileResult:
    """Parse strace output from a *string* and return the required capabilities.

    Args:
        content: Raw strace output as a string.
        filter_unknown: If ``True``, only report syscalls present in the
            capability mapping.
        source: Descriptive label for the source (used in :attr:`ProfileResult.source`).

    Returns:
        A :class:`ProfileResult`.
    """
    observed: set[str] = set()
    for match in _STRACE_LINE_RE.finditer(content):
        syscall = match.group("syscall").lower()
        if filter_unknown and syscall not in SYSCALL_TO_CAPABILITIES:
            continue
        observed.add(syscall)

    caps = syscalls_to_capabilities(list(observed))
    return ProfileResult(
        syscalls_observed=observed,
        capabilities_required=caps,
        source=source,
    )


def profile_from_syscall_list(
    syscalls: list[str],
    *,
    source: str = "<list>",
) -> ProfileResult:
    """Build a :class:`ProfileResult` from a plain list of syscall names.

    This is useful when you have a pre-computed list of syscalls (e.g. from
    seccomp audit logs, eBPF programs, or manual specification).

    Args:
        syscalls: List of syscall names.
        source: Descriptive label for the source.

    Returns:
        A :class:`ProfileResult`.
    """
    observed = {s.lower() for s in syscalls}
    caps = syscalls_to_capabilities(syscalls)
    return ProfileResult(
        syscalls_observed=observed,
        capabilities_required=caps,
        source=source,
    )


def profile_command(
    command: list[str],
    *,
    strace_path: str = "strace",
    extra_strace_args: Optional[list[str]] = None,
    timeout: Optional[float] = None,
) -> ProfileResult:
    """Run *command* under strace and return required capabilities.

    .. note::
        This function requires ``strace`` to be installed on the host.
        It is intended for use in development/CI environments, **not** inside
        production containers.

    Args:
        command: The command (and arguments) to profile, e.g.
            ``["nginx", "-t"]``.
        strace_path: Path to the ``strace`` binary.
        extra_strace_args: Additional arguments passed to ``strace`` before
            the traced command.
        timeout: Seconds to wait for the command to finish before killing it.

    Returns:
        A :class:`ProfileResult`.

    Raises:
        FileNotFoundError: If ``strace`` is not found.
        subprocess.TimeoutExpired: If *timeout* is exceeded.
    """
    extra_strace_args = extra_strace_args or []
    with tempfile.NamedTemporaryFile(suffix=".strace", delete=False) as tmp:
        trace_file = tmp.name

    strace_cmd = [
        strace_path,
        "-f",
        "-e", "trace=all",
        "-o", trace_file,
    ] + extra_strace_args + command

    try:
        subprocess.run(
            strace_cmd,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pass  # Partial trace is still useful

    result = profile_from_strace(trace_file, filter_unknown=False)
    result.source = " ".join(command)

    # Clean up
    try:
        Path(trace_file).unlink()
    except OSError:
        pass

    return result
