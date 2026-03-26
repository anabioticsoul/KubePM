"""Tests for kubepm.profiler."""

import textwrap
from pathlib import Path

import pytest

from kubepm.capabilities import Capability
from kubepm.profiler import (
    ProfileResult,
    profile_from_strace,
    profile_from_strace_string,
    profile_from_syscall_list,
)

FIXTURES = Path(__file__).parent / "fixtures"

SAMPLE_STRACE = textwrap.dedent("""\
    12345 bind(3, {sa_family=AF_INET, sin_port=htons(80)}, 16) = 0
    12345 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3
    12345 open("/etc/nginx/nginx.conf", O_RDONLY) = 4
    12345 chown("/tmp/test", 0, 0) = 0
    12345 exit_group(0) = ?
""")

MINIMAL_STRACE = textwrap.dedent("""\
    1 open("/etc/passwd", O_RDONLY) = 3
    1 read(3, "...", 4096) = 512
    1 close(3) = 0
""")


class TestProfileFromStraceString:
    def test_detects_bind(self):
        result = profile_from_strace_string(SAMPLE_STRACE)
        assert "bind" in result.syscalls_observed

    def test_detects_chown(self):
        result = profile_from_strace_string(SAMPLE_STRACE)
        assert "chown" in result.syscalls_observed

    def test_maps_bind_to_net_bind_service(self):
        result = profile_from_strace_string(SAMPLE_STRACE)
        assert Capability.NET_BIND_SERVICE in result.capabilities_required

    def test_maps_chown_to_chown_cap(self):
        result = profile_from_strace_string(SAMPLE_STRACE)
        assert Capability.CHOWN in result.capabilities_required

    def test_empty_strace_has_no_caps(self):
        result = profile_from_strace_string("")
        assert result.capabilities_required == set()

    def test_no_capability_syscalls_gives_empty_caps(self):
        result = profile_from_strace_string(MINIMAL_STRACE, filter_unknown=True)
        assert result.capabilities_required == set()

    def test_source_set(self):
        result = profile_from_strace_string(SAMPLE_STRACE, source="my-test")
        assert result.source == "my-test"

    def test_pid_prefixed_lines(self):
        content = "[pid 99] bind(3, ...) = 0\n"
        result = profile_from_strace_string(content, filter_unknown=False)
        assert "bind" in result.syscalls_observed

    def test_filter_unknown_false_includes_all_syscalls(self):
        content = "open(\"/etc/hosts\", O_RDONLY) = 3\n"
        result = profile_from_strace_string(content, filter_unknown=False)
        assert "open" in result.syscalls_observed

    def test_summary_format(self):
        result = profile_from_strace_string(SAMPLE_STRACE)
        summary = result.summary()
        assert "syscalls_observed" in summary
        assert "capabilities_required" in summary
        assert isinstance(summary["syscalls_observed"], list)
        assert isinstance(summary["capabilities_required"], list)
        # Should be sorted
        assert summary["syscalls_observed"] == sorted(summary["syscalls_observed"])
        assert summary["capabilities_required"] == sorted(summary["capabilities_required"])


class TestProfileFromStraceFile:
    def test_reads_fixture_file(self):
        result = profile_from_strace(FIXTURES / "sample-strace.log")
        assert len(result.syscalls_observed) > 0

    def test_detects_bind_from_file(self):
        result = profile_from_strace(FIXTURES / "sample-strace.log")
        assert "bind" in result.syscalls_observed

    def test_source_is_file_path(self):
        path = FIXTURES / "sample-strace.log"
        result = profile_from_strace(path)
        assert str(path) in result.source


class TestProfileFromSyscallList:
    def test_bind_chown(self):
        result = profile_from_syscall_list(["bind", "chown"])
        assert Capability.NET_BIND_SERVICE in result.capabilities_required
        assert Capability.CHOWN in result.capabilities_required

    def test_empty_list(self):
        result = profile_from_syscall_list([])
        assert result.capabilities_required == set()
        assert result.syscalls_observed == set()

    def test_unknown_syscalls_ignored(self):
        result = profile_from_syscall_list(["totally_unknown_syscall_xyz"])
        assert result.capabilities_required == set()

    def test_source_label(self):
        result = profile_from_syscall_list(["bind"], source="my-source")
        assert result.source == "my-source"

    def test_observed_set_contains_all(self):
        result = profile_from_syscall_list(["bind", "chown", "mount"])
        assert "bind" in result.syscalls_observed
        assert "chown" in result.syscalls_observed
        assert "mount" in result.syscalls_observed
