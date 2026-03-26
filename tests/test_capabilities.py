"""Tests for kubepm.capabilities."""

import pytest

from kubepm.capabilities import (
    Capability,
    DEFAULT_CAPABILITIES,
    DANGEROUS_CAPABILITIES,
    SYSCALL_TO_CAPABILITIES,
    capabilities_above_default,
    capabilities_droppable_from_default,
    normalize_capability_name,
    syscalls_to_capabilities,
)


class TestCapabilityEnum:
    def test_all_values_start_with_cap(self):
        for cap in Capability:
            assert cap.value.startswith("CAP_"), f"{cap.value} does not start with CAP_"

    def test_well_known_caps_present(self):
        assert Capability.NET_BIND_SERVICE in Capability.__members__.values()
        assert Capability.SYS_ADMIN in Capability.__members__.values()
        assert Capability.CHOWN in Capability.__members__.values()

    def test_no_duplicate_values(self):
        values = [cap.value for cap in Capability]
        assert len(values) == len(set(values))


class TestDefaultCapabilities:
    def test_net_bind_service_in_defaults(self):
        assert Capability.NET_BIND_SERVICE in DEFAULT_CAPABILITIES

    def test_sys_admin_not_in_defaults(self):
        assert Capability.SYS_ADMIN not in DEFAULT_CAPABILITIES

    def test_default_caps_are_frozenset(self):
        assert isinstance(DEFAULT_CAPABILITIES, frozenset)


class TestDangerousCapabilities:
    def test_sys_admin_is_dangerous(self):
        assert Capability.SYS_ADMIN in DANGEROUS_CAPABILITIES

    def test_net_bind_service_not_dangerous(self):
        assert Capability.NET_BIND_SERVICE not in DANGEROUS_CAPABILITIES

    def test_dangerous_is_frozenset(self):
        assert isinstance(DANGEROUS_CAPABILITIES, frozenset)


class TestSyscallToCapabilities:
    def test_bind_maps_to_net_bind_service(self):
        assert Capability.NET_BIND_SERVICE in SYSCALL_TO_CAPABILITIES["bind"]

    def test_chown_maps_to_chown(self):
        assert Capability.CHOWN in SYSCALL_TO_CAPABILITIES["chown"]

    def test_mount_maps_to_sys_admin(self):
        assert Capability.SYS_ADMIN in SYSCALL_TO_CAPABILITIES["mount"]

    def test_all_capabilities_in_mapping_are_valid(self):
        all_cap_values = {cap.value for cap in Capability}
        for syscall, caps in SYSCALL_TO_CAPABILITIES.items():
            for cap in caps:
                assert isinstance(cap, Capability), (
                    f"Syscall {syscall!r} maps to non-Capability {cap!r}"
                )


class TestSyscallsToCapabilities:
    def test_empty_returns_empty(self):
        assert syscalls_to_capabilities([]) == set()

    def test_known_syscalls(self):
        caps = syscalls_to_capabilities(["bind", "chown"])
        assert Capability.NET_BIND_SERVICE in caps
        assert Capability.CHOWN in caps

    def test_unknown_syscall_ignored(self):
        caps = syscalls_to_capabilities(["totally_fake_syscall_xyz"])
        assert caps == set()

    def test_case_insensitive(self):
        caps_lower = syscalls_to_capabilities(["bind"])
        caps_upper = syscalls_to_capabilities(["BIND"])
        assert caps_lower == caps_upper

    def test_multiple_syscalls(self):
        caps = syscalls_to_capabilities(["bind", "mount", "setuid", "kill"])
        assert Capability.NET_BIND_SERVICE in caps
        assert Capability.SYS_ADMIN in caps
        assert Capability.SETUID in caps
        assert Capability.KILL in caps


class TestCapabilitiesDiff:
    def test_above_default_finds_extras(self):
        required = {Capability.SYS_ADMIN, Capability.CHOWN}
        above = capabilities_above_default(required)
        assert Capability.SYS_ADMIN in above
        assert Capability.CHOWN not in above

    def test_droppable_from_default(self):
        required = {Capability.CHOWN}
        droppable = capabilities_droppable_from_default(required)
        assert Capability.NET_BIND_SERVICE in droppable
        assert Capability.CHOWN not in droppable

    def test_no_droppable_when_all_defaults_required(self):
        droppable = capabilities_droppable_from_default(set(DEFAULT_CAPABILITIES))
        assert len(droppable) == 0


class TestNormalizeCapabilityName:
    def test_adds_cap_prefix(self):
        assert normalize_capability_name("NET_BIND_SERVICE") == "CAP_NET_BIND_SERVICE"

    def test_idempotent(self):
        assert normalize_capability_name("CAP_CHOWN") == "CAP_CHOWN"

    def test_lowercases_to_upper(self):
        assert normalize_capability_name("net_bind_service") == "CAP_NET_BIND_SERVICE"

    def test_strips_whitespace(self):
        assert normalize_capability_name("  CHOWN  ") == "CAP_CHOWN"
