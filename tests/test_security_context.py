"""Tests for kubepm.security_context."""

import pytest

from kubepm.capabilities import Capability, DEFAULT_CAPABILITIES
from kubepm.security_context import (
    Capabilities,
    PodSecurityContext,
    SecurityContext,
    build_minimal_security_context,
    diff_security_context,
    score_security_context,
)


class TestCapabilitiesModel:
    def test_empty_to_dict(self):
        caps = Capabilities()
        assert caps.to_dict() == {}

    def test_add_and_drop_to_dict(self):
        caps = Capabilities(add=["NET_BIND_SERVICE"], drop=["ALL"])
        d = caps.to_dict()
        assert d["add"] == ["NET_BIND_SERVICE"]
        assert d["drop"] == ["ALL"]

    def test_from_dict_roundtrip(self):
        data = {"add": ["CHOWN"], "drop": ["ALL"]}
        caps = Capabilities.from_dict(data)
        assert caps.add == ["CHOWN"]
        assert caps.drop == ["ALL"]

    def test_from_dict_empty(self):
        caps = Capabilities.from_dict({})
        assert caps.add == []
        assert caps.drop == []

    def test_add_sorted(self):
        caps = Capabilities(add=["SETUID", "CHOWN"], drop=[])
        d = caps.to_dict()
        assert d["add"] == sorted(["SETUID", "CHOWN"])


class TestSecurityContextModel:
    def test_empty_to_dict(self):
        sc = SecurityContext()
        assert sc.to_dict() == {}

    def test_full_to_dict(self):
        sc = SecurityContext(
            capabilities=Capabilities(add=["NET_BIND_SERVICE"], drop=["ALL"]),
            privileged=False,
            run_as_user=1000,
            run_as_group=1000,
            run_as_non_root=True,
            allow_privilege_escalation=False,
            read_only_root_filesystem=True,
        )
        d = sc.to_dict()
        assert d["privileged"] is False
        assert d["runAsUser"] == 1000
        assert d["runAsGroup"] == 1000
        assert d["runAsNonRoot"] is True
        assert d["allowPrivilegeEscalation"] is False
        assert d["readOnlyRootFilesystem"] is True
        assert "capabilities" in d

    def test_from_dict_roundtrip(self):
        data = {
            "privileged": False,
            "runAsUser": 500,
            "runAsNonRoot": True,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
        }
        sc = SecurityContext.from_dict(data)
        assert sc.privileged is False
        assert sc.run_as_user == 500
        assert sc.run_as_non_root is True
        assert sc.allow_privilege_escalation is False
        assert sc.read_only_root_filesystem is True
        assert sc.capabilities.add == ["NET_BIND_SERVICE"]
        assert sc.capabilities.drop == ["ALL"]


class TestBuildMinimalSecurityContext:
    def test_drops_all_by_default(self):
        sc = build_minimal_security_context(set())
        assert sc.capabilities is not None
        assert "ALL" in sc.capabilities.drop

    def test_adds_required_caps(self):
        required = {Capability.NET_BIND_SERVICE, Capability.CHOWN}
        sc = build_minimal_security_context(required)
        assert Capability.NET_BIND_SERVICE.value in sc.capabilities.add
        assert Capability.CHOWN.value in sc.capabilities.add

    def test_no_extra_caps_added(self):
        required = {Capability.CHOWN}
        sc = build_minimal_security_context(required)
        assert sc.capabilities.add == ["CAP_CHOWN"]

    def test_privilege_escalation_false_by_default(self):
        sc = build_minimal_security_context(set())
        assert sc.allow_privilege_escalation is False

    def test_run_as_non_root_true_by_default(self):
        sc = build_minimal_security_context(set())
        assert sc.run_as_non_root is True

    def test_read_only_root_filesystem_true_by_default(self):
        sc = build_minimal_security_context(set())
        assert sc.read_only_root_filesystem is True

    def test_seccomp_runtime_default(self):
        sc = build_minimal_security_context(set(), add_seccomp_runtime_default=True)
        assert sc.seccomp_profile == {"type": "RuntimeDefault"}

    def test_no_seccomp_when_disabled(self):
        sc = build_minimal_security_context(set(), add_seccomp_runtime_default=False)
        assert sc.seccomp_profile is None

    def test_run_as_user_disables_run_as_non_root(self):
        sc = build_minimal_security_context(set(), run_as_user=1000)
        assert sc.run_as_user == 1000
        # When run_as_user is set, run_as_non_root should be None
        assert sc.run_as_non_root is None

    def test_custom_run_as_user_and_group(self):
        sc = build_minimal_security_context(
            set(), run_as_user=500, run_as_group=500
        )
        assert sc.run_as_user == 500
        assert sc.run_as_group == 500

    def test_privileged_false(self):
        sc = build_minimal_security_context(set())
        assert sc.privileged is False


class TestDiffSecurityContext:
    def test_no_diff_when_identical(self):
        sc = build_minimal_security_context({Capability.CHOWN})
        diff = diff_security_context(sc, sc)
        assert diff["capabilities"]["gained"] == []
        assert diff["capabilities"]["lost"] == []

    def test_gained_capability(self):
        sc_before = build_minimal_security_context(set())
        sc_after = build_minimal_security_context({Capability.CHOWN})
        diff = diff_security_context(sc_before, sc_after)
        assert "CAP_CHOWN" in diff["capabilities"]["gained"]

    def test_lost_capability(self):
        sc_before = build_minimal_security_context({Capability.CHOWN})
        sc_after = build_minimal_security_context(set())
        diff = diff_security_context(sc_before, sc_after)
        assert "CAP_CHOWN" in diff["capabilities"]["lost"]


class TestScoreSecurityContext:
    def test_empty_context_has_low_score(self):
        sc = SecurityContext()
        s = score_security_context(sc)
        assert s < 70

    def test_minimal_context_has_high_score(self):
        sc = build_minimal_security_context(set())
        s = score_security_context(sc)
        assert s >= 70

    def test_privileged_reduces_score(self):
        sc_normal = build_minimal_security_context(set())
        sc_priv = SecurityContext(privileged=True)
        assert score_security_context(sc_normal) > score_security_context(sc_priv)

    def test_dangerous_caps_reduce_score(self):
        sc_safe = build_minimal_security_context({Capability.CHOWN})
        sc_dangerous = build_minimal_security_context({Capability.SYS_ADMIN})
        # SYS_ADMIN is dangerous, so score should be lower
        assert score_security_context(sc_safe) >= score_security_context(sc_dangerous)

    def test_score_bounded(self):
        for sc in [
            SecurityContext(),
            build_minimal_security_context(set()),
            SecurityContext(privileged=True),
        ]:
            s = score_security_context(sc)
            assert 0 <= s <= 100
