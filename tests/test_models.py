"""Tests for kubepm.models."""

import pytest

from kubepm.models import (
    AnalysisResult,
    ContainerPrivileges,
    DEFAULT_CAPABILITIES,
    LinuxCapability,
    PodSecurityContext,
    SeccompProfile,
    SecurityContext,
)


class TestLinuxCapability:
    def test_enum_values_are_strings(self):
        assert LinuxCapability.NET_ADMIN == "NET_ADMIN"
        assert LinuxCapability.SYS_ADMIN == "SYS_ADMIN"
        assert LinuxCapability.CHOWN == "CHOWN"

    def test_default_capabilities_set_not_empty(self):
        assert len(DEFAULT_CAPABILITIES) > 0

    def test_default_capabilities_contains_expected(self):
        assert LinuxCapability.CHOWN in DEFAULT_CAPABILITIES
        assert LinuxCapability.NET_BIND_SERVICE in DEFAULT_CAPABILITIES
        assert LinuxCapability.SETUID in DEFAULT_CAPABILITIES
        # SYS_ADMIN should NOT be in defaults
        assert LinuxCapability.SYS_ADMIN not in DEFAULT_CAPABILITIES


class TestSecurityContext:
    def test_empty_to_dict(self):
        sc = SecurityContext()
        assert sc.to_dict() == {}

    def test_allow_privilege_escalation_false(self):
        sc = SecurityContext(allow_privilege_escalation=False)
        assert sc.to_dict() == {"allowPrivilegeEscalation": False}

    def test_capabilities_drop_all(self):
        sc = SecurityContext(capabilities_drop=["ALL"])
        d = sc.to_dict()
        assert d["capabilities"]["drop"] == ["ALL"]
        assert "add" not in d["capabilities"]

    def test_capabilities_add_and_drop(self):
        sc = SecurityContext(
            capabilities_add=["NET_BIND_SERVICE"],
            capabilities_drop=["ALL"],
        )
        d = sc.to_dict()
        assert d["capabilities"]["add"] == ["NET_BIND_SERVICE"]
        assert d["capabilities"]["drop"] == ["ALL"]

    def test_seccomp_runtime_default(self):
        sc = SecurityContext(seccomp_profile=SeccompProfile.RUNTIME_DEFAULT)
        d = sc.to_dict()
        assert d["seccompProfile"] == {"type": "RuntimeDefault"}

    def test_seccomp_localhost(self):
        sc = SecurityContext(
            seccomp_profile=SeccompProfile.LOCALHOST,
            seccomp_profile_localhost_path="profiles/my.json",
        )
        d = sc.to_dict()
        assert d["seccompProfile"]["type"] == "Localhost"
        assert d["seccompProfile"]["localhostProfile"] == "profiles/my.json"

    def test_full_security_context(self):
        sc = SecurityContext(
            allow_privilege_escalation=False,
            capabilities_drop=["ALL"],
            privileged=False,
            read_only_root_filesystem=True,
            run_as_non_root=True,
            run_as_user=1000,
            run_as_group=1000,
            seccomp_profile=SeccompProfile.RUNTIME_DEFAULT,
        )
        d = sc.to_dict()
        assert d["allowPrivilegeEscalation"] is False
        assert d["readOnlyRootFilesystem"] is True
        assert d["runAsNonRoot"] is True
        assert d["runAsUser"] == 1000
        assert d["runAsGroup"] == 1000
        assert d["privileged"] is False


class TestPodSecurityContext:
    def test_empty_to_dict(self):
        psc = PodSecurityContext()
        assert psc.to_dict() == {}

    def test_run_as_non_root(self):
        psc = PodSecurityContext(run_as_non_root=True)
        assert psc.to_dict() == {"runAsNonRoot": True}

    def test_fs_group(self):
        psc = PodSecurityContext(fs_group=2000)
        d = psc.to_dict()
        assert d["fsGroup"] == 2000

    def test_seccomp(self):
        psc = PodSecurityContext(seccomp_profile=SeccompProfile.RUNTIME_DEFAULT)
        d = psc.to_dict()
        assert d["seccompProfile"]["type"] == "RuntimeDefault"


class TestContainerPrivileges:
    def test_defaults(self):
        p = ContainerPrivileges(image="nginx:latest")
        assert p.image == "nginx:latest"
        assert not p.runs_as_root
        assert not p.needs_privileged
        assert len(p.required_capabilities) == 0

    def test_required_capabilities(self):
        p = ContainerPrivileges(
            image="myapp:1.0",
            required_capabilities={LinuxCapability.NET_BIND_SERVICE},
        )
        assert LinuxCapability.NET_BIND_SERVICE in p.required_capabilities


class TestAnalysisResult:
    def test_is_compliant_clean(self):
        p = ContainerPrivileges(image="nginx:latest")
        result = AnalysisResult(
            container_name="nginx",
            image="nginx:latest",
            privileges=p,
        )
        assert result.is_compliant()

    def test_is_not_compliant_privileged(self):
        p = ContainerPrivileges(image="evil:latest", needs_privileged=True)
        result = AnalysisResult(
            container_name="evil",
            image="evil:latest",
            privileges=p,
        )
        assert not result.is_compliant()

    def test_is_not_compliant_sys_admin(self):
        p = ContainerPrivileges(
            image="risky:latest",
            required_capabilities={LinuxCapability.SYS_ADMIN},
        )
        result = AnalysisResult(
            container_name="risky",
            image="risky:latest",
            privileges=p,
        )
        assert not result.is_compliant()
