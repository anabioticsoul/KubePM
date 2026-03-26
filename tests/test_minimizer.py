"""Tests for kubepm.minimizer."""

import pytest

from kubepm.minimizer import PrivilegeMinimizer
from kubepm.models import (
    ContainerPrivileges,
    LinuxCapability,
    SeccompProfile,
)


class TestPrivilegeMinimizer:
    def setup_method(self):
        self.minimizer = PrivilegeMinimizer()

    # ------------------------------------------------------------------
    # Basic smoke tests
    # ------------------------------------------------------------------

    def test_returns_analysis_result(self):
        p = ContainerPrivileges(image="nginx:latest")
        result = self.minimizer.minimize("nginx", p)
        assert result.container_name == "nginx"
        assert result.image == "nginx:latest"
        assert result.recommended_security_context is not None

    def test_score_is_in_range(self):
        p = ContainerPrivileges(image="nginx:latest")
        result = self.minimizer.minimize("nginx", p)
        assert 0 <= result.score <= 100

    # ------------------------------------------------------------------
    # Non-root containers
    # ------------------------------------------------------------------

    def test_non_root_container_run_as_non_root_true(self):
        p = ContainerPrivileges(image="myapp:latest", runs_as_root=False, run_as_user=1000)
        result = self.minimizer.minimize("myapp", p)
        sc = result.recommended_security_context
        assert sc.run_as_non_root is True
        assert sc.run_as_user == 1000

    def test_non_root_no_explicit_uid_uses_default(self):
        p = ContainerPrivileges(image="myapp:latest", runs_as_root=False)
        result = self.minimizer.minimize("myapp", p)
        sc = result.recommended_security_context
        assert sc.run_as_non_root is True
        assert sc.run_as_user == 65534  # nobody

    # ------------------------------------------------------------------
    # Root containers
    # ------------------------------------------------------------------

    def test_root_container_warns(self):
        p = ContainerPrivileges(image="legacy:latest", runs_as_root=True)
        result = self.minimizer.minimize("legacy", p)
        assert any("root" in w.lower() for w in result.warnings)

    def test_root_container_run_as_non_root_false(self):
        p = ContainerPrivileges(image="legacy:latest", runs_as_root=True)
        result = self.minimizer.minimize("legacy", p)
        sc = result.recommended_security_context
        assert sc.run_as_non_root is False

    # ------------------------------------------------------------------
    # Privilege escalation
    # ------------------------------------------------------------------

    def test_no_setuid_binaries_disables_privilege_escalation(self):
        p = ContainerPrivileges(image="clean:latest")
        result = self.minimizer.minimize("clean", p)
        sc = result.recommended_security_context
        assert sc.allow_privilege_escalation is False

    def test_setuid_binary_enables_privilege_escalation(self):
        p = ContainerPrivileges(
            image="sudo-app:latest",
            setuid_binaries=["/usr/bin/sudo"],
        )
        result = self.minimizer.minimize("sudo-app", p)
        sc = result.recommended_security_context
        assert sc.allow_privilege_escalation is True
        assert any("escalation" in w.lower() for w in result.warnings)

    def test_setuid_capability_enables_privilege_escalation(self):
        p = ContainerPrivileges(
            image="setuid-app:latest",
            required_capabilities={LinuxCapability.SETUID},
        )
        result = self.minimizer.minimize("setuid-app", p)
        sc = result.recommended_security_context
        assert sc.allow_privilege_escalation is True

    # ------------------------------------------------------------------
    # Capabilities
    # ------------------------------------------------------------------

    def test_drop_all_is_always_present(self):
        p = ContainerPrivileges(image="app:latest")
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert "ALL" in sc.capabilities_drop

    def test_required_caps_appear_in_add(self):
        p = ContainerPrivileges(
            image="app:latest",
            required_capabilities={LinuxCapability.NET_BIND_SERVICE},
        )
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert "NET_BIND_SERVICE" in sc.capabilities_add

    def test_high_risk_cap_generates_warning(self):
        p = ContainerPrivileges(
            image="risky:latest",
            required_capabilities={LinuxCapability.SYS_ADMIN},
        )
        result = self.minimizer.minimize("risky", p)
        assert any("SYS_ADMIN" in w for w in result.warnings)

    def test_multiple_caps_sorted(self):
        p = ContainerPrivileges(
            image="app:latest",
            required_capabilities={LinuxCapability.NET_BIND_SERVICE, LinuxCapability.CHOWN},
        )
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert sc.capabilities_add == sorted(sc.capabilities_add)

    # ------------------------------------------------------------------
    # Seccomp
    # ------------------------------------------------------------------

    def test_seccomp_enabled_by_default(self):
        p = ContainerPrivileges(image="app:latest")
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert sc.seccomp_profile == SeccompProfile.RUNTIME_DEFAULT

    def test_seccomp_disabled(self):
        minimizer = PrivilegeMinimizer(enable_seccomp=False)
        p = ContainerPrivileges(image="app:latest")
        result = minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert sc.seccomp_profile is None

    def test_privileged_container_no_seccomp(self):
        p = ContainerPrivileges(image="priv:latest", needs_privileged=True)
        result = self.minimizer.minimize("priv", p)
        sc = result.recommended_security_context
        assert sc.seccomp_profile is None

    # ------------------------------------------------------------------
    # Privileged mode
    # ------------------------------------------------------------------

    def test_privileged_mode_warning(self):
        p = ContainerPrivileges(image="priv:latest", needs_privileged=True)
        result = self.minimizer.minimize("priv", p)
        assert any("privileged" in w.lower() for w in result.warnings)

    def test_privileged_reduces_score(self):
        p_clean = ContainerPrivileges(image="clean:latest")
        p_priv = ContainerPrivileges(image="priv:latest", needs_privileged=True)
        score_clean = self.minimizer.minimize("clean", p_clean).score
        score_priv = self.minimizer.minimize("priv", p_priv).score
        assert score_priv < score_clean

    # ------------------------------------------------------------------
    # Score
    # ------------------------------------------------------------------

    def test_perfect_score_for_hardened_container(self):
        p = ContainerPrivileges(
            image="hardened:latest",
            runs_as_root=False,
            run_as_user=1000,
            writable_root_filesystem=False,
            allows_privilege_escalation=False,
        )
        result = self.minimizer.minimize("hardened", p)
        assert result.score >= 90  # Should be near perfect

    def test_score_decreases_with_host_network(self):
        p_no_host = ContainerPrivileges(image="app:latest")
        p_host = ContainerPrivileges(image="app:latest", needs_host_network=True)
        score_no_host = self.minimizer.minimize("app", p_no_host).score
        score_host = self.minimizer.minimize("app", p_host).score
        assert score_host < score_no_host

    # ------------------------------------------------------------------
    # Pod security context
    # ------------------------------------------------------------------

    def test_pod_sc_is_generated(self):
        p = ContainerPrivileges(image="app:latest", runs_as_root=False, run_as_user=1000)
        result = self.minimizer.minimize("app", p)
        assert result.recommended_pod_security_context is not None

    def test_pod_sc_run_as_non_root(self):
        p = ContainerPrivileges(image="app:latest", runs_as_root=False, run_as_user=1000)
        result = self.minimizer.minimize("app", p)
        psc = result.recommended_pod_security_context
        assert psc.run_as_non_root is True
        assert psc.run_as_user == 1000

    # ------------------------------------------------------------------
    # Read-only root filesystem
    # ------------------------------------------------------------------

    def test_writable_rootfs_is_not_readonly(self):
        p = ContainerPrivileges(image="app:latest", writable_root_filesystem=True)
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert sc.read_only_root_filesystem is False

    def test_non_writable_rootfs_is_readonly(self):
        p = ContainerPrivileges(image="app:latest", writable_root_filesystem=False)
        result = self.minimizer.minimize("app", p)
        sc = result.recommended_security_context
        assert sc.read_only_root_filesystem is True
