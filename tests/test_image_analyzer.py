"""Tests for kubepm.analyzer.image (heuristic path)."""

import pytest

from kubepm.analyzer.image import ImageAnalyzer
from kubepm.models import LinuxCapability


class TestImageAnalyzerHeuristics:
    """Tests that exercise the heuristic path (no Docker required)."""

    def setup_method(self):
        self.analyzer = ImageAnalyzer(use_docker=False)

    def test_nginx_image_heuristics(self):
        privileges = self.analyzer.analyze("nginx:1.25")
        assert LinuxCapability.NET_BIND_SERVICE in privileges.required_capabilities
        assert LinuxCapability.CHOWN in privileges.required_capabilities

    def test_redis_image_heuristics(self):
        privileges = self.analyzer.analyze("redis:7")
        # Redis does not need special capabilities
        assert LinuxCapability.SYS_ADMIN not in privileges.required_capabilities

    def test_nonroot_image_tag_sets_non_root(self):
        privileges = self.analyzer.analyze("myapp:nonroot")
        assert not privileges.runs_as_root
        assert privileges.run_as_user == 65534

    def test_unprivileged_image_tag(self):
        privileges = self.analyzer.analyze("envoy:v1-unprivileged")
        assert not privileges.runs_as_root

    def test_unknown_image_defaults_to_root(self):
        privileges = self.analyzer.analyze("someweirdapp:latest")
        assert privileges.runs_as_root

    def test_image_ref_with_registry(self):
        """Registry prefixes should not confuse the hint lookup."""
        privileges = self.analyzer.analyze("registry.example.com/nginx:1.25")
        assert LinuxCapability.NET_BIND_SERVICE in privileges.required_capabilities

    def test_httpd_image_heuristics(self):
        privileges = self.analyzer.analyze("httpd:2.4")
        assert LinuxCapability.NET_BIND_SERVICE in privileges.required_capabilities
        assert LinuxCapability.SETUID in privileges.required_capabilities

    def test_elasticsearch_image_heuristics(self):
        privileges = self.analyzer.analyze("elasticsearch:8")
        assert LinuxCapability.SYS_RESOURCE in privileges.required_capabilities
        assert LinuxCapability.IPC_LOCK in privileges.required_capabilities

    def test_privileges_has_detection_notes(self):
        privileges = self.analyzer.analyze("nginx:latest")
        assert len(privileges.detection_notes) > 0

    def test_image_attribute_is_set(self):
        privileges = self.analyzer.analyze("redis:alpine")
        assert privileges.image == "redis:alpine"


class TestImageAnalyzerParseUser:
    def test_root_user(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("root", p)
        assert p.runs_as_root

    def test_numeric_zero_uid(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("0", p)
        assert p.runs_as_root
        assert p.run_as_user == 0

    def test_numeric_nonzero_uid(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("1000", p)
        assert not p.runs_as_root
        assert p.run_as_user == 1000

    def test_uid_gid(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("1000:2000", p)
        assert p.run_as_user == 1000
        assert p.run_as_group == 2000

    def test_empty_user_defaults_to_root(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("", p)
        assert p.runs_as_root

    def test_named_nonroot_user(self):
        from kubepm.models import ContainerPrivileges
        p = ContainerPrivileges(image="test")
        ImageAnalyzer._parse_user("nginx", p)
        assert not p.runs_as_root
