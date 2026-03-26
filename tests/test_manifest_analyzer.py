"""Tests for kubepm.analyzer.manifest."""

import textwrap
import pytest

from kubepm.analyzer.manifest import ManifestAnalyzer
from kubepm.models import LinuxCapability


_DEPLOYMENT_YAML = textwrap.dedent(
    """\
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: my-app
      namespace: default
    spec:
      template:
        spec:
          containers:
            - name: web
              image: nginx:1.25
              ports:
                - containerPort: 80
    """
)

_DEPLOYMENT_WITH_SC_YAML = textwrap.dedent(
    """\
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: secure-app
      namespace: production
    spec:
      template:
        spec:
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: api
              image: myapp:2.0
              securityContext:
                allowPrivilegeEscalation: false
                capabilities:
                  drop:
                    - ALL
                readOnlyRootFilesystem: true
                runAsNonRoot: true
    """
)

_POD_YAML = textwrap.dedent(
    """\
    apiVersion: v1
    kind: Pod
    metadata:
      name: test-pod
    spec:
      containers:
        - name: sidecar
          image: busybox:latest
    """
)

_MULTI_CONTAINER_YAML = textwrap.dedent(
    """\
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: multi
      namespace: default
    spec:
      template:
        spec:
          containers:
            - name: frontend
              image: nginx:1.25
            - name: backend
              image: myapi:1.0
    """
)

_PRIVILEGED_YAML = textwrap.dedent(
    """\
    apiVersion: v1
    kind: Pod
    metadata:
      name: risky-pod
    spec:
      containers:
        - name: risky
          image: myapp:latest
          securityContext:
            privileged: true
            capabilities:
              add:
                - SYS_ADMIN
                - NET_ADMIN
    """
)

_CRONJOB_YAML = textwrap.dedent(
    """\
    apiVersion: batch/v1
    kind: CronJob
    metadata:
      name: my-job
    spec:
      schedule: "0 * * * *"
      jobTemplate:
        spec:
          template:
            spec:
              containers:
                - name: worker
                  image: batch-worker:1.0
    """
)

_UNKNOWN_KIND_YAML = textwrap.dedent(
    """\
    apiVersion: v1
    kind: ConfigMap
    metadata:
      name: my-config
    data:
      key: value
    """
)


class TestManifestAnalyzerAnalyzeString:
    def setup_method(self):
        self.analyzer = ManifestAnalyzer()

    def test_deployment_yields_one_container(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        assert len(results) == 1
        assert results[0]["container_name"] == "web"
        assert results[0]["image"] == "nginx:1.25"

    def test_deployment_kind_and_name(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert r["kind"] == "Deployment"
        assert r["name"] == "my-app"
        assert r["namespace"] == "default"

    def test_missing_fields_when_no_sc(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert "allowPrivilegeEscalation" in r["missing_fields"]
        assert "runAsNonRoot" in r["missing_fields"]

    def test_port_80_infers_net_bind(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert LinuxCapability.NET_BIND_SERVICE in r["privileges"].required_capabilities

    def test_secure_deployment_no_missing_fields(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_WITH_SC_YAML)
        r = results[0]
        assert "allowPrivilegeEscalation" not in r["missing_fields"]
        assert "runAsNonRoot" not in r["missing_fields"]

    def test_pod_resource(self):
        results = self.analyzer.analyze_string(_POD_YAML)
        assert len(results) == 1
        assert results[0]["container_name"] == "sidecar"
        assert results[0]["kind"] == "Pod"

    def test_multi_container_deployment(self):
        results = self.analyzer.analyze_string(_MULTI_CONTAINER_YAML)
        assert len(results) == 2
        names = {r["container_name"] for r in results}
        assert names == {"frontend", "backend"}

    def test_privileged_container_warning(self):
        results = self.analyzer.analyze_string(_PRIVILEGED_YAML)
        r = results[0]
        assert r["privileges"].needs_privileged
        warnings = r["warnings"]
        assert any("privileged" in w.lower() for w in warnings)

    def test_dangerous_capability_warning(self):
        results = self.analyzer.analyze_string(_PRIVILEGED_YAML)
        r = results[0]
        warnings = r["warnings"]
        assert any("SYS_ADMIN" in w or "NET_ADMIN" in w for w in warnings)

    def test_cronjob_resource(self):
        results = self.analyzer.analyze_string(_CRONJOB_YAML)
        assert len(results) == 1
        assert results[0]["container_name"] == "worker"

    def test_configmap_ignored(self):
        results = self.analyzer.analyze_string(_UNKNOWN_KIND_YAML)
        assert len(results) == 0

    def test_empty_document(self):
        results = self.analyzer.analyze_string("")
        assert results == []

    def test_null_document(self):
        results = self.analyzer.analyze_string("---\n")
        assert results == []


class TestManifestAnalyzerStrictMode:
    def setup_method(self):
        self.analyzer = ManifestAnalyzer(strict=True)

    def test_strict_mode_flags_missing_readonly_rootfs(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert "readOnlyRootFilesystem" in r["missing_fields"]

    def test_strict_mode_flags_missing_seccomp(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert "seccompProfile" in r["missing_fields"]

    def test_strict_mode_flags_missing_capabilities_drop(self):
        results = self.analyzer.analyze_string(_DEPLOYMENT_YAML)
        r = results[0]
        assert "capabilities.drop" in r["missing_fields"]


class TestManifestAnalyzerExtractPrivileges:
    def setup_method(self):
        self.analyzer = ManifestAnalyzer()

    def test_extract_privileged_flag(self):
        spec = {"securityContext": {"privileged": True}}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert p.needs_privileged

    def test_extract_run_as_user(self):
        spec = {"securityContext": {"runAsUser": 1000, "runAsGroup": 2000}}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert p.run_as_user == 1000
        assert p.run_as_group == 2000

    def test_extract_capabilities_add(self):
        spec = {"securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert LinuxCapability.NET_ADMIN in p.required_capabilities

    def test_privileged_low_port(self):
        spec = {"ports": [{"containerPort": 443}]}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert LinuxCapability.NET_BIND_SERVICE in p.required_capabilities
        assert 443 in p.detected_ports

    def test_high_port_no_net_bind(self):
        spec = {"ports": [{"containerPort": 8080}]}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert LinuxCapability.NET_BIND_SERVICE not in p.required_capabilities

    def test_allow_privilege_escalation_false(self):
        spec = {"securityContext": {"allowPrivilegeEscalation": False}}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert not p.allows_privilege_escalation

    def test_read_only_root_filesystem(self):
        spec = {"securityContext": {"readOnlyRootFilesystem": True}}
        p = self.analyzer.extract_privileges(spec, "img:latest")
        assert not p.writable_root_filesystem
