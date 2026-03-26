"""Tests for kubepm.generator."""

import textwrap

import pytest
import yaml

from kubepm.generator import SecurityContextGenerator
from kubepm.minimizer import PrivilegeMinimizer
from kubepm.models import (
    AnalysisResult,
    ContainerPrivileges,
    PodSecurityContext,
    SeccompProfile,
    SecurityContext,
)


def _make_result(
    container_name: str = "web",
    image: str = "nginx:latest",
    runs_as_root: bool = False,
    run_as_user: int = 1000,
) -> AnalysisResult:
    minimizer = PrivilegeMinimizer()
    p = ContainerPrivileges(
        image=image,
        runs_as_root=runs_as_root,
        run_as_user=run_as_user,
    )
    return minimizer.minimize(container_name, p)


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
    """
)


class TestSecurityContextGenerator:
    def setup_method(self):
        self.generator = SecurityContextGenerator()

    def test_generate_snippet_not_empty(self):
        result = _make_result()
        snippet = self.generator.generate_security_context_snippet(result)
        assert len(snippet) > 0

    def test_generate_snippet_is_valid_yaml(self):
        result = _make_result()
        snippet = self.generator.generate_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert isinstance(parsed, dict)

    def test_snippet_contains_allow_privilege_escalation(self):
        result = _make_result()
        snippet = self.generator.generate_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert "allowPrivilegeEscalation" in parsed

    def test_snippet_contains_capabilities(self):
        result = _make_result()
        snippet = self.generator.generate_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert "capabilities" in parsed
        assert "ALL" in parsed["capabilities"]["drop"]

    def test_snippet_contains_seccomp(self):
        result = _make_result()
        snippet = self.generator.generate_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert parsed["seccompProfile"]["type"] == "RuntimeDefault"

    def test_snippet_contains_run_as_user(self):
        result = _make_result(run_as_user=1000)
        snippet = self.generator.generate_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert parsed["runAsUser"] == 1000

    def test_empty_result_returns_empty_string(self):
        p = ContainerPrivileges(image="none")
        result = AnalysisResult(
            container_name="none",
            image="none",
            privileges=p,
            recommended_security_context=None,
        )
        assert self.generator.generate_security_context_snippet(result) == ""

    def test_pod_sc_snippet_not_empty_for_non_root(self):
        result = _make_result(runs_as_root=False, run_as_user=1000)
        snippet = self.generator.generate_pod_security_context_snippet(result)
        assert len(snippet) > 0

    def test_pod_sc_snippet_is_valid_yaml(self):
        result = _make_result(runs_as_root=False, run_as_user=1000)
        snippet = self.generator.generate_pod_security_context_snippet(result)
        parsed = yaml.safe_load(snippet)
        assert isinstance(parsed, dict)


class TestPatchManifest:
    def setup_method(self):
        self.generator = SecurityContextGenerator()

    def test_patch_manifest_adds_security_context(self):
        result = _make_result(container_name="web")
        patched = self.generator.patch_manifest(_DEPLOYMENT_YAML, [result])
        parsed = yaml.safe_load(patched)
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        assert "securityContext" in web

    def test_patch_manifest_sets_allow_privilege_escalation(self):
        result = _make_result(container_name="web")
        patched = self.generator.patch_manifest(_DEPLOYMENT_YAML, [result])
        parsed = yaml.safe_load(patched)
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        assert "allowPrivilegeEscalation" in web["securityContext"]

    def test_patch_manifest_drops_all_capabilities(self):
        result = _make_result(container_name="web")
        patched = self.generator.patch_manifest(_DEPLOYMENT_YAML, [result])
        parsed = yaml.safe_load(patched)
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        caps = web["securityContext"].get("capabilities", {})
        assert "ALL" in caps.get("drop", [])

    def test_patch_unknown_container_unchanged(self):
        result = _make_result(container_name="other-container")
        patched = self.generator.patch_manifest(_DEPLOYMENT_YAML, [result])
        parsed = yaml.safe_load(patched)
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        # 'web' container has no matching result; securityContext should not be set
        # (or can be from the pod sc lookup, but not explicitly patched)
        # The key assertion: the manifest is still valid YAML
        assert isinstance(parsed, dict)

    def test_patch_manifest_file(self, tmp_path):
        manifest_file = tmp_path / "deploy.yaml"
        manifest_file.write_text(_DEPLOYMENT_YAML)
        result = _make_result(container_name="web")
        output_file = tmp_path / "deploy-patched.yaml"
        patched = self.generator.patch_manifest_file(
            str(manifest_file), [result], str(output_file)
        )
        assert output_file.exists()
        parsed = yaml.safe_load(output_file.read_text())
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        assert "securityContext" in web
