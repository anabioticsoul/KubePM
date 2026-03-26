"""Tests for the KubePM CLI."""

import json
import textwrap

import pytest
from click.testing import CliRunner

from kubepm.cli import cli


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

_DEPLOYMENT_SECURE_YAML = textwrap.dedent(
    """\
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: secure-app
      namespace: default
    spec:
      template:
        spec:
          securityContext:
            runAsNonRoot: true
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: app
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


@pytest.fixture()
def runner():
    return CliRunner()


@pytest.fixture()
def manifest_file(tmp_path):
    f = tmp_path / "deployment.yaml"
    f.write_text(_DEPLOYMENT_YAML)
    return str(f)


@pytest.fixture()
def secure_manifest_file(tmp_path):
    f = tmp_path / "secure.yaml"
    f.write_text(_DEPLOYMENT_SECURE_YAML)
    return str(f)


class TestAnalyzeCommand:
    def test_analyze_exits_zero(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file])
        assert result.exit_code == 0, result.output

    def test_analyze_shows_container_name(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file])
        assert "web" in result.output

    def test_analyze_shows_score(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file])
        assert "Score" in result.output or "score" in result.output

    def test_analyze_shows_warnings(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file])
        # Should warn about missing security context settings
        assert "allowPrivilegeEscalation" in result.output or "runAsNonRoot" in result.output

    def test_analyze_json_output(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file, "-o", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["container_name"] == "web"

    def test_analyze_yaml_output(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file, "-o", "yaml"])
        assert result.exit_code == 0
        assert "allowPrivilegeEscalation" in result.output

    def test_analyze_strict_mode(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "--strict", "-f", manifest_file, "-o", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        missing = data[0]["missing_fields"]
        assert "readOnlyRootFilesystem" in missing
        assert "seccompProfile" in missing

    def test_analyze_no_seccomp_flag(self, runner, manifest_file):
        result = runner.invoke(cli, ["analyze", "-f", manifest_file, "-o", "json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        sc = data[0]["recommended_security_context"]
        assert sc.get("seccompProfile", {}).get("type") == "RuntimeDefault"

    def test_analyze_nonexistent_file(self, runner):
        result = runner.invoke(cli, ["analyze", "-f", "/nonexistent/path.yaml"])
        assert result.exit_code != 0


class TestPatchCommand:
    def test_patch_exits_zero(self, runner, tmp_path):
        f = tmp_path / "deploy.yaml"
        f.write_text(_DEPLOYMENT_YAML)
        out = tmp_path / "patched.yaml"
        result = runner.invoke(cli, ["patch", "-f", str(f), "-o", str(out)])
        assert result.exit_code == 0, result.output

    def test_patch_writes_output_file(self, runner, tmp_path):
        f = tmp_path / "deploy.yaml"
        f.write_text(_DEPLOYMENT_YAML)
        out = tmp_path / "patched.yaml"
        runner.invoke(cli, ["patch", "-f", str(f), "-o", str(out)])
        assert out.exists()
        content = out.read_text()
        assert "securityContext" in content

    def test_patch_output_contains_capability_drop(self, runner, tmp_path):
        import yaml
        f = tmp_path / "deploy.yaml"
        f.write_text(_DEPLOYMENT_YAML)
        out = tmp_path / "patched.yaml"
        runner.invoke(cli, ["patch", "-f", str(f), "-o", str(out)])
        parsed = yaml.safe_load(out.read_text())
        containers = parsed["spec"]["template"]["spec"]["containers"]
        web = next(c for c in containers if c["name"] == "web")
        caps = web["securityContext"].get("capabilities", {})
        assert "ALL" in caps.get("drop", [])


class TestImageCommand:
    def test_image_exits_zero(self, runner):
        result = runner.invoke(cli, ["image", "nginx:latest", "--no-docker"])
        assert result.exit_code == 0, result.output

    def test_image_shows_score(self, runner):
        result = runner.invoke(cli, ["image", "nginx:latest", "--no-docker"])
        assert "Score" in result.output

    def test_image_json_output(self, runner):
        result = runner.invoke(
            cli, ["image", "nginx:latest", "--no-docker", "-o", "json"]
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert "score" in data
        assert "security_context" in data
        assert "image" in data

    def test_image_redis_no_docker(self, runner):
        result = runner.invoke(cli, ["image", "redis:7", "--no-docker"])
        assert result.exit_code == 0

    def test_image_shows_security_context(self, runner):
        result = runner.invoke(cli, ["image", "nginx:latest", "--no-docker"])
        assert "Security Context" in result.output or "seccomp" in result.output.lower()
