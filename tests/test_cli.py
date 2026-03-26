"""Tests for the kubepm CLI."""

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from kubepm.cli import cli

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def runner():
    return CliRunner()


class TestAnalyzeCommand:
    def test_runs_successfully(self, runner):
        result = runner.invoke(cli, ["analyze", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0, result.output

    def test_outputs_yaml_by_default(self, runner):
        result = runner.invoke(cli, ["analyze", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0
        data = yaml.safe_load(result.output)
        assert isinstance(data, list)
        assert len(data) == 2

    def test_outputs_json_with_format_flag(self, runner):
        result = runner.invoke(
            cli,
            ["analyze", "--format", "json", str(FIXTURES / "sample-deployment.yaml")],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, list)

    def test_output_contains_score(self, runner):
        result = runner.invoke(
            cli,
            ["analyze", "--format", "json", str(FIXTURES / "sample-deployment.yaml")],
        )
        data = json.loads(result.output)
        for entry in data:
            for container in entry["containers"]:
                assert "score_before" in container
                assert "score_after" in container

    def test_output_contains_proposed_security_context(self, runner):
        result = runner.invoke(
            cli,
            ["analyze", "--format", "json", str(FIXTURES / "sample-deployment.yaml")],
        )
        data = json.loads(result.output)
        for entry in data:
            for container in entry["containers"]:
                assert "proposed_security_context" in container

    def test_write_to_file(self, runner, tmp_path):
        out_file = tmp_path / "report.yaml"
        result = runner.invoke(
            cli,
            ["analyze", "-o", str(out_file), str(FIXTURES / "sample-deployment.yaml")],
        )
        assert result.exit_code == 0
        assert out_file.exists()
        data = yaml.safe_load(out_file.read_text())
        assert isinstance(data, list)


class TestMinimizeCommand:
    def test_runs_successfully(self, runner):
        result = runner.invoke(cli, ["minimize", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0, result.output

    def test_output_is_valid_yaml(self, runner):
        result = runner.invoke(cli, ["minimize", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0
        # Multi-document YAML separated by ---
        docs = list(yaml.safe_load_all(result.output))
        docs = [d for d in docs if d is not None]
        assert len(docs) == 2

    def test_output_has_security_context(self, runner):
        result = runner.invoke(cli, ["minimize", str(FIXTURES / "sample-deployment.yaml")])
        docs = [d for d in yaml.safe_load_all(result.output) if d]
        first_containers = docs[0]["spec"]["template"]["spec"]["containers"]
        assert "securityContext" in first_containers[0]

    def test_output_drops_all(self, runner):
        result = runner.invoke(cli, ["minimize", str(FIXTURES / "sample-deployment.yaml")])
        docs = [d for d in yaml.safe_load_all(result.output) if d]
        for doc in docs:
            spec = doc.get("spec", {}).get("template", {}).get("spec", {})
            for container in spec.get("containers", []):
                sc = container.get("securityContext", {})
                caps = sc.get("capabilities", {})
                assert "ALL" in caps.get("drop", [])

    def test_write_to_file(self, runner, tmp_path):
        out_file = tmp_path / "minimized.yaml"
        result = runner.invoke(
            cli,
            ["minimize", "-o", str(out_file), str(FIXTURES / "sample-deployment.yaml")],
        )
        assert result.exit_code == 0
        assert out_file.exists()


class TestCheckCommand:
    def test_runs_successfully(self, runner):
        result = runner.invoke(cli, ["check", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0, result.output

    def test_warns_about_privileged_container(self, runner):
        result = runner.invoke(cli, ["check", str(FIXTURES / "sample-deployment.yaml")])
        assert "privileged" in result.output.lower() or "⚠" in result.output

    def test_strict_exits_1_on_warnings(self, runner):
        result = runner.invoke(
            cli,
            ["check", "--strict", str(FIXTURES / "sample-deployment.yaml")],
        )
        assert result.exit_code == 1

    def test_strict_exits_0_on_clean_manifest(self, runner):
        result = runner.invoke(
            cli,
            ["check", "--strict", str(FIXTURES / "minimal-pod.yaml")],
        )
        assert result.exit_code == 0


class TestProfileCommand:
    def test_runs_successfully(self, runner):
        result = runner.invoke(cli, ["profile", str(FIXTURES / "sample-strace.log")])
        assert result.exit_code == 0, result.output

    def test_output_contains_capabilities(self, runner):
        result = runner.invoke(
            cli,
            ["profile", "--format", "json", str(FIXTURES / "sample-strace.log")],
        )
        data = json.loads(result.output)
        assert "capabilities_required" in data
        assert isinstance(data["capabilities_required"], list)

    def test_output_contains_syscalls(self, runner):
        result = runner.invoke(
            cli,
            ["profile", "--format", "json", str(FIXTURES / "sample-strace.log")],
        )
        data = json.loads(result.output)
        assert "syscalls_observed" in data


class TestScoreCommand:
    def test_runs_successfully(self, runner):
        result = runner.invoke(cli, ["score", str(FIXTURES / "sample-deployment.yaml")])
        assert result.exit_code == 0, result.output

    def test_output_contains_score(self, runner):
        result = runner.invoke(cli, ["score", str(FIXTURES / "sample-deployment.yaml")])
        assert "/100" in result.output

    def test_output_contains_container_name(self, runner):
        result = runner.invoke(cli, ["score", str(FIXTURES / "sample-deployment.yaml")])
        assert "nginx" in result.output
