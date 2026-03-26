"""Tests for kubepm.analyzer."""

import textwrap
from pathlib import Path

import pytest
import yaml

from kubepm.analyzer import (
    analyze_container,
    analyze_manifest,
    apply_proposed_security_contexts,
    check_manifest,
    dump_manifest,
    infer_capabilities_from_image,
    load_manifests,
)
from kubepm.capabilities import Capability

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# Fixtures helpers
# ---------------------------------------------------------------------------


def _deployment(
    name="test",
    namespace="default",
    containers=None,
    security_context=None,
) -> dict:
    containers = containers or [
        {
            "name": "app",
            "image": "myapp:1.0",
        }
    ]
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": containers},
            },
        },
    }
    return doc


def _pod(name="test", containers=None) -> dict:
    containers = containers or [{"name": "app", "image": "myapp:1.0"}]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {"containers": containers},
    }


# ---------------------------------------------------------------------------
# infer_capabilities_from_image
# ---------------------------------------------------------------------------


class TestInferCapabilitiesFromImage:
    def test_nginx_gets_net_bind_service(self):
        caps = infer_capabilities_from_image("nginx:1.25")
        assert Capability.NET_BIND_SERVICE in caps

    def test_flannel_gets_net_admin(self):
        caps = infer_capabilities_from_image("flannel:latest")
        assert Capability.NET_ADMIN in caps

    def test_unknown_image_returns_empty(self):
        caps = infer_capabilities_from_image("my-custom-app:1.0")
        assert caps == set()

    def test_case_insensitive(self):
        caps_lower = infer_capabilities_from_image("nginx:latest")
        caps_upper = infer_capabilities_from_image("NGINX:latest")
        assert caps_lower == caps_upper


# ---------------------------------------------------------------------------
# analyze_container
# ---------------------------------------------------------------------------


class TestAnalyzeContainer:
    def test_basic_container_produces_analysis(self):
        container = {"name": "app", "image": "myapp:1.0"}
        analysis = analyze_container(container)
        assert analysis.container_name == "app"
        assert analysis.image == "myapp:1.0"
        assert analysis.proposed_security_context is not None

    def test_proposed_drops_all(self):
        container = {"name": "app", "image": "myapp:1.0"}
        analysis = analyze_container(container)
        sc = analysis.proposed_security_context
        assert sc.capabilities is not None
        assert "ALL" in sc.capabilities.drop

    def test_privileged_container_warns(self):
        container = {
            "name": "app",
            "image": "myapp:1.0",
            "securityContext": {"privileged": True},
        }
        analysis = analyze_container(container)
        assert any("privileged" in w.lower() for w in analysis.warnings)

    def test_root_user_warns(self):
        container = {
            "name": "app",
            "image": "myapp:1.0",
            "securityContext": {"runAsUser": 0},
        }
        analysis = analyze_container(container)
        assert any("root" in w.lower() for w in analysis.warnings)

    def test_privilege_escalation_warns(self):
        container = {
            "name": "app",
            "image": "myapp:1.0",
            "securityContext": {"allowPrivilegeEscalation": True},
        }
        analysis = analyze_container(container)
        assert any("escalation" in w.lower() for w in analysis.warnings)

    def test_nginx_image_infers_net_bind(self):
        container = {"name": "nginx", "image": "nginx:1.25"}
        analysis = analyze_container(container)
        assert Capability.NET_BIND_SERVICE in analysis.required_capabilities

    def test_extra_caps_added(self):
        container = {"name": "app", "image": "myapp:1.0"}
        extra = {Capability.SYS_NICE}
        analysis = analyze_container(container, extra_caps=extra)
        assert Capability.SYS_NICE in analysis.required_capabilities

    def test_score_after_is_positive(self):
        container = {"name": "app", "image": "myapp:1.0"}
        analysis = analyze_container(container)
        assert analysis.score_after > 0


# ---------------------------------------------------------------------------
# analyze_manifest
# ---------------------------------------------------------------------------


class TestAnalyzeManifest:
    def test_pod_manifest(self):
        doc = _pod(containers=[{"name": "app", "image": "myapp:1.0"}])
        result = analyze_manifest(doc)
        assert result.kind == "Pod"
        assert len(result.containers) == 1
        assert result.containers[0].container_name == "app"

    def test_deployment_manifest(self):
        doc = _deployment(
            containers=[
                {"name": "frontend", "image": "nginx:1.25"},
                {"name": "backend", "image": "myapi:latest"},
            ]
        )
        result = analyze_manifest(doc)
        assert result.kind == "Deployment"
        assert len(result.containers) == 2

    def test_missing_pod_spec_warns(self):
        doc = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "cfg"},
            "data": {"key": "value"},
        }
        result = analyze_manifest(doc)
        assert len(result.warnings) > 0
        assert result.containers == []

    def test_namespace_extracted(self):
        doc = _deployment(namespace="production")
        result = analyze_manifest(doc)
        assert result.namespace == "production"

    def test_extra_caps_by_container(self):
        doc = _pod(containers=[{"name": "app", "image": "myapp:1.0"}])
        extra = {"app": {Capability.SYS_NICE}}
        result = analyze_manifest(doc, extra_caps_by_container=extra)
        assert Capability.SYS_NICE in result.containers[0].required_capabilities


# ---------------------------------------------------------------------------
# apply_proposed_security_contexts
# ---------------------------------------------------------------------------


class TestApplyProposedSecurityContexts:
    def test_security_context_written(self):
        doc = _pod(containers=[{"name": "app", "image": "myapp:1.0"}])
        result = analyze_manifest(doc)
        updated = apply_proposed_security_contexts(doc, result.containers)
        sc = (
            updated["spec"]["containers"][0].get("securityContext", {})
        )
        assert sc != {}

    def test_original_doc_not_mutated(self):
        doc = _pod(containers=[{"name": "app", "image": "myapp:1.0"}])
        original_sc = doc["spec"]["containers"][0].get("securityContext")
        result = analyze_manifest(doc)
        apply_proposed_security_contexts(doc, result.containers)
        # Original should be unchanged
        assert doc["spec"]["containers"][0].get("securityContext") == original_sc

    def test_drops_all_in_output(self):
        doc = _pod(containers=[{"name": "app", "image": "myapp:1.0"}])
        result = analyze_manifest(doc)
        updated = apply_proposed_security_contexts(doc, result.containers)
        caps = updated["spec"]["containers"][0]["securityContext"].get("capabilities", {})
        assert "ALL" in caps.get("drop", [])


# ---------------------------------------------------------------------------
# load_manifests / dump_manifest
# ---------------------------------------------------------------------------


class TestLoadManifests:
    def test_load_yaml_file(self):
        docs = load_manifests(FIXTURES / "sample-deployment.yaml")
        assert len(docs) == 2
        assert docs[0]["kind"] == "Deployment"

    def test_load_minimal_pod(self):
        docs = load_manifests(FIXTURES / "minimal-pod.yaml")
        assert len(docs) == 1
        assert docs[0]["kind"] == "Pod"

    def test_unsupported_extension_raises(self, tmp_path):
        p = tmp_path / "manifest.txt"
        p.write_text("hello")
        with pytest.raises(ValueError, match="Unsupported file extension"):
            load_manifests(p)

    def test_load_json_file(self, tmp_path):
        import json

        doc = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x"}, "spec": {}}
        p = tmp_path / "manifest.json"
        p.write_text(json.dumps(doc))
        docs = load_manifests(p)
        assert len(docs) == 1
        assert docs[0]["kind"] == "Pod"


class TestDumpManifest:
    def test_roundtrip(self):
        doc = _pod()
        dumped = dump_manifest(doc)
        loaded = yaml.safe_load(dumped)
        assert loaded["kind"] == "Pod"


# ---------------------------------------------------------------------------
# check_manifest (integration)
# ---------------------------------------------------------------------------


class TestCheckManifest:
    def test_sample_deployment(self):
        results = check_manifest(FIXTURES / "sample-deployment.yaml")
        assert len(results) == 2
        # Second deployment has privileged: true — should have warnings
        priv_analysis = results[1]
        all_warnings = priv_analysis.warnings + [
            w for ca in priv_analysis.containers for w in ca.warnings
        ]
        assert len(all_warnings) > 0
