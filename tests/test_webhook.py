"""Tests for kubepm.webhook.server."""

import base64
import json

import pytest

from kubepm.webhook.server import WebhookHandler, _make_admission_response, create_handler


class TestMakeAdmissionResponse:
    def test_basic_allowed(self):
        resp = _make_admission_response("test-uid", allowed=True)
        assert resp["response"]["uid"] == "test-uid"
        assert resp["response"]["allowed"] is True

    def test_denied_with_message(self):
        resp = _make_admission_response("uid-1", allowed=False, message="Rejected")
        assert resp["response"]["allowed"] is False
        assert resp["response"]["status"]["message"] == "Rejected"

    def test_with_patch(self):
        patch = b'[{"op":"add","path":"/spec/containers/0/securityContext","value":{}}]'
        resp = _make_admission_response("uid-2", allowed=True, patch=patch)
        assert resp["response"]["patchType"] == "JSONPatch"
        decoded = base64.b64decode(resp["response"]["patch"])
        assert decoded == patch

    def test_no_patch_no_patchtype(self):
        resp = _make_admission_response("uid-3", allowed=True)
        assert "patchType" not in resp["response"]
        assert "patch" not in resp["response"]


class TestWebhookHandler:
    def setup_method(self):
        self.handler_class = create_handler(strict=False, enable_seccomp=True)

    def _call_handle_review(self, review: dict) -> dict:
        """Directly invoke the handler's review logic."""
        handler = self.handler_class.__new__(self.handler_class)
        return handler._handle_review(review)

    def _make_pod_review(self, containers: list, uid: str = "test-uid") -> dict:
        return {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": uid,
                "kind": {"kind": "Pod"},
                "object": {
                    "kind": "Pod",
                    "spec": {"containers": containers},
                },
            },
        }

    def test_pod_is_allowed(self):
        review = self._make_pod_review([{"name": "web", "image": "nginx:latest"}])
        resp = self._call_handle_review(review)
        assert resp["response"]["allowed"] is True

    def test_pod_receives_patch(self):
        review = self._make_pod_review([{"name": "web", "image": "nginx:latest"}])
        resp = self._call_handle_review(review)
        assert "patch" in resp["response"]
        patch_data = json.loads(base64.b64decode(resp["response"]["patch"]))
        assert len(patch_data) >= 1
        assert patch_data[0]["op"] == "add"
        assert "securityContext" in patch_data[0]["path"]

    def test_empty_object_allowed(self):
        review = {"request": {"uid": "uid-1", "object": {}}}
        resp = self._call_handle_review(review)
        assert resp["response"]["allowed"] is True

    def test_non_pod_allowed_without_patch(self):
        review = {
            "request": {
                "uid": "uid-2",
                "kind": {"kind": "Deployment"},
                "object": {
                    "kind": "Deployment",
                    "spec": {"template": {"spec": {"containers": []}}},
                },
            }
        }
        resp = self._call_handle_review(review)
        assert resp["response"]["allowed"] is True
        assert "patch" not in resp["response"]

    def test_multiple_containers_patched(self):
        review = self._make_pod_review(
            [
                {"name": "frontend", "image": "nginx:latest"},
                {"name": "backend", "image": "myapi:1.0"},
            ]
        )
        resp = self._call_handle_review(review)
        patch_data = json.loads(base64.b64decode(resp["response"]["patch"]))
        assert len(patch_data) == 2

    def test_uid_preserved_in_response(self):
        review = self._make_pod_review([{"name": "web", "image": "app:1.0"}], uid="my-uid")
        resp = self._call_handle_review(review)
        assert resp["response"]["uid"] == "my-uid"
