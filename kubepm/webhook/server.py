"""
KubePM Admission Webhook Server.

Implements a Kubernetes MutatingAdmissionWebhook that automatically injects
minimized security contexts into Pod specs at admission time.

To deploy:

1. Generate a TLS certificate for the webhook service.
2. Register the webhook with the API server (see ``deploy/webhook.yaml``).
3. Run this server inside the cluster:

    kubepm-webhook --cert cert.pem --key key.pem --port 8443
"""

from __future__ import annotations

import base64
import json
import logging
import ssl
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, Optional, Tuple

from kubepm.analyzer.manifest import ManifestAnalyzer
from kubepm.generator import SecurityContextGenerator
from kubepm.minimizer import PrivilegeMinimizer

logger = logging.getLogger(__name__)

_CONTENT_TYPE_JSON = "application/json"


def _make_admission_response(
    uid: str, allowed: bool, message: str = "", patch: Optional[bytes] = None
) -> Dict[str, Any]:
    response: Dict[str, Any] = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {
            "uid": uid,
            "allowed": allowed,
        },
    }
    if message:
        response["response"]["status"] = {"message": message}
    if patch is not None:
        response["response"]["patchType"] = "JSONPatch"
        response["response"]["patch"] = base64.b64encode(patch).decode()
    return response


def _build_json_patch(
    container_index: int, sc_dict: Dict[str, Any]
) -> Dict[str, Any]:
    """Return a single JSON Patch operation that sets a container securityContext."""
    return {
        "op": "add",
        "path": f"/spec/containers/{container_index}/securityContext",
        "value": sc_dict,
    }


class WebhookHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the admission webhook."""

    analyzer: ManifestAnalyzer
    minimizer: PrivilegeMinimizer
    generator: SecurityContextGenerator

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D102
        logger.debug(fmt, *args)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mutate":
            self._send_error(404, "Not Found")
            return

        content_length = int(self.headers.get("Content-Length", 0))
        if content_length == 0:
            self._send_error(400, "Empty request body")
            return

        body = self.rfile.read(content_length)
        try:
            review = json.loads(body)
        except json.JSONDecodeError:
            self._send_error(400, "Invalid JSON")
            return

        try:
            response = self._handle_review(review)
        except Exception:
            logger.exception("Error processing admission review")
            uid = review.get("request", {}).get("uid", "")
            response = _make_admission_response(uid, allowed=True)

        self._send_json(200, response)

    def _handle_review(self, review: Dict[str, Any]) -> Dict[str, Any]:
        request = review.get("request", {})
        uid = request.get("uid", "")
        obj = request.get("object", {})

        if not obj:
            return _make_admission_response(uid, allowed=True)

        kind = obj.get("kind") or request.get("kind", {}).get("kind", "")
        if kind != "Pod":
            return _make_admission_response(uid, allowed=True)

        pod_spec = obj.get("spec", {})
        containers = pod_spec.get("containers", [])

        patches = []
        for idx, container in enumerate(containers):
            name = container.get("name", f"container-{idx}")
            image = container.get("image", "unknown")
            privileges = self.analyzer.extract_privileges(container, image)
            result = self.minimizer.minimize(name, privileges)
            if result.recommended_security_context:
                sc_dict = result.recommended_security_context.to_dict()
                if sc_dict:
                    patches.append(_build_json_patch(idx, sc_dict))

        if not patches:
            return _make_admission_response(uid, allowed=True)

        patch_bytes = json.dumps(patches).encode()
        return _make_admission_response(uid, allowed=True, patch=patch_bytes)

    def _send_json(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", _CONTENT_TYPE_JSON)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error(self, code: int, message: str) -> None:
        body = json.dumps({"error": message}).encode()
        self.send_response(code)
        self.send_header("Content-Type", _CONTENT_TYPE_JSON)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def create_handler(
    strict: bool = False,
    enable_seccomp: bool = True,
) -> type:
    """Return a :class:`WebhookHandler` subclass pre-configured with components."""
    analyzer = ManifestAnalyzer(strict=strict)
    minimizer = PrivilegeMinimizer(enable_seccomp=enable_seccomp)
    generator = SecurityContextGenerator()

    class ConfiguredHandler(WebhookHandler):
        pass

    ConfiguredHandler.analyzer = analyzer
    ConfiguredHandler.minimizer = minimizer
    ConfiguredHandler.generator = generator
    return ConfiguredHandler


def run_server(
    host: str = "0.0.0.0",
    port: int = 8443,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    strict: bool = False,
    enable_seccomp: bool = True,
) -> None:
    """Start the admission webhook HTTPS server.

    Parameters
    ----------
    host, port:
        Bind address.
    cert_file, key_file:
        TLS certificate and private key paths.  When *None*, the server
        starts in plain HTTP mode (suitable for testing only).
    strict:
        Pass-through to :class:`ManifestAnalyzer`.
    enable_seccomp:
        Pass-through to :class:`PrivilegeMinimizer`.
    """
    handler_class = create_handler(strict=strict, enable_seccomp=enable_seccomp)
    server = HTTPServer((host, port), handler_class)

    if cert_file and key_file:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    else:
        scheme = "http"

    logger.info("KubePM webhook server listening on %s://%s:%d/mutate", scheme, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Webhook server stopped")
    finally:
        server.server_close()
