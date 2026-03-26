"""
Kubernetes manifest analyzer.

Parses Kubernetes YAML/JSON manifests, extracts container definitions,
evaluates the existing security posture, and proposes minimal-privilege
:class:`~kubepm.security_context.SecurityContext` settings.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional, Union

import yaml

from .capabilities import (
    Capability,
    normalize_capability_name,
)
from .security_context import (
    Capabilities,
    PodSecurityContext,
    SecurityContext,
    build_minimal_security_context,
    diff_security_context,
    score_security_context,
)


@dataclass
class ContainerAnalysis:
    """Analysis result for a single container in a Kubernetes manifest."""

    container_name: str
    image: str
    current_security_context: Optional[SecurityContext]
    proposed_security_context: SecurityContext
    required_capabilities: set[Capability]
    warnings: list[str] = field(default_factory=list)
    score_before: int = 0
    score_after: int = 0

    def diff(self) -> dict[str, Any]:
        current = self.current_security_context or SecurityContext()
        return diff_security_context(current, self.proposed_security_context)


@dataclass
class ManifestAnalysis:
    """Top-level analysis result for a single Kubernetes manifest document."""

    kind: str
    name: str
    namespace: str
    containers: list[ContainerAnalysis] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------


def _parse_existing_capabilities(sc_dict: dict[str, Any]) -> set[Capability]:
    """Extract the capabilities that are *added* in an existing SecurityContext."""
    caps_dict = sc_dict.get("capabilities", {}) or {}
    result: set[Capability] = set()
    for name in caps_dict.get("add") or []:
        norm = normalize_capability_name(name)
        for cap in Capability:
            if cap.value == norm:
                result.add(cap)
                break
    return result


def _parse_existing_security_context(
    sc_dict: Optional[dict[str, Any]],
) -> Optional[SecurityContext]:
    if not sc_dict:
        return None
    return SecurityContext.from_dict(sc_dict)


def _iter_containers(
    spec: dict[str, Any],
) -> Iterator[dict[str, Any]]:
    """Yield all container dicts from a pod spec (includes init containers)."""
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in spec.get(key) or []:
            yield container


def _get_pod_spec(doc: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Return the pod spec from any supported workload kind."""
    kind = doc.get("kind", "")
    if kind == "Pod":
        return doc.get("spec")
    # Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, CronJob (v1/v1beta1)
    template = (
        doc.get("spec", {})
        .get("template", doc.get("spec", {}).get("jobTemplate", {}).get("spec", {}).get("template", {}))
    )
    return template.get("spec")


# ---------------------------------------------------------------------------
# Capability inference from image names / known workload patterns
# ---------------------------------------------------------------------------

# Known image-name patterns that strongly imply specific capabilities.
# Format: (substring_in_image_name_lower, set_of_required_caps)
_IMAGE_CAPABILITY_HINTS: list[tuple[str, set[Capability]]] = [
    # Web servers binding to port 80/443
    ("nginx", {Capability.NET_BIND_SERVICE}),
    ("apache", {Capability.NET_BIND_SERVICE}),
    ("httpd", {Capability.NET_BIND_SERVICE}),
    ("envoy", {Capability.NET_BIND_SERVICE}),
    ("haproxy", {Capability.NET_BIND_SERVICE}),
    # Networking / CNI plugins
    ("flannel", {Capability.NET_ADMIN, Capability.NET_RAW}),
    ("calico", {Capability.NET_ADMIN, Capability.NET_RAW}),
    ("weave", {Capability.NET_ADMIN, Capability.NET_RAW}),
    ("cilium", {Capability.NET_ADMIN, Capability.NET_RAW, Capability.BPF}),
    # Log shippers that need syslog / audit
    ("fluentd", {Capability.AUDIT_WRITE}),
    ("fluent-bit", {Capability.AUDIT_WRITE}),
    ("logstash", {Capability.AUDIT_WRITE}),
    # eBPF / tracing tools
    ("falco", {Capability.SYS_PTRACE, Capability.SYS_ADMIN}),
    ("bpftrace", {Capability.BPF, Capability.PERFMON}),
    # Databases (typically need no special caps, just user/group)
    ("postgres", set()),
    ("mysql", set()),
    ("redis", set()),
    ("mongo", set()),
]


def infer_capabilities_from_image(image: str) -> set[Capability]:
    """Guess required capabilities based on the container image name.

    This is a best-effort heuristic; dynamic profiling via
    :mod:`kubepm.profiler` gives accurate results.

    Args:
        image: Container image reference (e.g. ``nginx:1.25``).

    Returns:
        A set of likely-required :class:`Capability` values.
    """
    image_lower = image.lower()
    for pattern, caps in _IMAGE_CAPABILITY_HINTS:
        if pattern in image_lower:
            return set(caps)
    # Default: no extra capabilities needed beyond the absolute minimum.
    return set()


# ---------------------------------------------------------------------------
# Core analysis logic
# ---------------------------------------------------------------------------


def analyze_container(
    container: dict[str, Any],
    *,
    extra_caps: Optional[set[Capability]] = None,
    read_only_root_filesystem: bool = True,
    run_as_non_root: bool = True,
) -> ContainerAnalysis:
    """Analyse a single container dict and propose a minimal SecurityContext.

    Args:
        container: Raw container dict from a Kubernetes manifest.
        extra_caps: Additional capabilities required (e.g. from profiling).
        read_only_root_filesystem: Default value for the proposed context.
        run_as_non_root: Default value for the proposed context.

    Returns:
        A :class:`ContainerAnalysis` with ``proposed_security_context`` set.
    """
    name: str = container.get("name", "<unknown>")
    image: str = container.get("image", "")
    sc_dict: dict[str, Any] = container.get("securityContext") or {}

    current_sc = _parse_existing_security_context(sc_dict or None)
    current_caps = _parse_existing_capabilities(sc_dict)

    # Infer from image name
    image_caps = infer_capabilities_from_image(image)

    # Merge with any explicitly-supplied extra capabilities
    required = current_caps | image_caps | (extra_caps or set())

    warnings: list[str] = []

    # Warn about dangerous settings
    if sc_dict.get("privileged") is True:
        warnings.append(
            f"Container '{name}' runs as privileged — consider dropping all caps instead."
        )
    if sc_dict.get("allowPrivilegeEscalation") is True:
        warnings.append(
            f"Container '{name}' allows privilege escalation — set to false."
        )
    if sc_dict.get("runAsUser") == 0:
        warnings.append(
            f"Container '{name}' runs as root (UID 0) — use a non-root UID."
        )

    # Check if existing context already drops ALL
    drops = set((sc_dict.get("capabilities") or {}).get("drop") or [])
    if "ALL" not in (d.upper() for d in drops):
        warnings.append(
            f"Container '{name}' does not drop ALL capabilities — proposed context does."
        )

    proposed = build_minimal_security_context(
        required,
        run_as_non_root=run_as_non_root,
        read_only_root_filesystem=read_only_root_filesystem,
    )

    score_before = score_security_context(current_sc) if current_sc else 0
    score_after = score_security_context(proposed)

    return ContainerAnalysis(
        container_name=name,
        image=image,
        current_security_context=current_sc,
        proposed_security_context=proposed,
        required_capabilities=required,
        warnings=warnings,
        score_before=score_before,
        score_after=score_after,
    )


def analyze_manifest(
    doc: dict[str, Any],
    *,
    extra_caps_by_container: Optional[dict[str, set[Capability]]] = None,
    read_only_root_filesystem: bool = True,
    run_as_non_root: bool = True,
) -> ManifestAnalysis:
    """Analyse all containers in a manifest document.

    Args:
        doc: Parsed YAML/JSON dict for a single Kubernetes resource.
        extra_caps_by_container: Optional mapping of container name →
            additional required capabilities (e.g. from profiler output).
        read_only_root_filesystem: Default value propagated to each container.
        run_as_non_root: Default value propagated to each container.

    Returns:
        A :class:`ManifestAnalysis` describing the current and proposed
        security posture.
    """
    kind = doc.get("kind", "Unknown")
    name = (doc.get("metadata") or {}).get("name", "<unnamed>")
    namespace = (doc.get("metadata") or {}).get("namespace", "default")
    warnings: list[str] = []

    pod_spec = _get_pod_spec(doc)
    if pod_spec is None:
        warnings.append(
            f"Could not locate pod spec in {kind}/{name}; skipping container analysis."
        )
        return ManifestAnalysis(
            kind=kind, name=name, namespace=namespace, warnings=warnings
        )

    extra_caps_by_container = extra_caps_by_container or {}
    container_analyses: list[ContainerAnalysis] = []

    for container in _iter_containers(pod_spec):
        c_name = container.get("name", "")
        extra = extra_caps_by_container.get(c_name)
        analysis = analyze_container(
            container,
            extra_caps=extra,
            read_only_root_filesystem=read_only_root_filesystem,
            run_as_non_root=run_as_non_root,
        )
        container_analyses.append(analysis)

    return ManifestAnalysis(
        kind=kind,
        name=name,
        namespace=namespace,
        containers=container_analyses,
        warnings=warnings,
    )


def apply_proposed_security_contexts(
    doc: dict[str, Any],
    analyses: list[ContainerAnalysis],
) -> dict[str, Any]:
    """Return a deep copy of *doc* with proposed SecurityContexts applied.

    Args:
        doc: Original parsed manifest dict.
        analyses: Container analyses produced by :func:`analyze_manifest`.

    Returns:
        New manifest dict with ``securityContext`` fields updated.
    """
    doc = copy.deepcopy(doc)
    pod_spec = _get_pod_spec(doc)
    if pod_spec is None:
        return doc

    proposed_by_name = {a.container_name: a.proposed_security_context for a in analyses}

    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in pod_spec.get(key) or []:
            c_name = container.get("name", "")
            if c_name in proposed_by_name:
                sc_dict = proposed_by_name[c_name].to_dict()
                # Only write non-empty contexts
                if sc_dict:
                    container["securityContext"] = sc_dict

    return doc


# ---------------------------------------------------------------------------
# File-level helpers
# ---------------------------------------------------------------------------


def load_manifests(path: Union[str, Path]) -> list[dict[str, Any]]:
    """Load all YAML/JSON documents from *path*.

    Supports multi-document YAML files (separated by ``---``).

    Args:
        path: Path to a ``.yaml``, ``.yml``, or ``.json`` file.

    Returns:
        List of parsed document dicts (skipping empty documents).

    Raises:
        ValueError: If the file extension is not recognised.
    """
    path = Path(path)
    raw = path.read_text(encoding="utf-8")

    if path.suffix.lower() == ".json":
        doc = json.loads(raw)
        return [doc] if isinstance(doc, dict) else doc

    if path.suffix.lower() in {".yaml", ".yml"}:
        docs = list(yaml.safe_load_all(raw))
        return [d for d in docs if d is not None]

    raise ValueError(
        f"Unsupported file extension '{path.suffix}'. Use .yaml, .yml, or .json."
    )


def dump_manifest(doc: dict[str, Any]) -> str:
    """Serialise a manifest dict back to YAML string.

    Args:
        doc: Manifest dict to serialise.

    Returns:
        YAML string with ``default_flow_style=False``.
    """
    return yaml.dump(doc, default_flow_style=False, sort_keys=False)


def check_manifest(path: Union[str, Path]) -> list[ManifestAnalysis]:
    """Convenience function: load + analyse all documents in *path*.

    Args:
        path: File path to analyse.

    Returns:
        List of :class:`ManifestAnalysis` objects, one per document.
    """
    docs = load_manifests(path)
    return [analyze_manifest(doc) for doc in docs]
