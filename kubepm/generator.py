"""
Kubernetes security context YAML generator for KubePM.

Takes an :class:`~kubepm.models.AnalysisResult` and produces a patched
Kubernetes manifest (or a standalone security context snippet) with the
minimized privilege configuration applied.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from kubepm.models import AnalysisResult, PodSecurityContext, SecurityContext


class SecurityContextGenerator:
    """Generate or patch Kubernetes manifests with minimized security contexts.

    Parameters
    ----------
    indent:
        YAML indentation width (default 2).
    """

    def __init__(self, indent: int = 2) -> None:
        self._indent = indent

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_security_context_snippet(self, result: AnalysisResult) -> str:
        """Return a YAML snippet of the recommended container security context.

        Example output::

            allowPrivilegeEscalation: false
            capabilities:
              drop:
              - ALL
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 65534
            seccompProfile:
              type: RuntimeDefault
        """
        sc = result.recommended_security_context
        if sc is None:
            return ""
        return yaml.dump(
            sc.to_dict(),
            default_flow_style=False,
            indent=self._indent,
            sort_keys=True,
        ).rstrip()

    def generate_pod_security_context_snippet(self, result: AnalysisResult) -> str:
        """Return a YAML snippet of the recommended pod security context."""
        psc = result.recommended_pod_security_context
        if psc is None:
            return ""
        d = psc.to_dict()
        if not d:
            return ""
        return yaml.dump(
            d,
            default_flow_style=False,
            indent=self._indent,
            sort_keys=True,
        ).rstrip()

    def patch_manifest(self, manifest_content: str, results: List[AnalysisResult]) -> str:
        """Patch *manifest_content* YAML with recommended security contexts.

        Each document is updated in-place for every container whose name
        matches an entry in *results*.  Returns the patched YAML string.
        """
        # Build a lookup: container_name → AnalysisResult
        lookup: Dict[str, AnalysisResult] = {r.container_name: r for r in results}

        patched_docs: List[str] = []
        for doc in yaml.safe_load_all(manifest_content):
            if doc is None:
                continue
            patched_docs.append(
                yaml.dump(
                    self._patch_document(doc, lookup),
                    default_flow_style=False,
                    indent=self._indent,
                    sort_keys=False,
                )
            )

        return "---\n".join(patched_docs)

    def patch_manifest_file(
        self,
        input_path: str,
        results: List[AnalysisResult],
        output_path: Optional[str] = None,
    ) -> str:
        """Patch a manifest file on disk.

        Parameters
        ----------
        input_path:
            Path to the source Kubernetes manifest YAML file.
        results:
            Analysis results providing the security context recommendations.
        output_path:
            Where to write the patched manifest.  When *None* (default) the
            patched YAML is written back to *input_path*.

        Returns the patched YAML as a string.
        """
        content = Path(input_path).read_text(encoding="utf-8")
        patched = self.patch_manifest(content, results)
        dest = output_path if output_path else input_path
        Path(dest).write_text(patched, encoding="utf-8")
        return patched

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _patch_document(
        self,
        doc: Dict[str, Any],
        lookup: Dict[str, AnalysisResult],
    ) -> Dict[str, Any]:
        doc = copy.deepcopy(doc)
        pod_spec = self._get_pod_spec(doc)
        if pod_spec is None:
            return doc

        # Patch pod-level security context using the first matching result
        for container in pod_spec.get("containers", []):
            name = container.get("name", "")
            if name in lookup:
                result = lookup[name]
                if result.recommended_pod_security_context is not None:
                    pod_psc = result.recommended_pod_security_context.to_dict()
                    if pod_psc:
                        pod_spec["securityContext"] = pod_psc
                break

        # Patch container-level security contexts
        for section in ("containers", "initContainers"):
            for container in pod_spec.get(section, []):
                name = container.get("name", "")
                if name in lookup:
                    result = lookup[name]
                    if result.recommended_security_context is not None:
                        sc_dict = result.recommended_security_context.to_dict()
                        if sc_dict:
                            container["securityContext"] = sc_dict

        return doc

    @staticmethod
    def _get_pod_spec(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        kind = doc.get("kind", "")
        if kind == "Pod":
            return doc.get("spec")
        if kind == "CronJob":
            return (
                doc.get("spec", {})
                .get("jobTemplate", {})
                .get("spec", {})
                .get("template", {})
                .get("spec")
            )
        return (
            doc.get("spec", {})
            .get("template", {})
            .get("spec")
        )
