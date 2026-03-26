"""
Command-line interface for KubePM.

Usage examples::

    # Analyze a manifest file
    kubepm analyze -f deployment.yaml

    # Analyze and patch manifest in-place
    kubepm patch -f deployment.yaml

    # Analyze a container image
    kubepm image nginx:1.25

    # Analyze manifest in strict mode
    kubepm analyze --strict -f pod.yaml
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Optional

import click
import yaml

from kubepm.analyzer.image import ImageAnalyzer
from kubepm.analyzer.manifest import ManifestAnalyzer
from kubepm.generator import SecurityContextGenerator
from kubepm.minimizer import PrivilegeMinimizer
from kubepm.models import AnalysisResult

_LOG_FORMAT = "%(levelname)s %(name)s: %(message)s"


# ---------------------------------------------------------------------------
# Shared CLI group
# ---------------------------------------------------------------------------


@click.group()
@click.option("--verbose", "-v", is_flag=True, default=False, help="Enable debug logging.")
def cli(verbose: bool) -> None:
    """KubePM — Automated Framework for Precomputing Minimized Privileges
    in Kubernetes Security Contexts.
    """
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(level=level, format=_LOG_FORMAT)


# ---------------------------------------------------------------------------
# `analyze` command
# ---------------------------------------------------------------------------


@cli.command("analyze")
@click.option(
    "--file",
    "-f",
    "manifest_file",
    required=True,
    type=click.Path(exists=True, readable=True),
    help="Path to a Kubernetes manifest YAML file.",
)
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Enable strict mode (warn about missing readOnlyRootFilesystem, seccompProfile, etc.).",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["text", "json", "yaml"]),
    default="text",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--no-seccomp",
    is_flag=True,
    default=False,
    help="Disable seccomp profile recommendations.",
)
def analyze_command(
    manifest_file: str, strict: bool, output: str, no_seccomp: bool
) -> None:
    """Analyze a Kubernetes manifest and report security context recommendations."""
    analyzer = ManifestAnalyzer(strict=strict)
    minimizer = PrivilegeMinimizer(enable_seccomp=not no_seccomp)
    generator = SecurityContextGenerator()

    container_results = analyzer.analyze_file(manifest_file)

    if not container_results:
        click.echo("No pod-bearing Kubernetes resources found in the manifest.")
        sys.exit(0)

    analysis_results = []
    for cr in container_results:
        result = minimizer.minimize(cr["container_name"], cr["privileges"])
        result.warnings.extend(cr["warnings"])
        analysis_results.append((cr, result))

    if output == "json":
        _print_json(analysis_results)
    elif output == "yaml":
        _print_yaml_snippets(analysis_results, generator)
    else:
        _print_text(analysis_results, generator)


# ---------------------------------------------------------------------------
# `patch` command
# ---------------------------------------------------------------------------


@cli.command("patch")
@click.option(
    "--file",
    "-f",
    "manifest_file",
    required=True,
    type=click.Path(exists=True, readable=True),
    help="Path to a Kubernetes manifest YAML file.",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Path to write patched manifest (default: overwrite input).",
)
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Enable strict mode.",
)
@click.option(
    "--no-seccomp",
    is_flag=True,
    default=False,
    help="Disable seccomp profile recommendations.",
)
def patch_command(
    manifest_file: str, output_file: Optional[str], strict: bool, no_seccomp: bool
) -> None:
    """Patch a manifest file with minimized security contexts."""
    analyzer = ManifestAnalyzer(strict=strict)
    minimizer = PrivilegeMinimizer(enable_seccomp=not no_seccomp)
    generator = SecurityContextGenerator()

    container_results = analyzer.analyze_file(manifest_file)

    if not container_results:
        click.echo("No pod-bearing resources found.")
        sys.exit(0)

    analysis_results: list[AnalysisResult] = []
    for cr in container_results:
        result = minimizer.minimize(cr["container_name"], cr["privileges"])
        analysis_results.append(result)

    dest = output_file or manifest_file
    patched = generator.patch_manifest_file(manifest_file, analysis_results, dest)
    click.echo(f"Patched manifest written to: {dest}")

    if output_file is None or output_file == manifest_file:
        click.echo(patched)


# ---------------------------------------------------------------------------
# `image` command
# ---------------------------------------------------------------------------


@cli.command("image")
@click.argument("image_ref")
@click.option(
    "--no-docker",
    is_flag=True,
    default=False,
    help="Skip Docker daemon analysis; use heuristics only.",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["text", "json"]),
    default="text",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--no-seccomp",
    is_flag=True,
    default=False,
    help="Disable seccomp profile recommendations.",
)
def image_command(image_ref: str, no_docker: bool, output: str, no_seccomp: bool) -> None:
    """Analyze a container image and print minimized privilege recommendations."""
    img_analyzer = ImageAnalyzer(use_docker=not no_docker)
    minimizer = PrivilegeMinimizer(enable_seccomp=not no_seccomp)
    generator = SecurityContextGenerator()

    privileges = img_analyzer.analyze(image_ref)
    result = minimizer.minimize(image_ref, privileges)

    if output == "json":
        click.echo(
            json.dumps(
                {
                    "image": image_ref,
                    "score": result.score,
                    "warnings": result.warnings,
                    "detection_notes": privileges.detection_notes,
                    "security_context": result.recommended_security_context.to_dict()
                    if result.recommended_security_context
                    else {},
                },
                indent=2,
            )
        )
    else:
        click.echo(f"\n{'='*60}")
        click.echo(f"  KubePM Image Analysis: {image_ref}")
        click.echo(f"{'='*60}")
        click.echo(f"  Security Score: {result.score}/100")
        if privileges.detection_notes:
            click.echo("\n  Detection Notes:")
            for note in privileges.detection_notes:
                click.echo(f"    • {note}")
        if result.warnings:
            click.echo("\n  ⚠  Warnings:")
            for w in result.warnings:
                click.echo(f"    • {w}")
        if result.recommended_security_context:
            click.echo("\n  Recommended Container Security Context:")
            snippet = generator.generate_security_context_snippet(result)
            for line in snippet.splitlines():
                click.echo(f"    {line}")
        click.echo(f"{'='*60}\n")


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def _print_text(
    analysis_results: list[tuple], generator: SecurityContextGenerator
) -> None:
    for cr, result in analysis_results:
        click.echo(f"\n{'='*60}")
        click.echo(
            f"  {cr['kind']}/{cr['name']} → container: {cr['container_name']}  ({cr['image']})"
        )
        click.echo(f"  Namespace: {cr['namespace']}")
        click.echo(f"  Security Score: {result.score}/100")

        if cr["missing_fields"]:
            click.echo("\n  Missing security context fields:")
            for field in cr["missing_fields"]:
                click.echo(f"    ✗ {field}")

        if result.warnings:
            click.echo("\n  ⚠  Warnings:")
            for w in result.warnings:
                click.echo(f"    • {w}")

        if result.recommended_security_context:
            click.echo("\n  Recommended Container Security Context:")
            snippet = generator.generate_security_context_snippet(result)
            for line in snippet.splitlines():
                click.echo(f"    {line}")

        psc_snippet = generator.generate_pod_security_context_snippet(result)
        if psc_snippet:
            click.echo("\n  Recommended Pod Security Context:")
            for line in psc_snippet.splitlines():
                click.echo(f"    {line}")

    click.echo(f"\n{'='*60}\n")


def _print_json(analysis_results: list[tuple]) -> None:
    output = []
    for cr, result in analysis_results:
        output.append(
            {
                "kind": cr["kind"],
                "name": cr["name"],
                "namespace": cr["namespace"],
                "container_name": cr["container_name"],
                "image": cr["image"],
                "score": result.score,
                "missing_fields": cr["missing_fields"],
                "warnings": result.warnings,
                "recommended_security_context": result.recommended_security_context.to_dict()
                if result.recommended_security_context
                else {},
                "recommended_pod_security_context": result.recommended_pod_security_context.to_dict()
                if result.recommended_pod_security_context
                else {},
            }
        )
    click.echo(json.dumps(output, indent=2))


def _print_yaml_snippets(
    analysis_results: list[tuple], generator: SecurityContextGenerator
) -> None:
    for cr, result in analysis_results:
        click.echo(f"# {cr['kind']}/{cr['name']} → {cr['container_name']}")
        click.echo("# Container Security Context:")
        snippet = generator.generate_security_context_snippet(result)
        if snippet:
            click.echo(snippet)
        psc_snippet = generator.generate_pod_security_context_snippet(result)
        if psc_snippet:
            click.echo("# Pod Security Context:")
            click.echo(psc_snippet)
        click.echo("")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
