"""
KubePM command-line interface.

Usage::

    kubepm analyze   <manifest.yaml>  # show security posture of existing manifest
    kubepm minimize  <manifest.yaml>  # output manifest with minimal SecurityContexts
    kubepm check     <manifest.yaml>  # check manifest against KubePM recommendations
    kubepm profile   <strace.log>     # infer required capabilities from an strace log
    kubepm score     <manifest.yaml>  # print security scores for each container

All commands accept ``--output`` / ``-o`` to write results to a file instead
of stdout, and ``--format`` / ``-f`` (``yaml`` or ``json``) to control the
output format.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click
import yaml

from .analyzer import (
    ManifestAnalysis,
    apply_proposed_security_contexts,
    check_manifest,
    dump_manifest,
    load_manifests,
    analyze_manifest,
)
from .profiler import profile_from_strace
from .security_context import score_security_context, SecurityContext


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group()
@click.version_option(package_name="kubepm", prog_name="kubepm")
def cli() -> None:
    """KubePM – precompute minimized privileges for Kubernetes SecurityContexts."""


# ---------------------------------------------------------------------------
# Shared options
# ---------------------------------------------------------------------------

_output_option = click.option(
    "--output", "-o",
    default=None,
    metavar="PATH",
    help="Write output to PATH instead of stdout.",
)
_format_option = click.option(
    "--format", "-f",
    "fmt",
    default="yaml",
    type=click.Choice(["yaml", "json"], case_sensitive=False),
    show_default=True,
    help="Output format.",
)


def _write(text: str, output: Optional[str]) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        click.echo(f"Written to {output}", err=True)
    else:
        click.echo(text, nl=False)


def _format_output(data: object, fmt: str) -> str:
    if fmt.lower() == "json":
        return json.dumps(data, indent=2) + "\n"
    return yaml.dump(data, default_flow_style=False, sort_keys=False)


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("manifest", type=click.Path(exists=True))
@_output_option
@_format_option
@click.option(
    "--read-only-root/--no-read-only-root",
    default=True,
    show_default=True,
    help="Propose readOnlyRootFilesystem in the SecurityContext.",
)
@click.option(
    "--run-as-non-root/--no-run-as-non-root",
    default=True,
    show_default=True,
    help="Propose runAsNonRoot in the SecurityContext.",
)
def analyze(
    manifest: str,
    output: Optional[str],
    fmt: str,
    read_only_root: bool,
    run_as_non_root: bool,
) -> None:
    """Analyze MANIFEST and show the proposed minimal SecurityContexts.

    For each container, KubePM reports:
    \b
    - current vs. proposed capabilities
    - security-score improvement
    - warnings (privileged mode, running as root, missing drops, etc.)
    """
    docs = load_manifests(manifest)
    report: list[dict] = []

    for doc in docs:
        analysis = analyze_manifest(
            doc,
            read_only_root_filesystem=read_only_root,
            run_as_non_root=run_as_non_root,
        )
        entry: dict = {
            "kind": analysis.kind,
            "name": analysis.name,
            "namespace": analysis.namespace,
            "warnings": analysis.warnings,
            "containers": [],
        }
        for ca in analysis.containers:
            container_entry = {
                "container": ca.container_name,
                "image": ca.image,
                "score_before": ca.score_before,
                "score_after": ca.score_after,
                "warnings": ca.warnings,
                "required_capabilities": sorted(
                    cap.value for cap in ca.required_capabilities
                ),
                "proposed_security_context": ca.proposed_security_context.to_dict(),
                "diff": ca.diff(),
            }
            entry["containers"].append(container_entry)
        report.append(entry)

    _write(_format_output(report, fmt), output)


# ---------------------------------------------------------------------------
# minimize
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("manifest", type=click.Path(exists=True))
@_output_option
@click.option(
    "--read-only-root/--no-read-only-root",
    default=True,
    show_default=True,
    help="Set readOnlyRootFilesystem in proposed SecurityContexts.",
)
@click.option(
    "--run-as-non-root/--no-run-as-non-root",
    default=True,
    show_default=True,
    help="Set runAsNonRoot in proposed SecurityContexts.",
)
def minimize(
    manifest: str,
    output: Optional[str],
    read_only_root: bool,
    run_as_non_root: bool,
) -> None:
    """Rewrite MANIFEST with minimal SecurityContexts.

    Prints the result to stdout, or writes to a file when ``--output`` is
    specified.  The output is a valid Kubernetes manifest that can be applied
    directly::

        kubepm minimize deployment.yaml | kubectl apply -f -
    """
    docs = load_manifests(manifest)
    output_docs: list[str] = []

    for doc in docs:
        analysis = analyze_manifest(
            doc,
            read_only_root_filesystem=read_only_root,
            run_as_non_root=run_as_non_root,
        )
        updated = apply_proposed_security_contexts(doc, analysis.containers)
        output_docs.append(dump_manifest(updated))

    result = "---\n".join(output_docs)
    _write(result, output)


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("manifest", type=click.Path(exists=True))
@click.option(
    "--strict",
    is_flag=True,
    default=False,
    help="Exit with code 1 if any warnings are found.",
)
def check(manifest: str, strict: bool) -> None:
    """Check MANIFEST against KubePM security recommendations.

    Exits with code 1 when ``--strict`` is set and warnings are found.
    """
    docs = load_manifests(manifest)
    any_warnings = False

    for doc in docs:
        analysis = analyze_manifest(doc)
        _echo_analysis(analysis, verbose=True)
        if analysis.warnings or any(c.warnings for c in analysis.containers):
            any_warnings = True

    if strict and any_warnings:
        sys.exit(1)


def _echo_analysis(analysis: ManifestAnalysis, verbose: bool = False) -> None:
    click.echo(f"\n{'='*60}")
    click.echo(f"  {analysis.kind}/{analysis.name}  [{analysis.namespace}]")
    click.echo(f"{'='*60}")

    for w in analysis.warnings:
        click.echo(f"  ⚠  {w}", err=False)

    for ca in analysis.containers:
        click.echo(f"\n  Container: {ca.container_name}  ({ca.image})")
        click.echo(f"    Score: {ca.score_before} → {ca.score_after}")
        for w in ca.warnings:
            click.echo(f"    ⚠  {w}")
        if verbose:
            req = sorted(cap.value for cap in ca.required_capabilities)
            if req:
                click.echo(f"    Required capabilities: {', '.join(req)}")
            else:
                click.echo("    Required capabilities: (none)")


# ---------------------------------------------------------------------------
# profile
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("strace_log", type=click.Path(exists=True))
@_output_option
@_format_option
def profile(strace_log: str, output: Optional[str], fmt: str) -> None:
    """Infer required capabilities from an STRACE_LOG file.

    Run your workload under strace to generate the log::

        strace -f -e trace=all -o trace.log <command>

    Then pass the log to this command::

        kubepm profile trace.log
    """
    result = profile_from_strace(strace_log)
    _write(_format_output(result.summary(), fmt), output)


# ---------------------------------------------------------------------------
# score
# ---------------------------------------------------------------------------


@cli.command()
@click.argument("manifest", type=click.Path(exists=True))
def score(manifest: str) -> None:
    """Print the security score for each container in MANIFEST.

    Scores range from 0 (least secure) to 100 (most secure).
    """
    docs = load_manifests(manifest)

    for doc in docs:
        analysis = analyze_manifest(doc)
        kind = analysis.kind
        name = analysis.name
        click.echo(f"\n{kind}/{name}:")
        for ca in analysis.containers:
            bar = _score_bar(ca.score_after)
            click.echo(
                f"  {ca.container_name:<30} {ca.score_after:>3}/100  {bar}"
            )


def _score_bar(score: int, width: int = 20) -> str:
    filled = int(score / 100 * width)
    color = "green" if score >= 70 else ("yellow" if score >= 40 else "red")
    bar = "█" * filled + "░" * (width - filled)
    return click.style(bar, fg=color)


def main() -> None:
    """Entry point used by ``pyproject.toml``."""
    cli()
