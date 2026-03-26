"""Entry point for ``kubepm-webhook`` command."""

from __future__ import annotations

import logging
import sys

import click

from kubepm.webhook.server import run_server

logger = logging.getLogger(__name__)


@click.command()
@click.option("--host", default="0.0.0.0", show_default=True, help="Bind address.")
@click.option("--port", default=8443, show_default=True, type=int, help="Bind port.")
@click.option("--cert", default=None, type=click.Path(exists=True), help="TLS certificate PEM file.")
@click.option("--key", default=None, type=click.Path(exists=True), help="TLS private key PEM file.")
@click.option("--strict", is_flag=True, default=False, help="Enable strict analysis mode.")
@click.option("--no-seccomp", is_flag=True, default=False, help="Disable seccomp recommendations.")
@click.option("--verbose", "-v", is_flag=True, default=False, help="Enable debug logging.")
def main(
    host: str,
    port: int,
    cert: str | None,
    key: str | None,
    strict: bool,
    no_seccomp: bool,
    verbose: bool,
) -> None:
    """Start the KubePM MutatingAdmissionWebhook server."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
    )
    run_server(
        host=host,
        port=port,
        cert_file=cert,
        key_file=key,
        strict=strict,
        enable_seccomp=not no_seccomp,
    )


if __name__ == "__main__":
    main()
