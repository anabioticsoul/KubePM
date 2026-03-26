"""
Container image analyzer for KubePM.

Inspects Docker/OCI container images to detect privilege requirements
by examining image metadata, file permissions, and binary capabilities.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from kubepm.models import (
    ContainerPrivileges,
    LinuxCapability,
)

logger = logging.getLogger(__name__)


# Mapping from well-known binary paths to required Linux capabilities.
# This allows privilege detection even without executing the container.
_BINARY_CAPABILITY_MAP: Dict[str, Set[LinuxCapability]] = {
    # Network administration tools
    "sbin/ip": {LinuxCapability.NET_ADMIN},
    "sbin/iptables": {LinuxCapability.NET_ADMIN, LinuxCapability.NET_RAW},
    "sbin/ip6tables": {LinuxCapability.NET_ADMIN, LinuxCapability.NET_RAW},
    "sbin/tc": {LinuxCapability.NET_ADMIN},
    "sbin/iwconfig": {LinuxCapability.NET_ADMIN},
    "usr/sbin/tcpdump": {LinuxCapability.NET_RAW},
    # System administration
    "sbin/mount": {LinuxCapability.SYS_ADMIN},
    "bin/mount": {LinuxCapability.SYS_ADMIN},
    "sbin/umount": {LinuxCapability.SYS_ADMIN},
    "sbin/modprobe": {LinuxCapability.SYS_MODULE},
    "sbin/insmod": {LinuxCapability.SYS_MODULE},
    "sbin/rmmod": {LinuxCapability.SYS_MODULE},
    # Privilege escalation
    "usr/bin/sudo": {LinuxCapability.SETUID, LinuxCapability.SETGID},
    "bin/su": {LinuxCapability.SETUID, LinuxCapability.SETGID},
    "usr/bin/su": {LinuxCapability.SETUID, LinuxCapability.SETGID},
    "usr/bin/newgrp": {LinuxCapability.SETGID},
    # File permission manipulation
    "bin/chown": {LinuxCapability.CHOWN},
    "usr/bin/chown": {LinuxCapability.CHOWN},
    "bin/chmod": {LinuxCapability.FOWNER},
    "usr/bin/chmod": {LinuxCapability.FOWNER},
    # Ping (requires NET_RAW for ICMP)
    "bin/ping": {LinuxCapability.NET_RAW},
    "usr/bin/ping": {LinuxCapability.NET_RAW},
    # Audit
    "sbin/auditctl": {LinuxCapability.AUDIT_CONTROL},
    "usr/sbin/auditd": {LinuxCapability.AUDIT_WRITE},
    # Strace / debugging
    "usr/bin/strace": {LinuxCapability.SYS_PTRACE},
    "usr/bin/ltrace": {LinuxCapability.SYS_PTRACE},
}

# Well-known service images and their minimal required capabilities.
_IMAGE_CAPABILITY_HINTS: Dict[str, Set[LinuxCapability]] = {
    "nginx": {LinuxCapability.NET_BIND_SERVICE, LinuxCapability.CHOWN},
    "apache": {LinuxCapability.NET_BIND_SERVICE, LinuxCapability.SETUID, LinuxCapability.SETGID},
    "httpd": {LinuxCapability.NET_BIND_SERVICE, LinuxCapability.SETUID, LinuxCapability.SETGID},
    "mysql": {LinuxCapability.DAC_OVERRIDE, LinuxCapability.SETUID, LinuxCapability.SETGID},
    "mariadb": {LinuxCapability.DAC_OVERRIDE, LinuxCapability.SETUID, LinuxCapability.SETGID},
    "postgres": {LinuxCapability.DAC_OVERRIDE, LinuxCapability.SETUID, LinuxCapability.SETGID},
    "redis": set(),
    "memcached": set(),
    "rabbitmq": set(),
    "kafka": set(),
    "zookeeper": set(),
    "elasticsearch": {LinuxCapability.SYS_RESOURCE, LinuxCapability.IPC_LOCK},
}


class ImageAnalyzer:
    """Analyze a container image to precompute required privileges.

    The analyzer uses multiple detection strategies in order of preference:
    1. Docker SDK inspection (when Docker daemon is available)
    2. Image name heuristics (image-name-based hint table)
    3. Manifest-declared security context pass-through

    Parameters
    ----------
    use_docker:
        When True (default), attempt to use the local Docker daemon for
        detailed inspection. Falls back to heuristics automatically.
    """

    def __init__(self, use_docker: bool = True) -> None:
        self._use_docker = use_docker
        self._docker_available = False
        if use_docker:
            self._docker_available = self._check_docker()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, image: str) -> ContainerPrivileges:
        """Analyze *image* and return its detected :class:`ContainerPrivileges`.

        Parameters
        ----------
        image:
            Docker image reference, e.g. ``nginx:1.25`` or ``myapp:latest``.
        """
        privileges = ContainerPrivileges(image=image)

        if self._docker_available:
            try:
                self._analyze_via_docker(image, privileges)
                return privileges
            except Exception as exc:
                logger.warning(
                    "Docker-based analysis failed for %s: %s; falling back to heuristics.",
                    image,
                    exc,
                )

        self._analyze_via_heuristics(image, privileges)
        return privileges

    # ------------------------------------------------------------------
    # Docker-based analysis
    # ------------------------------------------------------------------

    def _check_docker(self) -> bool:
        try:
            result = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except Exception:
            return False

    def _analyze_via_docker(self, image: str, privileges: ContainerPrivileges) -> None:
        """Use ``docker inspect`` and image layer scanning."""
        # Inspect image metadata
        inspect_result = subprocess.run(
            ["docker", "inspect", image],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if inspect_result.returncode != 0:
            # Image not pulled yet; pull it first
            pull_result = subprocess.run(
                ["docker", "pull", image],
                capture_output=True,
                timeout=120,
            )
            if pull_result.returncode != 0:
                raise RuntimeError(f"Failed to pull image: {image}")
            inspect_result = subprocess.run(
                ["docker", "inspect", image],
                capture_output=True,
                text=True,
                timeout=30,
            )

        metadata = json.loads(inspect_result.stdout)
        if not metadata:
            raise RuntimeError(f"Empty inspect output for image: {image}")

        info = metadata[0]
        config = info.get("Config", {})

        # Determine user
        user = config.get("User", "")
        self._parse_user(user, privileges)

        # Detect exposed ports
        exposed_ports = config.get("ExposedPorts", {})
        for port_str in exposed_ports:
            try:
                port = int(port_str.split("/")[0])
                privileges.detected_ports.append(port)
                if port < 1024:
                    privileges.required_capabilities.add(LinuxCapability.NET_BIND_SERVICE)
                    privileges.detection_notes.append(
                        f"Port {port} requires NET_BIND_SERVICE"
                    )
            except ValueError:
                pass

        # Scan filesystem for setuid binaries
        with tempfile.TemporaryDirectory() as tmpdir:
            export_path = os.path.join(tmpdir, "image.tar")
            export_result = subprocess.run(
                ["docker", "save", "-o", export_path, image],
                capture_output=True,
                timeout=120,
            )
            if export_result.returncode == 0:
                self._scan_image_tar(export_path, privileges)

        # Apply name-based hints as fallback enrichment
        self._apply_image_hints(image, privileges)

    def _scan_image_tar(self, tar_path: str, privileges: ContainerPrivileges) -> None:
        """Scan a docker-save tar for setuid/setcap binaries in image layers."""
        try:
            with tarfile.open(tar_path, "r") as outer:
                members = outer.getmembers()
                layer_tars = [
                    m for m in members
                    if m.name.endswith("/layer.tar") or m.name == "layer.tar"
                ]
                for layer_member in layer_tars:
                    layer_file = outer.extractfile(layer_member)
                    if layer_file is None:
                        continue
                    with tarfile.open(fileobj=layer_file, mode="r:*") as layer:
                        for entry in layer.getmembers():
                            self._check_file_permissions(entry, privileges)
        except Exception as exc:
            logger.debug("Layer scanning failed: %s", exc)

    def _check_file_permissions(
        self, entry: tarfile.TarInfo, privileges: ContainerPrivileges
    ) -> None:
        """Detect setuid/setgid bits on a tarball member."""
        mode = entry.mode
        name = entry.name.lstrip("./")

        # Setuid bit
        if mode & stat.S_ISUID:
            privileges.setuid_binaries.append(name)
            privileges.required_capabilities.add(LinuxCapability.SETUID)
            privileges.allows_privilege_escalation = True
            privileges.detection_notes.append(f"Setuid binary found: {name}")

        # Setgid bit
        if mode & stat.S_ISGID:
            privileges.required_capabilities.add(LinuxCapability.SETGID)
            privileges.detection_notes.append(f"Setgid binary found: {name}")

        # Known privileged binary map
        for known_path, caps in _BINARY_CAPABILITY_MAP.items():
            if name == known_path or name.endswith("/" + known_path.split("/")[-1]):
                for cap in caps:
                    privileges.required_capabilities.add(cap)
                    privileges.detection_notes.append(
                        f"Binary {name} requires {cap.value}"
                    )
                break

    # ------------------------------------------------------------------
    # Heuristic analysis
    # ------------------------------------------------------------------

    def _analyze_via_heuristics(
        self, image: str, privileges: ContainerPrivileges
    ) -> None:
        """Apply name-based heuristics when Docker is unavailable."""
        privileges.detection_notes.append(
            "Using heuristic analysis (Docker not available)"
        )
        self._apply_image_hints(image, privileges)

        # Default assumption: process may run as root unless image name
        # suggests otherwise (e.g. *-nonroot, *:nonroot tags)
        image_lower = image.lower()
        if "nonroot" in image_lower or "-unprivileged" in image_lower:
            privileges.runs_as_root = False
            privileges.run_as_user = 65534  # nobody
        else:
            privileges.runs_as_root = True

    def _apply_image_hints(self, image: str, privileges: ContainerPrivileges) -> None:
        """Enrich privileges using the image-name hint table."""
        image_base = image.split(":")[0].split("/")[-1].lower()
        for key, caps in _IMAGE_CAPABILITY_HINTS.items():
            if key in image_base:
                for cap in caps:
                    if cap not in privileges.required_capabilities:
                        privileges.required_capabilities.add(cap)
                        privileges.detection_notes.append(
                            f"Capability {cap.value} inferred from image name '{key}'"
                        )
                break

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_user(user: str, privileges: ContainerPrivileges) -> None:
        """Parse the ``User`` field from Docker inspect output."""
        if not user or user == "":
            privileges.runs_as_root = True
            return

        if user in ("root", "0:0"):
            privileges.runs_as_root = True
            privileges.run_as_user = 0
            return

        parts = user.split(":")
        uid_part = parts[0]
        gid_part = parts[1] if len(parts) > 1 else None

        # Numeric UID
        try:
            uid = int(uid_part)
            privileges.run_as_user = uid
            privileges.runs_as_root = uid == 0
        except ValueError:
            # Named user; assume non-root unless "root"
            privileges.runs_as_root = uid_part.lower() == "root"

        if gid_part:
            try:
                privileges.run_as_group = int(gid_part)
            except ValueError:
                pass
