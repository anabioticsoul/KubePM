"""
KubePM: An Automated Framework for Precomputing Minimized Privileges
in Kubernetes Security Contexts.

This package provides tools to analyze container images and Kubernetes
manifests to automatically compute and generate minimized privilege
security context configurations.
"""

__version__ = "0.1.0"
__author__ = "KubePM Contributors"

from kubepm.models import (
    ContainerPrivileges,
    SecurityContext,
    PodSecurityContext,
    LinuxCapability,
    AnalysisResult,
)
from kubepm.minimizer import PrivilegeMinimizer
from kubepm.generator import SecurityContextGenerator

__all__ = [
    "ContainerPrivileges",
    "SecurityContext",
    "PodSecurityContext",
    "LinuxCapability",
    "AnalysisResult",
    "PrivilegeMinimizer",
    "SecurityContextGenerator",
]
