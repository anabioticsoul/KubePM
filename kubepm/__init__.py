"""
KubePM – An Automated Framework for Precomputing Minimized Privileges in
Kubernetes Security Contexts.

Public API
----------
.. code-block:: python

    from kubepm import analyze_manifest, load_manifests, minimize_manifest

    docs = load_manifests("deployment.yaml")
    for doc in docs:
        analysis = analyze_manifest(doc)
        for container in analysis.containers:
            print(container.container_name, container.proposed_security_context.to_dict())
"""

from .analyzer import (
    ContainerAnalysis,
    ManifestAnalysis,
    analyze_container,
    analyze_manifest,
    apply_proposed_security_contexts,
    check_manifest,
    dump_manifest,
    load_manifests,
)
from .capabilities import (
    Capability,
    DEFAULT_CAPABILITIES,
    DANGEROUS_CAPABILITIES,
    SYSCALL_TO_CAPABILITIES,
    syscalls_to_capabilities,
    capabilities_above_default,
    capabilities_droppable_from_default,
    normalize_capability_name,
)
from .profiler import (
    ProfileResult,
    profile_from_strace,
    profile_from_strace_string,
    profile_from_syscall_list,
)
from .security_context import (
    Capabilities,
    PodSecurityContext,
    SecurityContext,
    build_minimal_security_context,
    diff_security_context,
    score_security_context,
)

__version__ = "0.1.0"
__all__ = [
    # analyzer
    "ContainerAnalysis",
    "ManifestAnalysis",
    "analyze_container",
    "analyze_manifest",
    "apply_proposed_security_contexts",
    "check_manifest",
    "dump_manifest",
    "load_manifests",
    # capabilities
    "Capability",
    "DEFAULT_CAPABILITIES",
    "DANGEROUS_CAPABILITIES",
    "SYSCALL_TO_CAPABILITIES",
    "syscalls_to_capabilities",
    "capabilities_above_default",
    "capabilities_droppable_from_default",
    "normalize_capability_name",
    # profiler
    "ProfileResult",
    "profile_from_strace",
    "profile_from_strace_string",
    "profile_from_syscall_list",
    # security_context
    "Capabilities",
    "PodSecurityContext",
    "SecurityContext",
    "build_minimal_security_context",
    "diff_security_context",
    "score_security_context",
]
