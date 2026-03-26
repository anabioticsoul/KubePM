# KubePM

**KubePM** is an automated framework for precomputing minimized privileges in
Kubernetes Security Contexts. It analyses your workloads—either statically
(from image name heuristics) or dynamically (from `strace` syscall traces)—and
produces the smallest possible set of Linux capabilities required to run each
container.

## Why KubePM?

The [principle of least privilege](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
is fundamental to Kubernetes security, but configuring
[`securityContext`](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
correctly requires deep knowledge of Linux capabilities. KubePM automates this process:

| Without KubePM | With KubePM |
|---|---|
| Default Docker/Kubernetes grants 14+ capabilities | Only the capabilities your workload actually needs |
| Manual audit of each container | Automated analysis of the full manifest |
| Security mistakes are invisible | Warnings and a 0–100 security score per container |

## Features

- **Static analysis** – infers required capabilities from the container image name and existing security contexts
- **Dynamic profiling** – parses `strace` output to build an accurate capability set from observed syscalls
- **Manifest minimization** – rewrites your manifest with the smallest valid `securityContext`
- **Security scoring** – assigns a 0–100 score per container so you can track improvement
- **`check` mode** – enforces KubePM recommendations in CI (exit-1 on warnings with `--strict`)
- **CLI + Python API** – use it from the command line or import it in your own tools

## Installation

```bash
pip install kubepm
```

Or install from source:

```bash
git clone https://github.com/anabioticsoul/KubePM.git
cd KubePM
pip install -e .
```

## Quick Start

### Analyze an existing manifest

```bash
kubepm analyze deployment.yaml
```

Output (YAML by default, `--format json` for JSON):

```yaml
- kind: Deployment
  name: nginx-app
  namespace: production
  warnings: []
  containers:
    - container: nginx
      image: nginx:1.25
      score_before: 0
      score_after: 100
      warnings:
        - "Container 'nginx' does not drop ALL capabilities — proposed context does."
      required_capabilities:
        - CAP_NET_BIND_SERVICE
      proposed_security_context:
        capabilities:
          add: [CAP_NET_BIND_SERVICE]
          drop: [ALL]
        privileged: false
        runAsNonRoot: true
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        seccompProfile:
          type: RuntimeDefault
```

### Rewrite a manifest with minimal SecurityContexts

```bash
kubepm minimize deployment.yaml > minimized.yaml
# or apply directly:
kubepm minimize deployment.yaml | kubectl apply -f -
```

### Check a manifest in CI

```bash
kubepm check --strict deployment.yaml
# exits 1 if any security warnings are found
```

### Profile a workload dynamically

```bash
# 1. Trace the workload with strace
strace -f -e trace=all -o trace.log nginx -t

# 2. Let KubePM infer the capabilities
kubepm profile trace.log
```

Output:

```yaml
syscalls_observed:
  - bind
  - chown
capabilities_required:
  - CAP_CHOWN
  - CAP_NET_BIND_SERVICE
```

### Security score

```bash
kubepm score deployment.yaml

# Deployment/nginx-app:
#   nginx                          100/100  ████████████████████
```

## Python API

```python
from kubepm import load_manifests, analyze_manifest, apply_proposed_security_contexts

# Load and analyse
docs = load_manifests("deployment.yaml")
for doc in docs:
    analysis = analyze_manifest(doc)
    for ca in analysis.containers:
        print(ca.container_name, "→", ca.proposed_security_context.to_dict())

# Rewrite
for doc in docs:
    analysis = analyze_manifest(doc)
    updated = apply_proposed_security_contexts(doc, analysis.containers)
```

### Dynamic profiling API

```python
from kubepm.profiler import profile_from_strace, profile_from_syscall_list

# From a strace log file
result = profile_from_strace("trace.log")
print(result.capabilities_required)

# From a list of syscall names (e.g. from a seccomp audit log)
result = profile_from_syscall_list(["bind", "chown", "mount"])
print(result.summary())
```

### Build a minimal SecurityContext directly

```python
from kubepm import build_minimal_security_context
from kubepm.capabilities import Capability

sc = build_minimal_security_context(
    {Capability.NET_BIND_SERVICE},
    run_as_user=1000,
    read_only_root_filesystem=True,
)
print(sc.to_dict())
```

## Architecture

```
kubepm/
├── capabilities.py     # Linux capability enum, syscall→capability mapping
├── security_context.py # SecurityContext model, builder, scorer, differ
├── analyzer.py         # Manifest parser, static analyzer, apply helper
├── profiler.py         # strace log parser → capabilities
└── cli.py              # Click CLI (analyze, minimize, check, profile, score)
```

## Generated SecurityContext

KubePM always produces the following safe defaults:

| Field | Value | Reason |
|---|---|---|
| `capabilities.drop` | `["ALL"]` | Drop every capability first |
| `capabilities.add` | Only what is needed | Add back the minimum set |
| `privileged` | `false` | Never run privileged unless explicitly requested |
| `allowPrivilegeEscalation` | `false` | Prevent setuid binaries from gaining extra privileges |
| `runAsNonRoot` | `true` | Do not run as UID 0 |
| `readOnlyRootFilesystem` | `true` | Immutable root FS prevents tampering |
| `seccompProfile.type` | `RuntimeDefault` | Apply the container runtime's default seccomp profile |

## Security Score

The score (0–100) is a heuristic that rewards safe settings and penalises dangerous ones:

| Factor | Points |
|---|---|
| `capabilities.drop: [ALL]` | +15 |
| `runAsNonRoot: true` | +10 |
| `allowPrivilegeEscalation: false` | +10 |
| `readOnlyRootFilesystem: true` | +10 |
| `seccompProfile` present | +5 |
| Each dangerous capability added (e.g. `SYS_ADMIN`) | −10 |
| `privileged: true` | −25 |

## Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=kubepm --cov-report=term-missing
```

## License

MIT — see [LICENSE](LICENSE).
