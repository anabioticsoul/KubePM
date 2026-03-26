# KubePM

**KubePM** is an automated framework for *precomputing* minimized privileges in
Kubernetes security contexts. It statically analyses container images and
Kubernetes manifests, determines the smallest set of Linux capabilities and
security context settings that each workload actually requires, and generates
hardened manifests automatically — without needing to run the containers first.

---

## Overview

Kubernetes [Security Contexts][k8s-sc] let operators constrain what a container
can do on the host: which Linux capabilities it holds, whether it may run as
root, whether it can modify the root filesystem, and so on.  In practice, most
teams leave security contexts empty, granting containers the full default
capability set and root-equivalent access.

KubePM closes that gap through three stages:

| Stage | Component | What it does |
|---|---|---|
| **Detect** | `ImageAnalyzer` | Inspects container images (via Docker or heuristics) to detect setuid/setcap binaries, exposed ports, and known privilege patterns |
| **Minimize** | `PrivilegeMinimizer` | Computes the *minimal* capability set and generates hardened security context settings |
| **Generate** | `SecurityContextGenerator` | Patches Kubernetes manifests in-place or emits standalone security context snippets |

An optional **MutatingAdmissionWebhook** applies minimized security contexts
automatically at admission time, requiring no changes to existing CI/CD
pipelines.

[k8s-sc]: https://kubernetes.io/docs/tasks/configure-pod-container/security-context/

---

## Features

- **Static image analysis** — detect privilege requirements from Docker images without running them
- **Manifest analysis** — parse Pod/Deployment/StatefulSet/DaemonSet/Job/CronJob manifests and report missing security context fields
- **Privilege minimization** — compute the smallest required Linux capability set using a `drop: ALL` then explicit `add:` strategy
- **Security context generation** — patch manifests automatically or emit YAML snippets for review
- **Admission webhook** — mutate Pod specs at admission time to enforce minimal privilege automatically
- **Security scoring** — each workload receives a 0–100 hardening score
- **Strict mode** — additionally flag missing `readOnlyRootFilesystem` and `seccompProfile`
- **JSON / YAML / text output** — machine-readable output for CI integration

---

## Installation

### From source

```bash
git clone https://github.com/anabioticsoul/KubePM.git
cd KubePM
pip install .
```

### Development

```bash
pip install -e ".[dev]"
```

---

## Quick Start

### Analyze a manifest

```bash
kubepm analyze -f deployment.yaml
```

```
============================================================
  Deployment/my-app → container: web  (nginx:1.25)
  Namespace: default
  Security Score: 90/100

  Missing security context fields:
    ✗ allowPrivilegeEscalation
    ✗ runAsNonRoot

  Recommended Container Security Context:
    allowPrivilegeEscalation: false
    capabilities:
      add:
      - NET_BIND_SERVICE
      drop:
      - ALL
    privileged: false
    readOnlyRootFilesystem: false
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
============================================================
```

### Patch a manifest in-place

```bash
kubepm patch -f deployment.yaml -o deployment-hardened.yaml
```

### Analyze an image

```bash
kubepm image nginx:1.25 --no-docker
```

### JSON output for CI integration

```bash
kubepm analyze -f deployment.yaml -o json | jq '.[].score'
```

### Strict mode (flags missing seccomp / readOnlyRootFilesystem)

```bash
kubepm analyze --strict -f deployment.yaml
```

---

## CLI Reference

### `kubepm analyze`

Analyze one or more containers in a Kubernetes manifest.

| Flag | Default | Description |
|---|---|---|
| `-f / --file` | *(required)* | Kubernetes manifest file path |
| `-o / --output` | `text` | Output format: `text`, `json`, `yaml` |
| `--strict` | `false` | Warn about missing `readOnlyRootFilesystem` and `seccompProfile` |
| `--no-seccomp` | `false` | Disable seccomp profile recommendations |
| `-v / --verbose` | `false` | Enable debug logging |

### `kubepm patch`

Patch a manifest with minimized security contexts.

| Flag | Default | Description |
|---|---|---|
| `-f / --file` | *(required)* | Source manifest file |
| `-o / --output` | *(overwrites source)* | Output file path |
| `--strict` | `false` | Enable strict analysis |
| `--no-seccomp` | `false` | Disable seccomp recommendations |

### `kubepm image`

Analyze a container image directly.

| Flag | Default | Description |
|---|---|---|
| `IMAGE_REF` | *(required)* | Docker image reference (e.g. `nginx:1.25`) |
| `--no-docker` | `false` | Use heuristics only (skip Docker daemon) |
| `-o / --output` | `text` | Output format: `text`, `json` |
| `--no-seccomp` | `false` | Disable seccomp recommendations |

---

## Python API

```python
from kubepm.analyzer.manifest import ManifestAnalyzer
from kubepm.analyzer.image import ImageAnalyzer
from kubepm.minimizer import PrivilegeMinimizer
from kubepm.generator import SecurityContextGenerator

# Analyze a manifest
analyzer = ManifestAnalyzer(strict=True)
containers = analyzer.analyze_file("deployment.yaml")

# Minimize privileges
minimizer = PrivilegeMinimizer(enable_seccomp=True)
results = [minimizer.minimize(c["container_name"], c["privileges"]) for c in containers]

# Print recommended security context
gen = SecurityContextGenerator()
for result in results:
    print(f"=== {result.container_name} (score: {result.score}/100) ===")
    print(gen.generate_security_context_snippet(result))

# Patch the manifest
gen.patch_manifest_file("deployment.yaml", results, "deployment-hardened.yaml")
```

---

## Privilege Minimization Algorithm

For each container, KubePM applies the following algorithm:

1. **Collect** all capabilities detected from image analysis and manifest inspection.
2. **Emit `drop: ALL`** — unconditionally drop the entire default capability set.
3. **Add back** only the capabilities that were detected as required.
4. **Disable** `allowPrivilegeEscalation` unless setuid/setgid binaries are detected.
5. **Enforce** `runAsNonRoot: true` unless the container is confirmed to require root.
6. **Set** `seccompProfile: RuntimeDefault` (unless `--no-seccomp` is given).
7. **Recommend** `readOnlyRootFilesystem: true` when the container is confirmed to have a non-writable root.

### Security scoring

Each container receives a score from 0 to 100:

| Condition | Deduction |
|---|---|
| Privileged mode | −40 |
| `allowPrivilegeEscalation: true` | −15 |
| Runs as root | −15 |
| Writable root filesystem | −10 |
| Host network | −10 |
| Host PID | −10 |
| Host IPC | −5 |
| Seccomp disabled | −5 |
| Each high-risk capability (SYS_ADMIN, NET_ADMIN, …) | −2 |

---

## Admission Webhook

The KubePM webhook automatically mutates incoming Pod specs to inject minimized
security contexts at admission time.

### Deploy

```bash
# 1. Create the namespace and deploy the webhook server
kubectl apply -f deploy/webhook-deploy.yaml

# 2. Create a TLS certificate for the webhook service (example using cert-manager)
kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: kubepm-webhook-tls
  namespace: kubepm-system
spec:
  secretName: kubepm-webhook-tls
  dnsNames:
    - kubepm-webhook.kubepm-system.svc
    - kubepm-webhook.kubepm-system.svc.cluster.local
  issuerRef:
    name: cluster-issuer
    kind: ClusterIssuer
EOF

# 3. Register the webhook (replace <CA_BUNDLE> with your CA)
kubectl apply -f deploy/webhook.yaml
```

### Exclude namespaces

Label a namespace with `kubepm.io/skip: "true"` to opt out:

```bash
kubectl label namespace kube-system kubepm.io/skip=true
```

---

## Development

### Running tests

```bash
pytest
```

### Running tests with coverage

```bash
pytest --cov=kubepm --cov-report=term-missing
```

---

## Architecture

```
kubepm/
├── models.py           — Data models (ContainerPrivileges, SecurityContext, …)
├── minimizer.py        — Core privilege minimization algorithm
├── generator.py        — Kubernetes YAML security context generator
├── cli.py              — Click-based CLI (analyze / patch / image)
├── analyzer/
│   ├── image.py        — Container image analyzer (Docker + heuristics)
│   └── manifest.py     — Kubernetes manifest parser and evaluator
└── webhook/
    ├── server.py       — MutatingAdmissionWebhook HTTP server
    └── __main__.py     — kubepm-webhook entry point
```

---

## License

MIT — see [LICENSE](LICENSE).
