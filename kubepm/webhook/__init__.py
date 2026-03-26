"""
Kubernetes admission webhook for KubePM.

Exposes a MutatingAdmissionWebhook endpoint that intercepts Pod creation
requests and injects minimized privilege security contexts automatically.
"""
