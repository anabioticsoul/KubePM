FROM python:3.12-slim

LABEL org.opencontainers.image.title="KubePM" \
      org.opencontainers.image.description="Automated Framework for Precomputing Minimized Privileges in Kubernetes Security Contexts" \
      org.opencontainers.image.source="https://github.com/anabioticsoul/KubePM"

WORKDIR /app

# Install package
COPY pyproject.toml README.md ./
COPY kubepm/ kubepm/
RUN pip install --no-cache-dir .

# Non-root user
RUN addgroup --system kubepm && \
    adduser --system --ingroup kubepm --home /app kubepm

USER kubepm

EXPOSE 8443

ENTRYPOINT ["kubepm"]
CMD ["--help"]
