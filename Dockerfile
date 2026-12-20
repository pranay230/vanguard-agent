# Multi-scanner VanguardAgent runtime image (Python + Trivy + Checkov + Conftest + Gitleaks + Kyverno + TFLint)
FROM python:3.12-slim

ARG TRIVY_VERSION=0.58.1
ARG CONFTEST_VERSION=0.56.0
ARG GITLEAKS_VERSION=8.21.2
ARG KYVERNO_VERSION=1.13.2
ARG TFLINT_VERSION=0.54.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates tar unzip git \
    && rm -rf /var/lib/apt/lists/*

# Trivy
RUN curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    | tar -xz -C /usr/local/bin trivy

# Conftest
RUN curl -sSL "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz" \
    | tar -xz -C /usr/local/bin conftest

# Gitleaks
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks

# Kyverno CLI
RUN curl -sSL "https://github.com/kyverno/kyverno/releases/download/v${KYVERNO_VERSION}/kyverno-cli_v${KYVERNO_VERSION}_linux_x86_64.tar.gz" \
    | tar -xz -C /usr/local/bin kyverno

# TFLint
RUN curl -sSL "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_amd64.zip" -o /tmp/tflint.zip \
    && unzip -q /tmp/tflint.zip -d /usr/local/bin && rm /tmp/tflint.zip

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY policies ./policies
COPY .vanguard ./.vanguard

RUN pip install --no-cache-dir . checkov

ENTRYPOINT ["vanguard"]
CMD ["scan", "/workspace"]
