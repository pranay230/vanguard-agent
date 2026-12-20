# VanguardAgent

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Maintained by NetBlings.ai](https://img.shields.io/badge/Maintained%20by-NetBlings.ai-informational.svg)](LICENSE)

Open-source, closed-loop **Scan → Patch → Re-Verify** PR security guardrail agent for Terraform, Kubernetes, Helm, Dockerfiles, cloud posture, and secrets — maintained by **NetBlings.ai**.

## Why VanguardAgent?
Most security tools either dump raw noisy JSON from a single scanner or stop at alerting. VanguardAgent unifies deterministic open-source scanners, deduplicates overlapping alerts into canonical findings, runs an isolated sandbox **Patch → Validate → Re-Scan** loop with strict anti-bypass checks, and exposes the whole engine as a **CLI**, **GitHub Actions workflow**, and **MCP server**.

## Supported Scanners
- **Trivy** (`misconfig,secret`)
- **Checkov** (IaC static & graph checks)
- **Conftest** (custom OPA Rego policies under `policies/conftest/`)
- **Kyverno CLI** (YAML-native K8s admission policies under `policies/kyverno/`)
- **Gitleaks** (redacted secret detection)
- **TFLint** (Terraform linting)
- **Kubescape** (Kubernetes posture & RBAC)
- **Prowler** (optional live multi-cloud/K8s posture — disabled by default in PR scans)

Missing scanner binaries are reported as skipped. A scan exits with code `2` when a detected asset type has no successful relevant scanner, so an uncovered scan cannot pass CI as clean.

## Quickstart

### 1. Local Python CLI
```bash
pip install -e ".[dev]"
pytest -v
vanguard scan examples/vulnerable-infra --markdown-out vanguard-report.md --sarif-out vanguard-findings.sarif --json-out vanguard-results.json
```
To gate only on findings introduced after a saved report, pass `--baseline vanguard-results.json` (or a SARIF 2.1.0 file).

### 2. Closed-Loop Fix (Dry-Run)
Set `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_HOST`:
```bash
vanguard fix examples/vulnerable-infra --patch-out vanguard.patch --markdown-out vanguard-report.md
```

### 3. Generate Preventive Policy + Unit Tests
```bash
vanguard policy-gen "Block public RDS instances without KMS encryption" --engine conftest --output-dir policies/conftest
```

### 4. MCP Server (`vanguard-mcp`)
Expose VanguardAgent to MCP-compatible coding/ops agents (Claude Desktop, Cursor, Antigravity):
```json
{
  "mcpServers": {
    "vanguard": {
      "command": "vanguard-mcp"
    }
  }
}
```
Exposed tools: `vanguard_scan`, `vanguard_verify_patch`, `vanguard_list_waivers`, `vanguard_classify_risk`.

### 5. Docker (Bundled Scanners)
```bash
docker build -t vanguard-agent .
docker run --rm -v "${PWD}/examples/vulnerable-infra:/workspace" vanguard-agent scan /workspace
```

## Built-In Self-Defense Guardrails
- **Anti-suppression gate:** blocks `# checkov:skip`, `# trivy:ignore`, `# tfsec:ignore`, `gitleaks:allow`, `nosec`.
- **Policy-edit lock:** blocks LLM patches that touch `policies/`.
- **Secret redaction:** masks common secret formats and excludes sensitive paths (such as `.env`, private keys, Terraform state, and tfvars) from LLM context by default.
- **Prompt-injection isolation:** wraps untrusted IaC/findings as data-only blocks.
- **Sandbox containment:** rejects outside-root and symlink paths, requires successful baseline scanners during re-verification, and accepts only fully resolved patches without regressions.
- **Time-bound waivers:** `.vanguard/waivers.yaml` automatically expires old exceptions.

## Documentation
- [Getting Started](docs/GETTING_STARTED.md) — local install, Docker, and GitHub Actions quickstart
- [Dashboard Guide](docs/DASHBOARD.md) — org security posture dashboard UI, API, and `vanguard upload`
- [Configuration Guide](docs/CONFIGURATION.md) — `config.yaml`, waivers, env vars, and risk tiers
- [CLI Reference](docs/CLI_REFERENCE.md) — every command, flag, and exit code
- [MCP Integration](docs/MCP_INTEGRATION.md) — `vanguard-mcp` setup and tool schemas
- [Architecture](docs/ARCHITECTURE.md) — pipeline design, extension points, and perf baseline

## Open Source & Contributing
- Read [CONTRIBUTING.md](CONTRIBUTING.md) to add a scanner adapter or policy pack.
- See [SECURITY.md](SECURITY.md) for responsible disclosure.
- Licensed under the [MIT License](LICENSE).
