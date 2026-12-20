# Getting Started with VanguardAgent

Get end-to-end security posture visibility across your Terraform, Kubernetes, Helm, Dockerfiles, and secrets in under 5 minutes.

## Option A — Local Python Install (Recommended for Development)

### Prerequisites
- Python **3.11+**
- Optional scanner binaries on `PATH` (missing ones are reported as skipped; the scan exits `2` if any detected asset type has no successful relevant scanner):
  - **Trivy**, **Gitleaks**, **TFLint** (available via `winget`, `brew`, or GitHub Releases)
  - **Checkov** (`pip install checkov`)
  - **Conftest**, **Kyverno CLI**, **Kubescape**, **Prowler**

### Install & Verify
```bash
git clone https://github.com/pranay230/vanguard-agent.git
cd vanguard-agent
python -m venv .venv
# Windows:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
pytest -v
```

### Run Your First Scan
```bash
vanguard scan examples/vulnerable-infra \
  --markdown-out vanguard-report.md \
  --sarif-out vanguard-findings.sarif \
  --json-out vanguard-results.json
```

Expected behavior:
- Runs all detected scanners in parallel.
- Deduplicates overlapping findings into canonical IDs (e.g., `PUB-S3-BLOCK-PUBLIC`, `NET-PUBLIC-INGRESS`, `K8S-PRIVILEGED`).
- Exits with code **`1`** when any active finding meets `fail_on_severity` (default: `HIGH`).
- Exits with code **`2`** if any detected asset type has no successful relevant scanner. Skipped scanners remain visible in the report.
- Empty targets have no asset coverage requirements; missing target paths are errors.

To establish a baseline and fail only on newly introduced findings:
```bash
vanguard scan examples/vulnerable-infra --baseline vanguard-results.json
```

### Run a Closed-Loop Fix (Dry-Run)
Set an LLM API key (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_HOST`):
```bash
vanguard fix examples/vulnerable-infra --patch-out vanguard.patch --markdown-out vanguard-report.md
```
By default, `vanguard fix` **never modifies your working tree** — it applies patches only in an isolated temporary sandbox, verifies syntax and re-runs scanners, and writes the verified unified diff to `vanguard.patch`. Pass `--apply` only when you want edits written to disk.

---

## Option B — Docker (All Core Scanners Bundled)

```bash
docker build -t vanguard-agent .
docker run --rm -v "${PWD}/examples/vulnerable-infra:/workspace" vanguard-agent scan /workspace
```

---

## Option C — GitHub Actions PR Guardrail

Copy [`.github/workflows/vanguard-guardrail.yml`](../.github/workflows/vanguard-guardrail.yml) into your target repository. On every infrastructure PR, it will:
1. Scan changed IaC/K8s/Dockerfiles/secrets.
2. Post or update a single idempotent Markdown PR comment.
3. Upload `vanguard-findings.sarif` to **GitHub Code Scanning**.

## Next Steps
- Sensitive paths such as `.env`, key files, Terraform state, and tfvars are excluded from LLM context and automatic remediation by default.
- Patch verification requires successful re-runs of baseline scanners and rejects partial fixes.
- The GitHub Actions workflow keeps the write-capable token out of the scanning process and publishes the summary separately.
- Customize policies and thresholds: [CONFIGURATION.md](CONFIGURATION.md)
- Explore all CLI commands: [CLI_REFERENCE.md](CLI_REFERENCE.md)
- Connect coding agents via MCP: [MCP_INTEGRATION.md](MCP_INTEGRATION.md)
- Understand internals & guardrails: [ARCHITECTURE.md](ARCHITECTURE.md)
