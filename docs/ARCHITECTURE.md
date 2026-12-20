# Architecture Overview

VanguardAgent is designed as a modular, deterministic-first security pipeline that treats LLMs as untrusted patch proposers verified by scanners inside an isolated sandbox.

## Pipeline Stages

1. **Asset Detection (`detector.py`)** — Walks target directory (or explicit PR `--changed-files`) and classifies Terraform, TF plan JSON, Kubernetes YAML, Helm, Dockerfiles, and CloudFormation while skipping VCS/cache directories and Kyverno policy definitions.
2. **Parallel Scanner Runner (`scanners/`)** — Runs enabled adapters (`trivy`, `checkov`, `conftest`, `kyverno`, `gitleaks`, `tflint`, `kubescape`, optional `prowler`) concurrently via `ThreadPoolExecutor` with `shell=False` and per-scanner timeouts.
3. **Normalizer & Deduplicator (`normalizer.py`)** — Maps overlapping tool rule IDs (e.g., Trivy `AWS-0086/0087/0091/0093` + Checkov `CKV_AWS_20` + Prowler `s3_bucket_public_access`) to canonical IDs and deterministic SHA-256 fingerprints, merging tool attribution and elevating severity to the highest reported level.
4. **Waiver & Risk Tiering (`waivers.py`, `risk.py`)** — Filters active time-bound waivers, flags expired ones, and assigns each active finding an action tier (`auto-patch-pr`, `needs-security-review`, or `alert-only`).
5. **Closed-Loop Agent (`agent/`)** — Optionally generates minimal patches using hardened prompts (secret redaction + untrusted-data framing), validates anti-suppression / policy-edit / path-containment rules, applies inside a temporary sandbox copy, validates syntax, re-runs scanners, and rejects any regression.
6. **Reporters & Integrations (`reporters/`, `mcp_server.py`)** — Outputs Markdown, SARIF 2.1.0, full JSON (`ScanReport`), idempotent GitHub PR comments, and MCP JSON-RPC 2.0 responses.

## Extension Points
- **Coverage gating:** per-asset scanner coverage is included in reports. A scan exits with code `2` when a detected asset type has no successful relevant scanner; patch re-verification fails closed if baseline scanners do not run successfully.
- **Baseline comparisons:** JSON ScanReport and SARIF fingerprints can be supplied with `--baseline` so CI gates on newly introduced findings while still reporting existing findings.
- **LLM and policy controls:** configurable sensitive-path exclusions keep selected files out of LLM context. Generated policies are validated with Conftest or Kyverno when available; `--require-validation` makes a passing engine run mandatory.
- **New scanner:** Subclass `ScannerAdapter` in `src/vanguard/scanners/` and register in `default_adapters()`.
- **Org dashboard ingestion:** Consume `vanguard-results.json` (`ScanReport`) or `vanguard-findings.sarif` (SARIF 2.1.0) over HTTPS from CI pipelines across all org repositories.
- **Live runtime/network loop:** Feed Prowler, Kubescape, Cilium/Hubble, or Falco findings into the normalizer and call `policy-gen` to codify preventive Rego/Kyverno rules.

## Measured Performance Baseline (Local Windows, Python 3.12)
- Live parallel scan (`examples/vulnerable-infra`, Trivy + Gitleaks + TFLint): **~1.1s**
- Live closed-loop patch + anti-bypass reject + real Trivy re-verify: **~0.7s**
- Asset detection (500 mixed files): **~133 ms**
- Normalization & dedup (linear scaling): **52 ms** (1k findings, 1 MB peak) / **260 ms** (5k, 4.9 MB) / **521 ms** (10k, 9.8 MB)
- Risk tiering & waivers (10k findings): **17 ms** / **0.3 ms**
- Reporters (500 deduped findings): **1.7 ms** SARIF / **0.4 ms** Markdown
