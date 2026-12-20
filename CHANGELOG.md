# Changelog

All notable changes to **VanguardAgent** are documented in this file.

## [Unreleased]
### Added
- Per-asset scanner coverage and a fail-closed CLI exit code (`2`) when no relevant scanner succeeds.
- Baseline comparisons for JSON ScanReport and SARIF inputs through `--baseline`.
- Policy validation with Conftest/Kyverno when available, plus `policy-gen --require-validation`.
- Configurable LLM path exclusions with safe defaults for environment files, key material, Terraform state, and tfvars.

### Fixed
- Patch verification now requires successful baseline scanner re-runs and rejects incomplete fixes.
- Detector, MCP verification, sandbox copy, and final patch application reject outside-root and symlink paths.
- Dashboard auth protects reads when configured and scopes database ingest tokens to their organization.
- PR scans no longer receive a write-capable GitHub token; comment publishing is a separate step.
- Canonical fingerprints retain distinct findings in one file when scanners omit resource names.

## [0.3.0] - 2026-12-20
### Added
- **Org Security Posture Dashboard (Phase 1)** under `src/vanguard/dashboard/` (optional extra `.[dashboard]`):
  - SQLite-backed finding lifecycle tracking (`open`, `fixed`, `waived`, `regressed`), MTTR calculation, and weighted posture score (`0–100`).
  - FastAPI API (`/api/v1/ingest`, `/api/v1/overview`, `/api/v1/repos`, `/api/v1/findings`, `/api/v1/trends`, `/health`) accepting both `ScanReport` JSON and SARIF 2.1.0.
  - Built-in dark-mode dashboard UI served at `/`.
- CLI additions: `vanguard dashboard`, `vanguard upload`, and `--upload-url` / `--org` / `--branch` / `--commit-sha` flags on `scan` and `fix`.
- Structured documentation under `docs/` (`GETTING_STARTED.md`, `CONFIGURATION.md`, `CLI_REFERENCE.md`, `MCP_INTEGRATION.md`, `ARCHITECTURE.md`, `DASHBOARD.md`).

## [0.2.0] - 2026-12-20
### Added
- **Kubescape** adapter (`src/vanguard/scanners/kubescape.py`) for Kubernetes posture/RBAC scanning.
- **Prowler** adapter (`src/vanguard/scanners/prowler.py`) for optional multi-cloud/K8s posture auditing (`enabled: false` by default).
- **MCP Server** (`vanguard-mcp` / `vanguard mcp`) speaking JSON-RPC 2.0 over stdio with tools: `vanguard_scan`, `vanguard_verify_patch`, `vanguard_list_waivers`, `vanguard_classify_risk`.
- Open-source repository essentials: `LICENSE` (MIT), `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, GitHub CI workflow, issue templates, and PR template.

## [0.1.0] - 2026-12-20
### Added
- Initial closed-loop **Scan -> Patch -> Re-Verify** PR guardrail agent.
- Pluggable adapters for Trivy, Checkov, Conftest, Kyverno CLI, Gitleaks, and TFLint.
- Cross-tool normalization/deduplication, time-bound waivers, and risk tiering.
- Prompt-injection framing, secret redaction, anti-suppression gate, policy-edit lock, and isolated sandbox verifier.
- Markdown, SARIF 2.1.0, JSON, and GitHub PR comment reporters.
- Pluggable LLM backends (Gemini, OpenAI, Anthropic, Ollama, mock) and `policy-gen` command.
