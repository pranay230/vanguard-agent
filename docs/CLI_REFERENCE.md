# CLI Reference

VanguardAgent provides two console entry points: `vanguard` and `vanguard-mcp`.

## `vanguard scan [target]`
Runs all enabled scanners, normalizes and deduplicates findings, applies waivers, and classifies HITL action tiers.

| Flag | Description |
| :--- | :--- |
| `target` | Directory or file to scan (default: `.`) |
| `--config PATH` | Explicit path to `.vanguard/config.yaml` |
| `--env ENV` | Override environment (`dev`, `staging`, `prod`) |
| `--fail-on SEV` | Fail threshold (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) |
| `--changed-files [FILES...]` | Restrict scan to specific relative file paths |
| `--markdown-out PATH` | Write Markdown report (for PRs or reviews) |
| `--sarif-out PATH` | Write SARIF 2.1.0 report (GitHub Code Scanning / dashboard ingestion) |
| `--json-out PATH` | Write full structured JSON `ScanReport` (dashboard ingestion) |
| `--post-pr-comment` | Create or update an idempotent GitHub PR comment |
| `--repo OWNER/NAME` | GitHub repository for PR comment |
| `--pr-number N` | Pull Request number |

**Exit Codes:** `0` = passed threshold, `1` = active finding meets/exceeds `--fail-on`.

## `vanguard fix [target]`
Executes the closed-loop **Scan → Patch → Sandbox Re-Verify** workflow. Supports all `scan` flags plus:

| Flag | Description |
| :--- | :--- |
| `--provider NAME` | LLM provider (`auto`, `gemini`, `openai`, `anthropic`, `ollama`) |
| `--model NAME` | Override model name |
| `--max-iterations N` | Max retry attempts (default: `3`) |
| `--patch-out PATH` | Write verified unified diff to file |
| `--apply` | Apply verified edits to working tree (default is dry-run) |

## `vanguard policy-gen "<requirement>"`
Generates a policy file and unit test fixture from a plain-English security rule.

```bash
vanguard policy-gen "Deny S3 buckets without KMS encryption" \
  --engine conftest \
  --output-dir policies/conftest
```

| Flag | Description |
| :--- | :--- |
| `--engine {conftest,kyverno}` | Target policy engine (default: `conftest`) |
| `--output-dir PATH` | Directory where policy and test files are written |
| `--config`, `--provider`, `--model` | Config/LLM overrides |

## `vanguard mcp` / `vanguard-mcp`
Starts the newline-delimited JSON-RPC 2.0 MCP server over `stdin`/`stdout`. See [MCP_INTEGRATION.md](MCP_INTEGRATION.md).
