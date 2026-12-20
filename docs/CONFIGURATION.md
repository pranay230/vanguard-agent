# Configuration Guide

VanguardAgent looks for `.vanguard/config.yaml` inside the scanned repository root, or at the path passed via `--config`. If no file exists, safe defaults are used automatically.

## `.vanguard/config.yaml`

```yaml
environment: dev          # dev | staging | prod
max_iterations: 3         # Closed-loop retry ceiling for `vanguard fix`
fail_on_severity: HIGH    # CRITICAL | HIGH | MEDIUM | LOW | INFO
timeout_seconds: 120      # Per-scanner subprocess timeout

scanners:
  trivy:
    enabled: true
  checkov:
    enabled: true
  conftest:
    enabled: true
    policy_dir: policies/conftest
  kyverno:
    enabled: true
    policy_dir: policies/kyverno
  gitleaks:
    enabled: true
  tflint:
    enabled: true
  kubescape:
    enabled: true
  prowler:
    enabled: false        # Disabled by default in PR scans (queries live cloud APIs)
    extra_args:
      - aws

llm:
  provider: auto          # auto | gemini | openai | anthropic | ollama
  model: ""               # Empty = provider default
  temperature: 0.0
  max_tokens: 4096
  # Sensitive paths are excluded from LLM context and automatic remediation.
  exclude_paths:
    - ".env*"
    - "**/*.pem"
    - "**/*.key"
    - "**/*.tfstate*"
    - "**/*.tfvars"

waivers_file: .vanguard/waivers.yaml

guardrails:
  block_suppression_comments: true
  block_policy_edits: true
  require_approval_categories:
    - network
    - iam
    - public_exposure
  alert_only_categories:
    - secret
    - supply_chain
```

## Time-Bound Waivers (`.vanguard/waivers.yaml`)

Accepted risks must declare an owner, reason, and expiration date (`YYYY-MM-DD`). Expired waivers are automatically ignored and surfaced as warnings in reports.

```yaml
waivers:
  - id: WVR-001
    canonical_id: NET-PUBLIC-INGRESS
    path_glob: "infra/bastion/*.tf"
    resource: "aws_security_group.bastion"
    owner: "platform-sec@netblings.ai"
    reason: "Temporary migration window restricted by VPN NACLs."
    expires_at: "2027-01-15"
```

## Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `GEMINI_API_KEY` | Default LLM backend when `llm.provider: auto` |
| `OPENAI_API_KEY` | OpenAI backend (`gpt-4.1-mini` default) |
| `ANTHROPIC_API_KEY` | Anthropic backend (`claude-sonnet-4-20250514` default) |
| `OLLAMA_HOST` | Local Ollama endpoint (default `http://localhost:11434`) |
| `VANGUARD_DASHBOARD_API_KEY` | Dashboard bearer token; protects API routes |
| `VANGUARD_DASHBOARD_TOKEN` | Bearer token used by dashboard uploads |
| `GITHUB_TOKEN` | Required for `--post-pr-comment` |
| `GITHUB_REPOSITORY` | Fallback `owner/name` for `--post-pr-comment` |

## Action Tier Rules

| Tier | Default Trigger |
| :--- | :--- |
| `alert-only` | Any secret (`is_secret=true`) or category in `alert_only_categories` |
| `needs-security-review` | Categories in `require_approval_categories` (`network`, `iam`, `public_exposure`), or `CRITICAL` findings in `prod`/`production` |
| `auto-patch-pr` | All other fixable misconfigurations |
