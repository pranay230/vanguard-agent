# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` | No |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (especially anything affecting secret redaction, prompt-injection isolation, sandbox path containment, or anti-suppression bypasses).

Instead:
1. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab), **or**
2. Email the NetBlings.ai maintainers directly (add your security contact email here before publishing).

Include:
- Affected version and command/adapter.
- Minimal reproduction steps or sanitized sample input.
- Potential impact (e.g., sandbox escape, secret leak to LLM, bypass of anti-suppression guard).

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan promptly.

## Built-In Security Guarantees & Non-Guarantees

- **Guarantees we enforce:** `shell=False` subprocess execution, sandbox temp-copy patching, path traversal/symlink checks, policy-edit lock, anti-suppression checks, secret redaction heuristics before LLM prompts, and least-privilege CI workflow templates.
- **Operator responsibilities:** Rotate any secret committed to git history (detection alone cannot revoke it), review all `needs-security-review` PRs (especially IAM and network rules), and never give VanguardAgent production write credentials.
