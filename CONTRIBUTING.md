# Contributing to VanguardAgent

Thank you for contributing to **VanguardAgent** by **NetBlings.ai**! Contributions of scanner adapters, policy packs, normalizer mappings, bug fixes, and documentation are welcome.

## Security Change Approval

Security-sensitive changes require prior approval from the project owner, [@pranay230](https://github.com/pranay230), before implementation begins. This includes new security features and changes to authentication, authorization, secret handling, scanner coverage, policy enforcement, patch verification, sandboxing, subprocess execution, CI permissions, or vulnerability reporting. Open a feature request or draft PR describing the threat model, intended behavior, and tests, then wait for explicit approval before coding. Do not include exploit details or live credentials in public issues; use GitHub Private Vulnerability Reporting for suspected vulnerabilities.

Pull requests that touch security-sensitive paths must request review from @pranay230 and carry the `needs-security-review` label. CODEOWNERS routes these files for review when GitHub branch protection is configured to require code-owner approval. Until that repository setting is enabled, the review request is advisory and direct pushes or merges may bypass it.

## Local Development Setup

```bash
git clone https://github.com/pranay230/vanguard-agent.git
cd vanguard-agent
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

## Adding a New Scanner Adapter

1. Create `src/vanguard/scanners/<tool>.py` subclassing `ScannerAdapter`.
2. Implement `should_run`, `build_command`, and `parse_output`.
   - Always pass `shell=False` via `run_subprocess`.
   - Use `normalize_rel_path` so paths stay POSIX repo-relative across OSes.
   - Redact any embedded secret values (`is_secret=True`, `secret_redacted=True`).
3. Register the adapter in `src/vanguard/scanners/__init__.py` and add its default config in `src/vanguard/config.py`.
4. Map any overlapping rules to canonical IDs in `src/vanguard/normalizer.py`.
5. Add a realistic JSON fixture under `tests/fixtures/<tool>.json` and unit tests in `tests/test_scanners.py`.

## Pull Request Checklist

- [ ] `pytest -v` passes with zero errors.
- [ ] New scanner/parser code includes fixture-based unit tests (no live network/binaries required in unit tests).
- [ ] Coverage-gate tests cover missing/error scanners; patch re-scans never accept empty results without successful baseline scanners.
- [ ] Path and LLM-context changes test traversal, symlinks, sensitive-path exclusion, and secret redaction.
- [ ] Self-defense guardrails (secret redaction, anti-suppression, sandbox containment) are preserved.
- [ ] Docs (`README.md` / `CHANGELOG.md`) are updated if CLI flags, config keys, or MCP tools changed.
- [ ] Security-sensitive changes were approved by @pranay230 before implementation and received the required security review.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
