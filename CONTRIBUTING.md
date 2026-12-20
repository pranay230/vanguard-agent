# Contributing to VanguardAgent

Thank you for contributing to **VanguardAgent** by **NetBlings.ai**! Contributions of scanner adapters, policy packs, normalizer mappings, bug fixes, and documentation are welcome.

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

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
