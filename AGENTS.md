# Repository Guidelines

## Project Structure & Module Organization

VanguardAgent is a Python 3.11+ package. Application code lives in `src/vanguard/`, grouped by responsibility: scanner adapters in `scanners/`, report formats in `reporters/`, dashboard code in `dashboard/`, and patch/verification logic in `agent/`. Tests live in `tests/`; reusable scanner output samples belong in `tests/fixtures/`. Policy examples are under `policies/`, vulnerable sample infrastructure under `examples/`, and user documentation under `docs/`.

## Build, Test, and Development Commands

- `python -m venv .venv` creates an isolated development environment.
- `pip install -e ".[dev]"` installs the package and pytest tooling in editable mode.
- `pytest -v` runs the test suite. CI additionally runs `pytest -v --cov=vanguard --cov-report=term-missing`.
- `vanguard --help` and `vanguard-mcp --help` smoke-test the installed CLI entry points.
- `vanguard scan examples/vulnerable-infra` runs a local scan of the sample project; installed scanner binaries are optional and may be skipped when absent.

## Coding Style & Naming Conventions

Follow the existing Python style: four-space indentation, type annotations where practical, and focused modules under `src/vanguard/`. Use descriptive `snake_case` for functions, variables, and modules; use `PascalCase` for classes. Keep scanner adapters consistent with `ScannerAdapter` and register new adapters and defaults in the relevant package/configuration modules. No separate formatter or linter is configured in `pyproject.toml`.

## Testing Guidelines

Use pytest. Name test files `test_<area>.py` and test functions `test_<behavior>`. Add or update fixture-based tests for parser and scanner changes; unit tests should not require live network access or scanner binaries. Preserve checks for secret redaction, anti-suppression, and sandbox containment. Run `pytest -v` before submitting changes.

## Commit & Pull Request Guidelines

The available history uses short conventional prefixes, for example `feat: ...`; continue with `feat:`, `fix:`, or another clear type and a concise imperative summary. PRs should explain the change and reason, include relevant tests, and complete the repository checklist. Update `README.md` or `CHANGELOG.md` when behavior or CLI options change, and describe any security guardrail impact.

## Security & Configuration

Never include real secrets in fixtures or reports. Keep subprocess calls shell-free and paths repository-relative, following `CONTRIBUTING.md`. Consult `SECURITY.md` for vulnerability reporting and `docs/CONFIGURATION.md` for supported settings.
