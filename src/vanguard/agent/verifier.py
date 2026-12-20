"""Isolated sandbox verifier: syntax validation + full scanner re-run + regression check."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Callable

import yaml

from vanguard.config import VanguardConfig
from vanguard.detector import detect_targets
from vanguard.models import Finding, PatchProposal, VerificationResult
from vanguard.normalizer import normalize_and_deduplicate
from vanguard.scanners import run_scanners
from vanguard.scanners.base import ScannerAdapter
from vanguard.agent.patcher import apply_edits_and_diff, validate_patch_guardrails


def _validate_syntax(sandbox_root: Path, edited_rel_paths: list[str]) -> list[str]:
    """Perform fast deterministic syntax checks on edited YAML/JSON files."""
    errors: list[str] = []
    for rel in edited_rel_paths:
        path = sandbox_root / rel
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        try:
            text = path.read_text(encoding="utf-8")
            if suffix in {".yaml", ".yml"}:
                list(yaml.safe_load_all(text))
            elif suffix == ".json":
                json.loads(text)
            elif suffix == ".tf":
                # Lightweight brace-balance check when `terraform validate` isn't available.
                if text.count("{") != text.count("}"):
                    errors.append(f"Unbalanced braces in Terraform file {rel}.")
        except (yaml.YAMLError, json.JSONDecodeError) as exc:
            errors.append(f"Syntax error in {rel}: {exc}")
    return errors


def copy_to_sandbox(repo_root: Path, sandbox_root: Path) -> None:
    """Copy repo files into a clean temporary sandbox, skipping VCS/cache directories."""
    base_ignore = shutil.ignore_patterns(
        ".git", ".terraform", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"
    )

    def ignore(directory: str, names: list[str]) -> set[str]:
        ignored = set(base_ignore(directory, names))
        ignored.update(name for name in names if (Path(directory) / name).is_symlink())
        return ignored

    shutil.copytree(repo_root, sandbox_root, ignore=ignore, dirs_exist_ok=True)


def verify_proposal_in_sandbox(
    repo_root: Path,
    proposal: PatchProposal,
    baseline_findings: list[Finding],
    original_contents: dict[str, str],
    config: VanguardConfig,
    iteration: int,
    allowed_files: set[str],
    baseline_scanners: set[str] | None = None,
    adapters: list[ScannerAdapter] | None = None,
    rescan_fn: Callable[[Path], list[Finding]] | None = None,
) -> VerificationResult:
    """Apply proposal in an isolated temp copy, validate syntax, re-scan, and reject regressions."""
    before_fps = {f.fingerprint for f in baseline_findings}

    with tempfile.TemporaryDirectory(prefix="vanguard-sandbox-") as tmp_dir:
        sandbox_root = Path(tmp_dir)
        copy_to_sandbox(repo_root, sandbox_root)

        guardrail_violations = validate_patch_guardrails(
            proposal=proposal,
            sandbox_root=sandbox_root,
            original_contents=original_contents,
            guardrails=config.guardrails,
            allowed_files=allowed_files,
        )
        if guardrail_violations:
            return VerificationResult(
                accepted=False,
                iteration=iteration,
                before_count=len(baseline_findings),
                after_count=len(baseline_findings),
                remaining_fingerprints=sorted(before_fps),
                rejection_reasons=guardrail_violations,
            )

        apply_edits_and_diff(proposal, sandbox_root, original_contents)
        edited_paths = [e.file_path.replace("\\", "/").removeprefix("./") for e in proposal.edits]

        syntax_errors = _validate_syntax(sandbox_root, edited_paths)
        if syntax_errors:
            return VerificationResult(
                accepted=False,
                iteration=iteration,
                before_count=len(baseline_findings),
                after_count=len(baseline_findings),
                remaining_fingerprints=sorted(before_fps),
                validation_errors=syntax_errors,
                rejection_reasons=syntax_errors,
            )

        if rescan_fn is not None:
            after_raw = rescan_fn(sandbox_root)
            after_findings = normalize_and_deduplicate(after_raw)
        else:
            inventory = detect_targets(sandbox_root)
            scanner_results = run_scanners(inventory, config, adapters=adapters)
            succeeded = {r.scanner for r in scanner_results if r.status == "ok"}
            required = baseline_scanners if baseline_scanners is not None else succeeded
            missing = required - succeeded
            if not required or missing:
                missing_text = ", ".join(sorted(missing or required))
                return VerificationResult(
                    accepted=False,
                    iteration=iteration,
                    before_count=len(baseline_findings),
                    after_count=len(baseline_findings),
                    remaining_fingerprints=sorted(before_fps),
                    rejection_reasons=[
                        f"Re-scan coverage is insufficient; required successful scanner(s): {missing_text or 'at least one scanner'}."
                    ],
                )
            raw_findings = [f for r in scanner_results for f in r.findings]
            after_findings = normalize_and_deduplicate(raw_findings)

        after_fps = {f.fingerprint for f in after_findings}
        resolved = sorted(before_fps - after_fps)
        remaining = sorted(before_fps & after_fps)
        regressions = [f for f in after_findings if f.fingerprint not in before_fps]

        reasons: list[str] = []
        if regressions:
            reg_desc = ", ".join(f"{r.rule_id} in {r.file_path}" for r in regressions[:5])
            reasons.append(f"Patch introduced {len(regressions)} new finding(s): {reg_desc}")
        if not resolved:
            reasons.append("Patch did not resolve any baseline security findings.")
        if remaining:
            reasons.append(f"Patch left {len(remaining)} baseline finding(s) unresolved.")

        accepted = not reasons
        return VerificationResult(
            accepted=accepted,
            iteration=iteration,
            before_count=len(baseline_findings),
            after_count=len(after_findings),
            resolved_fingerprints=resolved,
            remaining_fingerprints=remaining,
            new_regressions=regressions,
            rejection_reasons=reasons,
        )
