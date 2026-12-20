"""Closed-loop Scan -> Patch -> Re-Verify orchestrator."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from vanguard.agent.llm import LLMClient
from vanguard.agent.patcher import _is_safe_relative_path, parse_patch_proposal
from vanguard.agent.prompts import PATCH_SYSTEM_PROMPT, build_patch_user_prompt, is_llm_path_excluded
from vanguard.agent.verifier import verify_proposal_in_sandbox
from vanguard.config import VanguardConfig
from vanguard.models import ActionTier, Finding, LoopOutcome, VerificationResult
from vanguard.scanners.base import ScannerAdapter


def run_remediation_loop(
    repo_root: Path,
    findings: list[Finding],
    config: VanguardConfig,
    llm_client: LLMClient,
    adapters: list[ScannerAdapter] | None = None,
    rescan_fn: Callable[[Path], list[Finding]] | None = None,
    baseline_scanners: set[str] | None = None,
) -> LoopOutcome:
    """Iteratively generate, guard-check, and sandbox-verify patches until clean or exhausted."""
    skipped_paths = sorted({
        f.file_path for f in findings
        if f.file_path and is_llm_path_excluded(f.file_path, config.llm.exclude_paths)
    })
    fixable = [
        f for f in findings
        if f.action_tier != ActionTier.ALERT_ONLY
        and not f.is_secret
        and not is_llm_path_excluded(f.file_path, config.llm.exclude_paths)
    ]
    if not fixable:
        return LoopOutcome(status="no_fixable_findings", iterations_used=0, skipped_paths=skipped_paths)

    allowed_files = {f.file_path for f in fixable if f.file_path}
    original_contents: dict[str, str] = {}
    for rel in sorted(allowed_files):
        ok, normalized = _is_safe_relative_path(rel, repo_root, allowed_files)
        if not ok:
            skipped_paths.append(rel)
            continue
        target = repo_root / normalized
        if target.is_file():
            original_contents[normalized] = target.read_text(encoding="utf-8", errors="replace")
        else:
            skipped_paths.append(rel)

    skipped_paths = sorted(set(skipped_paths))
    fixable = [f for f in fixable if f.file_path in original_contents]

    if not original_contents:
        return LoopOutcome(status="no_fixable_findings", iterations_used=0, skipped_paths=skipped_paths)

    history: list[VerificationResult] = []
    feedback: list[str] = []

    for iteration in range(1, config.max_iterations + 1):
        user_prompt = build_patch_user_prompt(
            findings=fixable,
            file_contents=original_contents,
            previous_feedback=feedback or None,
        )
        raw_response = llm_client.generate(PATCH_SYSTEM_PROMPT, user_prompt)
        try:
            proposal = parse_patch_proposal(raw_response)
        except Exception as exc:
            err = f"Invalid JSON patch proposal: {exc}"
            history.append(
                VerificationResult(
                    accepted=False,
                    iteration=iteration,
                    before_count=len(findings),
                    after_count=len(findings),
                    rejection_reasons=[err],
                )
            )
            feedback = [err]
            continue

        result = verify_proposal_in_sandbox(
            repo_root=repo_root,
            proposal=proposal,
            baseline_findings=fixable,
            original_contents=original_contents,
            config=config,
            iteration=iteration,
            allowed_files=set(original_contents.keys()),
            baseline_scanners=baseline_scanners,
            adapters=adapters,
            rescan_fn=rescan_fn,
        )
        history.append(result)

        if result.accepted:
            return LoopOutcome(
                status="verified",
                iterations_used=iteration,
                accepted_proposal=proposal,
                verification=result,
                history=history,
                diff=proposal.raw_diff,
                skipped_paths=skipped_paths,
            )

        feedback = result.rejection_reasons or ["Verification failed; please retry."]

    return LoopOutcome(
        status="exhausted",
        iterations_used=config.max_iterations,
        history=history,
        skipped_paths=skipped_paths,
    )
