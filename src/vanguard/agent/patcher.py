"""Structured patch parsing, anti-bypass guards, and safe sandbox application."""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from vanguard.config import GuardrailConfig
from vanguard.models import FileEdit, PatchProposal

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)

# Patterns that indicate a patch tries to silence scanners instead of fixing the issue.
_SUPPRESSION_PATTERNS = [
    re.compile(r"checkov\s*:\s*skip", re.IGNORECASE),
    re.compile(r"trivy\s*:\s*ignore", re.IGNORECASE),
    re.compile(r"tfsec\s*:\s*ignore", re.IGNORECASE),
    re.compile(r"gitleaks\s*:\s*allow", re.IGNORECASE),
    re.compile(r"nosec", re.IGNORECASE),
    re.compile(r"pragma\s*:\s*allowlist\s*secret", re.IGNORECASE),
]


def parse_patch_proposal(raw_response: str) -> PatchProposal:
    """Parse JSON patch proposal from LLM output (tolerates markdown code fences)."""
    cleaned = raw_response.strip()
    fence = _JSON_FENCE_RE.search(cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    data = json.loads(cleaned)
    edits = [FileEdit.model_validate(e) for e in data.get("edits", [])]
    return PatchProposal(
        edits=edits,
        rationale=str(data.get("rationale", "")),
        addressed_fingerprints=[str(fp) for fp in data.get("addressed_fingerprints", [])],
        preventive_policy=data.get("preventive_policy"),
    )


def _is_safe_relative_path(rel_path: str, allowed_root: Path, allowed_files: set[str] | None) -> tuple[bool, str]:
    normalized = rel_path.replace("\\", "/").removeprefix("./")
    if not normalized or normalized.startswith("/") or ".." in Path(normalized).parts:
        return False, f"Disallowed path traversal or absolute path: {rel_path}"
    if allowed_files is not None and normalized not in allowed_files:
        return False, f"Edit targets file outside allowed scope: {normalized}"
    target = (allowed_root / normalized).resolve()
    try:
        target.relative_to(allowed_root.resolve())
    except ValueError:
        return False, f"Resolved path escapes sandbox root: {rel_path}"
    cursor = allowed_root.resolve()
    for part in Path(normalized).parts:
        cursor = cursor / part
        if cursor.is_symlink():
            return False, f"Refusing to read or overwrite symlink path: {normalized}"
    return True, normalized


def validate_patch_guardrails(
    proposal: PatchProposal,
    sandbox_root: Path,
    original_contents: dict[str, str],
    guardrails: GuardrailConfig,
    allowed_files: set[str] | None = None,
) -> list[str]:
    """Return a list of guardrail violations. Empty list means safe to apply in sandbox."""
    violations: list[str] = []
    if not proposal.edits:
        return ["Patch proposal contains no edits."]

    for edit in proposal.edits:
        ok, info = _is_safe_relative_path(edit.file_path, sandbox_root, allowed_files)
        if not ok:
            violations.append(info)
            continue
        rel = info

        if guardrails.block_policy_edits and rel.startswith("policies/"):
            violations.append(f"Refusing to modify policy file: {rel}")
            continue

        original = original_contents.get(rel, "")
        candidate = (
            edit.replacement_content
            if edit.mode == "full_file"
            else original.replace(edit.original_excerpt, edit.replacement_content, 1)
        )

        if edit.mode == "replace_excerpt" and edit.original_excerpt not in original:
            violations.append(f"Original excerpt not found in {rel}.")
            continue

        if guardrails.block_suppression_comments:
            for pattern in _SUPPRESSION_PATTERNS:
                old_hits = len(pattern.findall(original))
                new_hits = len(pattern.findall(candidate))
                if new_hits > old_hits:
                    violations.append(
                        f"Anti-bypass guard blocked new suppression annotation matching '{pattern.pattern}' in {rel}."
                    )

        # Reject patches that completely empty a non-empty file.
        if original.strip() and not candidate.strip():
            violations.append(f"Refusing destructive patch that empties {rel}.")

    return violations


def apply_edits_and_diff(
    proposal: PatchProposal,
    sandbox_root: Path,
    original_contents: dict[str, str],
) -> str:
    """Apply validated edits inside sandbox_root and return unified diff."""
    diff_chunks: list[str] = []
    for edit in proposal.edits:
        rel = edit.file_path.replace("\\", "/").removeprefix("./")
        target = sandbox_root / rel
        original = original_contents.get(rel, "")
        if edit.mode == "full_file":
            updated = edit.replacement_content
        else:
            updated = original.replace(edit.original_excerpt, edit.replacement_content, 1)

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(updated, encoding="utf-8")

        diff_lines = difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
        diff_chunks.append("".join(diff_lines))

    unified = "".join(diff_chunks)
    proposal.raw_diff = unified
    return unified
