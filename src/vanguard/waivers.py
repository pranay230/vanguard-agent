"""Time-bound waiver registry for accepted risks."""

from __future__ import annotations

import fnmatch
from datetime import date
from pathlib import Path

import yaml

from vanguard.models import Finding, Waiver


def load_waivers(path: str | Path) -> list[Waiver]:
    waiver_path = Path(path)
    if not waiver_path.is_file():
        return []
    raw = yaml.safe_load(waiver_path.read_text(encoding="utf-8")) or {}
    items = raw.get("waivers") or []
    return [Waiver.model_validate(item) for item in items]


def _matches(finding: Finding, waiver: Waiver) -> bool:
    if waiver.canonical_id and finding.canonical_id != waiver.canonical_id:
        return False
    if waiver.rule_id and waiver.rule_id not in finding.rule_ids:
        return False
    if not waiver.canonical_id and not waiver.rule_id:
        return False
    if waiver.path_glob and not fnmatch.fnmatch(finding.file_path, waiver.path_glob):
        return False
    if waiver.resource and (finding.resource or "") != waiver.resource:
        return False
    return True


def apply_waivers(
    findings: list[Finding],
    waivers: list[Waiver],
    today: date | None = None,
) -> tuple[list[Finding], list[Finding], list[str]]:
    """Split findings into (active, waived, expired_waiver_ids)."""
    expired_ids: list[str] = []
    active_waivers: list[Waiver] = []
    for w in waivers:
        if w.is_expired(today=today):
            expired_ids.append(w.id)
        else:
            active_waivers.append(w)

    active_findings: list[Finding] = []
    waived_findings: list[Finding] = []

    for finding in findings:
        matched: Waiver | None = None
        for w in active_waivers:
            if _matches(finding, w):
                matched = w
                break
        if matched is not None:
            copy = finding.model_copy(update={"waived": True, "waiver_id": matched.id})
            waived_findings.append(copy)
        else:
            active_findings.append(finding)

    return active_findings, waived_findings, expired_ids
