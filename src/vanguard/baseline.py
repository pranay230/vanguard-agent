"""Load a prior Vanguard JSON or SARIF report for new-finding comparisons."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vanguard.models import ScanReport, Severity
from vanguard.normalizer import severity_meets_threshold


def baseline_fingerprints(path: str | Path) -> set[str]:
    data: Any = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Baseline must be a JSON ScanReport or SARIF object.")

    report = data.get("report") if isinstance(data.get("report"), dict) else data
    findings = report.get("findings") if isinstance(report, dict) else None
    if isinstance(findings, list):
        return {
            str(item["fingerprint"])
            for item in findings
            if isinstance(item, dict) and item.get("fingerprint")
        }

    if data.get("version") == "2.1.0" and isinstance(data.get("runs"), list):
        result: set[str] = set()
        for run in data["runs"]:
            if not isinstance(run, dict):
                continue
            for item in run.get("results") or []:
                if not isinstance(item, dict):
                    continue
                fingerprint = (item.get("partialFingerprints") or {}).get("vanguardFingerprint/v1")
                if fingerprint:
                    result.add(str(fingerprint))
        return result
    raise ValueError("Baseline JSON has no findings array or SARIF 2.1.0 runs.")


def apply_baseline(
    report: ScanReport,
    path: str | Path,
    threshold: Severity = Severity.HIGH,
) -> None:
    fingerprints = baseline_fingerprints(path)
    report.baseline_finding_count = len(fingerprints)
    report.new_findings = [f for f in report.findings if f.fingerprint not in fingerprints]
    report.failed_threshold = any(severity_meets_threshold(f.severity, threshold) for f in report.new_findings)
