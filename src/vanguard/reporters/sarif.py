"""SARIF 2.1.0 exporter for GitHub Code Scanning integration."""

from __future__ import annotations

import json
from typing import Any

from vanguard import __version__
from vanguard.models import ScanReport, Severity


def _sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def build_sarif(report: ScanReport) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        rule_id = f.canonical_id or f.rule_id
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.title[:120],
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {"text": f.remediation_hint or "Remediate the misconfiguration securely."},
                "properties": {
                    "tags": ["security", f.category.value, *f.tools],
                    "action-tier": f.action_tier.value,
                },
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{', '.join(f.tools)}] {f.title}"},
                "partialFingerprints": {"vanguardFingerprint/v1": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {
                                "startLine": max(1, f.start_line),
                                "endLine": max(1, f.end_line),
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category.value,
                    "ruleIds": f.rule_ids,
                    "tools": f.tools,
                    "actionTier": f.action_tier.value,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VanguardAgent",
                        "version": __version__,
                        "informationUri": "https://github.com/pranay230/vanguard-agent",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_sarif_json(report: ScanReport) -> str:
    return json.dumps(build_sarif(report), indent=2)
