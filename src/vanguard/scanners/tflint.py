"""TFLint Terraform correctness & best-practice adapter."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


class TFLintAdapter(ScannerAdapter):
    name = "tflint"
    binary = "tflint"

    def should_run(self, inventory: TargetInventory) -> bool:
        return inventory.has_type(AssetType.TERRAFORM)

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        return [
            self.binary,
            "--recursive",
            "--format",
            "json",
            *cfg.extra_args,
        ]

    def parse_output(
        self,
        stdout: str,
        stderr: str,
        repo_root: Path,
    ) -> list[Finding]:
        if not stdout.strip():
            return []
        data = json.loads(stdout)
        findings: list[Finding] = []
        for issue in data.get("issues", []) or []:
            rule = issue.get("rule") or {}
            rng = issue.get("range") or {}
            start = (rng.get("start") or {}).get("line") or 1
            end = (rng.get("end") or {}).get("line") or start
            rule_id = str(rule.get("name") or "tflint-issue")
            msg = str(issue.get("message") or rule_id)
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    title=msg,
                    description=msg,
                    severity=Severity.from_raw(rule.get("severity") or "WARNING"),
                    category=Category.LINT,
                    file_path=normalize_rel_path(str(rng.get("filename") or ""), repo_root),
                    start_line=max(1, int(start)),
                    end_line=max(1, int(end)),
                    reference_url=str(rule.get("link") or "") or None,
                )
            )
        return findings
