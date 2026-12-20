"""Gitleaks secret scanner adapter (always redacts secret values)."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"
    binary = "gitleaks"

    def should_run(self, inventory: TargetInventory) -> bool:
        return bool(inventory.all_files)

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        return [
            self.binary,
            "detect",
            "--no-git",
            "--source",
            str(repo_root),
            "--redact",
            "--report-format",
            "json",
            "--report-path",
            "-",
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
        entries = json.loads(stdout)
        if not isinstance(entries, list):
            return []
        findings: list[Finding] = []
        for item in entries:
            rule_id = str(item.get("RuleID") or "gitleaks-secret")
            desc = str(item.get("Description") or f"Secret detected ({rule_id})")
            start_line = int(item.get("StartLine") or 1)
            end_line = int(item.get("EndLine") or start_line)
            file_path = normalize_rel_path(str(item.get("File") or ""), repo_root)
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    title=desc,
                    description="Potential hardcoded secret detected. Value redacted and never sent to an LLM.",
                    severity=Severity.CRITICAL,
                    category=Category.SECRET,
                    file_path=file_path,
                    start_line=max(1, start_line),
                    end_line=max(1, end_line),
                    remediation_hint="Revoke/rotate the exposed credential, purge it from git history, and inject via a secrets manager.",
                    is_secret=True,
                    secret_redacted=True,
                )
            )
        return findings
