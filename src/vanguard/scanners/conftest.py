"""Conftest (OPA Rego) policy adapter."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path

_RULE_PREFIX_RE = re.compile(r"^(VGD-[A-Z0-9]+-\d+)\s*:\s*(.*)$")


def _parse_rule_and_message(msg: str) -> tuple[str, str]:
    match = _RULE_PREFIX_RE.match(msg.strip())
    if match:
        return match.group(1), match.group(2).strip()
    return "CONFTEST-DENY", msg.strip()


def _infer_category(rule_id: str, msg: str) -> Category:
    text = f"{rule_id} {msg}".lower()
    if "net" in text or "ssh" in text or "rdp" in text or "0.0.0.0" in text or "port" in text:
        return Category.NETWORK
    if "iam" in text or "rbac" in text:
        return Category.IAM
    if "k8s" in text or "privileged" in text or "runasnonroot" in text or "container" in text:
        return Category.KUBERNETES
    if "encrypt" in text or "kms" in text:
        return Category.ENCRYPTION
    return Category.MISCONFIG


class ConftestAdapter(ScannerAdapter):
    name = "conftest"
    binary = "conftest"

    def should_run(self, inventory: TargetInventory) -> bool:
        return bool(
            inventory.files_for(
                AssetType.TERRAFORM,
                AssetType.TERRAFORM_PLAN,
                AssetType.KUBERNETES,
                AssetType.DOCKERFILE,
            )
        )

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        policy_dir = Path(cfg.policy_dir or "policies/conftest")
        if not policy_dir.is_absolute():
            policy_dir = repo_root / policy_dir
        targets = inventory.files_for(
            AssetType.TERRAFORM,
            AssetType.TERRAFORM_PLAN,
            AssetType.KUBERNETES,
            AssetType.DOCKERFILE,
        )
        return [
            self.binary,
            "test",
            "--policy",
            str(policy_dir),
            "--output",
            "json",
            *cfg.extra_args,
            *targets,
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
        findings: list[Finding] = []
        for entry in entries if isinstance(entries, list) else []:
            filename = normalize_rel_path(str(entry.get("filename", "")), repo_root)
            for failure in entry.get("failures", []) or []:
                raw_msg = str(failure.get("msg", ""))
                rule_id, clean_msg = _parse_rule_and_message(raw_msg)
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=rule_id,
                        title=clean_msg or rule_id,
                        description=raw_msg,
                        severity=Severity.HIGH,
                        category=_infer_category(rule_id, clean_msg),
                        file_path=filename,
                        remediation_hint="Update the resource to satisfy the Rego policy under policies/conftest/.",
                    )
                )
            for warning in entry.get("warnings", []) or []:
                raw_msg = str(warning.get("msg", ""))
                rule_id, clean_msg = _parse_rule_and_message(raw_msg)
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=rule_id,
                        title=clean_msg or rule_id,
                        description=raw_msg,
                        severity=Severity.MEDIUM,
                        category=_infer_category(rule_id, clean_msg),
                        file_path=filename,
                    )
                )
        return findings
