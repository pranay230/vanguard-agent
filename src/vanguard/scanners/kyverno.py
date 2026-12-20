"""Kyverno CLI adapter for YAML-native Kubernetes admission policy evaluation."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


class KyvernoAdapter(ScannerAdapter):
    name = "kyverno"
    binary = "kyverno"

    def should_run(self, inventory: TargetInventory) -> bool:
        return inventory.has_type(AssetType.KUBERNETES)

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        policy_dir = Path(cfg.policy_dir or "policies/kyverno")
        if not policy_dir.is_absolute():
            policy_dir = repo_root / policy_dir
        cmd = [self.binary, "apply", str(policy_dir)]
        for k8s_file in inventory.files_for(AssetType.KUBERNETES):
            cmd.extend(["--resource", k8s_file])
        cmd.extend(["--output-format", "json", *cfg.extra_args])
        return cmd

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
        results = data.get("results", []) if isinstance(data, dict) else []
        for item in results or []:
            status = str(item.get("result", "")).lower()
            if status not in {"fail", "error"}:
                continue
            policy = str(item.get("policy") or "kyverno-policy")
            rule = str(item.get("rule") or "rule")
            rule_id = f"{policy}/{rule}"
            message = str(item.get("message") or f"Kyverno policy violation: {rule_id}")
            resources = item.get("resources") or []
            resource_name = None
            file_path = ""
            if resources and isinstance(resources, list):
                first = resources[0]
                if isinstance(first, dict):
                    kind = first.get("kind", "")
                    name = first.get("name", "")
                    resource_name = f"{kind}/{name}".strip("/") or None
                    file_path = normalize_rel_path(str(first.get("file", "")), repo_root)
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    title=message,
                    description=message,
                    severity=Severity.from_raw(item.get("severity") or "HIGH"),
                    category=Category.KUBERNETES,
                    file_path=file_path,
                    resource=resource_name,
                    remediation_hint=f"Satisfy Kyverno policy '{policy}' rule '{rule}'.",
                )
            )
        return findings
