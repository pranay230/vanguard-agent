"""Checkov IaC scanner adapter."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


def _infer_category(rule_id: str, title: str, check_type: str) -> Category:
    text = f"{rule_id} {title} {check_type}".lower()
    if any(k in text for k in ("secret", "credential", "password", "private key")):
        return Category.SECRET
    if any(k in text for k in ("ingress", "security group", "0.0.0.0", "ssh", "rdp", "port")):
        return Category.NETWORK
    if any(k in text for k in ("iam", "role", "wildcard", "rbac", "cluster-admin")):
        return Category.IAM
    if any(k in text for k in ("encrypt", "kms", "sse", "tls", "https")):
        return Category.ENCRYPTION
    if any(k in text for k in ("logging", "log", "versioning", "audit", "access log")):
        return Category.LOGGING
    if any(k in text for k in ("public", "acl", "publicly accessible")):
        return Category.PUBLIC_EXPOSURE
    if "kubernetes" in text or "ckv_k8s" in text:
        return Category.KUBERNETES
    if "dockerfile" in text or "ckv_docker" in text:
        return Category.CONTAINER
    return Category.MISCONFIG


class CheckovAdapter(ScannerAdapter):
    name = "checkov"
    binary = "checkov"

    def should_run(self, inventory: TargetInventory) -> bool:
        return bool(
            inventory.files_for(
                AssetType.TERRAFORM,
                AssetType.KUBERNETES,
                AssetType.HELM,
                AssetType.DOCKERFILE,
                AssetType.CLOUDFORMATION,
            )
        )

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        return [
            self.binary,
            "-d",
            str(repo_root),
            "-o",
            "json",
            "--quiet",
            "--compact",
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
        raw = json.loads(stdout)
        blocks = raw if isinstance(raw, list) else [raw]
        findings: list[Finding] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            check_type = str(block.get("check_type", ""))
            failed = (block.get("results") or {}).get("failed_checks") or []
            for item in failed:
                rule_id = str(item.get("check_id") or "CHECKOV-UNKNOWN")
                title = str(item.get("check_name") or rule_id)
                line_range = item.get("file_line_range") or [1, 1]
                start_line = int(line_range[0]) if line_range else 1
                end_line = int(line_range[1]) if len(line_range) > 1 else start_line
                raw_path = str(item.get("file_path") or item.get("repo_file_path") or "")
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=rule_id,
                        title=title,
                        description=title,
                        severity=Severity.from_raw(item.get("severity") or "MEDIUM"),
                        category=_infer_category(rule_id, title, check_type),
                        file_path=normalize_rel_path(raw_path, repo_root),
                        start_line=max(1, start_line),
                        end_line=max(1, end_line),
                        resource=str(item.get("resource") or "") or None,
                        remediation_hint=str(item.get("guideline") or ""),
                        reference_url=str(item.get("guideline") or "") or None,
                    )
                )
        return findings
