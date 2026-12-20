"""Trivy scanner adapter (config misconfigurations + secrets)."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


def _infer_category(rule_id: str, title: str, target_type: str) -> Category:
    text = f"{rule_id} {title} {target_type}".lower()
    # Check encryption/KMS before generic "key" so KMS rules aren't misclassified as secrets.
    if any(k in text for k in ("encrypt", "kms", "customer managed key", "tls", "ssl", "https")):
        return Category.ENCRYPTION
    if any(k in text for k in ("secret", "password", "private key", "access key", "api key", "token")):
        return Category.SECRET
    if any(k in text for k in ("ingress", "security-group", "security group", "cidr", "ssh", "rdp", "port", "network")):
        return Category.NETWORK
    if any(k in text for k in ("k8s", "ksv", "pod", "container", "kubernetes")):
        if any(k in text for k in ("rbac", "cluster-admin", "service account role")):
            return Category.IAM
        return Category.KUBERNETES
    if any(k in text for k in ("iam", "role", "rbac")):
        return Category.IAM
    if any(k in text for k in ("log", "audit", "monitor", "trail")):
        return Category.LOGGING
    if any(k in text for k in ("public", "0.0.0.0", "acl")):
        return Category.PUBLIC_EXPOSURE
    if "dockerfile" in text:
        return Category.CONTAINER
    return Category.MISCONFIG


class TrivyAdapter(ScannerAdapter):
    name = "trivy"
    binary = "trivy"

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
            "fs",
            "--scanners",
            "misconfig,secret",
            "--format",
            "json",
            "--quiet",
            *cfg.extra_args,
            str(repo_root),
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
        for result in data.get("Results", []) or []:
            target_file = normalize_rel_path(str(result.get("Target", "")), repo_root)
            target_type = str(result.get("Type", ""))

            for mis in result.get("Misconfigurations", []) or []:
                cause = mis.get("CauseMetadata", {}) or {}
                rule_id = str(mis.get("AVDID") or mis.get("ID") or "TRIVY-UNKNOWN")
                title = str(mis.get("Title") or mis.get("Message") or rule_id)
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=rule_id,
                        title=title,
                        description=str(mis.get("Description") or mis.get("Message") or ""),
                        severity=Severity.from_raw(mis.get("Severity")),
                        category=_infer_category(rule_id, title, target_type),
                        file_path=target_file,
                        start_line=int(cause.get("StartLine") or 1),
                        end_line=int(cause.get("EndLine") or cause.get("StartLine") or 1),
                        resource=str(cause.get("Resource") or "") or None,
                        remediation_hint=str(mis.get("Resolution") or ""),
                        reference_url=str(mis.get("PrimaryURL") or "") or None,
                    )
                )

            for sec in result.get("Secrets", []) or []:
                rule_id = str(sec.get("RuleID") or "TRIVY-SECRET")
                title = str(sec.get("Title") or f"Potential secret detected ({rule_id})")
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=rule_id,
                        title=title,
                        description="Embedded secret detected. Match value redacted.",
                        severity=Severity.from_raw(sec.get("Severity") or "CRITICAL"),
                        category=Category.SECRET,
                        file_path=target_file,
                        start_line=int(sec.get("StartLine") or 1),
                        end_line=int(sec.get("EndLine") or sec.get("StartLine") or 1),
                        remediation_hint="Remove the secret from source control, rotate it immediately, and load it from a secrets manager.",
                        is_secret=True,
                        secret_redacted=True,
                    )
                )
        return findings
