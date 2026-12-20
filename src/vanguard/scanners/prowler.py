"""Prowler multi-cloud & Kubernetes posture adapter (optional; disabled by default in PR scans)."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


def _infer_category(service: str, title: str) -> Category:
    text = f"{service} {title}".lower()
    if any(k in text for k in ("iam", "rbac", "role", "policy", "mfa", "root")):
        return Category.IAM
    if any(k in text for k in ("vpc", "security_group", "sg", "network", "ssh", "rdp", "port", "firewall")):
        return Category.NETWORK
    if any(k in text for k in ("encrypt", "kms", "tls", "ssl", "https")):
        return Category.ENCRYPTION
    if any(k in text for k in ("log", "cloudtrail", "audit", "monitor", "flow")):
        return Category.LOGGING
    if any(k in text for k in ("public", "acl", "exposure")):
        return Category.PUBLIC_EXPOSURE
    if any(k in text for k in ("secret", "credential", "key")):
        return Category.SECRET
    if any(k in text for k in ("kubernetes", "k8s", "eks", "gke", "aks", "pod")):
        return Category.KUBERNETES
    return Category.MISCONFIG


class ProwlerAdapter(ScannerAdapter):
    """Runs Prowler against configured cloud/K8s credentials using OCSF/JSON output.

    Note: Disabled by default in `.vanguard/config.yaml` because Prowler queries live cloud
    or Kubernetes APIs rather than local PR files. Enable with `scanners.prowler.enabled: true`
    and pass provider args via `extra_args` (e.g., `["aws"]` or `["kubernetes"]`).
    """

    name = "prowler"
    binary = "prowler"

    def should_run(self, inventory: TargetInventory) -> bool:
        return True

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        args = cfg.extra_args or ["aws"]
        return [
            self.binary,
            *args,
            "--output-formats",
            "json-ocsf",
            "--output-directory",
            str(repo_root / ".vanguard-prowler"),
            "--quiet",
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
        entries = raw if isinstance(raw, list) else raw.get("findings", []) or []
        findings: list[Finding] = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status_code") or item.get("Status") or "").upper()
            if status in {"PASS", "INFO", "MANUAL"}:
                continue

            # Support both Prowler OCSF JSON and classic Prowler JSON fields.
            metadata = item.get("metadata") or {}
            unmapped = item.get("unmapped") or {}
            resources = item.get("resources") or []
            first_res = resources[0] if resources and isinstance(resources[0], dict) else {}

            rule_id = str(
                item.get("check_id")
                or item.get("CheckID")
                or metadata.get("event_code")
                or "PROWLER-CHECK"
            )
            title = str(
                item.get("finding_info", {}).get("title")
                if isinstance(item.get("finding_info"), dict)
                else ""
            ) or str(item.get("status_detail") or item.get("CheckTitle") or rule_id)
            service = str(
                unmapped.get("check_type")
                or item.get("service_name")
                or item.get("ServiceName")
                or ""
            )
            severity_raw = str(item.get("severity") or item.get("Severity") or "MEDIUM")
            resource_id = str(
                first_res.get("uid")
                or first_res.get("name")
                or item.get("resource_uid")
                or item.get("ResourceId")
                or ""
            ) or None
            remediation_obj = item.get("remediation")
            if isinstance(remediation_obj, dict):
                remediation = str(remediation_obj.get("desc") or "")
            else:
                remediation = str(item.get("Remediation") or "")
            file_path = normalize_rel_path(
                str(first_res.get("region") or item.get("provider") or "cloud"), repo_root
            )

            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    title=title,
                    description=str(item.get("status_detail") or title),
                    severity=Severity.from_raw(severity_raw),
                    category=_infer_category(service, title),
                    file_path=file_path or "cloud",
                    resource=resource_id,
                    remediation_hint=remediation,
                )
            )
        return findings
