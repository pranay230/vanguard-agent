"""Kubescape Kubernetes posture & RBAC scanner adapter."""

from __future__ import annotations

import json
from pathlib import Path

from vanguard.config import ScannerConfig
from vanguard.models import AssetType, Category, Finding, Severity, TargetInventory
from vanguard.scanners.base import ScannerAdapter, normalize_rel_path


def _score_to_severity(score_factor: float | int | None) -> Severity:
    if score_factor is None:
        return Severity.MEDIUM
    val = float(score_factor)
    if val >= 9:
        return Severity.CRITICAL
    if val >= 7:
        return Severity.HIGH
    if val >= 4:
        return Severity.MEDIUM
    return Severity.LOW


def _infer_category(name: str, control_id: str) -> Category:
    text = f"{name} {control_id}".lower()
    if any(k in text for k in ("rbac", "cluster-admin", "role", "service account", "privilege")):
        return Category.IAM
    if any(k in text for k in ("network", "ingress", "egress", "port", "hostnetwork")):
        return Category.NETWORK
    if any(k in text for k in ("secret", "credential", "password")):
        return Category.SECRET
    return Category.KUBERNETES


class KubescapeAdapter(ScannerAdapter):
    name = "kubescape"
    binary = "kubescape"

    def should_run(self, inventory: TargetInventory) -> bool:
        return inventory.has_type(AssetType.KUBERNETES)

    def build_command(
        self,
        inventory: TargetInventory,
        cfg: ScannerConfig,
        repo_root: Path,
    ) -> list[str]:
        return [
            self.binary,
            "scan",
            str(repo_root),
            "--format",
            "json",
            "--output",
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
        data = json.loads(stdout)
        findings: list[Finding] = []

        resources_by_id: dict[str, dict] = {}
        for res in data.get("resources", []) or []:
            rid = str(res.get("resourceID", ""))
            if rid:
                resources_by_id[rid] = res

        for result in data.get("results", []) or []:
            resource_id = str(result.get("resourceID", ""))
            res_meta = resources_by_id.get(resource_id, {})
            source = res_meta.get("source") or {}
            file_path = normalize_rel_path(str(source.get("relativePath") or source.get("path") or ""), repo_root)
            obj = res_meta.get("object") or {}
            kind = str(obj.get("kind", ""))
            name = str((obj.get("metadata") or {}).get("name", ""))
            resource_label = f"{kind}/{name}".strip("/") or resource_id or None

            for ctrl in result.get("controls", []) or []:
                status = str((ctrl.get("status") or {}).get("status", "")).lower()
                if status != "failed":
                    continue
                control_id = str(ctrl.get("controlID") or "KUBESCAPE-CTRL")
                ctrl_name = str(ctrl.get("name") or control_id)
                findings.append(
                    Finding(
                        tool=self.name,
                        rule_id=control_id,
                        title=ctrl_name,
                        description=ctrl_name,
                        severity=_score_to_severity(ctrl.get("scoreFactor")),
                        category=_infer_category(ctrl_name, control_id),
                        file_path=file_path,
                        resource=resource_label,
                        remediation_hint=f"Remediate Kubescape control {control_id} ({ctrl_name}).",
                    )
                )
        return findings
