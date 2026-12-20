"""Detect IaC, Kubernetes, Helm, Dockerfile, and Terraform plan files under a target directory."""

from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from vanguard.models import AssetType, TargetInventory

SKIP_DIRS = {
    ".git",
    ".terraform",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    "dist",
    "build",
}

_K8S_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "Service",
    "Ingress",
    "NetworkPolicy",
    "ConfigMap",
    "Secret",
    "ServiceAccount",
    "Role",
    "ClusterRole",
    "RoleBinding",
    "ClusterRoleBinding",
}


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_kyverno_policy_path(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    return "kyverno" in parts and path.suffix.lower() in {".yaml", ".yml"}


def _classify_yaml(path: Path) -> AssetType | None:
    if path.name == "Chart.yaml":
        return AssetType.HELM
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for doc in yaml.safe_load_all(text):
            if not isinstance(doc, dict):
                continue
            api_version = str(doc.get("apiVersion", ""))
            kind = str(doc.get("kind", ""))
            if api_version.startswith("kyverno.io/"):
                return None  # policy file, not target workload
            if kind in _K8S_KINDS and api_version:
                return AssetType.KUBERNETES
            if "AWSTemplateFormatVersion" in doc or (
                "Resources" in doc and isinstance(doc.get("Resources"), dict)
            ):
                return AssetType.CLOUDFORMATION
    except (yaml.YAMLError, OSError):
        return None
    return None


def _is_tf_plan_json(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        return isinstance(data, dict) and "planned_values" in data and "format_version" in data
    except (json.JSONDecodeError, OSError):
        return False


def detect_targets(root: str | Path, changed_files: list[str] | None = None) -> TargetInventory:
    """Build a TargetInventory of scannable infrastructure assets."""
    root_path = Path(root).resolve()
    files_by_type: dict[AssetType, list[str]] = {t: [] for t in AssetType}
    all_files: list[str] = []

    if changed_files is not None:
        candidate_paths = [
            (root_path / f).resolve() if not Path(f).is_absolute() else Path(f).resolve()
            for f in changed_files
        ]
        candidate_paths = [p for p in candidate_paths if p.is_file()]
    else:
        candidate_paths = []
        if root_path.is_file():
            candidate_paths.append(root_path)
            root_path = root_path.parent
        else:
            for dirpath, dirnames, filenames in os.walk(root_path):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in filenames:
                    candidate_paths.append(Path(dirpath) / fname)

    for path in sorted(candidate_paths):
        rel_path = _rel(path, root_path)
        all_files.append(rel_path)
        lower_name = path.name.lower()
        suffix = path.suffix.lower()

        if suffix in {".tf", ".tfvars"} or lower_name.endswith(".tf.json"):
            files_by_type[AssetType.TERRAFORM].append(rel_path)
        elif lower_name == "dockerfile" or lower_name.startswith("dockerfile.") or lower_name.endswith(".dockerfile"):
            files_by_type[AssetType.DOCKERFILE].append(rel_path)
        elif suffix == ".json" and "plan" in lower_name and _is_tf_plan_json(path):
            files_by_type[AssetType.TERRAFORM_PLAN].append(rel_path)
        elif suffix in {".yaml", ".yml"} and not _is_kyverno_policy_path(path):
            classified = _classify_yaml(path)
            if classified is not None:
                files_by_type[classified].append(rel_path)
        else:
            files_by_type[AssetType.GENERAL].append(rel_path)

    return TargetInventory(
        root=str(root_path),
        files_by_type={k: v for k, v in files_by_type.items() if v},
        all_files=all_files,
    )
