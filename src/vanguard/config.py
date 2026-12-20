"""Configuration loading for VanguardAgent."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from vanguard.models import Category, Severity


class ScannerConfig(BaseModel):
    enabled: bool = True
    policy_dir: str | None = None
    extra_args: list[str] = Field(default_factory=list)


class LLMConfig(BaseModel):
    provider: str = "auto"  # auto | gemini | openai | anthropic | ollama | mock
    model: str = ""
    temperature: float = 0.0
    max_tokens: int = 4096
    exclude_paths: list[str] = Field(default_factory=lambda: [
        ".env", ".env.*", "**/.env", "**/.env.*", "credentials", "credentials.*",
        "secrets.*", "*.tfvars", "**/*.tfvars", "*.pem", "**/*.pem",
        "*.key", "**/*.key", "*.p12", "**/*.p12", "*.pfx", "**/*.pfx",
        "*.tfstate", "**/*.tfstate", "*.tfstate.*", "**/*.tfstate.*",
        "**/credentials", "**/credentials.*", "**/secrets.*",
    ])


class GuardrailConfig(BaseModel):
    block_suppression_comments: bool = True
    block_policy_edits: bool = True
    require_approval_categories: list[Category] = Field(
        default_factory=lambda: [
            Category.NETWORK,
            Category.IAM,
            Category.PUBLIC_EXPOSURE,
        ]
    )
    alert_only_categories: list[Category] = Field(
        default_factory=lambda: [Category.SECRET, Category.SUPPLY_CHAIN]
    )


class VanguardConfig(BaseModel):
    environment: str = "dev"
    max_iterations: int = 3
    fail_on_severity: Severity = Severity.HIGH
    timeout_seconds: int = 120
    scanners: dict[str, ScannerConfig] = Field(
        default_factory=lambda: {
            "trivy": ScannerConfig(),
            "checkov": ScannerConfig(),
            "conftest": ScannerConfig(policy_dir="policies/conftest"),
            "kyverno": ScannerConfig(policy_dir="policies/kyverno"),
            "gitleaks": ScannerConfig(),
            "tflint": ScannerConfig(),
            "kubescape": ScannerConfig(),
            "prowler": ScannerConfig(enabled=False, extra_args=["aws"]),
        }
    )
    llm: LLMConfig = Field(default_factory=LLMConfig)
    waivers_file: str = ".vanguard/waivers.yaml"
    guardrails: GuardrailConfig = Field(default_factory=GuardrailConfig)

    def scanner_enabled(self, name: str) -> bool:
        cfg = self.scanners.get(name)
        return True if cfg is None else cfg.enabled


def load_config(config_path: str | Path | None = None, repo_root: str | Path = ".") -> VanguardConfig:
    """Load YAML config from explicit path or `<repo_root>/.vanguard/config.yaml`."""
    candidates: list[Path] = []
    if config_path:
        candidates.append(Path(config_path))
    else:
        candidates.append(Path(repo_root) / ".vanguard" / "config.yaml")

    for candidate in candidates:
        if candidate.is_file():
            raw: dict[str, Any] = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            return VanguardConfig.model_validate(raw)

    return VanguardConfig()
