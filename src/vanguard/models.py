"""Core data models shared across scanners, normalizer, agent loop, and reporters."""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @classmethod
    def from_raw(cls, value: str | None) -> "Severity":
        if not value:
            return cls.MEDIUM
        upper = value.strip().upper()
        mapping = {
            "CRITICAL": cls.CRITICAL,
            "ERROR": cls.HIGH,
            "HIGH": cls.HIGH,
            "WARN": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "MEDIUM": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "LOW": cls.LOW,
            "INFO": cls.INFO,
            "INFORMATIONAL": cls.INFO,
            "NOTE": cls.INFO,
            "UNKNOWN": cls.MEDIUM,
        }
        return mapping.get(upper, cls.MEDIUM)


class Category(str, Enum):
    NETWORK = "network"
    IAM = "iam"
    ENCRYPTION = "encryption"
    LOGGING = "logging"
    KUBERNETES = "kubernetes"
    CONTAINER = "container"
    PUBLIC_EXPOSURE = "public_exposure"
    SECRET = "secret"
    SUPPLY_CHAIN = "supply_chain"
    LINT = "lint"
    MISCONFIG = "misconfig"


class ActionTier(str, Enum):
    AUTO_PATCH_PR = "auto-patch-pr"
    HUMAN_APPROVAL = "needs-security-review"
    ALERT_ONLY = "alert-only"


class AssetType(str, Enum):
    TERRAFORM = "terraform"
    TERRAFORM_PLAN = "terraform_plan"
    KUBERNETES = "kubernetes"
    HELM = "helm"
    DOCKERFILE = "dockerfile"
    CLOUDFORMATION = "cloudformation"
    GENERAL = "general"


class TargetInventory(BaseModel):
    root: str
    files_by_type: dict[AssetType, list[str]] = Field(default_factory=dict)
    all_files: list[str] = Field(default_factory=list)

    def has_type(self, asset_type: AssetType) -> bool:
        return bool(self.files_by_type.get(asset_type))

    def files_for(self, *asset_types: AssetType) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for t in asset_types:
            for path in self.files_by_type.get(t, []):
                if path not in seen:
                    seen.add(path)
                    result.append(path)
        return result


class Finding(BaseModel):
    """Normalized finding emitted by any scanner adapter or merged after deduplication."""

    tool: str
    tools: list[str] = Field(default_factory=list)
    rule_id: str
    rule_ids: list[str] = Field(default_factory=list)
    canonical_id: str | None = None
    title: str
    description: str = ""
    severity: Severity = Severity.MEDIUM
    category: Category = Category.MISCONFIG
    file_path: str
    start_line: int = 1
    end_line: int = 1
    resource: str | None = None
    remediation_hint: str = ""
    reference_url: str | None = None
    raw_snippet: str | None = None
    is_secret: bool = False
    secret_redacted: bool = False
    action_tier: ActionTier = ActionTier.AUTO_PATCH_PR
    waived: bool = False
    waiver_id: str | None = None
    fingerprint: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.tools:
            self.tools = [self.tool]
        if not self.rule_ids:
            self.rule_ids = [self.rule_id]


class ScannerRunResult(BaseModel):
    scanner: str
    status: str  # ok | skipped | error
    findings: list[Finding] = Field(default_factory=list)
    duration_seconds: float = 0.0
    message: str = ""


class Waiver(BaseModel):
    id: str
    canonical_id: str | None = None
    rule_id: str | None = None
    path_glob: str | None = None
    resource: str | None = None
    owner: str
    reason: str
    expires_at: date

    def is_expired(self, today: date | None = None) -> bool:
        ref = today or datetime.now(timezone.utc).date()
        return self.expires_at < ref


class FileEdit(BaseModel):
    """A full-file or targeted replacement produced by the patch generator."""

    file_path: str
    original_excerpt: str = ""
    replacement_content: str
    mode: str = "full_file"  # full_file | replace_excerpt


class PatchProposal(BaseModel):
    edits: list[FileEdit] = Field(default_factory=list)
    rationale: str = ""
    addressed_fingerprints: list[str] = Field(default_factory=list)
    preventive_policy: str | None = None
    raw_diff: str = ""


class VerificationResult(BaseModel):
    accepted: bool
    iteration: int
    before_count: int
    after_count: int
    resolved_fingerprints: list[str] = Field(default_factory=list)
    remaining_fingerprints: list[str] = Field(default_factory=list)
    new_regressions: list[Finding] = Field(default_factory=list)
    rejection_reasons: list[str] = Field(default_factory=list)
    validation_errors: list[str] = Field(default_factory=list)


class LoopOutcome(BaseModel):
    status: str  # verified | exhausted | no_fixable_findings | rejected
    iterations_used: int = 0
    accepted_proposal: PatchProposal | None = None
    verification: VerificationResult | None = None
    history: list[VerificationResult] = Field(default_factory=list)
    diff: str = ""
    skipped_paths: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    target: str
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    environment: str = "dev"
    scanner_results: list[ScannerRunResult] = Field(default_factory=list)
    raw_finding_count: int = 0
    findings: list[Finding] = Field(default_factory=list)
    waived_findings: list[Finding] = Field(default_factory=list)
    expired_waivers: list[str] = Field(default_factory=list)
    loop_outcome: LoopOutcome | None = None
    coverage: dict[str, str] = Field(default_factory=dict)
    failed_coverage: bool = False
    new_findings: list[Finding] | None = None
    baseline_finding_count: int | None = None
    failed_threshold: bool = False
