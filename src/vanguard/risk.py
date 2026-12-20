"""Risk tiering and human-in-the-loop action gating."""

from __future__ import annotations

from vanguard.config import GuardrailConfig
from vanguard.models import ActionTier, Finding, Severity


def classify_action_tier(
    finding: Finding,
    guardrails: GuardrailConfig,
    environment: str = "dev",
) -> ActionTier:
    """Assign an action tier based on category, secret status, and target environment."""
    if finding.is_secret or finding.category in guardrails.alert_only_categories:
        return ActionTier.ALERT_ONLY
    if finding.category in guardrails.require_approval_categories:
        return ActionTier.HUMAN_APPROVAL
    # High-impact production changes require explicit review even for standard misconfigs.
    if environment.lower() in {"prod", "production"} and finding.severity == Severity.CRITICAL:
        return ActionTier.HUMAN_APPROVAL
    return ActionTier.AUTO_PATCH_PR


def enrich_risk_tiers(
    findings: list[Finding],
    guardrails: GuardrailConfig,
    environment: str = "dev",
) -> list[Finding]:
    return [
        f.model_copy(
            update={"action_tier": classify_action_tier(f, guardrails, environment)}
        )
        for f in findings
    ]
