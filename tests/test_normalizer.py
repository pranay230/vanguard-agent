"""Tests for cross-tool normalization, deduplication, and risk tiering."""

from vanguard.config import GuardrailConfig
from vanguard.models import ActionTier, Category, Finding, Severity
from vanguard.normalizer import normalize_and_deduplicate
from vanguard.risk import enrich_risk_tiers


def test_deduplicates_trivy_and_checkov_s3_encryption():
    trivy_f = Finding(
        tool="trivy",
        rule_id="AVD-AWS-0088",
        title="S3 bucket does not have encryption enabled",
        severity=Severity.MEDIUM,
        category=Category.ENCRYPTION,
        file_path="infra/main.tf",
        start_line=16,
        resource="aws_s3_bucket.data",
    )
    checkov_f = Finding(
        tool="checkov",
        rule_id="CKV_AWS_19",
        title="Ensure all data stored in the S3 bucket is securely encrypted at rest",
        severity=Severity.HIGH,
        category=Category.ENCRYPTION,
        file_path="infra/main.tf",
        start_line=15,
        resource="aws_s3_bucket.data",
    )
    merged = normalize_and_deduplicate([trivy_f, checkov_f])
    assert len(merged) == 1
    f = merged[0]
    assert f.canonical_id == "ENC-S3-ENCRYPTION"
    assert set(f.tools) == {"trivy", "checkov"}
    assert set(f.rule_ids) == {"AVD-AWS-0088", "CKV_AWS_19"}
    assert f.severity == Severity.HIGH


def test_deduplicates_checkov_and_conftest_ssh():
    checkov_f = Finding(
        tool="checkov",
        rule_id="CKV_AWS_24",
        title="Open SSH",
        severity=Severity.HIGH,
        category=Category.NETWORK,
        file_path="infra/main.tf",
        start_line=4,
        resource="aws_security_group.web",
    )
    conftest_f = Finding(
        tool="conftest",
        rule_id="VGD-NET-001",
        title="aws_security_group.web allows SSH (port 22) from 0.0.0.0/0",
        severity=Severity.HIGH,
        category=Category.NETWORK,
        file_path="infra/main.tf",
        start_line=1,
        resource="aws_security_group.web",
    )
    merged = normalize_and_deduplicate([checkov_f, conftest_f])
    assert len(merged) == 1
    assert merged[0].canonical_id == "NET-PUBLIC-SSH"
    assert set(merged[0].tools) == {"checkov", "conftest"}


def test_deduplicates_conftest_and_kyverno_privileged_pod():
    f1 = Finding(
        tool="conftest",
        rule_id="VGD-K8S-001",
        title="privileged",
        severity=Severity.HIGH,
        category=Category.KUBERNETES,
        file_path="k8s/pod.yaml",
        resource="Pod/demo",
    )
    f2 = Finding(
        tool="kyverno",
        rule_id="disallow-privileged-containers/check-privileged",
        title="Privileged containers are disallowed.",
        severity=Severity.HIGH,
        category=Category.KUBERNETES,
        file_path="k8s/pod.yaml",
        resource="Pod/demo",
    )
    merged = normalize_and_deduplicate([f1, f2])
    assert len(merged) == 1
    assert merged[0].canonical_id == "K8S-PRIVILEGED"


def test_risk_tiering_policies():
    guardrails = GuardrailConfig()
    findings = [
        Finding(tool="gitleaks", rule_id="aws-key", title="key", category=Category.SECRET, file_path="a.env", is_secret=True),
        Finding(tool="conftest", rule_id="VGD-NET-001", title="ssh", category=Category.NETWORK, file_path="main.tf"),
        Finding(tool="trivy", rule_id="AVD-AWS-0088", title="enc", category=Category.ENCRYPTION, file_path="main.tf"),
        Finding(tool="trivy", rule_id="AVD-AWS-0088", title="enc", category=Category.ENCRYPTION, severity=Severity.CRITICAL, file_path="prod.tf"),
    ]
    dev_tiered = enrich_risk_tiers(findings, guardrails, environment="dev")
    assert dev_tiered[0].action_tier == ActionTier.ALERT_ONLY
    assert dev_tiered[1].action_tier == ActionTier.HUMAN_APPROVAL
    assert dev_tiered[2].action_tier == ActionTier.AUTO_PATCH_PR

    prod_tiered = enrich_risk_tiers(findings, guardrails, environment="prod")
    assert prod_tiered[3].action_tier == ActionTier.HUMAN_APPROVAL
