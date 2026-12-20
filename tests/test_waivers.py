"""Tests for time-bound risk waivers."""

from datetime import date

from vanguard.models import Category, Finding, Waiver
from vanguard.waivers import apply_waivers


def test_active_and_expired_waivers():
    findings = [
        Finding(
            tool="conftest",
            rule_id="VGD-NET-001",
            canonical_id="NET-PUBLIC-SSH",
            title="Open SSH",
            category=Category.NETWORK,
            file_path="infra/bastion/main.tf",
            resource="aws_security_group.bastion",
        ),
        Finding(
            tool="trivy",
            rule_id="AVD-AWS-0088",
            canonical_id="ENC-S3-ENCRYPTION",
            title="No encryption",
            category=Category.ENCRYPTION,
            file_path="infra/data/s3.tf",
            resource="aws_s3_bucket.logs",
        ),
    ]
    waivers = [
        Waiver(
            id="WVR-ACTIVE",
            canonical_id="NET-PUBLIC-SSH",
            path_glob="infra/bastion/*.tf",
            resource="aws_security_group.bastion",
            owner="sec@example.com",
            reason="Temporary bastion window",
            expires_at=date(2027, 1, 15),
        ),
        Waiver(
            id="WVR-EXPIRED",
            canonical_id="ENC-S3-ENCRYPTION",
            path_glob="infra/data/*.tf",
            owner="sec@example.com",
            reason="Old exception",
            expires_at=date(2026, 1, 1),
        ),
    ]

    active, waived, expired = apply_waivers(findings, waivers, today=date(2026, 12, 20))
    assert len(waived) == 1
    assert waived[0].waiver_id == "WVR-ACTIVE"
    assert len(active) == 1
    assert active[0].canonical_id == "ENC-S3-ENCRYPTION"
    assert expired == ["WVR-EXPIRED"]
