"""Tests for Markdown and SARIF 2.1.0 reporters."""

import json

from vanguard.models import ActionTier, Category, Finding, ScannerRunResult, ScanReport, Severity
from vanguard.reporters.markdown import render_markdown_report
from vanguard.reporters.sarif import render_sarif_json


def test_markdown_and_sarif_reports():
    report = ScanReport(
        target="examples/vulnerable-infra",
        environment="dev",
        scanner_results=[
            ScannerRunResult(scanner="trivy", status="ok", message="Found 1 raw finding(s).")
        ],
        raw_finding_count=2,
        findings=[
            Finding(
                tool="trivy",
                tools=["trivy", "checkov"],
                rule_id="AVD-AWS-0088",
                rule_ids=["AVD-AWS-0088", "CKV_AWS_19"],
                canonical_id="ENC-S3-ENCRYPTION",
                title="S3 bucket missing encryption",
                severity=Severity.HIGH,
                category=Category.ENCRYPTION,
                file_path="main.tf",
                start_line=16,
                resource="aws_s3_bucket.insecure_bucket",
                action_tier=ActionTier.AUTO_PATCH_PR,
                fingerprint="abc123",
            )
        ],
        failed_threshold=True,
    )

    md = render_markdown_report(report)
    assert "VanguardAgent Security Guardrail Report" in md
    assert "ENC-S3-ENCRYPTION" in md
    assert "FAILED" in md

    sarif = json.loads(render_sarif_json(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "ENC-S3-ENCRYPTION"
    assert sarif["runs"][0]["results"][0]["level"] == "error"
