"""Regression tests for coverage, path, baseline, and secret-context guardrails."""

import json
from pathlib import Path

import pytest

from vanguard.agent.llm import ScriptedMockClient
from vanguard.agent.loop import run_remediation_loop
from vanguard.agent.prompts import is_llm_path_excluded, redact_secrets
from vanguard.agent.verifier import verify_proposal_in_sandbox
from vanguard.baseline import apply_baseline
from argparse import Namespace

from vanguard.cli import cmd_scan, execute_scan
from vanguard.config import VanguardConfig
from vanguard.detector import detect_targets
from vanguard.models import AssetType, Finding, PatchProposal, ScannerRunResult, ScanReport, Severity
from vanguard.normalizer import normalize_and_deduplicate


def test_scan_marks_asset_uncovered_when_no_security_scanner_succeeded(tmp_path: Path, monkeypatch):
    from vanguard.models import TargetInventory

    inventory = TargetInventory(
        root=str(tmp_path), files_by_type={AssetType.TERRAFORM: ["main.tf"]}, all_files=["main.tf"]
    )
    monkeypatch.setattr("vanguard.cli.detect_targets", lambda *_args, **_kwargs: inventory)
    monkeypatch.setattr(
        "vanguard.cli.run_scanners",
        lambda *_args, **_kwargs: [ScannerRunResult(scanner="trivy", status="error", message="failed")],
    )

    report = execute_scan(tmp_path, VanguardConfig())
    assert report.coverage == {"terraform": "uncovered"}
    assert report.failed_coverage is True


def test_missing_scan_target_is_not_treated_as_clean(tmp_path: Path):
    with pytest.raises(FileNotFoundError, match="does not exist"):
        execute_scan(tmp_path / "missing-project", VanguardConfig())


def test_scan_command_uses_distinct_exit_code_for_insufficient_coverage(monkeypatch):
    report = ScanReport(target=".", failed_coverage=True)
    monkeypatch.setattr("vanguard.cli.execute_scan", lambda *_args, **_kwargs: report)
    args = Namespace(
        target=".", config=None, changed_files=None, baseline=None,
        markdown_out=None, sarif_out=None, json_out=None,
        post_pr_comment=False, upload_url=None,
    )
    assert cmd_scan(args) == 2


def test_mcp_scan_marks_incomplete_coverage_as_tool_error(monkeypatch, tmp_path: Path):
    report = ScanReport(target=str(tmp_path), failed_coverage=True, coverage={"terraform": "uncovered"})
    monkeypatch.setattr("vanguard.mcp_server.execute_scan", lambda *_args, **_kwargs: report)
    from vanguard.mcp_server import call_tool

    result = call_tool("vanguard_scan", {"target": str(tmp_path)})
    assert result["isError"] is True


def test_changed_files_outside_target_are_ignored(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.tf"
    outside.write_text('resource "aws_s3_bucket" "x" {}\n', encoding="utf-8")

    inventory = detect_targets(repo, ["../outside.tf", str(outside)])
    assert inventory.files_by_type == {}
    assert inventory.all_files == []


def test_baseline_ignores_existing_findings_for_threshold_gate(tmp_path: Path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"findings": [{"fingerprint": "old"}]}), encoding="utf-8")
    report = ScanReport(
        target=".",
        findings=[
            Finding(tool="trivy", rule_id="A", title="existing", file_path="a.tf", severity=Severity.HIGH, fingerprint="old"),
            Finding(tool="trivy", rule_id="B", title="new", file_path="b.tf", severity=Severity.HIGH, fingerprint="new"),
        ],
        failed_threshold=True,
    )

    apply_baseline(report, baseline)
    assert report.baseline_finding_count == 1
    assert [f.fingerprint for f in report.new_findings or []] == ["new"]
    assert report.failed_threshold is True

    report.findings = report.findings[:1]
    apply_baseline(report, baseline)
    assert report.new_findings == []
    assert report.failed_threshold is False


def test_normalizer_keeps_distinct_canonical_instances_without_resource():
    findings = [
        Finding(tool="trivy", rule_id="KSV017", title="Privileged", file_path="pod.yaml", start_line=2),
        Finding(tool="checkov", rule_id="CKV_K8S_16", title="Privileged", file_path="pod.yaml", start_line=20),
    ]
    normalized = normalize_and_deduplicate(findings)
    assert len(normalized) == 2


def test_rescan_without_required_scanner_cannot_accept_patch(tmp_path: Path, monkeypatch):
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "x" {}\n', encoding="utf-8")
    baseline = normalize_and_deduplicate([
        Finding(tool="trivy", rule_id="AVD-AWS-0088", title="encryption", file_path="main.tf")
    ])
    proposal = PatchProposal(edits=[{
        "file_path": "main.tf", "mode": "full_file", "replacement_content": 'resource "aws_s3_bucket" "x" {\n  server_side_encryption_configuration {}\n}\n'
    }])
    monkeypatch.setattr(
        "vanguard.agent.verifier.run_scanners",
        lambda *_args, **_kwargs: [ScannerRunResult(scanner="trivy", status="skipped", message="missing")],
    )
    result = verify_proposal_in_sandbox(
        repo_root=tmp_path,
        proposal=proposal,
        baseline_findings=baseline,
        original_contents={"main.tf": (tmp_path / "main.tf").read_text(encoding="utf-8")},
        config=VanguardConfig(),
        iteration=1,
        allowed_files={"main.tf"},
        baseline_scanners={"trivy"},
    )
    assert result.accepted is False
    assert "coverage is insufficient" in result.rejection_reasons[0]


def test_partial_patch_is_not_reported_as_verified(tmp_path: Path):
    (tmp_path / "a.tf").write_text('resource "x" "a" {}\n', encoding="utf-8")
    (tmp_path / "b.tf").write_text('resource "x" "b" {}\n', encoding="utf-8")
    baseline = normalize_and_deduplicate([
        Finding(tool="trivy", rule_id="A", title="first", file_path="a.tf"),
        Finding(tool="trivy", rule_id="B", title="second", file_path="b.tf"),
    ])
    proposal = PatchProposal(edits=[{
        "file_path": "a.tf", "mode": "full_file", "replacement_content": 'resource "x" "a" { fixed = true }\n'
    }])
    result = verify_proposal_in_sandbox(
        repo_root=tmp_path,
        proposal=proposal,
        baseline_findings=baseline,
        original_contents={"a.tf": (tmp_path / "a.tf").read_text(), "b.tf": (tmp_path / "b.tf").read_text()},
        config=VanguardConfig(),
        iteration=1,
        allowed_files={"a.tf", "b.tf"},
        rescan_fn=lambda _root: [baseline[1]],
    )
    assert result.accepted is False
    assert any("unresolved" in reason for reason in result.rejection_reasons)


def test_llm_excludes_sensitive_paths_and_redacts_common_secret_formats(tmp_path: Path):
    assert is_llm_path_excluded("infra/.env.prod", VanguardConfig().llm.exclude_paths)
    text = "AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\nTOKEN=secret-value-123456\n" \
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturevalue123\n" \
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    redacted = redact_secrets(text)
    assert "AKIA1234567890ABCDEF" not in redacted
    assert "secret-value-123456" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "BEGIN PRIVATE KEY-----\nabc" not in redacted


def test_remediation_skips_configured_sensitive_file(tmp_path: Path):
    secret_file = tmp_path / ".env"
    secret_file.write_text("TOKEN=top-secret-value\n", encoding="utf-8")
    finding = Finding(tool="trivy", rule_id="X", title="config issue", file_path=".env")
    outcome = run_remediation_loop(tmp_path, [finding], VanguardConfig(), ScriptedMockClient([]))
    assert outcome.status == "no_fixable_findings"
    assert outcome.skipped_paths == [".env"]

