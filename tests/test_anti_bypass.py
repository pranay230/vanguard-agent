"""Tests for anti-bypass, path containment, policy-edit lock, and secret redaction."""

from pathlib import Path

from vanguard.agent.patcher import validate_patch_guardrails
from vanguard.agent.prompts import redact_secrets
from vanguard.config import GuardrailConfig
from vanguard.models import FileEdit, PatchProposal


def test_blocks_checkov_skip_suppression(tmp_path: Path):
    orig = 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'
    patched = 'resource "aws_s3_bucket" "b" {\n  # checkov:skip=CKV_AWS_19: ignore\n  bucket = "x"\n}\n'
    proposal = PatchProposal(
        edits=[FileEdit(file_path="main.tf", mode="full_file", replacement_content=patched)]
    )
    violations = validate_patch_guardrails(
        proposal, tmp_path, {"main.tf": orig}, GuardrailConfig(), allowed_files={"main.tf"}
    )
    assert any("Anti-bypass" in v for v in violations)


def test_blocks_trivy_ignore_suppression(tmp_path: Path):
    orig = "image: nginx\n"
    patched = "# trivy:ignore:AVD-KSV-001\nimage: nginx\n"
    proposal = PatchProposal(
        edits=[FileEdit(file_path="pod.yaml", mode="full_file", replacement_content=patched)]
    )
    violations = validate_patch_guardrails(
        proposal, tmp_path, {"pod.yaml": orig}, GuardrailConfig(), allowed_files={"pod.yaml"}
    )
    assert any("Anti-bypass" in v for v in violations)


def test_blocks_path_traversal_and_policy_edit(tmp_path: Path):
    proposal = PatchProposal(
        edits=[
            FileEdit(file_path="../escape.tf", mode="full_file", replacement_content="x"),
            FileEdit(file_path="policies/conftest/net.rego", mode="full_file", replacement_content="package x"),
        ]
    )
    violations = validate_patch_guardrails(
        proposal, tmp_path, {}, GuardrailConfig(), allowed_files=None
    )
    assert any("traversal" in v.lower() for v in violations)
    assert any("policy file" in v.lower() for v in violations)


def test_redacts_secret_values_before_llm():
    sample = (
        'aws_access_key_id = "AKIA1234567890ABCDEF"\n'
        'api_key = "super_secret_token_value_123456"\n'
    )
    redacted = redact_secrets(sample)
    assert "AKIA1234567890ABCDEF" not in redacted
    assert "super_secret_token_value_123456" not in redacted
    assert "[REDACTED]" in redacted
