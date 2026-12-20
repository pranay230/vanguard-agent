"""Unit tests for all 6 MVP scanner adapters."""

from pathlib import Path

from vanguard.detector import detect_targets
from vanguard.models import AssetType, Category, Severity
from vanguard.scanners.checkov import CheckovAdapter
from vanguard.scanners.conftest import ConftestAdapter
from vanguard.scanners.gitleaks import GitleaksAdapter
from vanguard.scanners.kyverno import KyvernoAdapter
from vanguard.scanners.tflint import TFLintAdapter
from vanguard.scanners.trivy import TrivyAdapter

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent


def test_trivy_parser():
    raw = (FIXTURES / "trivy.json").read_text(encoding="utf-8")
    findings = TrivyAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 3
    assert findings[0].rule_id == "AVD-AWS-0107"
    assert findings[1].category == Category.ENCRYPTION
    secret = findings[2]
    assert secret.is_secret is True
    assert secret.secret_redacted is True
    assert secret.category == Category.SECRET


def test_checkov_parser():
    raw = (FIXTURES / "checkov.json").read_text(encoding="utf-8")
    findings = CheckovAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 2
    assert findings[0].rule_id == "CKV_AWS_24"
    assert findings[0].file_path == "examples/vulnerable-infra/main.tf"
    assert findings[1].resource == "aws_s3_bucket.insecure_bucket"


def test_conftest_parser():
    raw = (FIXTURES / "conftest.json").read_text(encoding="utf-8")
    findings = ConftestAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 2
    assert findings[0].rule_id == "VGD-NET-001"
    assert findings[0].category == Category.NETWORK
    assert findings[1].rule_id == "VGD-K8S-001"
    assert findings[1].category == Category.KUBERNETES


def test_kyverno_parser_ignores_pass():
    raw = (FIXTURES / "kyverno.json").read_text(encoding="utf-8")
    findings = KyvernoAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 1
    assert findings[0].rule_id == "disallow-privileged-containers/check-privileged"
    assert findings[0].resource == "Pod/demo-privileged-pod"


def test_gitleaks_parser_redacts():
    raw = (FIXTURES / "gitleaks.json").read_text(encoding="utf-8")
    findings = GitleaksAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 1
    assert findings[0].is_secret is True
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].secret_redacted is True


def test_tflint_parser():
    raw = (FIXTURES / "tflint.json").read_text(encoding="utf-8")
    findings = TFLintAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 1
    assert findings[0].rule_id == "terraform_documented_variables"
    assert findings[0].category == Category.LINT


def test_detector_classifies_vulnerable_demo():
    inv = detect_targets(REPO_ROOT / "examples" / "vulnerable-infra")
    assert inv.has_type(AssetType.TERRAFORM)
    assert inv.has_type(AssetType.KUBERNETES)
    assert inv.has_type(AssetType.DOCKERFILE)
