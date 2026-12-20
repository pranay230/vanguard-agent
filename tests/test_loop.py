"""Tests for the closed-loop Scan -> Patch -> Re-Verify orchestrator."""

from pathlib import Path

from vanguard.agent.llm import ScriptedMockClient
from vanguard.agent.loop import run_remediation_loop
from vanguard.config import VanguardConfig
from vanguard.models import ActionTier, Category, Finding, Severity
from vanguard.normalizer import normalize_and_deduplicate


def test_loop_rejects_bypass_then_accepts_verified_fix(tmp_path: Path):
    pod_file = tmp_path / "pod.yaml"
    pod_file.write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n"
        "    - name: web\n      image: nginx:1.27\n      securityContext:\n"
        "        privileged: true\n",
        encoding="utf-8",
    )

    baseline = normalize_and_deduplicate(
        [
            Finding(
                tool="conftest",
                rule_id="VGD-K8S-001",
                title="privileged container",
                severity=Severity.HIGH,
                category=Category.KUBERNETES,
                file_path="pod.yaml",
                resource="Pod/app",
                action_tier=ActionTier.AUTO_PATCH_PR,
            )
        ]
    )

    # Attempt 1 tries to cheat with trivy:ignore -> rejected by anti-bypass guard.
    attempt_1 = {
        "rationale": "skip check",
        "addressed_fingerprints": [baseline[0].fingerprint],
        "edits": [
            {
                "file_path": "pod.yaml",
                "mode": "full_file",
                "replacement_content": "# trivy:ignore:KSV017\n" + pod_file.read_text(encoding="utf-8"),
            }
        ],
    }

    # Attempt 2 properly sets privileged: false -> accepted.
    fixed_yaml = pod_file.read_text(encoding="utf-8").replace("privileged: true", "privileged: false")
    attempt_2 = {
        "rationale": "Disable privileged mode on container web.",
        "addressed_fingerprints": [baseline[0].fingerprint],
        "edits": [
            {
                "file_path": "pod.yaml",
                "mode": "full_file",
                "replacement_content": fixed_yaml,
            }
        ],
    }

    def fake_rescan(sandbox: Path) -> list[Finding]:
        text = (sandbox / "pod.yaml").read_text(encoding="utf-8")
        if "privileged: true" in text:
            return baseline
        return []

    cfg = VanguardConfig(max_iterations=3)
    client = ScriptedMockClient([attempt_1, attempt_2])
    outcome = run_remediation_loop(tmp_path, baseline, cfg, client, rescan_fn=fake_rescan)

    assert outcome.status == "verified"
    assert outcome.iterations_used == 2
    assert len(outcome.history) == 2
    assert outcome.history[0].accepted is False
    assert any("Anti-bypass" in r for r in outcome.history[0].rejection_reasons)
    assert outcome.history[1].accepted is True
    assert "-        privileged: true" in outcome.diff
    assert "+        privileged: false" in outcome.diff
    # Verify retry prompt received rejection feedback from attempt 1.
    assert "REJECTED" in client.calls[1][1]


def test_loop_skips_alert_only_secrets(tmp_path: Path):
    secret = Finding(
        tool="gitleaks",
        rule_id="aws-access-key",
        title="secret",
        severity=Severity.CRITICAL,
        category=Category.SECRET,
        file_path="a.env",
        is_secret=True,
        action_tier=ActionTier.ALERT_ONLY,
    )
    client = ScriptedMockClient([])
    outcome = run_remediation_loop(tmp_path, [secret], VanguardConfig(), client)
    assert outcome.status == "no_fixable_findings"
    assert len(client.calls) == 0


def test_loop_rejects_regression(tmp_path: Path):
    tf_file = tmp_path / "main.tf"
    tf_file.write_text('resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n', encoding="utf-8")
    baseline = normalize_and_deduplicate(
        [
            Finding(
                tool="trivy",
                rule_id="AVD-AWS-0088",
                title="missing encryption",
                severity=Severity.HIGH,
                category=Category.ENCRYPTION,
                file_path="main.tf",
                resource="aws_s3_bucket.b",
            )
        ]
    )
    proposal = {
        "rationale": "attempted fix",
        "addressed_fingerprints": [baseline[0].fingerprint],
        "edits": [
            {
                "file_path": "main.tf",
                "mode": "full_file",
                "replacement_content": 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  acl = "public-read"\n}\n',
            }
        ],
    }

    def rescan_with_regression(sandbox: Path) -> list[Finding]:
        return [
            Finding(
                tool="trivy",
                rule_id="AVD-AWS-0086",
                title="public ACL",
                severity=Severity.CRITICAL,
                category=Category.PUBLIC_EXPOSURE,
                file_path="main.tf",
                resource="aws_s3_bucket.b",
            )
        ]

    cfg = VanguardConfig(max_iterations=1)
    client = ScriptedMockClient([proposal])
    outcome = run_remediation_loop(tmp_path, baseline, cfg, client, rescan_fn=rescan_with_regression)
    assert outcome.status == "exhausted"
    assert len(outcome.history[0].new_regressions) == 1
