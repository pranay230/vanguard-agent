"""Tests for the Org Security Posture Dashboard store, API, auth, SARIF ingest, and UI."""

from pathlib import Path
from argparse import Namespace

import pytest
from fastapi.testclient import TestClient

from vanguard.dashboard.api import create_app
from vanguard.dashboard.db import DashboardStore
from vanguard.cli import cmd_dashboard


def _sample_report(findings: list[dict], env: str = "prod") -> dict:
    return {
        "org": "netblings",
        "repo": "pranay230/infra",
        "environment": env,
        "branch": "main",
        "commit_sha": "abc123",
        "report": {
            "target": "infra",
            "environment": env,
            "raw_finding_count": len(findings) + 1,
            "failed_threshold": any(f["severity"] in {"CRITICAL", "HIGH"} for f in findings),
            "scanner_results": [{"scanner": "trivy", "status": "ok", "findings": findings}],
            "findings": findings,
            "waived_findings": [],
        },
    }


def test_lifecycle_open_fixed_regressed_and_score(tmp_path: Path):
    store = DashboardStore(tmp_path / "dash.db")
    f_ssh = {
        "fingerprint": "fp-ssh-1",
        "canonical_id": "NET-PUBLIC-INGRESS",
        "rule_ids": ["AWS-0107"],
        "tools": ["trivy"],
        "severity": "HIGH",
        "category": "network",
        "title": "Open SSH",
        "file_path": "main.tf",
        "start_line": 12,
        "resource": "aws_security_group.open_ssh",
        "action_tier": "needs-security-review",
    }
    f_enc = {
        "fingerprint": "fp-enc-1",
        "canonical_id": "ENC-S3-KMS",
        "rule_ids": ["AWS-0132"],
        "tools": ["trivy"],
        "severity": "MEDIUM",
        "category": "encryption",
        "title": "Missing CMK",
        "file_path": "main.tf",
        "start_line": 16,
        "resource": "aws_s3_bucket.b",
        "action_tier": "auto-patch-pr",
    }

    r1 = store.ingest_report(_sample_report([f_ssh, f_enc]))
    assert r1["opened"] == 2 and r1["fixed"] == 0 and r1["regressed"] == 0
    s1 = r1["posture_score"]

    # Fix SSH finding -> score improves, status=fixed, MTTR computed.
    r2 = store.ingest_report(_sample_report([f_enc]))
    assert r2["fixed"] == 1 and r2["posture_score"] > s1
    ov = store.get_overview("netblings")
    assert ov["status_counts"]["fixed"] == 1
    assert ov["mttr_hours"] is not None

    # Re-introduce SSH finding -> status=regressed.
    r3 = store.ingest_report(_sample_report([f_ssh, f_enc]))
    assert r3["regressed"] == 1
    regressed = store.list_findings(status="regressed")
    assert len(regressed) == 1 and regressed[0]["canonical_id"] == "NET-PUBLIC-INGRESS"


def test_api_endpoints_sarif_and_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VANGUARD_DASHBOARD_API_KEY", "secret-token")
    app = create_app(tmp_path / "api.db")
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert "VanguardAgent Security Posture Dashboard" in client.get("/").text

    sarif_payload = {
        "org": "netblings",
        "repo": "pranay230/k8s",
        "environment": "staging",
        "sarif": {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "VanguardAgent", "rules": []}},
                    "results": [
                        {
                            "ruleId": "K8S-PRIVILEGED",
                            "level": "error",
                            "message": {"text": "Privileged container"},
                            "partialFingerprints": {"vanguardFingerprint/v1": "fp-k8s-1"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "pod.yaml"},
                                        "region": {"startLine": 8},
                                    }
                                }
                            ],
                            "properties": {"severity": "HIGH", "category": "kubernetes", "tools": ["trivy"]},
                        }
                    ],
                }
            ],
        },
    }

    # Missing token rejected
    assert client.post("/api/v1/ingest", json=sarif_payload).status_code == 401
    # Bad token rejected
    assert client.post("/api/v1/ingest", json=sarif_payload, headers={"Authorization": "Bearer wrong"}).status_code == 401
    # Valid token accepted
    ok = client.post("/api/v1/ingest", json=sarif_payload, headers={"Authorization": "Bearer secret-token"})
    assert ok.status_code == 200
    assert ok.json()["active_count"] == 1

    auth = {"Authorization": "Bearer secret-token"}
    assert len(client.get("/api/v1/repos", headers=auth).json()) == 1
    assert len(client.get("/api/v1/findings?severity=HIGH", headers=auth).json()) == 1
    assert len(client.get("/api/v1/trends", headers=auth).json()) == 1
    assert client.get("/api/v1/overview", headers=auth).json()["repo_count"] == 1


def test_database_tokens_are_required_scoped_and_role_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("VANGUARD_DASHBOARD_API_KEY", raising=False)
    app = create_app(tmp_path / "token.db")
    app.state.store.create_token("team-a", "ingest-a", role="ingest")
    app.state.store.create_token("team-a", "admin-a", role="admin")
    client = TestClient(app)
    payload = {"org": "team-a", "repo": "team-a/service", "report": {"findings": []}}

    assert client.post("/api/v1/ingest", json=payload).status_code == 401
    assert client.get("/api/v1/repos").status_code == 401
    assert client.post(
        "/api/v1/ingest", json={**payload, "org": "team-b"},
        headers={"Authorization": "Bearer ingest-a"},
    ).status_code == 403
    assert client.post(
        "/api/v1/ingest", json=payload, headers={"Authorization": "Bearer ingest-a"}
    ).status_code == 200
    assert client.get("/api/v1/repos", headers={"Authorization": "Bearer ingest-a"}).status_code == 403
    assert client.get("/api/v1/repos", headers={"Authorization": "Bearer admin-a"}).status_code == 200


def test_dashboard_refuses_nonlocal_bind_without_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("VANGUARD_DASHBOARD_API_KEY", raising=False)
    args = Namespace(host="0.0.0.0", port=8000, db=str(tmp_path / "open.db"))
    assert cmd_dashboard(args) == 2
