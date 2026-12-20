"""Tests for Kubescape adapter, Prowler adapter, and vanguard-mcp JSON-RPC server."""

import json
from pathlib import Path

from vanguard.mcp_server import handle_request
from vanguard.models import Category, Finding, Severity
from vanguard.normalizer import normalize_and_deduplicate
from vanguard.scanners.kubescape import KubescapeAdapter
from vanguard.scanners.prowler import ProwlerAdapter

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent


def test_kubescape_parser_and_dedup():
    raw = (FIXTURES / "kubescape.json").read_text(encoding="utf-8")
    findings = KubescapeAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 1
    assert findings[0].rule_id == "C-0057"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].resource == "Pod/demo-privileged-pod"

    trivy_dup = Finding(
        tool="trivy",
        rule_id="KSV017",
        title="Privileged container",
        severity=Severity.HIGH,
        category=Category.KUBERNETES,
        file_path="examples/vulnerable-infra/pod.yaml",
        resource="Pod/demo-privileged-pod",
    )
    merged = normalize_and_deduplicate([findings[0], trivy_dup])
    assert len(merged) == 1
    assert merged[0].canonical_id == "K8S-PRIVILEGED"
    assert set(merged[0].tools) == {"kubescape", "trivy"}


def test_prowler_parser_skips_pass():
    raw = (FIXTURES / "prowler.json").read_text(encoding="utf-8")
    findings = ProwlerAdapter().parse_output(raw, "", REPO_ROOT)
    assert len(findings) == 1
    assert findings[0].rule_id == "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
    assert findings[0].category == Category.NETWORK
    merged = normalize_and_deduplicate(findings)
    assert merged[0].canonical_id == "NET-PUBLIC-SSH"


def test_mcp_initialize_and_tools_list():
    init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None
    assert init["result"]["serverInfo"]["name"] == "vanguard-mcp"

    assert handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    listing = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert listing is not None
    names = {t["name"] for t in listing["result"]["tools"]}
    assert {"vanguard_scan", "vanguard_verify_patch", "vanguard_list_waivers", "vanguard_classify_risk"} <= names


def test_mcp_classify_risk_and_verify_anti_bypass(tmp_path: Path):
    resp = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "vanguard_classify_risk",
                "arguments": {"category": "network", "severity": "HIGH", "environment": "prod"},
            },
        }
    )
    assert resp is not None
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["action_tier"] == "needs-security-review"

    (tmp_path / "pod.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n", encoding="utf-8")
    bad_patch = handle_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "vanguard_verify_patch",
                "arguments": {
                    "target": str(tmp_path),
                    "edits": [
                        {
                            "file_path": "pod.yaml",
                            "mode": "full_file",
                            "replacement_content": "# trivy:ignore:KSV017\napiVersion: v1\nkind: Pod\n",
                        }
                    ],
                },
            },
        }
    )
    assert bad_patch is not None
    assert bad_patch["result"]["isError"] is True
    assert "Anti-bypass" in bad_patch["result"]["content"][0]["text"]
