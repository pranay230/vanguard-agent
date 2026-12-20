"""Lightweight MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.

Exposes VanguardAgent's deterministic scanning, patch verification, waiver inspection,
and risk-tiering capabilities to MCP-compatible AI agents (Claude Desktop, Cursor,
Antigravity, etc.) with zero extra dependencies.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from vanguard import __version__
from vanguard.agent.verifier import verify_proposal_in_sandbox
from vanguard.cli import execute_scan
from vanguard.config import load_config
from vanguard.models import Category, FileEdit, Finding, PatchProposal, Severity
from vanguard.risk import classify_action_tier
from vanguard.waivers import load_waivers

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "vanguard_scan",
        "description": "Scan a target repository or directory using all configured VanguardAgent scanners (Trivy, Checkov, Conftest, Kyverno, Gitleaks, TFLint, Kubescape, optional Prowler) and return normalized, deduplicated findings with risk tiers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Directory or file path to scan.", "default": "."},
                "environment": {"type": "string", "enum": ["dev", "staging", "prod"], "default": "dev"},
                "changed_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of changed relative file paths to scope the scan.",
                },
            },
            "required": [],
        },
    },
    {
        "name": "vanguard_verify_patch",
        "description": "Verify a proposed security patch inside an isolated temp sandbox. Enforces anti-suppression checks (blocks # checkov:skip, # trivy:ignore, etc.), policy-edit lock, path containment, syntax validation, and full scanner re-scan regression checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Repository root path."},
                "edits": {
                    "type": "array",
                    "description": "List of file edits to verify.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "replacement_content": {"type": "string"},
                            "original_excerpt": {"type": "string"},
                            "mode": {"type": "string", "enum": ["full_file", "replace_excerpt"], "default": "full_file"},
                        },
                        "required": ["file_path", "replacement_content"],
                    },
                },
                "rationale": {"type": "string", "default": ""},
            },
            "required": ["target", "edits"],
        },
    },
    {
        "name": "vanguard_list_waivers",
        "description": "List configured time-bound risk waivers and whether each waiver is active or expired.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "."},
            },
        },
    },
    {
        "name": "vanguard_classify_risk",
        "description": "Return the VanguardAgent HITL action tier (auto-patch-pr | needs-security-review | alert-only) for a finding category, severity, and target environment.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "description": "Finding category (e.g., network, iam, encryption, secret, kubernetes)."},
                "severity": {"type": "string", "default": "MEDIUM"},
                "environment": {"type": "string", "default": "dev"},
                "is_secret": {"type": "boolean", "default": False},
            },
            "required": ["category"],
        },
    },
]


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, indent=2) if not isinstance(payload, str) else payload
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "vanguard_scan":
        target = Path(str(arguments.get("target") or ".")).resolve()
        cfg = load_config(repo_root=target)
        if arguments.get("environment"):
            cfg.environment = str(arguments["environment"])
        changed = arguments.get("changed_files")
        report = execute_scan(target, cfg, changed_files=changed)
        return _tool_result(report.model_dump(mode="json"), is_error=report.failed_coverage)

    if name == "vanguard_verify_patch":
        from vanguard.agent.patcher import _is_safe_relative_path

        target = Path(str(arguments["target"])).resolve()
        cfg = load_config(repo_root=target)
        baseline_report = execute_scan(target, cfg)
        if baseline_report.failed_coverage:
            return _tool_result(
                {"error": "Patch verification blocked because baseline scanner coverage is insufficient.", "coverage": baseline_report.coverage},
                is_error=True,
            )
        edits = [FileEdit.model_validate(e) for e in arguments.get("edits", [])]
        proposal = PatchProposal(edits=edits, rationale=str(arguments.get("rationale", "")))
        allowed_files: set[str] = set()
        original_contents: dict[str, str] = {}
        for edit in edits:
            ok, rel = _is_safe_relative_path(edit.file_path, target, None)
            if not ok:
                return _tool_result(f"Patch verification blocked: {rel}", is_error=True)
            edit.file_path = rel
            allowed_files.add(rel)
            p = target / rel
            if p.is_file():
                original_contents[rel] = p.read_text(encoding="utf-8", errors="replace")
        result = verify_proposal_in_sandbox(
            repo_root=target,
            proposal=proposal,
            baseline_findings=baseline_report.findings,
            original_contents=original_contents,
            config=cfg,
            iteration=1,
            allowed_files=allowed_files,
            baseline_scanners={r.scanner for r in baseline_report.scanner_results if r.status == "ok"},
        )
        return _tool_result(
            {
                "verification": result.model_dump(mode="json"),
                "diff": proposal.raw_diff,
            },
            is_error=not result.accepted,
        )

    if name == "vanguard_list_waivers":
        target = Path(str(arguments.get("target") or ".")).resolve()
        cfg = load_config(repo_root=target)
        wf = Path(cfg.waivers_file)
        if not wf.is_absolute():
            wf = target / wf
        waivers = load_waivers(wf)
        return _tool_result(
            [
                {
                    **w.model_dump(mode="json"),
                    "expired": w.is_expired(),
                }
                for w in waivers
            ]
        )

    if name == "vanguard_classify_risk":
        cfg = load_config()
        cat_raw = str(arguments["category"]).strip().lower()
        category = Category(cat_raw) if cat_raw in {c.value for c in Category} else Category.MISCONFIG
        severity = Severity.from_raw(str(arguments.get("severity") or "MEDIUM"))
        env = str(arguments.get("environment") or "dev")
        is_secret = bool(arguments.get("is_secret", False))
        dummy = Finding(
            tool="mcp",
            rule_id="policy-check",
            title="policy-check",
            category=category,
            severity=severity,
            file_path=".",
            is_secret=is_secret,
        )
        tier = classify_action_tier(dummy, cfg.guardrails, env)
        return _tool_result(
            {
                "category": category.value,
                "severity": severity.value,
                "environment": env,
                "is_secret": is_secret,
                "action_tier": tier.value,
            }
        )

    return _tool_result(f"Unknown tool: {name}", is_error=True)


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message; return None for notifications."""
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}

    if method == "notifications/initialized" or req_id is None:
        return None

    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vanguard-mcp", "version": __version__},
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        try:
            res = call_tool(name, arguments)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _tool_result(f"Tool execution error: {exc}", is_error=True),
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Read newline-delimited JSON-RPC messages from stdin and write responses to stdout."""
    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        response = handle_request(req)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vanguard-mcp",
        description="Run VanguardAgent as an MCP JSON-RPC 2.0 server over stdio.",
    )
    parser.parse_args(argv)
    return serve_stdio()


if __name__ == "__main__":
    sys.exit(main())
