"""Uploader client for sending ScanReport JSON or SARIF 2.1.0 to the VanguardAgent Dashboard."""

from __future__ import annotations

import os
from typing import Any

import httpx

from vanguard.models import ScanReport


def upload_payload(
    url: str,
    payload: dict[str, Any],
    token: str | None = None,
    org: str = "default",
    repo: str | None = None,
    environment: str = "dev",
    branch: str = "",
    commit_sha: str = "",
    pr_number: int | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """POST a ScanReport JSON or SARIF 2.1.0 payload to `/api/v1/ingest`."""
    is_sarif = payload.get("version") == "2.1.0" and "runs" in payload
    envelope: dict[str, Any] = {
        "org": org,
        "repo": repo or payload.get("target") or "unknown-repo",
        "environment": environment,
        "branch": branch,
        "commit_sha": commit_sha,
        "pr_number": pr_number,
    }
    if is_sarif:
        envelope["sarif"] = payload
    else:
        envelope["report"] = payload

    auth_token = token or os.getenv("VANGUARD_DASHBOARD_TOKEN") or ""
    headers = {"Content-Type": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, json=envelope, headers=headers)
        resp.raise_for_status()
        return resp.json()


def upload_scan_report(
    url: str,
    report: ScanReport,
    token: str | None = None,
    org: str = "default",
    repo: str | None = None,
    branch: str = "",
    commit_sha: str = "",
    pr_number: int | None = None,
) -> dict[str, Any]:
    return upload_payload(
        url=url,
        payload=report.model_dump(mode="json"),
        token=token,
        org=org,
        repo=repo or os.getenv("GITHUB_REPOSITORY") or report.target,
        environment=report.environment,
        branch=branch or os.getenv("GITHUB_REF_NAME", ""),
        commit_sha=commit_sha or os.getenv("GITHUB_SHA", ""),
        pr_number=pr_number,
    )
