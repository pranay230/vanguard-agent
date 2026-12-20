"""Minimal GitHub REST API client for posting idempotent PR guardrail comments."""

from __future__ import annotations

import httpx

MARKER = "<!-- vanguard-agent-report -->"


def post_or_update_pr_comment(
    repo: str,
    pr_number: int,
    token: str,
    body_markdown: str,
) -> dict:
    """Create or update a single VanguardAgent comment on a GitHub Pull Request."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    base = f"https://api.github.com/repos/{repo}"
    payload_body = f"{MARKER}\n{body_markdown}"

    with httpx.Client(timeout=30.0) as client:
        existing_resp = client.get(f"{base}/issues/{pr_number}/comments", headers=headers)
        existing_resp.raise_for_status()
        for comment in existing_resp.json():
            if MARKER in str(comment.get("body", "")):
                update_resp = client.patch(
                    f"{base}/issues/comments/{comment['id']}",
                    headers=headers,
                    json={"body": payload_body},
                )
                update_resp.raise_for_status()
                return update_resp.json()

        create_resp = client.post(
            f"{base}/issues/{pr_number}/comments",
            headers=headers,
            json={"body": payload_body},
        )
        create_resp.raise_for_status()
        return create_resp.json()
