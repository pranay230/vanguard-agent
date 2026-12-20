# MCP Integration Guide (`vanguard-mcp`)

`vanguard-mcp` exposes VanguardAgent's deterministic scanning, sandbox verification, waiver lookup, and risk-tiering tools over the **Model Context Protocol (JSON-RPC 2.0 via stdio)** with zero extra dependencies.

## Client Configuration

Add this entry to your MCP client config (Claude Desktop, Cursor, Antigravity, etc.):

```json
{
  "mcpServers": {
    "vanguard": {
      "command": "vanguard-mcp"
    }
  }
}
```

If using a project virtualenv on Windows, point `command` to the full path:
```json
{
  "mcpServers": {
    "vanguard": {
      "command": "C:\\VanguardAgent\\.venv\\Scripts\\vanguard-mcp.exe"
    }
  }
}
```

## Exposed Tools

| Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `vanguard_scan` | Scan a directory/PR diff and return normalized, deduplicated findings with risk tiers. | `target`, `environment`, `changed_files` |
| `vanguard_verify_patch` | Verify proposed edits in an isolated temp sandbox (anti-suppression, syntax check, re-scan, regression check). | `target`, `edits[]`, `rationale` |
| `vanguard_list_waivers` | Inspect configured waivers and whether each is active or expired. | `target` |
| `vanguard_classify_risk` | Return HITL action tier (`auto-patch-pr`, `needs-security-review`, `alert-only`). | `category`, `severity`, `environment`, `is_secret` |

## Security Model
- Never executes arbitrary shell commands from tool arguments (`shell=False` always).
- `vanguard_verify_patch` writes only to an isolated temp sandbox copy — it never mutates the caller's repository.
- Patch verification refuses to pass if baseline scanners do not successfully run again, or if any baseline finding remains unresolved.
- `vanguard_scan` returns an MCP tool error when any detected asset type has no successful relevant scanner.
- Scan and patch paths must stay inside the target root; outside-root changed-file paths and symlink targets are rejected.
- Any edit containing suppression annotations (`# checkov:skip`, `# trivy:ignore`, `# tfsec:ignore`, `gitleaks:allow`, `nosec`) or touching `policies/` returns `isError: true`.
