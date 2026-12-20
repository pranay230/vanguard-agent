"""Markdown report renderer for CLI output and GitHub PR comments."""

from __future__ import annotations

from vanguard.models import ScanReport


def render_markdown_report(report: ScanReport) -> str:
    lines: list[str] = [
        "# VanguardAgent Security Guardrail Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Environment:** `{report.environment}`",
        f"- **Raw findings:** {report.raw_finding_count} → **Deduplicated active:** {len(report.findings)} (waived: {len(report.waived_findings)})",
        f"- **Threshold gate:** {'FAILED' if report.failed_threshold else 'PASSED'}",
        f"- **Scanner coverage gate:** {'FAILED' if report.failed_coverage else 'PASSED'}",
        "",
    ]
    if report.new_findings is not None:
        lines.insert(4, f"- **Baseline:** {len(report.new_findings)} new of {len(report.findings)} active findings")

    if report.expired_waivers:
        lines.extend(
            [
                "> **Warning:** Expired waivers were ignored: "
                + ", ".join(f"`{w}`" for w in report.expired_waivers),
                "",
            ]
        )

    lines.extend(
        [
            "## Scanner Coverage",
            "",
            "| Scanner | Status | Raw Findings | Duration (s) | Details |",
            "| :--- | :--- | ---: | ---: | :--- |",
        ]
    )
    for res in report.scanner_results:
        lines.append(
            f"| `{res.scanner}` | {res.status} | {len(res.findings)} | {res.duration_seconds:.2f} | {res.message} |"
        )
    lines.append("")

    if report.findings:
        lines.extend(
            [
                "## Active Findings",
                "",
                "| Severity | ID / Canonical | Tools | File | Resource | Action Tier | Summary |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            id_label = f.canonical_id or f.rule_id
            tools_label = ", ".join(f.tools)
            loc = f"`{f.file_path}:{f.start_line}`"
            res = f"`{f.resource}`" if f.resource else "-"
            summary = f.title.replace("|", "\\|")
            lines.append(
                f"| **{f.severity.value}** | `{id_label}` | {tools_label} | {loc} | {res} | `{f.action_tier.value}` | {summary} |"
            )
        lines.append("")
    else:
        lines.extend(["No active security findings detected.", ""])

    if report.loop_outcome is not None:
        outcome = report.loop_outcome
        lines.extend(
            [
                "## Closed-Loop Remediation Summary",
                "",
                f"- **Status:** `{outcome.status}`",
                f"- **Iterations used:** {outcome.iterations_used}",
            ]
        )
        if outcome.verification:
            v = outcome.verification
            lines.append(
                f"- **Findings delta:** {v.before_count} → {v.after_count} "
                f"(resolved: {len(v.resolved_fingerprints)}, regressions: {len(v.new_regressions)})"
            )
        if outcome.accepted_proposal and outcome.accepted_proposal.rationale:
            lines.append(f"- **Rationale:** {outcome.accepted_proposal.rationale}")
        if outcome.diff:
            lines.extend(["", "```diff", outcome.diff.rstrip(), "```"])
        lines.append("")

    return "\n".join(lines)
