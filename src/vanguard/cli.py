"""Command-line interface for VanguardAgent."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from vanguard.agent.llm import build_llm_client
from vanguard.agent.loop import run_remediation_loop
from vanguard.agent.policy_gen import generate_policy
from vanguard.config import VanguardConfig, load_config
from vanguard.detector import detect_targets
from vanguard.models import AssetType, ScanReport, Severity
from vanguard.normalizer import normalize_and_deduplicate, severity_meets_threshold
from vanguard.reporters.dashboard import upload_payload, upload_scan_report
from vanguard.reporters.github_pr import post_or_update_pr_comment
from vanguard.reporters.markdown import render_markdown_report
from vanguard.reporters.sarif import render_sarif_json
from vanguard.risk import enrich_risk_tiers
from vanguard.scanners import run_scanners
from vanguard.waivers import apply_waivers, load_waivers

console = Console()

_SECURITY_SCANNERS_BY_ASSET = {
    AssetType.TERRAFORM: {"trivy", "checkov", "conftest"},
    AssetType.TERRAFORM_PLAN: {"conftest"},
    AssetType.KUBERNETES: {"trivy", "checkov", "conftest", "kyverno", "kubescape"},
    AssetType.HELM: {"trivy", "checkov"},
    AssetType.DOCKERFILE: {"trivy", "checkov", "conftest"},
    AssetType.CLOUDFORMATION: {"trivy", "checkov"},
    AssetType.GENERAL: {"gitleaks"},
}


def execute_scan(
    target: Path,
    config: VanguardConfig,
    changed_files: list[str] | None = None,
) -> ScanReport:
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")
    if not (target.is_dir() or target.is_file()):
        raise ValueError(f"Scan target is not a regular file or directory: {target}")
    inventory = detect_targets(target, changed_files=changed_files)
    scanner_results = run_scanners(inventory, config)
    raw_findings = [f for r in scanner_results for f in r.findings]
    deduped = normalize_and_deduplicate(raw_findings)

    waiver_file = Path(config.waivers_file)
    if not waiver_file.is_absolute():
        waiver_file = target / waiver_file
    waivers = load_waivers(waiver_file)
    active, waived, expired = apply_waivers(deduped, waivers)
    tiered = enrich_risk_tiers(active, config.guardrails, config.environment)

    failed_threshold = any(
        severity_meets_threshold(f.severity, config.fail_on_severity) for f in tiered
    )
    succeeded = {r.scanner for r in scanner_results if r.status == "ok"}
    coverage = {
        asset.value: (
            "covered"
            if succeeded & _SECURITY_SCANNERS_BY_ASSET.get(asset, set())
            else "uncovered"
        )
        for asset, paths in inventory.files_by_type.items()
        if paths
    }

    return ScanReport(
        target=str(target),
        environment=config.environment,
        scanner_results=scanner_results,
        raw_finding_count=len(raw_findings),
        findings=tiered,
        waived_findings=waived,
        expired_waivers=expired,
        coverage=coverage,
        failed_coverage=any(value == "uncovered" for value in coverage.values()),
        failed_threshold=failed_threshold,
    )


def _write_outputs(report: ScanReport, args: argparse.Namespace) -> None:
    if args.markdown_out:
        Path(args.markdown_out).write_text(render_markdown_report(report), encoding="utf-8")
    if args.sarif_out:
        Path(args.sarif_out).write_text(render_sarif_json(report), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(report.model_dump_json(indent=2), encoding="utf-8")


def _print_summary(report: ScanReport) -> None:
    table = Table(title=f"VanguardAgent Scan — {report.target}")
    table.add_column("Scanner")
    table.add_column("Status")
    table.add_column("Raw", justify="right")
    table.add_column("Details")
    for res in report.scanner_results:
        table.add_row(res.scanner, res.status, str(len(res.findings)), res.message)
    console.print(table)
    console.print(
        f"[bold]Raw:[/bold] {report.raw_finding_count}  "
        f"[bold]Active (deduped):[/bold] {len(report.findings)}  "
        f"[bold]Waived:[/bold] {len(report.waived_findings)}"
    )
    if report.coverage:
        console.print("Coverage: " + ", ".join(f"{name}={status}" for name, status in sorted(report.coverage.items())))
    if report.new_findings is not None:
        console.print(f"Baseline: {len(report.new_findings)} new finding(s) of {len(report.findings)} active.")
    if report.failed_coverage:
        console.print("[bold red]Coverage incomplete: at least one detected asset type has no successful security scanner.[/bold red]")
    if report.findings:
        ft = Table(title="Active Findings")
        ft.add_column("Severity")
        ft.add_column("ID")
        ft.add_column("Tools")
        ft.add_column("Location")
        ft.add_column("Tier")
        ft.add_column("Summary")
        for f in report.findings:
            ft.add_row(
                f.severity.value,
                f.canonical_id or f.rule_id,
                ", ".join(f.tools),
                f"{f.file_path}:{f.start_line}",
                f.action_tier.value,
                f.title,
            )
        console.print(ft)


def _add_common_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", default=".", help="Target directory or file.")
    parser.add_argument("--config", help="Path to .vanguard/config.yaml.")
    parser.add_argument("--env", dest="environment", help="Override environment (dev|staging|prod).")
    parser.add_argument("--fail-on", dest="fail_on", help="Fail severity threshold.")
    parser.add_argument("--changed-files", nargs="*", help="Restrict scan to specific relative changed files.")
    parser.add_argument("--baseline", help="Previous Vanguard JSON ScanReport or SARIF file; gate only on new findings.")
    parser.add_argument("--markdown-out", help="Write Markdown report to file.")
    parser.add_argument("--sarif-out", help="Write SARIF 2.1.0 report to file.")
    parser.add_argument("--json-out", help="Write full JSON report to file.")
    parser.add_argument("--post-pr-comment", action="store_true", help="Post report comment to GitHub PR.")
    parser.add_argument("--repo", help="GitHub repo (owner/name) for PR comment or dashboard.")
    parser.add_argument("--pr-number", type=int, help="GitHub PR number.")
    parser.add_argument("--upload-url", help="POST scan report JSON to dashboard /api/v1/ingest URL.")
    parser.add_argument("--org", default="default", help="Organization slug for dashboard upload.")
    parser.add_argument("--branch", default="", help="Git branch name for dashboard upload.")
    parser.add_argument("--commit-sha", dest="commit_sha", default="", help="Git commit SHA for dashboard upload.")


def _apply_overrides(cfg: VanguardConfig, args: argparse.Namespace) -> VanguardConfig:
    if getattr(args, "environment", None):
        cfg.environment = args.environment
    if getattr(args, "fail_on", None):
        cfg.fail_on_severity = Severity.from_raw(args.fail_on)
    if getattr(args, "provider", None):
        cfg.llm.provider = args.provider
    if getattr(args, "model", None):
        cfg.llm.model = args.model
    if getattr(args, "max_iterations", None):
        cfg.max_iterations = args.max_iterations
    return cfg


def _maybe_post_comment(report: ScanReport, args: argparse.Namespace) -> None:
    if args.post_pr_comment:
        token = os.getenv("GITHUB_TOKEN")
        repo = args.repo or os.getenv("GITHUB_REPOSITORY")
        if not token or not repo or not args.pr_number:
            console.print("[yellow]Skipping PR comment: requires GITHUB_TOKEN, --repo, and --pr-number.[/yellow]")
        else:
            post_or_update_pr_comment(repo, args.pr_number, token, render_markdown_report(report))

    if getattr(args, "upload_url", None):
        res = upload_scan_report(
            url=args.upload_url,
            report=report,
            org=args.org,
            repo=args.repo,
            branch=args.branch,
            commit_sha=args.commit_sha,
            pr_number=args.pr_number,
        )
        console.print(
            f"[green]Uploaded scan {res.get('scan_id')} to dashboard "
            f"(score={res.get('posture_score')}, opened={res.get('opened')}, "
            f"fixed={res.get('fixed')}, regressed={res.get('regressed')}).[/green]"
        )


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    cfg = _apply_overrides(load_config(args.config, repo_root=target), args)
    report = execute_scan(target, cfg, changed_files=args.changed_files)
    if args.baseline:
        from vanguard.baseline import apply_baseline

        apply_baseline(report, Path(args.baseline), cfg.fail_on_severity)
    _write_outputs(report, args)
    _print_summary(report)
    _maybe_post_comment(report, args)
    if report.failed_coverage:
        return 2
    return 1 if report.failed_threshold else 0


def cmd_fix(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    cfg = _apply_overrides(load_config(args.config, repo_root=target), args)
    report = execute_scan(target, cfg, changed_files=args.changed_files)
    if args.baseline:
        from vanguard.baseline import apply_baseline

        apply_baseline(report, Path(args.baseline), cfg.fail_on_severity)
    candidates = report.new_findings if report.new_findings is not None else report.findings
    from vanguard.agent.prompts import is_llm_path_excluded

    has_patchable_findings = any(
        not f.is_secret
        and f.action_tier.value != "alert-only"
        and not is_llm_path_excluded(f.file_path, cfg.llm.exclude_paths)
        for f in candidates
    )
    if has_patchable_findings and not report.failed_coverage:
        llm = build_llm_client(cfg.llm)
        outcome = run_remediation_loop(
            target,
            candidates,
            cfg,
            llm,
            baseline_scanners={r.scanner for r in report.scanner_results if r.status == "ok"},
        )
        report.loop_outcome = outcome
        if args.patch_out and outcome.diff:
            Path(args.patch_out).write_text(outcome.diff, encoding="utf-8")
        if args.apply and outcome.status == "verified" and outcome.accepted_proposal:
            from vanguard.agent.patcher import _is_safe_relative_path

            safe_paths = []
            allowed = {edit.file_path.replace("\\", "/").removeprefix("./") for edit in outcome.accepted_proposal.edits}
            for edit in outcome.accepted_proposal.edits:
                ok, normalized = _is_safe_relative_path(edit.file_path, target, allowed)
                if not ok:
                    console.print(f"[red]Refusing to apply patch: {normalized}[/red]")
                    return 2
                safe_paths.append((edit, normalized))
            for edit, rel in safe_paths:
                dest = target / rel
                if edit.mode == "full_file":
                    dest.write_text(edit.replacement_content, encoding="utf-8")
                else:
                    orig = dest.read_text(encoding="utf-8")
                    dest.write_text(orig.replace(edit.original_excerpt, edit.replacement_content, 1), encoding="utf-8")
            console.print(f"[green]Applied verified patch to {len(outcome.accepted_proposal.edits)} file(s).[/green]")
        elif outcome.status == "verified":
            console.print("[green]Verified patch ready (dry-run; pass --apply or --patch-out).[/green]")
        else:
            console.print(f"[yellow]Remediation loop ended with status: {outcome.status}[/yellow]")

    _write_outputs(report, args)
    _print_summary(report)
    _maybe_post_comment(report, args)
    if report.failed_coverage:
        return 2
    return 0 if (report.loop_outcome and report.loop_outcome.status == "verified") else (1 if report.failed_threshold else 0)


def cmd_policy_gen(args: argparse.Namespace) -> int:
    cfg = _apply_overrides(load_config(args.config), args)
    llm = build_llm_client(cfg.llm)
    out_dir = Path(args.output_dir) if args.output_dir else None
    result = generate_policy(
        args.requirement, llm, engine=args.engine, output_dir=out_dir,
        require_validation=args.require_validation,
    )
    console.print(json.dumps(result, indent=2))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from vanguard.mcp_server import serve_stdio

    return serve_stdio()


def cmd_upload(args: argparse.Namespace) -> int:
    path = Path(args.report_file)
    payload = json.loads(path.read_text(encoding="utf-8"))
    res = upload_payload(
        url=args.url,
        payload=payload,
        org=args.org,
        repo=args.repo or os.getenv("GITHUB_REPOSITORY") or payload.get("target") or path.stem,
        environment=args.environment or str(payload.get("environment") or "dev"),
        branch=args.branch or os.getenv("GITHUB_REF_NAME", ""),
        commit_sha=args.commit_sha or os.getenv("GITHUB_SHA", ""),
        pr_number=args.pr_number,
    )
    console.print(json.dumps(res, indent=2))
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    try:
        import uvicorn
        from vanguard.dashboard.api import create_app
    except ImportError as exc:
        console.print(
            "[red]Dashboard dependencies not installed. Run: pip install -e '.[dashboard]'[/red]"
        )
        raise SystemExit(1) from exc

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        from vanguard.dashboard.db import DashboardStore

        store = DashboardStore(args.db)
        if not os.getenv("VANGUARD_DASHBOARD_API_KEY", "").strip() and not store.has_tokens():
            console.print("[red]Refusing non-local dashboard bind without VANGUARD_DASHBOARD_API_KEY or a configured admin token.[/red]")
            return 2

    app = create_app(db_path=args.db)
    console.print(f"[green]Starting VanguardAgent Posture Dashboard on http://{args.host}:{args.port}[/green]")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vanguard",
        description="VanguardAgent — Closed-loop Scan -> Patch -> Re-Verify PR security guardrail agent.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run all configured scanners and output normalized findings.")
    _add_common_scan_args(scan_p)
    scan_p.set_defaults(func=cmd_scan)

    fix_p = sub.add_parser("fix", help="Run scan -> patch -> sandbox re-verify closed loop.")
    _add_common_scan_args(fix_p)
    fix_p.add_argument("--provider", help="LLM provider (auto|gemini|openai|anthropic|ollama).")
    fix_p.add_argument("--model", help="Override LLM model name.")
    fix_p.add_argument("--max-iterations", type=int, help="Max remediation retry loops.")
    fix_p.add_argument("--patch-out", help="Write verified unified diff to file.")
    fix_p.add_argument("--apply", action="store_true", help="Apply verified edits to working tree (default is dry-run).")
    fix_p.set_defaults(func=cmd_fix)

    pol_p = sub.add_parser("policy-gen", help="Generate a Conftest Rego or Kyverno YAML policy + test.")
    pol_p.add_argument("requirement", help="Plain-English security rule.")
    pol_p.add_argument("--engine", choices=["conftest", "kyverno"], default="conftest")
    pol_p.add_argument("--output-dir", help="Write generated policy and test files to directory.")
    pol_p.add_argument("--require-validation", action="store_true", help="Require the policy engine CLI to run generated tests before writing output.")
    pol_p.add_argument("--config", help="Path to .vanguard/config.yaml.")
    pol_p.add_argument("--provider", help="LLM provider override.")
    pol_p.add_argument("--model", help="LLM model override.")
    pol_p.set_defaults(func=cmd_policy_gen)

    mcp_p = sub.add_parser("mcp", help="Run VanguardAgent as an MCP JSON-RPC 2.0 server over stdio.")
    mcp_p.set_defaults(func=cmd_mcp)

    up_p = sub.add_parser("upload", help="Upload a saved JSON ScanReport or SARIF 2.1.0 file to the dashboard.")
    up_p.add_argument("report_file", help="Path to vanguard-results.json or vanguard-findings.sarif.")
    up_p.add_argument("--url", required=True, help="Dashboard ingest endpoint (e.g., http://localhost:8000/api/v1/ingest).")
    up_p.add_argument("--org", default="default", help="Organization slug.")
    up_p.add_argument("--repo", help="Repository name (owner/name).")
    up_p.add_argument("--env", dest="environment", help="Environment (dev|staging|prod).")
    up_p.add_argument("--branch", default="", help="Git branch name.")
    up_p.add_argument("--commit-sha", dest="commit_sha", default="", help="Git commit SHA.")
    up_p.add_argument("--pr-number", type=int, help="PR number.")
    up_p.set_defaults(func=cmd_upload)

    dash_p = sub.add_parser("dashboard", help="Run the org security posture dashboard server and UI.")
    dash_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    dash_p.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    dash_p.add_argument("--db", default="vanguard-dashboard.db", help="SQLite DB file path.")
    dash_p.set_defaults(func=cmd_dashboard)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
