"""FastAPI server for the VanguardAgent Org Security Posture Dashboard."""

from __future__ import annotations

import hmac
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse

from vanguard import __version__
from vanguard.dashboard.db import DashboardStore

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VanguardAgent — Security Posture Dashboard</title>
  <style>
    :root { --bg:#0b1020; --panel:#131a2e; --border:#24304f; --text:#e6ecf8; --muted:#8fa0c2; --accent:#4f8cff; --crit:#ff4d6d; --high:#ff8c42; --med:#f4c95d; --low:#5bc0be; --ok:#38d39f; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); }
    header { display:flex; align-items:center; justify-content:space-between; padding:16px 28px; border-bottom:1px solid var(--border); background:#0d1426; }
    header h1 { margin:0; font-size:18px; letter-spacing:0.3px; }
    header span { color:var(--muted); font-size:13px; }
    main { max-width:1280px; margin:0 auto; padding:24px; display:grid; gap:20px; }
    .kpis { display:grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap:14px; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; }
    .kpi-label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.5px; }
    .kpi-value { font-size:28px; font-weight:700; margin-top:6px; }
    h2 { margin:0 0 12px 0; font-size:15px; color:#d4def5; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
    .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }
    .CRITICAL { background:rgba(255,77,109,.18); color:var(--crit); }
    .HIGH { background:rgba(255,140,66,.18); color:var(--high); }
    .MEDIUM { background:rgba(244,201,93,.18); color:var(--med); }
    .LOW, .INFO { background:rgba(91,192,190,.18); color:var(--low); }
    .open, .regressed { color:var(--crit); }
    .fixed { color:var(--ok); }
    .waived { color:var(--med); }
    .filters { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; }
    select, input, button { background:#0e1526; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:13px; }
    button { cursor:pointer; background:var(--accent); border-color:var(--accent); font-weight:600; }
    code { background:#0c1222; padding:2px 5px; border-radius:4px; font-size:12px; }
    .grid2 { display:grid; grid-template-columns: 1.3fr 1fr; gap:16px; }
    @media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
    .bar-row { display:flex; align-items:center; gap:8px; margin-bottom:8px; font-size:13px; }
    .bar-label { width:180px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .bar-track { flex:1; height:10px; background:#0b1020; border-radius:999px; overflow:hidden; }
    .bar-fill { height:100%; background:var(--accent); }
    .empty { color:var(--muted); font-size:13px; padding:12px 0; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>VanguardAgent Security Posture Dashboard</h1>
      <span>NetBlings.ai &middot; Unified IaC, Kubernetes, Cloud &amp; Secret Visibility</span>
    </div>
    <div><input id="dashboard-token" type="password" autocomplete="off" placeholder="Dashboard bearer token" />
    <button onclick="connectDashboard()">Connect / Refresh</button></div>
  </header>
  <main>
    <section class="kpis" id="kpis"></section>
    <section class="grid2">
      <div class="card">
        <h2>Repository Risk Matrix</h2>
        <div id="repos"></div>
      </div>
      <div class="card">
        <h2>Top Recurring Misconfigurations</h2>
        <div id="top-ids"></div>
      </div>
    </section>
    <section class="card">
      <h2>Unified Findings Explorer</h2>
      <div class="filters">
        <select id="f-sev" onchange="loadFindings()">
          <option value="">All Severities</option>
          <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option>
        </select>
        <select id="f-status" onchange="loadFindings()">
          <option value="">All Statuses</option>
          <option value="open">open</option><option value="regressed">regressed</option>
          <option value="fixed">fixed</option><option value="waived">waived</option>
        </select>
        <select id="f-tier" onchange="loadFindings()">
          <option value="">All Action Tiers</option>
          <option value="auto-patch-pr">auto-patch-pr</option>
          <option value="needs-security-review">needs-security-review</option>
          <option value="alert-only">alert-only</option>
        </select>
        <input id="f-repo" placeholder="Filter by repo..." onchange="loadFindings()" />
      </div>
      <div id="findings"></div>
    </section>
    <section class="card">
      <h2>Recent Scans &amp; Posture Trend</h2>
      <div id="trends"></div>
    </section>
  </main>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tokenKey = 'vanguardDashboardToken';
function connectDashboard() {
  const value = document.getElementById('dashboard-token').value.trim();
  if (value) sessionStorage.setItem(tokenKey, value); else sessionStorage.removeItem(tokenKey);
  loadAll();
}
async function fetchJson(url) {
  const token = sessionStorage.getItem(tokenKey) || '';
  const headers = token ? {Authorization: `Bearer ${token}`} : {};
  const r = await fetch(url, {headers});
  if (!r.ok) throw new Error(`Dashboard API returned ${r.status}`);
  return r.json();
}

async function loadOverview() {
  const d = await fetchJson('/api/v1/overview');
  const scoreColor = d.posture_score >= 80 ? 'var(--ok)' : (d.posture_score >= 50 ? 'var(--med)' : 'var(--crit)');
  const openTotal = (d.status_counts.open || 0) + (d.status_counts.regressed || 0);
  document.getElementById('kpis').innerHTML = `
    <div class="card"><div class="kpi-label">Posture Score</div><div class="kpi-value" style="color:${scoreColor}">${d.posture_score}</div></div>
    <div class="card"><div class="kpi-label">Repositories</div><div class="kpi-value">${d.repo_count}</div></div>
    <div class="card"><div class="kpi-label">Total Scans</div><div class="kpi-value">${d.scan_count}</div></div>
    <div class="card"><div class="kpi-label">Open / Regressed</div><div class="kpi-value" style="color:var(--high)">${openTotal}</div></div>
    <div class="card"><div class="kpi-label">Fixed</div><div class="kpi-value" style="color:var(--ok)">${d.status_counts.fixed || 0}</div></div>
    <div class="card"><div class="kpi-label">MTTR (hrs)</div><div class="kpi-value">${d.mttr_hours ?? '—'}</div></div>
  `;
  const top = d.top_canonical_ids || [];
  const maxC = top.length ? top[0].count : 1;
  document.getElementById('top-ids').innerHTML = top.length
    ? top.map(t => `<div class="bar-row"><div class="bar-label"><code>${esc(t.canonical_id)}</code></div><div class="bar-track"><div class="bar-fill" style="width:${(t.count/maxC)*100}%"></div></div><div>${t.count}</div></div>`).join('')
    : '<div class="empty">No active findings ingested yet.</div>';
}

async function loadRepos() {
  const rows = await fetchJson('/api/v1/repos');
  document.getElementById('repos').innerHTML = rows.length
    ? `<table><thead><tr><th>Repo</th><th>Env</th><th>Score</th><th>Open</th><th>Crit/High</th></tr></thead><tbody>${
        rows.map(r => `<tr><td><code>${esc(r.repo)}</code></td><td>${esc(r.environment)}</td><td><strong>${r.posture_score}</strong></td><td>${r.open_count}</td><td>${r.critical_high_count}</td></tr>`).join('')
      }</tbody></table>`
    : '<div class="empty">No repositories ingested yet. Run <code>vanguard upload</code> or <code>vanguard scan --upload-url</code>.</div>';
}

async function loadFindings() {
  const params = new URLSearchParams();
  const sev = document.getElementById('f-sev').value;
  const st = document.getElementById('f-status').value;
  const tier = document.getElementById('f-tier').value;
  const repo = document.getElementById('f-repo').value.trim();
  if (sev) params.set('severity', sev);
  if (st) params.set('status', st);
  if (tier) params.set('action_tier', tier);
  if (repo) params.set('repo', repo);
  const rows = await fetchJson('/api/v1/findings?' + params.toString());
  document.getElementById('findings').innerHTML = rows.length
    ? `<table><thead><tr><th>Severity</th><th>Status</th><th>ID</th><th>Repo / Location</th><th>Tools</th><th>Tier</th><th>Summary</th></tr></thead><tbody>${
        rows.map(f => `<tr><td><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></td><td class="${esc(f.status)}">${esc(f.status)}</td><td><code>${esc(f.canonical_id || '')}</code></td><td><code>${esc(f.repo)}</code><br/><code>${esc(f.file_path)}:${f.start_line}</code></td><td>${esc((f.tools||[]).join(', '))}</td><td><code>${esc(f.action_tier)}</code></td><td>${esc(f.title)}</td></tr>`).join('')
      }</tbody></table>`
    : '<div class="empty">No matching findings.</div>';
}

async function loadTrends() {
  const rows = await fetchJson('/api/v1/trends?limit=20');
  document.getElementById('trends').innerHTML = rows.length
    ? `<table><thead><tr><th>Time (UTC)</th><th>Repo</th><th>Env</th><th>Branch</th><th>Raw &rarr; Deduped</th><th>Score</th><th>Gate</th></tr></thead><tbody>${
        rows.map(s => `<tr><td>${esc((s.created_at||'').slice(0,19).replace('T',' '))}</td><td><code>${esc(s.repo)}</code></td><td>${esc(s.environment)}</td><td>${esc(s.branch || '—')}</td><td>${s.raw_count} &rarr; ${s.deduped_count}</td><td><strong>${s.posture_score}</strong></td><td>${s.failed_threshold ? '<span class="open">FAILED</span>' : '<span class="fixed">PASSED</span>'}</td></tr>`).join('')
      }</tbody></table>`
    : '<div class="empty">No scans recorded yet.</div>';
}

async function loadAll() { await Promise.all([loadOverview(), loadRepos(), loadFindings(), loadTrends()]); }
loadAll();
</script>
</body>
</html>
"""


def create_app(db_path: str | Path = "vanguard-dashboard.db") -> FastAPI:
    store = DashboardStore(db_path=db_path)
    app = FastAPI(
        title="VanguardAgent Posture Dashboard API",
        version=__version__,
        description="Org-wide security posture ingestion and reporting API by NetBlings.ai.",
    )
    app.state.store = store

    def authenticate(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        env_key = os.getenv("VANGUARD_DASHBOARD_API_KEY", "").strip()
        provided = ""
        if authorization and authorization.lower().startswith("bearer "):
            provided = authorization[7:].strip()

        auth_required = bool(env_key) or store.has_tokens()
        if not auth_required:
            return {"role": "admin", "org_slug": None}
        if not provided:
            raise HTTPException(status_code=401, detail="Missing Bearer token.")
        if env_key and hmac.compare_digest(provided, env_key):
            return {"role": "admin", "org_slug": None}
        if provided:
            rec = store.verify_token(provided)
            if not rec or rec.get("role") not in {"ingest", "admin"}:
                raise HTTPException(status_code=401, detail="Invalid or unauthorized Bearer token.")
            return {**rec, "org_slug": store.org_slug_for_id(str(rec["org_id"]))}
        raise HTTPException(status_code=401, detail="Invalid or missing Bearer token.")

    def require_admin(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        principal = authenticate(authorization)
        if principal.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin token required for dashboard reads.")
        return principal

    def require_ingest_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        principal = authenticate(authorization)
        if principal.get("role") not in {"ingest", "admin"}:
            raise HTTPException(status_code=403, detail="Ingest token required.")
        return principal

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return DASHBOARD_HTML

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/ingest")
    def ingest(
        payload: dict[str, Any], principal: dict[str, Any] = Depends(require_ingest_auth)
    ) -> dict[str, Any]:
        payload_org = str(payload.get("org") or "default").strip().lower()
        if principal.get("role") == "ingest" and payload_org != principal.get("org_slug"):
            raise HTTPException(status_code=403, detail="Ingest token is scoped to a different organization.")
        return store.ingest_report(payload)

    @app.get("/api/v1/overview")
    def overview(org: str | None = Query(default=None), _principal: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
        return store.get_overview(org_slug=org)

    @app.get("/api/v1/repos")
    def repos(_principal: dict[str, Any] = Depends(require_admin)) -> list[dict[str, Any]]:
        return store.list_repos()

    @app.get("/api/v1/findings")
    def findings(
        repo: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        canonical_id: str | None = Query(default=None),
        category: str | None = Query(default=None),
        action_tier: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=1000),
        _principal: dict[str, Any] = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        return store.list_findings(
            repo=repo,
            severity=severity,
            status=status,
            canonical_id=canonical_id,
            category=category,
            action_tier=action_tier,
            limit=limit,
        )

    @app.get("/api/v1/trends")
    def trends(
        repo: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        _principal: dict[str, Any] = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        return store.list_trends(repo=repo, limit=limit)

    return app
