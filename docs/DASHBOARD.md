# Posture Dashboard Guide

VanguardAgent ships a built-in, lightweight **Org Security Posture Dashboard** (`FastAPI + SQLite + web UI`) that ingests `ScanReport` JSON or **SARIF 2.1.0** from all your repositories and tracks:
- Org & per-repo **Security Posture Score (`0–100`)**
- Finding lifecycle (**`open` → `fixed` → `regressed`**, plus **`waived`**)
- **MTTR (Mean Time to Remediate)** in hours
- Top recurring canonical misconfigurations
- Filterable Unified Findings Explorer & scan history trends

## 1. Install & Start Locally

```bash
pip install -e ".[dashboard]"
vanguard dashboard --host 127.0.0.1 --port 8000 --db vanguard-dashboard.db
```

Open `http://127.0.0.1:8000` in your browser.

To protect dashboard API routes with a bearer token:
```bash
# PowerShell:
$env:VANGUARD_DASHBOARD_API_KEY = "replace-with-strong-secret"
# bash:
# export VANGUARD_DASHBOARD_API_KEY="replace-with-strong-secret"
```

## 2. Upload Scans

**During a scan:**
```bash
vanguard scan . --repo pranay230/my-infra --org netblings --env prod \
  --upload-url http://127.0.0.1:8000/api/v1/ingest
```

**From a saved JSON or SARIF file:**
```bash
vanguard upload vanguard-results.json \
  --url http://127.0.0.1:8000/api/v1/ingest \
  --org netblings --repo pranay230/my-infra --env prod
```

Set `VANGUARD_DASHBOARD_TOKEN` in CI to pass `Authorization: Bearer <token>` automatically.

Database tokens created through `DashboardStore.create_token` are organization-scoped: `ingest` tokens may submit only to their own organization, while `admin` tokens can read dashboard APIs. The built-in UI accepts a bearer token in its header. The CLI refuses a non-local bind unless an API key or database token is configured.

## 3. REST Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/` | `GET` | Built-in Posture Dashboard UI |
| `/health` | `GET` | Liveness probe & version |
| `/api/v1/ingest` | `POST` | Ingest `ScanReport` JSON or SARIF 2.1.0 |
| `/api/v1/overview` | `GET` | Posture score, totals, MTTR, top canonical IDs |
| `/api/v1/repos` | `GET` | Ranked repository risk matrix & scanner coverage |
| `/api/v1/findings` | `GET` | Filterable findings (`repo`, `severity`, `status`, `canonical_id`, `category`, `action_tier`) |
| `/api/v1/trends` | `GET` | Recent scans & score history |
