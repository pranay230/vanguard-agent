"""SQLite storage, finding lifecycle tracking, and security posture scoring."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SEVERITY_PENALTY: dict[str, float] = {
    "CRITICAL": 15.0,
    "HIGH": 7.0,
    "MEDIUM": 2.5,
    "LOW": 0.5,
    "INFO": 0.0,
}

ENV_MULTIPLIER: dict[str, float] = {
    "prod": 1.5,
    "production": 1.5,
    "staging": 1.1,
    "dev": 0.8,
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'dev',
    vcs_url TEXT DEFAULT '',
    owner_team TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(org_id, name)
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    commit_sha TEXT DEFAULT '',
    branch TEXT DEFAULT '',
    pr_number INTEGER,
    environment TEXT NOT NULL DEFAULT 'dev',
    raw_count INTEGER NOT NULL DEFAULT 0,
    deduped_count INTEGER NOT NULL DEFAULT 0,
    waived_count INTEGER NOT NULL DEFAULT 0,
    failed_threshold INTEGER NOT NULL DEFAULT 0,
    scanner_coverage_json TEXT NOT NULL DEFAULT '[]',
    loop_status TEXT DEFAULT '',
    loop_iterations INTEGER DEFAULT 0,
    posture_score REAL NOT NULL DEFAULT 100.0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    repo_id TEXT NOT NULL REFERENCES repositories(id),
    fingerprint TEXT NOT NULL,
    canonical_id TEXT,
    rule_ids_json TEXT NOT NULL DEFAULT '[]',
    tools_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL DEFAULT 1,
    resource TEXT,
    action_tier TEXT NOT NULL DEFAULT 'auto-patch-pr',
    environment TEXT NOT NULL DEFAULT 'dev',
    status TEXT NOT NULL DEFAULT 'open',
    waiver_id TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    resolved_at TEXT,
    UNIQUE(repo_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    token_hash TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL DEFAULT 'ingest',
    label TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_posture_score(findings: list[dict[str, Any]], environment: str = "dev") -> float:
    """Compute a 0..100 security posture score from open/regressed findings."""
    mult = ENV_MULTIPLIER.get(environment.lower(), 1.0)
    penalty = 0.0
    for f in findings:
        if f.get("status") not in {"open", "regressed"}:
            continue
        sev = str(f.get("severity", "MEDIUM")).upper()
        penalty += SEVERITY_PENALTY.get(sev, 2.5) * mult
    score = max(0.0, 100.0 - min(100.0, penalty))
    return round(score, 1)


def sarif_to_ingest_findings(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert SARIF 2.1.0 JSON into normalized finding dicts for ingestion."""
    results_out: list[dict[str, Any]] = []
    for run in sarif.get("runs") or []:
        rules_meta = {
            str(r.get("id")): r
            for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        }
        for res in run.get("results") or []:
            rule_id = str(res.get("ruleId") or "SARIF-RULE")
            props = res.get("properties") or {}
            level = str(res.get("level") or "warning").lower()
            sev_default = "HIGH" if level == "error" else ("MEDIUM" if level == "warning" else "LOW")
            severity = str(props.get("severity") or sev_default).upper()
            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs else {}) or {}
            file_path = str((phys.get("artifactLocation") or {}).get("uri") or "unknown")
            start_line = int((phys.get("region") or {}).get("startLine") or 1)
            msg = str((res.get("message") or {}).get("text") or rules_meta.get(rule_id, {}).get("shortDescription", {}).get("text") or rule_id)
            fp = str((res.get("partialFingerprints") or {}).get("vanguardFingerprint/v1") or "")
            if not fp:
                fp = hashlib.sha256(f"{rule_id}|{file_path}|{start_line}".encode("utf-8")).hexdigest()[:16]
            results_out.append(
                {
                    "fingerprint": fp,
                    "canonical_id": rule_id,
                    "rule_ids": props.get("ruleIds") or [rule_id],
                    "tools": props.get("tools") or [((run.get("tool") or {}).get("driver") or {}).get("name", "sarif")],
                    "severity": severity,
                    "category": str(props.get("category") or "misconfig"),
                    "title": msg,
                    "file_path": file_path,
                    "start_line": start_line,
                    "resource": None,
                    "action_tier": str(props.get("actionTier") or "auto-patch-pr"),
                }
            )
    return results_out


class DashboardStore:
    """Thread-safe SQLite-backed store for org posture tracking."""

    def __init__(self, db_path: str | Path = "vanguard-dashboard.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA_SQL)

    def create_token(self, org_slug: str, raw_token: str, role: str = "ingest", label: str = "") -> str:
        org_slug = org_slug.strip().lower()
        now = _now_iso()
        token_id = str(uuid.uuid4())
        with self._conn() as conn:
            org = self._ensure_org(conn, org_slug, org_slug, now)
            conn.execute(
                "INSERT INTO api_tokens (id, org_id, token_hash, role, label, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (token_id, org, _hash_token(raw_token), role, label, now),
            )
        return token_id

    def verify_token(self, raw_token: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, org_id, role FROM api_tokens WHERE token_hash = ?",
                (_hash_token(raw_token),),
            ).fetchone()
            return dict(row) if row else None

    def has_tokens(self) -> bool:
        with self._conn() as conn:
            return conn.execute("SELECT 1 FROM api_tokens LIMIT 1").fetchone() is not None

    def org_slug_for_id(self, org_id: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute("SELECT slug FROM organizations WHERE id = ?", (org_id,)).fetchone()
            return str(row["slug"]) if row else None

    def _ensure_org(self, conn: sqlite3.Connection, slug: str, name: str, now: str) -> str:
        row = conn.execute("SELECT id FROM organizations WHERE slug = ?", (slug,)).fetchone()
        if row:
            return str(row["id"])
        org_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO organizations (id, slug, name, created_at) VALUES (?, ?, ?, ?)",
            (org_id, slug, name, now),
        )
        return org_id

    def _ensure_repo(
        self,
        conn: sqlite3.Connection,
        org_id: str,
        name: str,
        environment: str,
        now: str,
        vcs_url: str = "",
        owner_team: str = "",
    ) -> str:
        row = conn.execute(
            "SELECT id FROM repositories WHERE org_id = ? AND name = ?",
            (org_id, name),
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE repositories SET environment = ?, vcs_url = COALESCE(NULLIF(?, ''), vcs_url), "
                "owner_team = COALESCE(NULLIF(?, ''), owner_team) WHERE id = ?",
                (environment, vcs_url, owner_team, str(row["id"])),
            )
            return str(row["id"])
        repo_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO repositories (id, org_id, name, environment, vcs_url, owner_team, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (repo_id, org_id, name, environment, vcs_url, owner_team, now),
        )
        return repo_id

    def ingest_report(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Ingest either a VanguardAgent ScanReport JSON or a SARIF 2.1.0 wrapper payload."""
        now = _now_iso()
        org_slug = str(payload.get("org") or "default").strip().lower()
        repo_name = str(payload.get("repo") or payload.get("target") or "unknown-repo").strip()
        environment = str(payload.get("environment") or "dev").strip().lower()
        commit_sha = str(payload.get("commit_sha") or "")
        branch = str(payload.get("branch") or "")
        pr_number = payload.get("pr_number")
        vcs_url = str(payload.get("vcs_url") or "")
        owner_team = str(payload.get("owner_team") or "")

        # Detect SARIF 2.1.0 payload directly or nested under "sarif".
        sarif_obj = payload if payload.get("version") == "2.1.0" and "runs" in payload else payload.get("sarif")
        if isinstance(sarif_obj, dict) and "runs" in sarif_obj:
            active_findings = sarif_to_ingest_findings(sarif_obj)
            waived_findings: list[dict[str, Any]] = []
            scanner_coverage: list[dict[str, Any]] = []
            raw_count = len(active_findings)
            failed_threshold = any(f["severity"] in {"CRITICAL", "HIGH"} for f in active_findings)
            loop_status = ""
            loop_iterations = 0
        else:
            report = payload.get("report") if isinstance(payload.get("report"), dict) else payload
            active_findings = list(report.get("findings") or [])
            waived_findings = list(report.get("waived_findings") or [])
            scanner_coverage = [
                {
                    "scanner": s.get("scanner"),
                    "status": s.get("status"),
                    "raw_count": len(s.get("findings") or []),
                }
                for s in (report.get("scanner_results") or [])
            ]
            raw_count = int(report.get("raw_finding_count") or len(active_findings))
            failed_threshold = bool(report.get("failed_threshold", False) or report.get("failed_coverage", False))
            scanner_coverage.extend(
                {"asset": asset, "status": status}
                for asset, status in (report.get("coverage") or {}).items()
            )
            loop = report.get("loop_outcome") or {}
            loop_status = str(loop.get("status") or "") if isinstance(loop, dict) else ""
            loop_iterations = int(loop.get("iterations_used") or 0) if isinstance(loop, dict) else 0

        with self._conn() as conn:
            org_id = self._ensure_org(conn, org_slug, org_slug, now)
            repo_id = self._ensure_repo(conn, org_id, repo_name, environment, now, vcs_url, owner_team)

            existing_rows = conn.execute(
                "SELECT id, fingerprint, status FROM findings WHERE repo_id = ?",
                (repo_id,),
            ).fetchall()
            existing_by_fp = {str(r["fingerprint"]): dict(r) for r in existing_rows}

            seen_fps: set[str] = set()
            opened = 0
            regressed = 0

            def _upsert(item: dict[str, Any], waived: bool = False) -> None:
                nonlocal opened, regressed
                fp = str(item.get("fingerprint") or "").strip()
                if not fp:
                    key = f"{item.get('canonical_id') or item.get('rule_id')}|{item.get('file_path')}|{item.get('start_line', 1)}"
                    fp = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
                seen_fps.add(fp)
                prev = existing_by_fp.get(fp)
                if waived:
                    new_status = "waived"
                elif prev and prev["status"] == "fixed":
                    new_status = "regressed"
                    regressed += 1
                elif prev and prev["status"] == "regressed":
                    new_status = "regressed"
                else:
                    new_status = "open"
                    if not prev:
                        opened += 1

                rule_ids = item.get("rule_ids") or ([item["rule_id"]] if item.get("rule_id") else [])
                tools = item.get("tools") or ([item["tool"]] if item.get("tool") else [])
                resolved_at = None if new_status in {"open", "regressed"} else now

                if prev:
                    conn.execute(
                        "UPDATE findings SET canonical_id=?, rule_ids_json=?, tools_json=?, severity=?, "
                        "category=?, title=?, file_path=?, start_line=?, resource=?, action_tier=?, "
                        "environment=?, status=?, waiver_id=?, last_seen_at=?, resolved_at=? WHERE id=?",
                        (
                            item.get("canonical_id") or item.get("rule_id"),
                            json.dumps(rule_ids),
                            json.dumps(tools),
                            str(item.get("severity") or "MEDIUM").upper(),
                            str(item.get("category") or "misconfig"),
                            str(item.get("title") or ""),
                            str(item.get("file_path") or ""),
                            int(item.get("start_line") or 1),
                            item.get("resource"),
                            str(item.get("action_tier") or "auto-patch-pr"),
                            environment,
                            new_status,
                            item.get("waiver_id"),
                            now,
                            resolved_at,
                            prev["id"],
                        ),
                    )
                else:
                    conn.execute(
                        "INSERT INTO findings (id, repo_id, fingerprint, canonical_id, rule_ids_json, tools_json, "
                        "severity, category, title, file_path, start_line, resource, action_tier, environment, "
                        "status, waiver_id, first_seen_at, last_seen_at, resolved_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            str(uuid.uuid4()),
                            repo_id,
                            fp,
                            item.get("canonical_id") or item.get("rule_id"),
                            json.dumps(rule_ids),
                            json.dumps(tools),
                            str(item.get("severity") or "MEDIUM").upper(),
                            str(item.get("category") or "misconfig"),
                            str(item.get("title") or ""),
                            str(item.get("file_path") or ""),
                            int(item.get("start_line") or 1),
                            item.get("resource"),
                            str(item.get("action_tier") or "auto-patch-pr"),
                            environment,
                            new_status,
                            item.get("waiver_id"),
                            now,
                            now,
                            resolved_at,
                        ),
                    )

            for f in active_findings:
                _upsert(f, waived=False)
            for f in waived_findings:
                _upsert(f, waived=True)

            # Mark previously open/regressed/waived findings no longer present as fixed.
            fixed = 0
            for fp, prev in existing_by_fp.items():
                if fp not in seen_fps and prev["status"] in {"open", "regressed", "waived"}:
                    conn.execute(
                        "UPDATE findings SET status='fixed', resolved_at=?, last_seen_at=? WHERE id=?",
                        (now, now, prev["id"]),
                    )
                    fixed += 1

            current_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT severity, status FROM findings WHERE repo_id = ?", (repo_id,)
                ).fetchall()
            ]
            posture_score = compute_posture_score(current_rows, environment)

            scan_id = str(uuid.uuid4())
            conn.execute(
                "INSERT INTO scans (id, repo_id, commit_sha, branch, pr_number, environment, raw_count, "
                "deduped_count, waived_count, failed_threshold, scanner_coverage_json, loop_status, "
                "loop_iterations, posture_score, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    repo_id,
                    commit_sha,
                    branch,
                    pr_number,
                    environment,
                    raw_count,
                    len(active_findings),
                    len(waived_findings),
                    1 if failed_threshold else 0,
                    json.dumps(scanner_coverage),
                    loop_status,
                    loop_iterations,
                    posture_score,
                    now,
                ),
            )

        return {
            "scan_id": scan_id,
            "org": org_slug,
            "repo": repo_name,
            "posture_score": posture_score,
            "opened": opened,
            "fixed": fixed,
            "regressed": regressed,
            "active_count": len(active_findings),
            "waived_count": len(waived_findings),
        }

    def get_overview(self, org_slug: str | None = None) -> dict[str, Any]:
        with self._conn() as conn:
            repo_filter_sql = ""
            params: list[Any] = []
            if org_slug:
                repo_filter_sql = " JOIN organizations o ON o.id = r.org_id WHERE o.slug = ?"
                params.append(org_slug.lower())

            repos = [
                dict(r)
                for r in conn.execute(
                    f"SELECT r.id, r.name, r.environment FROM repositories r{repo_filter_sql}",
                    params,
                ).fetchall()
            ]
            repo_ids = [r["id"] for r in repos]
            if not repo_ids:
                return {
                    "posture_score": 100.0,
                    "repo_count": 0,
                    "scan_count": 0,
                    "status_counts": {"open": 0, "fixed": 0, "waived": 0, "regressed": 0},
                    "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "action_tier_counts": {},
                    "mttr_hours": None,
                    "top_canonical_ids": [],
                }

            ph = ",".join("?" for _ in repo_ids)
            all_findings = [
                dict(r)
                for r in conn.execute(
                    f"SELECT * FROM findings WHERE repo_id IN ({ph})", repo_ids
                ).fetchall()
            ]
            scan_count = conn.execute(
                f"SELECT COUNT(*) AS c FROM scans WHERE repo_id IN ({ph})", repo_ids
            ).fetchone()["c"]

            status_counts = {"open": 0, "fixed": 0, "waived": 0, "regressed": 0}
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            action_tier_counts: dict[str, int] = {}
            canonical_counts: dict[str, int] = {}
            mttr_samples: list[float] = []

            for f in all_findings:
                st = str(f["status"])
                status_counts[st] = status_counts.get(st, 0) + 1
                if st in {"open", "regressed"}:
                    sev = str(f["severity"]).upper()
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                    tier = str(f["action_tier"])
                    action_tier_counts[tier] = action_tier_counts.get(tier, 0) + 1
                    cid = str(f["canonical_id"] or "UNMAPPED")
                    canonical_counts[cid] = canonical_counts.get(cid, 0) + 1
                if st == "fixed" and f.get("first_seen_at") and f.get("resolved_at"):
                    t0 = datetime.fromisoformat(f["first_seen_at"])
                    t1 = datetime.fromisoformat(f["resolved_at"])
                    mttr_samples.append(max(0.0, (t1 - t0).total_seconds() / 3600.0))

            repo_scores = []
            for r in repos:
                rf = [f for f in all_findings if f["repo_id"] == r["id"]]
                repo_scores.append(compute_posture_score(rf, r["environment"]))
            avg_score = round(sum(repo_scores) / len(repo_scores), 1) if repo_scores else 100.0

            top_canonical = [
                {"canonical_id": k, "count": v}
                for k, v in sorted(canonical_counts.items(), key=lambda x: -x[1])[:10]
            ]

            return {
                "posture_score": avg_score,
                "repo_count": len(repos),
                "scan_count": int(scan_count),
                "status_counts": status_counts,
                "severity_counts": severity_counts,
                "action_tier_counts": action_tier_counts,
                "mttr_hours": round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else None,
                "top_canonical_ids": top_canonical,
            }

    def list_repos(self) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT r.id, r.name, r.environment, r.owner_team, o.slug AS org "
                "FROM repositories r JOIN organizations o ON o.id = r.org_id ORDER BY r.name"
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                r = dict(row)
                findings = [
                    dict(x)
                    for x in conn.execute(
                        "SELECT severity, status FROM findings WHERE repo_id = ?", (r["id"],)
                    ).fetchall()
                ]
                latest_scan = conn.execute(
                    "SELECT created_at, failed_threshold, scanner_coverage_json, loop_status "
                    "FROM scans WHERE repo_id = ? ORDER BY created_at DESC LIMIT 1",
                    (r["id"],),
                ).fetchone()
                open_findings = [f for f in findings if f["status"] in {"open", "regressed"}]
                score = compute_posture_score(findings, r["environment"])
                out.append(
                    {
                        "org": r["org"],
                        "repo": r["name"],
                        "environment": r["environment"],
                        "owner_team": r["owner_team"],
                        "posture_score": score,
                        "open_count": len(open_findings),
                        "critical_high_count": sum(
                            1 for f in open_findings if f["severity"] in {"CRITICAL", "HIGH"}
                        ),
                        "last_scan_at": latest_scan["created_at"] if latest_scan else None,
                        "last_failed_threshold": bool(latest_scan["failed_threshold"]) if latest_scan else False,
                        "scanner_coverage": json.loads(latest_scan["scanner_coverage_json"]) if latest_scan else [],
                    }
                )
            return sorted(out, key=lambda x: x["posture_score"])

    def list_findings(
        self,
        repo: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        canonical_id: str | None = None,
        category: str | None = None,
        action_tier: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if repo:
            clauses.append("r.name = ?")
            params.append(repo)
        if severity:
            clauses.append("f.severity = ?")
            params.append(severity.upper())
        if status:
            clauses.append("f.status = ?")
            params.append(status.lower())
        if canonical_id:
            clauses.append("f.canonical_id = ?")
            params.append(canonical_id)
        if category:
            clauses.append("f.category = ?")
            params.append(category.lower())
        if action_tier:
            clauses.append("f.action_tier = ?")
            params.append(action_tier.lower())

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(min(max(1, limit), 1000))

        with self._conn() as conn:
            rows = conn.execute(
                "SELECT f.*, r.name AS repo, o.slug AS org "
                "FROM findings f "
                "JOIN repositories r ON r.id = f.repo_id "
                "JOIN organizations o ON o.id = r.org_id"
                f"{where_sql} ORDER BY f.last_seen_at DESC LIMIT ?",
                params,
            ).fetchall()
            out = []
            for row in rows:
                d = dict(row)
                d["rule_ids"] = json.loads(d.pop("rule_ids_json"))
                d["tools"] = json.loads(d.pop("tools_json"))
                out.append(d)
            return out

    def list_trends(self, repo: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        where_sql = " WHERE r.name = ?" if repo else ""
        params: list[Any] = [repo] if repo else []
        params.append(min(max(1, limit), 200))
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT s.id, r.name AS repo, s.branch, s.commit_sha, s.pr_number, s.environment, "
                "s.raw_count, s.deduped_count, s.waived_count, s.failed_threshold, s.posture_score, "
                "s.loop_status, s.created_at "
                "FROM scans s JOIN repositories r ON r.id = s.repo_id"
                f"{where_sql} ORDER BY s.created_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]
