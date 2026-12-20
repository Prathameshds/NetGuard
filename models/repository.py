"""All database reads and writes. Every SQL statement uses bound parameters.

User-supplied text is never placed into SQL text. The only dynamic SQL is
the ORDER BY / WHERE clause assembly, which is built from fixed fragments.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from models.db import connection


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex


# ---- scans ---------------------------------------------------------------

def create_scan(db_path: str, **fields) -> str:
    scan_id = new_id()
    row = {
        "id": scan_id,
        "status": "queued",
        "created_at": utc_now(),
        "progress_done": 0,
        "progress_total": fields.pop("progress_total", 0),
        **fields,
    }
    columns = ", ".join(row.keys())
    placeholders = ", ".join("?" for _ in row)
    with connection(db_path) as conn:
        conn.execute(f"INSERT INTO scans ({columns}) VALUES ({placeholders})", list(row.values()))
    return scan_id


def update_scan(db_path: str, scan_id: str, **fields) -> None:
    if not fields:
        return
    assignments = ", ".join(f"{key} = ?" for key in fields)
    with connection(db_path) as conn:
        conn.execute(f"UPDATE scans SET {assignments} WHERE id = ?", [*fields.values(), scan_id])


def get_scan(db_path: str, scan_id: str) -> dict | None:
    with connection(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def list_scans(db_path: str, search: str = "", scan_type: str = "", status: str = "",
               limit: int = 20, offset: int = 0) -> tuple[list[dict], int]:
    clauses, params = [], []
    if search:
        clauses.append("target LIKE ? ESCAPE '\\'")
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params.append(f"%{escaped}%")
    if scan_type in ("port", "discovery"):
        clauses.append("scan_type = ?")
        params.append(scan_type)
    if status in ("queued", "running", "completed", "failed"):
        clauses.append("status = ?")
        params.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connection(db_path) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM scans {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM scans {where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
    return [dict(r) for r in rows], total


def delete_scan(db_path: str, scan_id: str) -> bool:
    with connection(db_path) as conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def prune_history(db_path: str, keep: int) -> int:
    """Delete the oldest scans beyond the history limit. Returns the number removed."""
    with connection(db_path) as conn:
        cur = conn.execute(
            """DELETE FROM scans WHERE id IN (
                   SELECT id FROM scans WHERE status IN ('completed', 'failed')
                   ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)""",
            (keep,),
        )
        return cur.rowcount


# ---- results -------------------------------------------------------------

def save_port_results(db_path: str, scan_id: str, results: list[dict]) -> None:
    rows = [
        (scan_id, r["port"], r["state"], r.get("reason"), r.get("service_name"),
         r.get("service_source"), r.get("service_confidence"), r.get("banner"), r.get("elapsed_ms"))
        for r in results
    ]
    with connection(db_path) as conn:
        conn.execute("BEGIN")
        try:
            conn.executemany(
                """INSERT INTO port_results (scan_id, port, state, reason, service_name,
                   service_source, service_confidence, banner, elapsed_ms)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def get_port_results(db_path: str, scan_id: str) -> list[dict]:
    with connection(db_path) as conn:
        rows = conn.execute(
            "SELECT port, state, reason, service_name, service_source, service_confidence, banner, elapsed_ms "
            "FROM port_results WHERE scan_id = ? ORDER BY port", (scan_id,)
        ).fetchall()
    return [dict(r) for r in rows]


def save_host_results(db_path: str, scan_id: str, hosts: list[dict]) -> None:
    rows = [(scan_id, h["ip_address"], h["status"], h.get("detail"), h.get("hostname"), h.get("mac_address"))
            for h in hosts]
    with connection(db_path) as conn:
        conn.executemany(
            "INSERT INTO host_results (scan_id, ip_address, status, detail, hostname, mac_address) VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )


def get_host_results(db_path: str, scan_id: str) -> list[dict]:
    with connection(db_path) as conn:
        rows = conn.execute(
            "SELECT ip_address, status, detail, hostname, mac_address FROM host_results "
            "WHERE scan_id = ? ORDER BY ip_address", (scan_id,)
        ).fetchall()
    return [dict(r) for r in rows]


def save_findings(db_path: str, scan_id: str, findings: list[dict]) -> None:
    rows = [
        (scan_id, f["rule_id"], f["title"], f["severity"], f["confidence"], f.get("port"),
         f["description"], json.dumps(f["evidence"]), f["impact"], f["remediation"], f["limitations"])
        for f in findings
    ]
    with connection(db_path) as conn:
        conn.executemany(
            """INSERT INTO findings (scan_id, rule_id, title, severity, confidence, port, description,
               evidence_json, impact, remediation, limitations) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            rows,
        )


def get_findings(db_path: str, scan_id: str | None = None, severity: str = "") -> list[dict]:
    clauses, params = [], []
    if scan_id:
        clauses.append("scan_id = ?")
        params.append(scan_id)
    if severity in ("critical", "high", "medium", "low", "info"):
        clauses.append("severity = ?")
        params.append(severity)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with connection(db_path) as conn:
        rows = conn.execute(
            f"""SELECT id, scan_id, rule_id, title, severity, confidence, port, description,
                evidence_json, impact, remediation, limitations
                FROM findings {where}
                ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                         WHEN 'low' THEN 3 ELSE 4 END, id""",
            params,
        ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        out.append(item)
    return out


def count_findings_by_severity(db_path: str) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    with connection(db_path) as conn:
        for row in conn.execute("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"):
            counts[row["severity"]] = row["n"]
    return counts


# ---- dashboard aggregates -------------------------------------------------

def dashboard_stats(db_path: str) -> dict:
    with connection(db_path) as conn:
        scans_total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        scans_by_status = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) AS n FROM scans GROUP BY status")}
        hosts_responding = conn.execute(
            "SELECT COUNT(*) FROM host_results WHERE status = 'responded'").fetchone()[0]
        hosts_found = conn.execute(
            "SELECT COUNT(DISTINCT ip_address) FROM host_results WHERE status = 'responded'").fetchone()[0]
        open_ports = conn.execute(
            "SELECT COUNT(*) FROM port_results WHERE state = 'open'").fetchone()[0]
        recent = conn.execute(
            "SELECT id, scan_type, target, status, port_count, created_at, duration_ms "
            "FROM scans ORDER BY created_at DESC, rowid DESC LIMIT 5").fetchall()
        latest_port_scan = conn.execute(
            "SELECT id, target, created_at, finished_at FROM scans WHERE scan_type = 'port' AND status = 'completed' "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()
    latest = None
    if latest_port_scan:
        latest = {
            "scan_id": latest_port_scan["id"],
            "target": latest_port_scan["target"],
            "created_at": latest_port_scan["created_at"],
            "finished_at": latest_port_scan["finished_at"],
            "open_ports": sum(1 for r in get_port_results(db_path, latest_port_scan["id"]) if r["state"] == "open"),
            "findings": get_findings(db_path, latest_port_scan["id"]),
        }
        latest["severity_counts"] = {
            s: sum(1 for f in latest["findings"] if f["severity"] == s)
            for s in ("critical", "high", "medium", "low", "info")
        }
        latest["findings"] = [{"title": f["title"], "severity": f["severity"], "port": f["port"]}
                              for f in latest["findings"][:5]]
    return {
        "scans_total": scans_total,
        "scans_by_status": scans_by_status,
        "hosts_discovered": hosts_found,
        "responding_host_records": hosts_responding,
        "open_ports_recorded": open_ports,
        "severity_counts": count_findings_by_severity(db_path),
        "recent_scans": [dict(r) for r in recent],
        "latest_port_assessment": latest,
    }


# ---- settings and audit --------------------------------------------------

def get_setting_overrides(db_path: str) -> dict:
    with connection(db_path) as conn:
        rows = conn.execute("SELECT key, value_json FROM settings").fetchall()
    return {r["key"]: json.loads(r["value_json"]) for r in rows}


def save_settings(db_path: str, values: dict) -> None:
    with connection(db_path) as conn:
        conn.execute("BEGIN")
        try:
            conn.executemany(
                "INSERT INTO settings (key, value_json) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                [(k, json.dumps(v)) for k, v in values.items()],
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def write_audit(db_path: str, event: str, client_address: str | None, detail: dict | None = None) -> None:
    with connection(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_log (occurred_at, event, client_address, detail) VALUES (?, ?, ?, ?)",
            (utc_now(), event, client_address, json.dumps(detail or {}, default=str)),
        )


def list_audit(db_path: str, limit: int = 100) -> list[dict]:
    with connection(db_path) as conn:
        rows = conn.execute(
            "SELECT occurred_at, event, client_address, detail FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["detail"] = json.loads(item["detail"] or "{}")
        out.append(item)
    return out
