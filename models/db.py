"""SQLite connection handling and schema.

Each operation opens its own short-lived connection. This is safe to use from
the request threads and from background scan threads. Foreign keys are enforced
so deleting a scan removes its results.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    scan_type TEXT NOT NULL CHECK (scan_type IN ('port', 'discovery')),
    target TEXT NOT NULL,
    profile TEXT,
    port_spec TEXT,
    port_count INTEGER NOT NULL DEFAULT 0,
    timeout_seconds REAL,
    workers INTEGER,
    grab_banners INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    progress_done INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    duration_ms INTEGER,
    client_address TEXT
);

CREATE TABLE IF NOT EXISTS port_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    service_name TEXT,
    service_source TEXT,
    service_confidence TEXT,
    banner TEXT,
    elapsed_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_port_results_scan ON port_results(scan_id);

CREATE TABLE IF NOT EXISTS host_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT,
    hostname TEXT,
    mac_address TEXT
);
CREATE INDEX IF NOT EXISTS idx_host_results_scan ON host_results(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence TEXT NOT NULL,
    port INTEGER,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    limitations TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    event TEXT NOT NULL,
    client_address TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(occurred_at);
"""


def connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def connection(db_path: str):
    conn = connect(db_path)
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: str) -> None:
    directory = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(directory, exist_ok=True)
    with connection(db_path) as conn:
        conn.executescript(SCHEMA)
