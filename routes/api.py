"""JSON API. All inputs are validated on the server; the browser is never trusted.

Mutating requests (POST, PUT, DELETE) require the X-CSRF-Token header. See
README.md for the full endpoint reference.
"""
from __future__ import annotations

import re

from flask import Blueprint, current_app, jsonify, request, Response

import config
from models import repository
from reports import generator
from security import assessment
from security.csrf import get_csrf_token
from security.validators import ValidationError, validate_search_text
from services import audit, scan_service, settings_service
from services.jobs import TooManyJobsError

api_bp = Blueprint("api", __name__)
SCAN_ID_RE = re.compile(r"^[0-9a-f]{32}$")


class _InlineJobs:
    """Runs the job immediately in the request thread (used by the legacy /api/scan endpoint)."""

    def submit(self, fn, *args, **kwargs):
        fn(*args, **kwargs)


def _db() -> str:
    return current_app.config["DB_PATH"]


def _client() -> str:
    return request.remote_addr or "unknown"


def _jobs():
    return current_app.extensions["netguard"]["jobs"]


def _json_body() -> dict:
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object.")
    return body


def _error(message: str, status: int = 400):
    return jsonify({"error": message}), status


def _rate_limited() -> bool:
    limiter = current_app.extensions["netguard"]["scan_limiter"]
    return not limiter.allow(_client())


def _valid_scan_id(scan_id: str) -> bool:
    return bool(SCAN_ID_RE.match(scan_id))


@api_bp.errorhandler(ValidationError)
def handle_validation(exc):
    audit.record(_db(), "validation.rejected", _client(), path=request.path, reason=str(exc)[:200])
    return _error(str(exc), 400)


@api_bp.errorhandler(TooManyJobsError)
def handle_busy(exc):
    return _error(str(exc), 429)


# ---- session, health and dashboard -----------------------------------------

@api_bp.get("/session")
def session_token():
    return jsonify({"csrf_token": get_csrf_token(), "header": "X-CSRF-Token"})


@api_bp.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "application": config.Config.APP_NAME,
        "version": config.Config.VERSION,
        "active_jobs": _jobs().active,
    })


@api_bp.get("/dashboard")
def dashboard():
    stats = repository.dashboard_stats(_db())
    stats["settings"] = settings_service.effective(_db())
    return jsonify(stats)


# ---- settings and audit -------------------------------------------------------

def _limits_payload() -> dict:
    return {
        "max_ports_per_scan": config.HARD_MAX_PORTS_PER_SCAN,
        "max_workers": config.HARD_MAX_WORKERS,
        "timeout_min": config.HARD_MIN_TIMEOUT,
        "timeout_max": config.HARD_MAX_TIMEOUT,
        "max_discovery_addresses": config.HARD_MAX_DISCOVERY_ADDRESSES,
        "history_min": config.HARD_MIN_HISTORY_SCANS,
        "history_max": config.HARD_MAX_HISTORY_SCANS,
        "max_concurrent_jobs": config.MAX_CONCURRENT_JOBS,
        "scan_rate_per_minute": current_app.config["SCAN_RATE_LIMIT_PER_MINUTE"],
    }


@api_bp.get("/settings")
def get_settings():
    return jsonify({"settings": settings_service.effective(_db()), "limits": _limits_payload()})


@api_bp.put("/settings")
def put_settings():
    updated = settings_service.update(_db(), _json_body())
    audit.record(_db(), "settings.updated", _client(), keys=sorted(_json_body().keys()))
    return jsonify({"settings": updated, "limits": _limits_payload()})


@api_bp.get("/audit")
def get_audit():
    try:
        limit = int(request.args.get("limit", 50))
    except ValueError:
        return _error("limit must be a whole number.")
    limit = max(1, min(limit, 200))
    return jsonify({"events": repository.list_audit(_db(), limit)})


# ---- starting scans ---------------------------------------------------------------

@api_bp.post("/scans")
def create_port_scan():
    body = _json_body()
    if _rate_limited():
        return _error("Too many scan requests. Wait a minute and try again.", 429)
    scan_id = scan_service.create_port_scan(_db(), _jobs(), body, _client())
    return jsonify({"scan_id": scan_id, "status": "queued"}), 202


@api_bp.post("/discovery")
def create_discovery():
    body = _json_body()
    if _rate_limited():
        return _error("Too many scan requests. Wait a minute and try again.", 429)
    scan_id = scan_service.create_discovery(_db(), _jobs(), body, _client())
    return jsonify({"scan_id": scan_id, "status": "queued"}), 202


@api_bp.post("/scan")
def legacy_scan():
    """Backward-compatible synchronous endpoint from version 1.

    Accepts {target, start_port, end_port} and returns the completed scan at once.
    The v1 status value 'closed_or_filtered' is replaced by the explicit states
    'closed', 'filtered_or_timeout' and 'error'.
    """
    body = _json_body()
    if _rate_limited():
        return _error("Too many scan requests. Wait a minute and try again.", 429)
    body = {**body, "profile": "range"}
    scan_id = scan_service.create_port_scan(_db(), _InlineJobs(), body, _client())
    detail = scan_service.scan_detail(_db(), scan_id)
    if detail["status"] != "completed":
        return _error(detail.get("error_message") or "The scan could not be completed.", 500)
    return jsonify({
        "scan_id": scan_id,
        "target": detail["target"],
        "range": detail["port_spec"],
        "scanned_at": detail["finished_at"],
        "total_scanned": detail["port_count"],
        "open_count": detail["port_summary"]["open"],
        "results": [{"port": p["port"], "status": p["state"], "service": p["service_name"] or "unknown",
                     "reason": p["reason"]} for p in detail["ports"]],
        "notice": scan_service.LIMITATIONS_TEXT,
    })


# ---- history ----------------------------------------------------------------------

@api_bp.get("/scans")
def list_scans():
    search = validate_search_text(request.args.get("q", ""))
    scan_type = request.args.get("type", "")
    status = request.args.get("status", "")
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = max(1, min(100, int(request.args.get("per_page", 20))))
    except ValueError:
        return _error("page and per_page must be whole numbers.")
    rows, total = repository.list_scans(_db(), search, scan_type, status, per_page, (page - 1) * per_page)
    return jsonify({"scans": rows, "total": total, "page": page, "per_page": per_page})


@api_bp.get("/scans/<scan_id>")
def get_scan(scan_id):
    if not _valid_scan_id(scan_id):
        return _error("Scan not found.", 404)
    detail = scan_service.scan_detail(_db(), scan_id)
    if not detail:
        return _error("Scan not found.", 404)
    return jsonify(detail)


@api_bp.delete("/scans/<scan_id>")
def delete_scan(scan_id):
    if not _valid_scan_id(scan_id):
        return _error("Scan not found.", 404)
    existing = repository.get_scan(_db(), scan_id)
    if not existing:
        return _error("Scan not found.", 404)
    if existing["status"] in ("queued", "running"):
        return _error("This scan is still running and cannot be deleted yet.", 409)
    repository.delete_scan(_db(), scan_id)
    audit.record(_db(), "scan.deleted", _client(), scan_id=scan_id, target=existing["target"])
    return jsonify({"deleted": scan_id})


@api_bp.get("/findings")
def list_findings():
    scan_id = request.args.get("scan_id", "")
    severity = request.args.get("severity", "")
    if scan_id and not _valid_scan_id(scan_id):
        return _error("scan_id is not valid.", 400)
    findings = repository.get_findings(_db(), scan_id or None, severity)
    return jsonify({"findings": findings, "severity_counts": assessment.severity_counts(findings)})


# ---- reports ----------------------------------------------------------------------

@api_bp.get("/scans/<scan_id>/report")
def download_report(scan_id):
    if not _valid_scan_id(scan_id):
        return _error("Scan not found.", 404)
    fmt = request.args.get("format", "json")
    section = request.args.get("section", "ports")
    if fmt not in ("json", "csv", "pdf"):
        return _error("format must be json, csv or pdf.")
    if fmt == "csv" and section not in ("ports", "findings", "hosts"):
        return _error("section must be ports, findings or hosts.")
    detail = scan_service.scan_detail(_db(), scan_id)
    if not detail:
        return _error("Scan not found.", 404)
    if detail["status"] not in ("completed", "failed"):
        return _error("This scan is still running. Reports are available after it finishes.", 409)
    if detail["status"] == "failed":
        return _error("This scan failed, so there is no complete report.", 409)

    title = settings_service.effective(_db())["report_title"]
    base = f"netguard_{scan_id[:8]}_{detail['scan_type']}"
    if fmt == "json":
        body, mimetype, filename = generator.build_json(detail, title), "application/json", f"{base}.json"
    elif fmt == "csv":
        body = generator.build_csv(detail, section)
        mimetype, filename = "text/csv", f"{base}_{section}.csv"
    else:
        body, mimetype, filename = generator.build_pdf(detail, title), "application/pdf", f"{base}.pdf"

    audit.record(_db(), "report.exported", _client(), scan_id=scan_id, format=fmt, section=section)
    response = Response(body, mimetype=mimetype)
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
