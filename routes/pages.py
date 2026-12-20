"""Server-rendered HTML pages. Data is loaded by JavaScript from the JSON API."""
from flask import Blueprint, abort, render_template, request

import config
from security.csrf import get_csrf_token

pages_bp = Blueprint("pages", __name__)

SCAN_ID_LEN = 32


def _ctx(active: str, **extra):
    return {"active": active, "csrf_token": get_csrf_token(), "app_name": config.Config.APP_NAME,
            "app_version": config.Config.VERSION, **extra}


@pages_bp.get("/")
def dashboard():
    return render_template("dashboard.html", **_ctx("dashboard"))


@pages_bp.get("/discovery")
def discovery():
    return render_template("discovery.html", **_ctx("discovery"))


@pages_bp.get("/scanner")
def scanner():
    return render_template("scanner.html", **_ctx("scanner"))


@pages_bp.get("/assessment")
def assessment():
    return render_template("assessment.html", **_ctx("assessment", preselect=request.args.get("scan", "")))


@pages_bp.get("/history")
def history():
    return render_template("history.html", **_ctx("history"))


@pages_bp.get("/history/<scan_id>")
def history_detail(scan_id):
    if len(scan_id) != SCAN_ID_LEN or not all(c in "0123456789abcdef" for c in scan_id):
        abort(404)
    return render_template("scan_detail.html", **_ctx("history", scan_id=scan_id))


@pages_bp.get("/reports")
def reports():
    return render_template("reports.html", **_ctx("reports", preselect=request.args.get("scan", "")))


@pages_bp.get("/settings")
def settings():
    return render_template("settings.html", **_ctx("settings"))


@pages_bp.get("/about")
def about():
    return render_template("about.html", **_ctx("about"))
