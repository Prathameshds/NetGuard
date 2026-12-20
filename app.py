"""NetGuard application factory and local entry point.

Run locally:  python app.py   (binds to 127.0.0.1 by default)
"""
from __future__ import annotations

import logging
import os

from flask import Flask, jsonify, request

import config as config_module
from models import db
from routes import register_routes
from security.headers import apply_security_headers
from security.csrf import SAFE_METHODS, is_valid_request_token
from security.rate_limit import SlidingWindowLimiter
from services.jobs import JobManager


def _request_host_name(host: str) -> str:
    """Return the host part of a Host header value without the port."""
    if host.startswith("["):
        return host[1:].split("]")[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def create_app(overrides: dict | None = None) -> Flask:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(config_module.Config)
    if overrides:
        app.config.update(overrides)

    db.init_db(app.config["DB_PATH"])
    app.extensions["netguard"] = {
        "jobs": JobManager(config_module.MAX_CONCURRENT_JOBS),
        "scan_limiter": SlidingWindowLimiter(app.config["SCAN_RATE_LIMIT_PER_MINUTE"], 60.0),
    }

    @app.before_request
    def enforce_host_and_csrf():
        allowed = app.config["ALLOWED_HOSTS"]
        if _request_host_name(request.host) not in allowed:
            return jsonify({"error": "Host header not allowed."}), 400
        if request.path.startswith("/api/") and request.method not in SAFE_METHODS:
            if not is_valid_request_token():
                return jsonify({"error": "CSRF token missing or invalid. Reload the page and try again."}), 403
        return None

    @app.after_request
    def add_headers(response):
        return apply_security_headers(response, is_api=request.path.startswith("/api/"))

    register_routes(app)
    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("NETGUARD_HOST", config_module.Config.HOST)
    port = int(os.environ.get("NETGUARD_PORT", config_module.Config.PORT))
    if host not in ("127.0.0.1", "localhost", "::1"):
        logging.getLogger("netguard").warning(
            "Binding to %s exposes the scanner to the network. Only do this on a network you control.", host)
    app.run(host=host, port=port, debug=config_module.Config.DEBUG)
