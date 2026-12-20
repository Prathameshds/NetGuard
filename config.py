"""Application configuration.

Secrets and deployment-specific values come from environment variables.
Hard limits are constants: they are enforced on the server regardless of
what the browser sends, and cannot be raised from the settings page.
"""
import os
import secrets

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---- Hard server-side limits (cannot be exceeded by any request) ------------
HARD_MAX_PORTS_PER_SCAN = 1024
HARD_MAX_WORKERS = 100
HARD_MAX_TIMEOUT = 5.0
HARD_MIN_TIMEOUT = 0.1
HARD_MAX_DISCOVERY_ADDRESSES = 256       # e.g. one /24 network
HARD_MAX_HISTORY_SCANS = 1000
HARD_MIN_HISTORY_SCANS = 10
MAX_CONCURRENT_JOBS = 2
MAX_REQUEST_BYTES = 16 * 1024

# ---- Defaults (used when the settings table has no value) -------------------
DEFAULT_SETTINGS = {
    "scan_timeout": 0.5,
    "max_ports_per_scan": 100,
    "max_workers": 50,
    "history_max_scans": 200,
    "grab_banners": True,
    "report_title": "NetGuard Security Assessment",
}

# Private and loopback ranges. Anything not wholly inside one of these is refused.
ALLOWED_NETWORKS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1/128",
)


class Config:
    APP_NAME = "NetGuard"
    VERSION = "2.0.0"

    DB_PATH = os.environ.get("NETGUARD_DB_PATH", os.path.join(BASE_DIR, "instance", "netguard.db"))
    HOST = os.environ.get("NETGUARD_HOST", "127.0.0.1")
    PORT = int(os.environ.get("NETGUARD_PORT", "5000"))
    DEBUG = os.environ.get("NETGUARD_DEBUG", "0") == "1"

    # Secret used to sign the session cookie that carries the CSRF token.
    # If not provided, a random value is generated per process (sessions reset on restart).
    SECRET_KEY = os.environ.get("NETGUARD_SECRET_KEY") or secrets.token_hex(32)

    # Host header values accepted by the server (protects against DNS rebinding).
    ALLOWED_HOSTS = tuple(
        h.strip() for h in os.environ.get("NETGUARD_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()
    )

    SCAN_RATE_LIMIT_PER_MINUTE = int(os.environ.get("NETGUARD_SCAN_RATE_LIMIT", "20"))
    SESSION_COOKIE_SECURE = os.environ.get("NETGUARD_COOKIE_SECURE", "0") == "1"
    MAX_CONTENT_LENGTH = MAX_REQUEST_BYTES
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
