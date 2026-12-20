"""Security controls: headers, CSRF, host validation, error handling, input abuse."""
import re

import pytest

from security.csrf import TOKEN_HEADER


def test_security_headers_on_pages(client):
    response = client.get("/")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
    assert "frame-ancestors 'none'" in csp
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_api_responses_are_not_cached(client):
    assert client.get("/api/health").headers["Cache-Control"] == "no-store"


def test_csrf_token_is_random_and_session_bound(client):
    first = client.get("/api/session").get_json()["csrf_token"]
    second = client.get("/api/session").get_json()["csrf_token"]
    assert first == second  # stable within one session
    assert len(first) >= 40


def test_csrf_token_not_shared_across_sessions(app):
    a = app.test_client().get("/api/session").get_json()["csrf_token"]
    b = app.test_client().get("/api/session").get_json()["csrf_token"]
    assert a != b


def test_csrf_token_embedded_in_pages(client):
    token = client.get("/api/session").get_json()["csrf_token"]
    page = client.get("/scanner").data.decode()
    assert f'name="csrf-token" content="{token}"' in page


def test_token_from_other_session_is_rejected(app, client):
    other = app.test_client().get("/api/session").get_json()["csrf_token"]
    client.get("/api/session")
    response = client.post("/api/discovery", json={"network": "127.0.0.1/32"},
                           headers={TOKEN_HEADER: other})
    assert response.status_code == 403


def test_host_header_rebinding_blocked(client):
    response = client.get("/api/health", headers={"Host": "evil.example.com"})
    assert response.status_code == 400
    assert "Host" in response.get_json()["error"]


@pytest.mark.parametrize("host", ["127.0.0.1:5000", "localhost:5000", "localhost"])
def test_allowed_host_headers_accepted(client, host):
    assert client.get("/api/health", headers={"Host": host}).status_code == 200


def test_pages_also_enforce_host_check(client):
    assert client.get("/", headers={"Host": "attacker.test"}).status_code == 400


def test_internal_errors_do_not_leak_details(app, client, monkeypatch):
    app.config["PROPAGATE_EXCEPTIONS"] = False

    def explode(*args, **kwargs):
        raise RuntimeError("secret internal path /etc/shadow")

    from models import repository
    monkeypatch.setattr(repository, "dashboard_stats", explode)
    response = client.get("/api/dashboard")
    assert response.status_code == 500
    body = response.get_data(as_text=True)
    assert "secret" not in body and "/etc" not in body
    assert response.get_json()["error"].startswith("Internal server error")


def test_oversized_request_rejected(client, csrf):
    response = client.post("/api/scans", data="x" * 20000, content_type="application/json",
                           headers={"X-CSRF-Token": csrf})
    assert response.status_code == 413


def test_sql_injection_in_search_is_harmless(client):
    response = client.get("/api/scans", query_string={"q": "x' OR '1'='1"})
    assert response.status_code == 200
    assert response.get_json()["total"] == 0
    assert client.get("/api/scans").status_code == 200


def test_sql_injection_in_scan_id_is_harmless(client):
    assert client.get("/api/scans/1' OR '1'='1").status_code == 404
    assert client.get("/history/1' OR '1'='1").status_code == 404


def test_command_injection_strings_rejected_as_targets(client, csrf):
    for target in ["127.0.0.1; rm -rf /", "127.0.0.1 && id", "$(whoami)", "`id`", "127.0.0.1|nc"]:
        response = client.post("/api/scans", json={"target": target, "start_port": 1, "end_port": 2},
                               headers={"X-CSRF-Token": csrf})
        assert response.status_code == 400, target


def test_non_string_inputs_do_not_crash(client, csrf):
    payloads = [
        {"target": ["127.0.0.1"], "start_port": 1, "end_port": 2},
        {"target": {"a": 1}, "start_port": 1, "end_port": 2},
        {"target": "127.0.0.1", "start_port": [1], "end_port": 2},
        {"target": "127.0.0.1", "start_port": "1", "end_port": None},
        {"target": "127.0.0.1", "profile": 7},
        {"target": "127.0.0.1", "timeout": {"x": 1}},
    ]
    for body in payloads:
        response = client.post("/api/scans", json=body, headers={"X-CSRF-Token": csrf})
        assert response.status_code == 400, body


def test_server_enforces_limits_regardless_of_client(client, csrf):
    response = client.post("/api/scans", json={"target": "127.0.0.1", "profile": "range",
                                               "start_port": 1, "end_port": 65535},
                           headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400
    assert "Maximum" in response.get_json()["error"]


def test_report_formats_restricted(client):
    scan_id = "a" * 32
    assert client.get(f"/api/scans/{scan_id}/report?format=exe").status_code == 400
    assert client.get(f"/api/scans/{scan_id}/report?format=csv&section=passwords").status_code == 400


def test_report_path_traversal_rejected(client):
    assert client.get("/api/scans/../../etc/passwd/report").status_code == 404


def test_no_secrets_in_source_files():
    """The repository must not contain hard-coded secrets or credentials."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    suspicious = re.compile(r"(api[_-]?key|password\s*=\s*['\"][^'\"]+['\"]|BEGIN (RSA|OPENSSH) PRIVATE KEY)", re.I)
    for path in root.rglob("*.py"):
        if "tests" in path.parts or ".venv" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not suspicious.search(text), f"possible secret in {path.name}"


def test_no_shell_execution_in_application_code():
    """Only the fixed, argument-list ARP command runs a subprocess; shell=True never appears."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    excluded_dirs = {"tests", ".venv", "venv", "site-packages", "__pycache__", ".git"}
    for path in root.rglob("*.py"):
        if any(part in excluded_dirs for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert "shell=True" not in text, path.name
        assert "os.system" not in text, path.name


def test_no_inner_html_with_server_data_in_scripts():
    """Dynamic content must be inserted as text. innerHTML is only allowed to clear nodes."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    for path in (root / "static" / "js").glob("*.js"):
        text = path.read_text(encoding="utf-8")
        assert "innerHTML" not in text, path.name
        assert "insertAdjacentHTML" not in text, path.name
        assert "eval(" not in text, path.name
