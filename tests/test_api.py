import pytest

from tests.conftest import free_closed_port, wait_for_scan


def _post(client, csrf, path, body):
    return client.post(path, json=body, headers={"X-CSRF-Token": csrf})


def test_health_endpoint(client):
    data = client.get("/api/health").get_json()
    assert data["status"] == "ok"
    assert data["application"] == "NetGuard"


def test_pages_render(client):
    for path in ("/", "/discovery", "/scanner", "/assessment", "/history", "/reports", "/settings", "/about"):
        response = client.get(path)
        assert response.status_code == 200, path
        assert b"NetGuard" in response.data


def test_unknown_page_404_is_plain(client):
    assert client.get("/nope").status_code == 404


def test_unknown_api_path_returns_json_404(client):
    response = client.get("/api/nope")
    assert response.status_code == 404
    assert response.get_json()["error"]


def test_scan_creation_requires_csrf(client):
    response = client.post("/api/scans", json={"target": "127.0.0.1", "start_port": 1, "end_port": 2})
    assert response.status_code == 403
    assert "CSRF" in response.get_json()["error"]


def test_scan_creation_rejects_wrong_csrf(client, csrf):
    response = client.post("/api/scans", json={"target": "127.0.0.1", "start_port": 1, "end_port": 2},
                           headers={"X-CSRF-Token": "forged"})
    assert response.status_code == 403


def test_delete_requires_csrf(client, csrf):
    response = client.delete("/api/scans/" + "a" * 32)
    assert response.status_code == 403


def test_non_json_body_rejected(client, csrf):
    response = client.post("/api/scans", data="target=127.0.0.1", content_type="text/plain",
                           headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400


@pytest.mark.parametrize("body,fragment", [
    ({"target": "8.8.8.8", "start_port": 1, "end_port": 10}, "private"),
    ({"target": "example.com", "start_port": 1, "end_port": 10}, "Hostnames"),
    ({"target": "127.0.0.1", "start_port": 0, "end_port": 10}, "between 1 and 65535"),
    ({"target": "127.0.0.1", "start_port": 1, "end_port": 500}, "Maximum"),
    ({"target": "127.0.0.1", "start_port": 10, "end_port": 5}, "greater than or equal"),
    ({"target": "127.0.0.1", "profile": "stealth"}, "Scan profile"),
    ({"target": "127.0.0.1", "profile": "custom", "custom_ports": "22;23"}, "Invalid port"),
    ({"target": "127.0.0.1", "timeout": 99}, "Timeout"),
    ({"target": "127.0.0.1/24", "start_port": 1, "end_port": 2}, "single IP"),
])
def test_scan_creation_validation_errors(client, csrf, body, fragment):
    response = _post(client, csrf, "/api/scans", body)
    assert response.status_code == 400
    assert fragment.lower() in response.get_json()["error"].lower()


def test_port_scan_end_to_end_against_local_listener(client, csrf, listener):
    start = listener.port - 2
    response = _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "profile": "range", "start_port": start, "end_port": listener.port + 1,
        "timeout": 0.5,
    })
    assert response.status_code == 202
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["status"] == "completed"
    states = {p["port"]: p["state"] for p in scan["ports"]}
    assert states[listener.port] == "open"
    assert states[start] in ("closed", "filtered_or_timeout", "error")
    assert scan["port_count"] == 4
    assert scan["findings"] is not None
    assert "closed" in scan["limitations"].lower()


def test_custom_profile_scan(client, csrf, listener):
    response = _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "profile": "custom", "custom_ports": f"{listener.port}, {free_closed_port()}",
        "timeout": 0.5,
    })
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["port_count"] == 2
    assert scan["port_summary"]["open"] == 1


def test_common_profile_scan_uses_curated_list(client, csrf):
    response = _post(client, csrf, "/api/scans", {"target": "127.0.0.1", "profile": "common", "timeout": 0.2})
    scan = wait_for_scan(client, response.get_json()["scan_id"], timeout=60)
    assert scan["port_count"] == 35
    assert scan["port_spec"] == "common"


def test_discovery_endpoint_loopback(client, csrf, listener):
    response = _post(client, csrf, "/api/discovery", {"network": "127.0.0.1/32", "timeout": 0.3})
    assert response.status_code == 202
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["status"] == "completed"
    assert scan["hosts"][0]["ip_address"] == "127.0.0.1"
    assert scan["hosts"][0]["status"] == "responded"


@pytest.mark.parametrize("network,fragment", [
    ("8.8.8.0/24", "private"),
    ("192.168.0.0/16", "256"),
    ("192.168.1.9/24", "Host bits"),
    ("bogus", "CIDR"),
])
def test_discovery_validation(client, csrf, network, fragment):
    response = _post(client, csrf, "/api/discovery", {"network": network})
    assert response.status_code == 400
    assert fragment.lower() in response.get_json()["error"].lower()


def test_scan_detail_rejects_malformed_id(client):
    assert client.get("/api/scans/not-a-valid-id").status_code == 404
    assert client.get("/api/scans/" + "0" * 32).status_code == 404


def test_scan_list_pagination_and_filters(client, csrf, listener):
    for _ in range(3):
        wait_for_scan(client, _post(client, csrf, "/api/scans", {
            "target": "127.0.0.1", "start_port": listener.port, "end_port": listener.port, "timeout": 0.3,
        }).get_json()["scan_id"])
    page = client.get("/api/scans?per_page=2&page=1").get_json()
    assert page["total"] == 3 and len(page["scans"]) == 2
    filtered = client.get("/api/scans?q=127.0.0.1&type=port&status=completed").get_json()
    assert filtered["total"] == 3
    assert client.get("/api/scans?q=10.9.9").get_json()["total"] == 0
    assert client.get("/api/scans?per_page=abc").status_code == 400


def test_delete_scan_flow(client, csrf, listener):
    scan_id = wait_for_scan(client, _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "start_port": listener.port, "end_port": listener.port, "timeout": 0.3,
    }).get_json()["scan_id"])["id"]
    assert client.delete(f"/api/scans/{scan_id}", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.delete(f"/api/scans/{scan_id}", headers={"X-CSRF-Token": csrf}).status_code == 404


def test_legacy_scan_endpoint_still_works(client, csrf, listener):
    response = _post(client, csrf, "/api/scan", {"target": "127.0.0.1", "start_port": listener.port,
                                                  "end_port": listener.port + 1})
    assert response.status_code == 200
    body = response.get_json()
    assert body["total_scanned"] == 2
    assert body["open_count"] == 1
    statuses = {item["status"] for item in body["results"]}
    assert "closed_or_filtered" not in statuses
    assert "open" in statuses


def test_settings_get_returns_defaults_and_limits(client):
    data = client.get("/api/settings").get_json()
    assert data["settings"]["max_ports_per_scan"] == 100
    assert data["limits"]["max_ports_per_scan"] == 1024


def test_settings_update_validated_server_side(client, csrf):
    ok = client.put("/api/settings", json={"max_workers": 25, "scan_timeout": 1.0}, headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200
    assert ok.get_json()["settings"]["max_workers"] == 25
    bad = client.put("/api/settings", json={"max_workers": 5000}, headers={"X-CSRF-Token": csrf})
    assert bad.status_code == 400
    unknown = client.put("/api/settings", json={"debug": True}, headers={"X-CSRF-Token": csrf})
    assert unknown.status_code == 400
    empty = client.put("/api/settings", json={}, headers={"X-CSRF-Token": csrf})
    assert empty.status_code == 400


def test_settings_changes_affect_next_scan(client, csrf):
    client.put("/api/settings", json={"max_ports_per_scan": 5}, headers={"X-CSRF-Token": csrf})
    response = _post(client, csrf, "/api/scans", {"target": "127.0.0.1", "start_port": 1, "end_port": 6})
    assert response.status_code == 400
    assert "Maximum 5" in response.get_json()["error"]


def test_findings_endpoint_filters(client, csrf, listener):
    scan_id = wait_for_scan(client, _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "start_port": listener.port, "end_port": listener.port, "timeout": 0.3,
    }).get_json()["scan_id"])["id"]
    data = client.get(f"/api/findings?scan_id={scan_id}").get_json()
    assert "severity_counts" in data
    assert client.get("/api/findings?scan_id=bad").status_code == 400
    assert client.get("/api/findings?severity=high").status_code == 200


def test_dashboard_reports_stored_counts(client, csrf, listener):
    wait_for_scan(client, _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "start_port": listener.port, "end_port": listener.port, "timeout": 0.3,
    }).get_json()["scan_id"])
    data = client.get("/api/dashboard").get_json()
    assert data["scans_total"] == 1
    assert data["open_ports_recorded"] == 1
    assert data["latest_port_assessment"]["open_ports"] == 1
    assert set(data["severity_counts"]) == {"critical", "high", "medium", "low", "info"}


def test_dashboard_empty_state(client):
    data = client.get("/api/dashboard").get_json()
    assert data["scans_total"] == 0
    assert data["latest_port_assessment"] is None


def test_audit_endpoint_records_scan_activity(client, csrf, listener):
    wait_for_scan(client, _post(client, csrf, "/api/scans", {
        "target": "127.0.0.1", "start_port": listener.port, "end_port": listener.port, "timeout": 0.3,
    }).get_json()["scan_id"])
    events = [e["event"] for e in client.get("/api/audit").get_json()["events"]]
    assert "scan.port.created" in events and "scan.port.completed" in events


def test_audit_records_rejected_input(client, csrf):
    _post(client, csrf, "/api/scans", {"target": "8.8.8.8", "start_port": 1, "end_port": 2})
    events = [e["event"] for e in client.get("/api/audit").get_json()["events"]]
    assert "validation.rejected" in events


def test_rate_limit_blocks_excess_scan_requests(tmp_path):
    from app import create_app
    limited = create_app({"DB_PATH": str(tmp_path / "rl.db"), "SCAN_RATE_LIMIT_PER_MINUTE": 2,
                          "SECRET_KEY": "k"})
    client = limited.test_client()
    token = client.get("/api/session").get_json()["csrf_token"]
    codes = [client.post("/api/discovery", json={"network": "127.0.0.1/32", "timeout": 0.2},
                         headers={"X-CSRF-Token": token}).status_code for _ in range(3)]
    assert codes[:2] == [202, 202]
    assert codes[2] == 429
