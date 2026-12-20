import threading
import time

import pytest

from models import repository
from services import scan_service
from services.jobs import JobManager, TooManyJobsError
from tests.conftest import wait_for_scan


def test_job_manager_enforces_concurrency_cap():
    manager = JobManager(max_concurrent=2)
    gate = threading.Event()
    manager.submit(gate.wait, 5)
    manager.submit(gate.wait, 5)
    with pytest.raises(TooManyJobsError):
        manager.submit(gate.wait, 5)
    gate.set()
    deadline = time.monotonic() + 3
    while manager.active and time.monotonic() < deadline:
        time.sleep(0.02)
    assert manager.active == 0
    manager.submit(lambda: None)  # capacity is available again
    manager.shutdown()


def test_job_exception_does_not_leak_or_stick_slot():
    manager = JobManager(max_concurrent=1)

    def broken():
        raise RuntimeError("boom")

    manager.submit(broken)
    deadline = time.monotonic() + 3
    while manager.active and time.monotonic() < deadline:
        time.sleep(0.02)
    assert manager.active == 0
    manager.shutdown()


def test_busy_server_returns_429(client, csrf, monkeypatch, listener):
    """When the job pool is full the API must refuse, not queue silently."""
    app_state = client.application.extensions["netguard"]
    gate = threading.Event()
    app_state["jobs"]._active = app_state["jobs"].max_concurrent  # simulate two running jobs
    try:
        response = client.post("/api/scans", json={"target": "127.0.0.1", "start_port": listener.port,
                                                   "end_port": listener.port, "timeout": 0.3},
                               headers={"X-CSRF-Token": csrf})
        assert response.status_code == 429
        assert "already running" in response.get_json()["error"]
    finally:
        app_state["jobs"]._active = 0
        gate.set()


def test_failed_scan_is_recorded_with_generic_message(client, csrf, listener, monkeypatch, app, caplog):
    def explode(*args, **kwargs):
        raise RuntimeError("internal detail that must not reach the client")

    monkeypatch.setattr(scan_service.tcp, "scan_ports", explode)
    response = client.post("/api/scans", json={"target": "127.0.0.1", "start_port": listener.port,
                                               "end_port": listener.port, "timeout": 0.3},
                           headers={"X-CSRF-Token": csrf})
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["status"] == "failed"
    assert "internal detail" not in str(scan)
    assert "See server log" in scan["error_message"]
    events = [e["event"] for e in client.get("/api/audit").get_json()["events"]]
    assert "scan.port.failed" in events


def test_failed_discovery_is_recorded(client, csrf, monkeypatch):
    def explode(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(scan_service.discovery, "discover_hosts", explode)
    response = client.post("/api/discovery", json={"network": "127.0.0.1/32", "timeout": 0.2},
                           headers={"X-CSRF-Token": csrf})
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    assert scan["status"] == "failed"
    assert "disk full" not in str(scan)


def test_settings_change_applies_history_limit(client, csrf, app, listener):
    client.put("/api/settings", json={"history_max_scans": 10}, headers={"X-CSRF-Token": csrf})
    for _ in range(12):
        repository.create_scan(app.config["DB_PATH"], scan_type="port", target="127.0.0.1", status="completed")
    scan_service._prune(app.config["DB_PATH"])
    assert repository.list_scans(app.config["DB_PATH"])[1] == 10
