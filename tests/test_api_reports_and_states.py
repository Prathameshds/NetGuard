"""Report download endpoint and scan-state edge cases, tested through HTTP."""
import csv
import io
import json

from models import repository
from tests.conftest import wait_for_scan


def _completed_scan(client, csrf, listener):
    response = client.post("/api/scans", json={"target": "127.0.0.1", "start_port": listener.port - 1,
                                               "end_port": listener.port + 1, "timeout": 0.5},
                           headers={"X-CSRF-Token": csrf})
    return wait_for_scan(client, response.get_json()["scan_id"])


def _insert_scan(app, status, scan_type="port"):
    return repository.create_scan(app.config["DB_PATH"], scan_type=scan_type, target="127.0.0.1",
                                  status=status, port_count=1)


def test_json_report_download_is_attachment(client, csrf, listener):
    scan = _completed_scan(client, csrf, listener)
    response = client.get(f"/api/scans/{scan['id']}/report?format=json")
    assert response.status_code == 200
    assert response.mimetype == "application/json"
    assert "attachment" in response.headers["Content-Disposition"]
    body = json.loads(response.data)
    assert body["target"] == "127.0.0.1"
    assert any(p["port"] == listener.port and p["state"] == "open" for p in body["port_results"])
    assert "disclaimer" in body


def test_pdf_report_download(client, csrf, listener):
    scan = _completed_scan(client, csrf, listener)
    response = client.get(f"/api/scans/{scan['id']}/report?format=pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf"
    assert response.data.startswith(b"%PDF-")
    assert scan["id"][:8] in response.headers["Content-Disposition"]


def test_csv_report_sections_download(client, csrf, listener):
    scan = _completed_scan(client, csrf, listener)
    for section, header in (("ports", "port"), ("findings", "rule_id"), ("hosts", "ip_address")):
        response = client.get(f"/api/scans/{scan['id']}/report?format=csv&section={section}")
        assert response.status_code == 200
        assert response.mimetype == "text/csv"
        assert f"_{section}.csv" in response.headers["Content-Disposition"]
        assert next(csv.reader(io.StringIO(response.get_data(as_text=True))))[0] == header


def test_report_download_is_audited(client, csrf, listener, app):
    scan = _completed_scan(client, csrf, listener)
    client.get(f"/api/scans/{scan['id']}/report?format=json")
    events = repository.list_audit(app.config["DB_PATH"])
    assert any(e["event"] == "report.exported" and e["detail"]["format"] == "json" for e in events)


def test_report_for_running_scan_is_refused(client, app):
    scan_id = _insert_scan(app, "running")
    response = client.get(f"/api/scans/{scan_id}/report?format=pdf")
    assert response.status_code == 409
    assert "still running" in response.get_json()["error"]


def test_report_for_failed_scan_is_refused(client, app):
    scan_id = _insert_scan(app, "failed")
    response = client.get(f"/api/scans/{scan_id}/report?format=json")
    assert response.status_code == 409


def test_report_for_unknown_scan_is_404(client):
    assert client.get("/api/scans/" + "c" * 32 + "/report?format=json").status_code == 404


def test_report_for_malformed_id_is_404(client):
    assert client.get("/api/scans/xyz/report?format=json").status_code == 404


def test_report_unknown_format_rejected(client, app):
    scan_id = _insert_scan(app, "completed")
    assert client.get(f"/api/scans/{scan_id}/report?format=docx").status_code == 400


def test_report_unknown_csv_section_rejected(client, app):
    scan_id = _insert_scan(app, "completed")
    assert client.get(f"/api/scans/{scan_id}/report?format=csv&section=passwords").status_code == 400


def test_delete_running_scan_is_refused(client, csrf, app):
    scan_id = _insert_scan(app, "running")
    response = client.delete(f"/api/scans/{scan_id}", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 409
    assert repository.get_scan(app.config["DB_PATH"], scan_id) is not None


def test_scan_detail_page_renders_for_valid_id(client, app):
    scan_id = _insert_scan(app, "completed")
    response = client.get(f"/history/{scan_id}")
    assert response.status_code == 200
    assert scan_id.encode() in response.data


def test_findings_severity_filter_returns_only_that_severity(client, csrf, listener):
    scan = _completed_scan(client, csrf, listener)
    all_findings = client.get(f"/api/findings?scan_id={scan['id']}").get_json()["findings"]
    info = client.get(f"/api/findings?scan_id={scan['id']}&severity=info").get_json()["findings"]
    assert all(f["severity"] == "info" for f in info)
    assert len(info) <= len(all_findings)


def test_audit_limit_parameter_validated(client):
    assert client.get("/api/audit?limit=abc").status_code == 400
    assert client.get("/api/audit?limit=5000").status_code == 200


def test_settings_put_rejects_non_object_body(client, csrf):
    response = client.put("/api/settings", json=[1, 2], headers={"X-CSRF-Token": csrf})
    assert response.status_code == 400


def test_discovery_scan_report_pdf(client, csrf, listener):
    response = client.post("/api/discovery", json={"network": "127.0.0.1/32", "timeout": 0.3},
                           headers={"X-CSRF-Token": csrf})
    scan = wait_for_scan(client, response.get_json()["scan_id"])
    pdf = client.get(f"/api/scans/{scan['id']}/report?format=pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF-")
    hosts_csv = client.get(f"/api/scans/{scan['id']}/report?format=csv&section=hosts")
    assert b"127.0.0.1" in hosts_csv.data


def test_pages_for_static_assets_load(client):
    for asset in ("css/style.css", "js/common.js", "js/scanner.js", "js/dashboard.js"):
        response = client.get(f"/static/{asset}")
        assert response.status_code == 200, asset
