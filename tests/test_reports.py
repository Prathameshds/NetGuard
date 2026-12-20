import csv
import io
import json

import pytest

from reports import generator


def _detail(**overrides):
    base = {
        "id": "a" * 32, "scan_type": "port", "target": "127.0.0.1", "status": "completed",
        "created_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:02+00:00",
        "duration_ms": 1200, "profile": "range", "port_spec": "1-100", "port_count": 100,
        "timeout_seconds": 0.5, "workers": 50, "grab_banners": True,
        "ports": [
            {"port": 22, "state": "open", "reason": "TCP handshake completed", "service_name": "ssh",
             "service_source": "banner", "service_confidence": "confirmed_by_banner", "banner": "SSH-2.0-test",
             "elapsed_ms": 3.0},
            {"port": 23, "state": "closed", "reason": "connection refused (peer sent RST)", "service_name": None,
             "service_source": "unknown", "service_confidence": "unknown", "banner": None, "elapsed_ms": 1.0},
        ],
        "port_summary": {"open": 1, "closed": 1, "filtered_or_timeout": 0, "error": 0, "total": 2},
        "hosts": [],
        "findings": [{
            "rule_id": "NG-003", "title": "SSH service reachable", "severity": "low", "confidence": "banner_confirmed",
            "port": 22, "description": "SSH accepted a connection.", "evidence": [{"port": 22, "state": "open",
             "banner": "SSH-2.0-test", "service_name": "ssh", "service_confidence": "confirmed_by_banner"}],
            "impact": "Reachable admin service.", "remediation": "Restrict access.", "limitations": "Auth not tested.",
        }],
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 1, "info": 0},
        "limitations": "TCP connect checks only.",
    }
    base.update(overrides)
    return base


def test_json_report_contains_required_sections():
    report = json.loads(generator.build_json(_detail(), "Test Title"))
    for key in ("application", "generated_at", "target", "configuration", "port_results", "findings",
                "severity_counts", "limitations", "disclaimer", "report_title"):
        assert key in report, key
    assert report["report_title"] == "Test Title"
    assert report["configuration"]["port_count"] == 100
    assert "not a penetration test" in report["disclaimer"]


def test_csv_ports_section_has_header_and_rows():
    text = generator.build_csv(_detail(), "ports").decode()
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][:3] == ["port", "state", "service_name"]
    assert rows[1][0] == "22" and rows[1][1] == "open"
    assert len(rows) == 3


def test_csv_findings_section():
    rows = list(csv.reader(io.StringIO(generator.build_csv(_detail(), "findings").decode())))
    assert rows[0][0] == "rule_id" and rows[1][0] == "NG-003"


def test_csv_neutralises_formula_injection():
    detail = _detail(ports=[{"port": 22, "state": "open", "reason": "=HYPERLINK(\"http://x\")",
                             "service_name": "+cmd", "service_source": "banner", "service_confidence": "x",
                             "banner": "@SUM(1+1)", "elapsed_ms": 1.0}])
    text = generator.build_csv(detail, "ports").decode()
    assert "'=HYPERLINK" in text
    assert "'+cmd" in text
    assert "'@SUM" in text


def test_csv_rejects_unknown_section():
    with pytest.raises(ValueError):
        generator.build_csv(_detail(), "secrets")


def test_pdf_is_valid_and_non_trivial():
    pdf = generator.build_pdf(_detail(), "Test Title")
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert len(pdf) > 2000


def test_pdf_escapes_hostile_text():
    """Banners and titles are untrusted. Markup in them must not break or inject into the PDF."""
    hostile = _detail(target="127.0.0.1")
    hostile["ports"][0]["banner"] = "<b>bold</b> & <font color='red'>x</font>"
    pdf = generator.build_pdf(hostile, "<script>alert(1)</script> & Co")
    assert pdf.startswith(b"%PDF-")


def test_pdf_discovery_report_renders():
    detail = _detail(scan_type="discovery", target="192.168.1.0/29", ports=[], port_summary={},
                     findings=[], hosts=[{"ip_address": "192.168.1.1", "status": "responded", "hostname": None,
                                          "mac_address": None, "detail": "open: 22"}])
    assert generator.build_pdf(detail, "Discovery").startswith(b"%PDF-")


def test_pdf_with_no_findings_renders():
    detail = _detail(findings=[], ports=[])
    assert generator.build_pdf(detail, "Empty").startswith(b"%PDF-")


def test_disclaimer_present_in_pdf_text_source():
    assert "authorized" in generator.DISCLAIMER and "vulnerability" in generator.DISCLAIMER
