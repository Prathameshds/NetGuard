"""Report generation.

Every report includes the scan configuration, the results, the findings with
their evidence, limitations, remediation, and the disclaimer. User-supplied and
remote-supplied text (targets, banners, titles) is escaped before it is placed
into PDF markup, so it cannot inject formatting.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

import config

DISCLAIMER = (
    "This report was produced by NetGuard, an educational tool. It is based on TCP connection "
    "checks and rule-based exposure indicators made at the time of the scan. It is not a "
    "penetration test and does not confirm that any vulnerability exists. Only assess systems "
    "you own or are explicitly authorized to test."
)


def _scan_header(detail: dict, title: str) -> dict:
    return {
        "report_title": title,
        "application": config.Config.APP_NAME,
        "application_version": config.Config.VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scan_id": detail["id"],
        "scan_type": detail["scan_type"],
        "target": detail["target"],
        "status": detail["status"],
        "created_at": detail["created_at"],
        "finished_at": detail.get("finished_at"),
        "duration_ms": detail.get("duration_ms"),
        "configuration": {
            "profile": detail.get("profile"),
            "port_spec": detail.get("port_spec"),
            "port_count": detail.get("port_count"),
            "timeout_seconds": detail.get("timeout_seconds"),
            "workers": detail.get("workers"),
            "banner_grabbing": detail.get("grab_banners"),
        },
    }


def build_json(detail: dict, title: str) -> bytes:
    payload = _scan_header(detail, title)
    payload["port_results"] = detail.get("ports", [])
    payload["port_summary"] = detail.get("port_summary")
    payload["host_results"] = detail.get("hosts", [])
    payload["findings"] = detail.get("findings", [])
    payload["severity_counts"] = detail.get("severity_counts")
    payload["limitations"] = detail.get("limitations")
    payload["disclaimer"] = DISCLAIMER
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


PORT_COLUMNS = ["port", "state", "service_name", "service_source", "service_confidence", "banner", "reason", "elapsed_ms"]
FINDING_COLUMNS = ["rule_id", "severity", "confidence", "title", "port", "description", "impact",
                   "remediation", "limitations"]
HOST_COLUMNS = ["ip_address", "status", "hostname", "mac_address", "detail"]


def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection in cells that begin with formula characters."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def build_csv(detail: dict, section: str) -> bytes:
    if section == "ports":
        columns, rows = PORT_COLUMNS, detail.get("ports", [])
    elif section == "findings":
        columns, rows = FINDING_COLUMNS, detail.get("findings", [])
    elif section == "hosts":
        columns, rows = HOST_COLUMNS, detail.get("hosts", [])
    else:
        raise ValueError("Unknown CSV section.")
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([_csv_safe(row.get(column)) for column in columns])
    return buffer.getvalue().encode("utf-8")


def build_pdf(detail: dict, title: str) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                    TableStyle)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=title, author=config.Config.APP_NAME)
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#444444"))
    header_style = ParagraphStyle("th", parent=small, fontName="Helvetica-Bold", textColor=colors.white)
    heading = ParagraphStyle("heading", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4)

    def p(text, style=body):
        return Paragraph(escape(str(text if text is not None else "")), style)

    def table(data, widths):
        # Header cells are restyled here so their text is white on the dark header background.
        header = [Paragraph(escape(str(c)), header_style) if isinstance(c, str) else c for c in data[0]]
        data = [header] + list(data[1:])
        grid = Table(data, colWidths=widths, repeatRows=1)
        grid.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2d44")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b9c3d1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        return grid

    story = [p(title, styles["Title"]),
             p(f"Generated by {config.Config.APP_NAME} {config.Config.VERSION} on "
               f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", small), Spacer(1, 6)]

    story.append(p("1. Assessment summary", heading))
    counts = detail.get("severity_counts") or {}
    summary = detail.get("port_summary") or {}
    story.append(p(
        f"Target: {detail['target']}. Scan type: {detail['scan_type']}. Status: {detail['status']}. "
        f"Created: {detail['created_at']}. Finished: {detail.get('finished_at') or 'n/a'}."))
    story.append(p(
        f"Severity counts - critical: {counts.get('critical', 0)}, high: {counts.get('high', 0)}, "
        f"medium: {counts.get('medium', 0)}, low: {counts.get('low', 0)}, info: {counts.get('info', 0)}."))

    story.append(p("2. Scan configuration", heading))
    config_rows = [["Setting", "Value"],
                   ["Profile", detail.get("profile") or "n/a"],
                   ["Port specification", detail.get("port_spec") or "n/a"],
                   ["Ports checked", detail.get("port_count")],
                   ["Timeout (seconds)", detail.get("timeout_seconds")],
                   ["Concurrent workers", detail.get("workers")],
                   ["Banner grabbing", "enabled" if detail.get("grab_banners") else "disabled"],
                   ["Duration (ms)", detail.get("duration_ms")]]
    story.append(table([config_rows[0]] + [[p(c, small) for c in row] for row in config_rows[1:]], [60 * mm, 110 * mm]))

    if detail.get("scan_type") == "port":
        story.append(p("3. Port results", heading))
        story.append(p(
            f"Open: {summary.get('open', 0)}. Closed (refused): {summary.get('closed', 0)}. "
            f"Filtered or no response: {summary.get('filtered_or_timeout', 0)}. "
            f"Errors: {summary.get('error', 0)}."))
        open_rows = [r for r in detail.get("ports", []) if r["state"] == "open"]
        if open_rows:
            data = [["Port", "State", "Service", "Confidence", "Banner"]]
            for r in open_rows:
                data.append([p(r["port"], small), p("open", small),
                             p(r.get("service_name") or "unidentified", small),
                             p(r.get("service_confidence") or "unknown", small),
                             p(r.get("banner") or "-", small)])
            story.append(table(data, [16 * mm, 20 * mm, 36 * mm, 42 * mm, 56 * mm]))
        else:
            story.append(p("No open TCP ports were confirmed in this scan."))
    else:
        story.append(p("3. Host discovery results", heading))
        hosts = detail.get("hosts", [])
        responded = [h for h in hosts if h["status"] == "responded"]
        story.append(p(f"Addresses checked: {len(hosts)}. Responding: {len(responded)}."))
        if responded:
            data = [["IP address", "Status", "Hostname", "MAC address", "Detail"]]
            for h in responded:
                data.append([p(h["ip_address"], small), p(h["status"], small), p(h.get("hostname") or "unknown", small),
                             p(h.get("mac_address") or "unknown", small), p(h.get("detail") or "-", small)])
            story.append(table(data, [30 * mm, 24 * mm, 40 * mm, 34 * mm, 42 * mm]))

    story.append(p("4. Security findings", heading))
    findings = detail.get("findings", [])
    if not findings:
        story.append(p("No exposure findings were generated for this scan."))
    for index, f in enumerate(findings, start=1):
        block = [
            p(f"4.{index} [{f['severity'].upper()}] {f['title']} ({f['rule_id']})", ParagraphStyle(
                "ft", parent=body, fontName="Helvetica-Bold", spaceBefore=6)),
            p(f"Confidence: {f['confidence'].replace('_', ' ')}. Ports: "
              f"{', '.join(str(e.get('port')) for e in f.get('evidence', [])) or 'n/a'}."),
            p(f"Description: {f['description']}"),
            p(f"Evidence: {_evidence_text(f.get('evidence', []))}"),
            p(f"Potential impact: {f['impact']}"),
            p(f"Recommended remediation: {f['remediation']}"),
            p(f"Limitations: {f['limitations']}", small),
        ]
        story.append(KeepTogether(block))

    story.append(p("5. Limitations", heading))
    story.append(p(detail.get("limitations") or ""))
    story.append(p("6. Disclaimer", heading))
    story.append(p(DISCLAIMER, small))

    doc.build(story)
    return buffer.getvalue()


def _evidence_text(evidence: list[dict]) -> str:
    parts = []
    for item in evidence:
        text = f"port {item.get('port')} {item.get('state', '')}"
        if item.get("service_name"):
            text += f" (service: {item['service_name']}, {str(item.get('service_confidence', '')).replace('_', ' ')})"
        if item.get("banner"):
            text += f", banner: \"{item['banner']}\""
        parts.append(text)
    return "; ".join(parts) if parts else "none recorded"
