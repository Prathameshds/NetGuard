"""Scan orchestration: validate, store, run in the background, assess, and record results.

Port scans and discovery scans share the same lifecycle:
queued -> running -> completed | failed. Failures record a generic message in the
database; the full exception is logged on the server only.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from models import repository
from scanners import discovery, tcp
from security import assessment, validators as v
from services import audit, settings_service

log = logging.getLogger("netguard.scans")

# A curated set of commonly exposed TCP services. It is not a statistically derived list.
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443,
    9090, 9200, 11211, 27017,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_port_list(profile: str, start: object, end: object, custom: object, max_ports: int) -> list[int]:
    profile = v.validate_scan_type(profile)
    if profile == "common":
        ports = list(COMMON_PORTS)
    elif profile == "range":
        ports = v.validate_port_range(start, end, max_ports)
    else:
        ports = v.parse_port_spec(custom, max_ports)
    if len(ports) > max_ports:
        raise v.ValidationError(f"Maximum {max_ports} ports are allowed per scan.")
    return ports


def create_port_scan(db_path: str, jobs, payload: dict, client: str) -> str:
    settings = settings_service.effective(db_path)
    target = v.validate_ip_literal(payload.get("target"))
    profile = v.validate_scan_type(payload.get("profile", "range"))
    ports = build_port_list(profile, payload.get("start_port", 1), payload.get("end_port", 100),
                            payload.get("custom_ports", ""), settings["max_ports_per_scan"])
    timeout = v.validate_timeout(payload.get("timeout", settings["scan_timeout"]))
    if profile == "common":
        port_spec = "common"
    elif profile == "range":
        port_spec = f"{ports[0]}-{ports[-1]}"
    else:
        port_spec = str(payload.get("custom_ports", "")).strip()[:500]
    workers = settings["max_workers"]
    grab = settings["grab_banners"]

    scan_id = repository.create_scan(
        db_path, scan_type="port", target=target, profile=profile, port_spec=port_spec,
        port_count=len(ports), timeout_seconds=timeout, workers=workers,
        grab_banners=1 if grab else 0, progress_total=len(ports), client_address=client,
    )
    audit.record(db_path, "scan.port.created", client, scan_id=scan_id, target=target,
                 profile=profile, port_spec=port_spec, port_count=len(ports), timeout=timeout)
    jobs.submit(run_port_scan, db_path, scan_id, target, ports, timeout, workers, grab, client)
    return scan_id


def run_port_scan(db_path, scan_id, target, ports, timeout, workers, grab_banners, client) -> None:
    started = time.monotonic()
    repository.update_scan(db_path, scan_id, status="running", started_at=_now())
    try:
        def progress(done, total):
            repository.update_scan(db_path, scan_id, progress_done=done)

        results = tcp.scan_ports(target, ports, timeout, workers, grab_banners, progress)
        rows = [r.to_dict() for r in results]
        repository.save_port_results(db_path, scan_id, rows)
        findings = assessment.assess(rows)
        repository.save_findings(db_path, scan_id, findings)
        duration = int((time.monotonic() - started) * 1000)
        counts = tcp.summarize(results)
        # The audit entry is written BEFORE the status changes, so any client that sees
        # 'completed' is guaranteed to find the matching audit record.
        audit.record(db_path, "scan.port.completed", client, scan_id=scan_id, target=target,
                     open=counts["open"], findings=len(findings))
        repository.update_scan(db_path, scan_id, status="completed", finished_at=_now(),
                               duration_ms=duration, progress_done=len(ports))
    except Exception:
        log.exception("Port scan %s failed", scan_id)
        duration = int((time.monotonic() - started) * 1000)
        audit.record(db_path, "scan.port.failed", client, scan_id=scan_id, target=target)
        repository.update_scan(db_path, scan_id, status="failed", finished_at=_now(),
                               duration_ms=duration, error_message="The scan could not be completed. See server log.")
    finally:
        _prune(db_path)


def create_discovery(db_path: str, jobs, payload: dict, client: str) -> str:
    settings = settings_service.effective(db_path)
    network = v.validate_network(payload.get("network"))
    timeout = v.validate_timeout(payload.get("timeout", settings["scan_timeout"]))
    workers = settings["max_workers"]
    addresses = len(discovery.host_addresses(network))
    scan_id = repository.create_scan(
        db_path, scan_type="discovery", target=str(network), profile="discovery",
        port_spec=",".join(str(p) for p in discovery.DISCOVERY_PORTS), port_count=len(discovery.DISCOVERY_PORTS),
        timeout_seconds=timeout, workers=workers, grab_banners=0,
        progress_total=addresses, client_address=client,
    )
    audit.record(db_path, "scan.discovery.created", client, scan_id=scan_id, network=str(network),
                 addresses=addresses, timeout=timeout)
    jobs.submit(run_discovery, db_path, scan_id, network, timeout, workers, client)
    return scan_id


def run_discovery(db_path, scan_id, network, timeout, workers, client) -> None:
    started = time.monotonic()
    repository.update_scan(db_path, scan_id, status="running", started_at=_now())
    try:
        def progress(done, total):
            repository.update_scan(db_path, scan_id, progress_done=done)

        hosts = discovery.discover_hosts(network, timeout, workers, progress)
        repository.save_host_results(db_path, scan_id, hosts)
        responded = sum(1 for h in hosts if h["status"] == "responded")
        duration = int((time.monotonic() - started) * 1000)
        audit.record(db_path, "scan.discovery.completed", client, scan_id=scan_id,
                     network=str(network), responded=responded)
        repository.update_scan(db_path, scan_id, status="completed", finished_at=_now(),
                               duration_ms=duration, progress_done=len(hosts))
    except Exception:
        log.exception("Discovery %s failed", scan_id)
        duration = int((time.monotonic() - started) * 1000)
        audit.record(db_path, "scan.discovery.failed", client, scan_id=scan_id)
        repository.update_scan(db_path, scan_id, status="failed", finished_at=_now(),
                               duration_ms=duration, error_message="Discovery could not be completed. See server log.")
    finally:
        _prune(db_path)


def _prune(db_path: str) -> None:
    try:
        keep = settings_service.effective(db_path)["history_max_scans"]
        removed = repository.prune_history(db_path, keep)
        if removed:
            audit.record(db_path, "history.pruned", None, removed=removed, keep=keep)
    except Exception:
        log.exception("History pruning failed")


def scan_detail(db_path: str, scan_id: str) -> dict | None:
    scan = repository.get_scan(db_path, scan_id)
    if not scan:
        return None
    ports = repository.get_port_results(db_path, scan_id)
    detail = {
        **scan,
        "grab_banners": bool(scan["grab_banners"]),
        "ports": ports,
        "port_summary": tcp.summarize([tcp.PortResult(p["port"], p["state"], p["reason"] or "") for p in ports]),
        "hosts": repository.get_host_results(db_path, scan_id),
        "findings": repository.get_findings(db_path, scan_id),
    }
    detail["severity_counts"] = assessment.severity_counts(detail["findings"])
    detail["limitations"] = LIMITATIONS_TEXT if scan["scan_type"] == "port" else DISCOVERY_LIMITATIONS
    return detail


DISCOVERY_LIMITATIONS = (
    "Discovery sends a few TCP connection attempts to common ports on each address. 'responded' means an "
    "answer came back (open or refused). 'no response' does not prove that no host exists, because firewalls "
    "may drop probes silently. Hostnames come from reverse DNS and may be missing or out of date. MAC addresses "
    "come from the local ARP cache and appear only for hosts on the same network segment."
)

LIMITATIONS_TEXT = (
    "TCP connect checks only. A closed result means the peer refused the connection; a "
    "filtered_or_timeout result means no reply arrived in time and cannot be distinguished from "
    "a firewall or a slow host. Service names are hints unless a banner confirms them. Findings "
    "describe exposure that needs review and are not confirmed vulnerabilities. Results reflect "
    "the moment of the scan."
)
