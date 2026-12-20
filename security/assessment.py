"""Rule-based security assessment.

Design rules (these are enforced by the code and tested):

* An open port alone never produces a finding that claims a vulnerability.
  Findings describe an *exposure* that needs review.
* Port-only evidence is capped at MEDIUM severity. HIGH requires corroborating
  evidence, such as a banner that confirms the protocol.
* Every finding carries the evidence it is based on, what the evidence does
  NOT prove, a potential impact, and a remediation step.
* A port that was not confirmed open never produces a finding.
"""
from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
PORT_ONLY_MAX = "medium"


@dataclass
class Rule:
    rule_id: str
    ports: frozenset
    title: str
    base_severity: str
    confirm_protocols: frozenset  # banner protocol names that confirm the exposure
    description: str
    impact: str
    remediation: str
    limitation: str


RULES: tuple[Rule, ...] = (
    Rule(
        "NG-001", frozenset({21}), "Plaintext FTP service reachable", "medium",
        frozenset({"ftp"}),
        "An FTP control port accepted a connection. FTP normally transmits credentials and data without encryption.",
        "If credentials are used over this service, they could be observed by anyone on the network path.",
        "If FTP is not needed, disable it. Where file transfer is required, use SFTP or FTPS and restrict access by firewall rule.",
        "Port-table evidence alone only shows that port 21 accepted a connection. Only a matching FTP greeting confirms the protocol.",
    ),
    Rule(
        "NG-002", frozenset({23}), "Telnet service reachable", "medium",
        frozenset(),
        "Port 23 (Telnet) accepted a connection. Telnet is an unencrypted remote-login protocol.",
        "Login traffic could be read by an attacker on the same network path.",
        "Disable Telnet and use SSH. Block TCP 23 at the host firewall unless a documented need exists.",
        "This scanner has no Telnet banner matcher, so this finding is always based on the port number and should be verified manually.",
    ),
    Rule(
        "NG-003", frozenset({22}), "SSH service reachable", "low",
        frozenset({"ssh"}),
        "An SSH service accepted a connection. SSH is normally expected for administration, but should not be reachable from unexpected networks.",
        "Exposed remote-administration services are frequent targets for password guessing and unpatched software flaws.",
        "Limit SSH access to administrator addresses, use key-based authentication, and keep the SSH server updated.",
        "This scan did not test authentication settings, key strength, or software version. The finding only shows reachability.",
    ),
    Rule(
        "NG-004", frozenset({3389}), "Remote Desktop service reachable", "medium",
        frozenset(),
        "Port 3389 (RDP) accepted a connection.",
        "Remote Desktop is a common target for credential attacks when exposed beyond trusted networks.",
        "Restrict RDP to a VPN or management network, enable Network Level Authentication, and apply updates.",
        "Port-only evidence. Authentication configuration and patch level were not checked.",
    ),
    Rule(
        "NG-005", frozenset({5900, 5901, 5902}), "VNC service reachable", "medium",
        frozenset({"vnc"}),
        "A VNC remote-display port accepted a connection.",
        "Some VNC configurations offer weak or no authentication, which would allow remote desktop control.",
        "Tunnel VNC over SSH or a VPN, require strong passwords, and restrict access by firewall rule.",
        "Authentication strength was not tested.",
    ),
    Rule(
        "NG-006", frozenset({5985, 5986}), "WinRM management service reachable", "medium",
        frozenset(),
        "A Windows Remote Management port accepted a connection.",
        "WinRM provides remote command execution to authorized administrators. Exposure beyond management networks increases risk.",
        "Restrict WinRM to management hosts and use HTTPS listeners with certificate validation.",
        "Port-only evidence. Listener configuration was not checked.",
    ),
    Rule(
        "NG-007", frozenset({139, 445}), "Windows file-sharing service reachable", "medium",
        frozenset(),
        "A SMB or NetBIOS file-sharing port accepted a connection.",
        "File-sharing services expose shares and authentication endpoints. Misconfiguration can expose data.",
        "Disable SMB where it is not needed, restrict it to trusted subnets, and keep SMB signing and updates enabled.",
        "Share permissions and SMB protocol version were not checked.",
    ),
    Rule(
        "NG-008", frozenset({2049}), "NFS service reachable", "medium",
        frozenset(),
        "Port 2049 (NFS) accepted a connection.",
        "NFS exports can expose file systems to hosts that should not have access.",
        "Export only to specific hosts, use root squashing, and restrict port access by firewall.",
        "Export configuration was not checked.",
    ),
    Rule(
        "NG-009",
        frozenset({1433, 1521, 3306, 5432, 27017, 6379, 9200, 11211}),
        "Database or data-store port reachable from the network", "medium",
        frozenset(),
        "A database or data-store port accepted a connection. These services are normally intended only for application servers.",
        "Direct database access from unintended hosts increases the risk of data exposure and credential attacks.",
        "Bind database services to localhost or a private interface, restrict access by firewall rule, and require authentication.",
        "The scan did not check whether authentication is enabled. Port reachability does not show data exposure.",
    ),
    Rule(
        "NG-010", frozenset({2375}), "Container daemon API port reachable", "medium",
        frozenset(),
        "Port 2375 is the conventional unencrypted Docker daemon API port.",
        "An unauthenticated container API can give full control of the host.",
        "Do not expose the Docker API over TCP. Use the local socket or TLS with client certificates.",
        "Port-only evidence. The API may not be the Docker daemon, and authentication was not tested.",
    ),
    Rule(
        "NG-011", frozenset({8080, 8000, 8008, 8081, 8888, 9090, 10000}),
        "Web administration or development port reachable", "low",
        frozenset({"http"}),
        "An HTTP service listens on a common alternate or administrative port.",
        "Administrative consoles and development servers are sometimes left running and reachable.",
        "Confirm the service is intended. Restrict access to trusted hosts and disable unused consoles.",
        "The scan only checks whether the port responds to a minimal HTTP request. It does not inspect the application.",
    ),
    Rule(
        "NG-012", frozenset({80}), "Unencrypted HTTP service reachable", "low",
        frozenset({"http"}),
        "A web server responded over plain HTTP on port 80.",
        "Data sent to plain HTTP can be read or changed by someone on the network path.",
        "Redirect HTTP to HTTPS and enable HSTS where appropriate.",
        "Only the HTTP response line was checked. The site's redirect or TLS configuration was not tested.",
    ),
)

DATA_STORE_PORTS = frozenset({1433, 1521, 3306, 5432, 27017, 6379, 9200, 11211})


def _cap_severity(severity: str, cap: str) -> str:
    return severity if SEVERITY_ORDER[severity] <= SEVERITY_ORDER[cap] else cap


def assess(results: list[dict]) -> list[dict]:
    """Produce findings from port results (dicts as stored/returned by the scanner).

    Only ports with state == 'open' are considered. Each finding lists the
    evidence used, so a reviewer can verify it.
    """
    open_ports = {r["port"]: r for r in results if r.get("state") == "open"}
    findings: list[dict] = []

    for rule in RULES:
        matched = sorted(p for p in rule.ports if p in open_ports)
        if not matched:
            continue
        evidence = []
        corroborated = False
        for port in matched:
            item = open_ports[port]
            banner_proto = (item.get("service_name") if item.get("service_source") == "banner" else None)
            confirmed = bool(rule.confirm_protocols and banner_proto in rule.confirm_protocols)
            corroborated = corroborated or confirmed
            evidence.append({
                "port": port,
                "state": "open",
                "observed": item.get("reason", "TCP handshake completed"),
                "banner": item.get("banner"),
                "service_name": item.get("service_name"),
                "service_confidence": item.get("service_confidence", "unknown"),
                "banner_confirms_rule": confirmed,
            })

        severity = rule.base_severity
        if corroborated:
            # Banner-confirmed plaintext or unauthenticated exposure may be raised one level.
            severity = "high" if SEVERITY_ORDER[severity] >= SEVERITY_ORDER["medium"] else "medium"
        else:
            severity = _cap_severity(severity, PORT_ONLY_MAX)

        confidence = "banner_confirmed" if corroborated else "port_only"
        findings.append({
            "rule_id": rule.rule_id,
            "title": rule.title,
            "severity": severity,
            "confidence": confidence,
            "port": matched[0],
            "ports": matched,
            "description": rule.description,
            "evidence": evidence,
            "impact": rule.impact,
            "remediation": rule.remediation,
            "limitations": rule.limitation,
        })

    open_list = sorted(open_ports)
    if len(open_list) >= 10:
        findings.append({
            "rule_id": "NG-100",
            "title": "Large number of open TCP ports on this host",
            "severity": "low",
            "confidence": "port_only",
            "port": None,
            "ports": open_list,
            "description": f"{len(open_list)} TCP ports accepted connections in this scan.",
            "evidence": [{"port": p, "state": "open"} for p in open_list],
            "impact": "Each reachable service adds to the attack surface and to the maintenance effort.",
            "remediation": "Review each listed port. Close services that are not required and restrict the rest to the networks that need them.",
            "limitations": "A high count does not by itself indicate a vulnerability. Some hosts legitimately run many services.",
        })

    unidentified = [p for p in open_list if not open_ports[p].get("service_name")]
    if unidentified:
        findings.append({
            "rule_id": "NG-101",
            "title": "Open port with unidentified service",
            "severity": "info",
            "confidence": "informational",
            "port": unidentified[0],
            "ports": unidentified,
            "description": "These ports accepted connections, but no service name could be determined from the local services table or a banner.",
            "evidence": [{"port": p, "state": "open", "observed": open_ports[p].get("reason")} for p in unidentified],
            "impact": "The purpose of these services is unknown, so they cannot be judged from this scan alone.",
            "remediation": "Identify the owning process on the host (for example with the operating system's socket listing tools) and confirm it is expected.",
            "limitations": "Missing service names are common for custom or high-numbered ports and do not indicate a problem.",
        })

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["ports"][0] if f["ports"] else 0))
    return findings


def severity_counts(findings: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts
