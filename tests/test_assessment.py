from security import assessment as a


def _port(port, state="open", service=None, source="unknown", confidence="unknown", banner=None, reason="TCP handshake completed"):
    return {"port": port, "state": state, "service_name": service, "service_source": source,
            "service_confidence": confidence, "banner": banner, "reason": reason}


def _rule(findings, rule_id):
    return next((f for f in findings if f["rule_id"] == rule_id), None)


def test_no_open_ports_no_findings():
    findings = a.assess([_port(21, state="closed"), _port(23, state="filtered_or_timeout"), _port(80, state="error")])
    assert findings == []


def test_closed_and_filtered_ports_never_produce_findings():
    findings = a.assess([_port(23, state="closed"), _port(445, state="filtered_or_timeout")])
    assert findings == []


def test_port_only_evidence_is_capped_at_medium():
    findings = a.assess([_port(21, service="ftp", source="port_table", confidence="port_table_only")])
    ftp = _rule(findings, "NG-001")
    assert ftp is not None
    assert ftp["severity"] == "medium"
    assert ftp["confidence"] == "port_only"


def test_banner_confirmation_raises_severity():
    findings = a.assess([_port(21, service="ftp", source="banner", confidence="confirmed_by_banner",
                                banner="220 FTP server ready")])
    ftp = _rule(findings, "NG-001")
    assert ftp["severity"] == "high"
    assert ftp["confidence"] == "banner_confirmed"
    assert ftp["evidence"][0]["banner_confirms_rule"] is True


def test_telnet_has_no_banner_matcher_so_stays_port_only():
    from scanners.services import identify_from_banner
    # No greeting the scanner recognises may be classified as telnet...
    for banner in ("login:", "\xff\xfd\x18", "Ubuntu 22.04 LTS", "Password:"):
        assert identify_from_banner(banner) != "telnet"
    # ...so the Telnet rule can never be banner-confirmed, and stays port-only.
    findings = a.assess([_port(23, service="telnet", source="port_table", confidence="port_table_only")])
    telnet = _rule(findings, "NG-002")
    assert telnet["confidence"] == "port_only"
    assert telnet["severity"] == "medium"
    assert next(r for r in a.RULES if r.rule_id == "NG-002").confirm_protocols == frozenset()


def test_every_finding_has_required_fields():
    ports = [_port(p) for p in (21, 22, 23, 80, 445, 3306, 3389, 5900, 5985, 8080, 2375, 11211, 2049, 9999)]
    findings = a.assess(ports)
    assert findings, "expected findings for a broad set of open ports"
    required = {"rule_id", "title", "severity", "confidence", "description", "evidence",
                "impact", "remediation", "limitations"}
    for finding in findings:
        assert required <= finding.keys(), finding["rule_id"]
        assert finding["evidence"], f"{finding['rule_id']} has no evidence"
        assert finding["remediation"].strip() and finding["limitations"].strip()
        assert finding["severity"] in a.SEVERITY_ORDER


def test_findings_describe_exposure_not_confirmed_vulnerability():
    findings = a.assess([_port(445), _port(3389), _port(3306)])
    for finding in findings:
        text = (finding["description"] + finding["impact"]).lower()
        assert "confirmed vulnerability" not in text
        assert "is vulnerable" not in text
        assert "exploit" not in finding["remediation"].lower() or "not" in finding["remediation"].lower()


def test_unidentified_open_port_is_info_not_closed():
    findings = a.assess([_port(47123, service=None)])
    info = _rule(findings, "NG-101")
    assert info is not None
    assert info["severity"] == "info"
    assert info["ports"] == [47123]


def test_large_open_port_count_finding():
    findings = a.assess([_port(p) for p in range(20000, 20010)])
    assert _rule(findings, "NG-100") is not None


def test_database_port_group_flagged():
    findings = a.assess([_port(6379), _port(27017)])
    db = _rule(findings, "NG-009")
    assert db is not None
    assert db["ports"] == [6379, 27017]


def test_docker_api_port_rule_does_not_match_telnet():
    findings = a.assess([_port(23)])
    assert _rule(findings, "NG-010") is None


def test_findings_sorted_by_severity():
    findings = a.assess([_port(21, service="ftp", source="banner", confidence="confirmed_by_banner", banner="220 FTP"),
                         _port(22), _port(9999)])
    order = [a.SEVERITY_ORDER[f["severity"]] for f in findings]
    assert order == sorted(order, reverse=True)


def test_severity_counts_cover_all_levels():
    counts = a.severity_counts([{"severity": "high"}, {"severity": "info"}, {"severity": "info"}])
    assert counts == {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 2}
