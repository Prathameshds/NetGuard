import ipaddress

from scanners import arp, discovery
from scanners.tcp import PortResult, STATE_CLOSED, STATE_ERROR, STATE_FILTERED, STATE_OPEN


def test_normalize_mac_variants():
    assert arp.normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert arp.normalize_mac("0:1:2:3:4:5") == "00:01:02:03:04:05"
    assert arp.normalize_mac("ff:ff:ff:ff:ff:ff") is None
    assert arp.normalize_mac("00:00:00:00:00:00") is None
    assert arp.normalize_mac("not-a-mac") is None


def test_parse_proc_net_arp_skips_incomplete_entries():
    sample = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n"
        "192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        "192.168.1.20     0x1         0x2         AA:BB:CC:DD:EE:14     *        eth0\n"
    )
    table = arp.parse_proc_net_arp(sample)
    assert table == {"192.168.1.1": "aa:bb:cc:dd:ee:01", "192.168.1.20": "aa:bb:cc:dd:ee:14"}


def test_parse_windows_arp_output():
    sample = (
        "Interface: 192.168.1.5 --- 0xb\n"
        "  Internet Address      Physical Address      Type\n"
        "  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic\n"
        "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
    )
    assert arp.parse_arp_command_output(sample) == {"192.168.1.1": "aa:bb:cc:dd:ee:01"}


def test_parse_macos_arp_output():
    sample = "? (192.168.1.1) at aa:bb:cc:dd:ee:1 on en0 ifscope [ethernet]\n? (192.168.1.2) at (incomplete) on en0\n"
    assert arp.parse_arp_command_output(sample) == {"192.168.1.1": "aa:bb:cc:dd:ee:01"}


def test_read_arp_table_never_raises(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("unavailable")
    monkeypatch.setattr(arp.subprocess, "run", boom)
    monkeypatch.setattr(arp.sys, "platform", "win32")
    assert arp.read_arp_table() == {}


def test_host_addresses_exclude_network_and_broadcast():
    net = ipaddress.ip_network("192.168.7.0/29")
    addresses = discovery.host_addresses(net)
    assert "192.168.7.0" not in addresses
    assert "192.168.7.7" not in addresses
    assert len(addresses) == 6


def test_single_host_network_included():
    assert discovery.host_addresses(ipaddress.ip_network("127.0.0.1/32")) == ["127.0.0.1"]


def _pr(port, state, reason=""):
    return PortResult(port=port, state=state, reason=reason)


def test_host_with_open_port_responds():
    status, detail = discovery.classify_host([_pr(22, STATE_OPEN), _pr(80, STATE_FILTERED)])
    assert status == "responded" and "22" in detail


def test_refused_probe_proves_host_is_alive():
    status, detail = discovery.classify_host([_pr(22, STATE_CLOSED), _pr(80, STATE_FILTERED)])
    assert status == "responded" and "refused" in detail


def test_all_timeouts_are_no_response_not_absence():
    status, _ = discovery.classify_host([_pr(p, STATE_FILTERED) for p in discovery.DISCOVERY_PORTS])
    assert status == "no_response"


def test_only_errors_are_unknown():
    status, detail = discovery.classify_host([_pr(p, STATE_ERROR, "no route") for p in discovery.DISCOVERY_PORTS])
    assert status == "unknown" and detail == "no route"


def test_discover_hosts_finds_loopback_listener(listener):
    hosts = discovery.discover_hosts(ipaddress.ip_network("127.0.0.1/32"), timeout=0.5, workers=2)
    assert len(hosts) == 1
    assert hosts[0]["ip_address"] == "127.0.0.1"
    assert hosts[0]["status"] == "responded"


def test_discover_empty_network_returns_nothing(monkeypatch):
    monkeypatch.setattr(discovery, "host_addresses", lambda net: [])
    assert discovery.discover_hosts(ipaddress.ip_network("127.0.0.1/32"), 0.5, 2) == []
