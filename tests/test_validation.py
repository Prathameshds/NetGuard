import pytest

import config
from security import validators as v


@pytest.mark.parametrize("value", ["127.0.0.1", "10.0.0.1", "172.16.5.4", "172.31.255.255",
                                   "192.168.1.10", "::1", "fc00::1"])
def test_private_and_loopback_addresses_accepted(value):
    assert v.validate_ip_literal(value) == value


@pytest.mark.parametrize("value", [
    "8.8.8.8", "1.1.1.1", "203.0.113.5", "192.0.2.1",        # public and documentation
    "100.64.0.1",                                              # carrier-grade NAT
    "172.32.0.1",                                              # just outside 172.16/12
    "169.254.1.1", "0.0.0.0", "224.0.0.1",                     # link-local, unspecified, multicast
    "2001:4860:4860::8888",                                    # public IPv6
    "::ffff:127.0.0.1",                                        # IPv4-mapped IPv6 is refused
])
def test_public_and_special_addresses_rejected(value):
    with pytest.raises(v.ValidationError):
        v.validate_ip_literal(value)


@pytest.mark.parametrize("value", ["localhost", "example.com", "", "   ", "999.1.1.1", "10.0.0.1/24"])
def test_hostnames_empty_and_malformed_rejected(value):
    with pytest.raises(v.ValidationError):
        v.validate_ip_literal(value)


@pytest.mark.parametrize("value", [None, 12345, ["127.0.0.1"], {"ip": "127.0.0.1"}])
def test_non_string_target_rejected(value):
    with pytest.raises(v.ValidationError):
        v.validate_ip_literal(value)


def test_overlong_target_rejected():
    with pytest.raises(v.ValidationError):
        v.validate_ip_literal("1" * 100)


@pytest.mark.parametrize("value", ["192.168.1.0/24", "10.0.0.0/24", "127.0.0.1/32", "192.168.1.5/32"])
def test_valid_private_networks(value):
    assert v.validate_network(value).num_addresses <= config.HARD_MAX_DISCOVERY_ADDRESSES


@pytest.mark.parametrize("value,fragment", [
    ("8.8.8.0/24", "private"),
    ("0.0.0.0/0", "private"),
    ("10.0.0.0/7", "private"),        # straddles into public space
    ("192.168.0.0/16", "256"),        # too many addresses
    ("10.0.0.0/8", "256"),
    ("192.168.1.5/24", "Host bits"),  # host bits set
    ("192.168.1.0/33", "CIDR"),
    ("not-a-network", "CIDR"),
    ("", "Enter"),
])
def test_invalid_networks_rejected(value, fragment):
    with pytest.raises(v.ValidationError, match=fragment):
        v.validate_network(value)


def test_ipv6_network_limit_applies():
    assert v.validate_network("fc00::/120").num_addresses == 256
    with pytest.raises(v.ValidationError):
        v.validate_network("fc00::/64")


@pytest.mark.parametrize("start,end", [(1, 100), (1, 1), (65535, 65535), ("80", "90")])
def test_valid_port_ranges(start, end):
    ports = v.validate_port_range(start, end, 100)
    assert ports[0] == int(start) and ports[-1] == int(end)


@pytest.mark.parametrize("start,end,fragment", [
    (0, 10, "between 1 and 65535"),
    (1, 65536, "between 1 and 65535"),
    (100, 50, "greater than or equal"),
    (1, 101, "Maximum 100"),
    ("abc", 10, "whole numbers"),
    (True, 10, "whole numbers"),
    (None, 10, "whole numbers"),
    (1.5, 10, "whole numbers"),
])
def test_invalid_port_ranges(start, end, fragment):
    with pytest.raises(v.ValidationError, match=fragment):
        v.validate_port_range(start, end, 100)


def test_custom_port_list_parsed_and_sorted():
    assert v.parse_port_spec("443, 22,80, 8000-8003,22", 100) == [22, 80, 443, 8000, 8001, 8002, 8003]


@pytest.mark.parametrize("spec,fragment", [
    ("", "at least one"),
    ("0", "1 and 65535"),
    ("70000", "1 and 65535"),
    ("22-", "Invalid port entry"),
    ("abc", "Invalid port entry"),
    ("10-5", "end is less than start"),
    ("1-200", "Maximum 100"),
    ("22; rm -rf /", "Invalid port entry"),
    ("1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101", "Maximum 100"),
])
def test_invalid_custom_port_lists(spec, fragment):
    with pytest.raises(v.ValidationError, match=fragment):
        v.parse_port_spec(spec, 100)


def test_custom_list_exactly_at_limit_accepted():
    assert len(v.parse_port_spec("1-100", 100)) == 100


def test_timeout_bounds():
    assert v.validate_timeout(0.5) == 0.5
    assert v.validate_timeout("1.5") == 1.5
    for bad in (0, 0.05, 5.1, "fast", True, None):
        with pytest.raises(v.ValidationError):
            v.validate_timeout(bad)


def test_workers_bounds_and_types():
    assert v.validate_workers(50) == 50
    for bad in (0, 101, 2.5, "ten", True, None):
        with pytest.raises(v.ValidationError):
            v.validate_workers(bad)


def test_scan_type_allowlist():
    assert v.validate_scan_type("common") == "common"
    with pytest.raises(v.ValidationError):
        v.validate_scan_type("stealth")
    with pytest.raises(v.ValidationError):
        v.validate_scan_type("syn")


def test_report_title_rules():
    assert v.validate_report_title("  Quarterly Review  ") == "Quarterly Review"
    for bad in ("", "   ", "x" * 81, "bad\x00title", 42):
        with pytest.raises(v.ValidationError):
            v.validate_report_title(bad)


def test_search_text_strips_control_characters_and_bounds_length():
    assert v.validate_search_text("abc\x07def") == "abcdef"
    assert len(v.validate_search_text("a" * 500)) == 100
    assert v.validate_search_text(None) == ""
