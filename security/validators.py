"""Server-side input validation.

Every value that reaches the scanner passes through this module. Browser-side
checks are a convenience only and are never trusted.
"""
from __future__ import annotations

import ipaddress
import re

import config

_ALLOWED = tuple(ipaddress.ip_network(n) for n in config.ALLOWED_NETWORKS)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_SCAN_TYPES = ("common", "range", "custom")
_PORT_TOKEN = re.compile(r"^\d{1,5}(-\d{1,5})?$")


class ValidationError(ValueError):
    """Raised for any input the server refuses. The message is safe to show the user."""


def _is_allowed(addr: ipaddress._BaseAddress) -> bool:
    if addr.version == 6 and addr.ipv4_mapped is not None:
        # ::ffff:127.0.0.1 is still the IPv4 loopback, but is refused to keep the
        # rule set simple and unambiguous. Users should enter the IPv4 form.
        return False
    return any(addr in net for net in _ALLOWED)


def validate_ip_literal(value: object) -> str:
    """Accept exactly one private or loopback IP literal. Hostnames are refused."""
    if not isinstance(value, str):
        raise ValidationError("Target must be a text IP address.")
    text = value.strip()
    if not text:
        raise ValidationError("Target IP address is required.")
    if len(text) > 45:
        raise ValidationError("Target is too long to be an IP address.")
    if "/" in text:
        raise ValidationError("Port scans accept a single IP address. Use Network Discovery for CIDR ranges.")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise ValidationError("Enter an IPv4 or IPv6 address. Hostnames are not accepted.")
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        raise ValidationError("This address type (unspecified, multicast or link-local) is not supported.")
    if not _is_allowed(addr):
        raise ValidationError(
            "For safety, only private (RFC 1918), loopback, or unique-local IPv6 addresses can be scanned."
        )
    return str(addr)


def validate_network(value: object) -> ipaddress._BaseNetwork:
    """Accept a single IP or a CIDR block wholly inside an allowed private range."""
    if not isinstance(value, str):
        raise ValidationError("Network must be text, for example 192.168.1.0/24.")
    text = value.strip()
    if not text or len(text) > 64:
        raise ValidationError("Enter an IP address or CIDR range, for example 192.168.1.0/24.")
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise ValidationError("Invalid CIDR range. Host bits must be zero, for example 192.168.1.0/24.")
    if not any(net.subnet_of(allowed) for allowed in _ALLOWED if allowed.version == net.version):
        raise ValidationError("Only private (RFC 1918), loopback, or unique-local ranges can be discovered.")
    count = net.num_addresses
    if count > config.HARD_MAX_DISCOVERY_ADDRESSES:
        raise ValidationError(
            f"Range contains {count} addresses. The maximum is "
            f"{config.HARD_MAX_DISCOVERY_ADDRESSES} (a /24 IPv4 network)."
        )
    return net


def parse_port_spec(spec: object, max_ports: int) -> list[int]:
    """Parse a custom port list such as ``22, 80, 8000-8010``.

    Returns a sorted, de-duplicated list. Enforces 1..65535 and the port-count limit.
    """
    if not isinstance(spec, str):
        raise ValidationError("Custom ports must be text such as 22,80,8000-8010.")
    if len(spec) > 500:
        raise ValidationError("Custom port list is too long.")
    tokens = [t.strip() for t in spec.split(",") if t.strip()]
    if not tokens:
        raise ValidationError("Enter at least one port or range.")
    ports: set[int] = set()
    for token in tokens:
        if not _PORT_TOKEN.match(token):
            raise ValidationError(f"Invalid port entry '{_CONTROL_CHARS.sub('', token)[:20]}'.")
        if "-" in token:
            low_text, high_text = token.split("-")
            low, high = int(low_text), int(high_text)
            if high < low:
                raise ValidationError(f"Invalid range '{token}': end is less than start.")
            _check_port_numbers(low, high)
            if len(ports) + (high - low + 1) > max_ports:
                raise ValidationError(f"Maximum {max_ports} ports are allowed per scan.")
            ports.update(range(low, high + 1))
        else:
            port = int(token)
            _check_port_numbers(port, port)
            ports.add(port)
            if len(ports) > max_ports:
                raise ValidationError(f"Maximum {max_ports} ports are allowed per scan.")
    return sorted(ports)


def _check_port_numbers(low: int, high: int) -> None:
    if not (1 <= low <= 65535 and 1 <= high <= 65535):
        raise ValidationError("Ports must be between 1 and 65535.")


def _port_number(value: object) -> int:
    """Accept integers and digit strings only. Floats are refused rather than truncated."""
    if isinstance(value, bool) or isinstance(value, float) or value is None:
        raise ValidationError("Start and end ports must be whole numbers.")
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValidationError("Start and end ports must be whole numbers.")


def validate_port_range(start: object, end: object, max_ports: int) -> list[int]:
    low = _port_number(start)
    high = _port_number(end)
    _check_port_numbers(low, high)
    if high < low:
        raise ValidationError("End port must be greater than or equal to start port.")
    if high - low + 1 > max_ports:
        raise ValidationError(f"Maximum {max_ports} ports are allowed per scan.")
    return list(range(low, high + 1))


def validate_scan_type(value: object) -> str:
    if value not in _SCAN_TYPES:
        raise ValidationError("Scan profile must be common, range, or custom.")
    return value


def validate_timeout(value: object) -> float:
    if isinstance(value, bool):
        raise ValidationError("Timeout must be a number of seconds.")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValidationError("Timeout must be a number of seconds.")
    if not config.HARD_MIN_TIMEOUT <= number <= config.HARD_MAX_TIMEOUT:
        raise ValidationError(
            f"Timeout must be between {config.HARD_MIN_TIMEOUT} and {config.HARD_MAX_TIMEOUT} seconds."
        )
    return round(number, 2)


def validate_workers(value: object) -> int:
    return _bounded_int(value, 1, config.HARD_MAX_WORKERS, "Concurrent workers")


def _bounded_int(value: object, low: int, high: int, label: str) -> int:
    if isinstance(value, bool) or value is None:
        raise ValidationError(f"{label} must be a whole number.")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"{label} must be a whole number.")
    if isinstance(value, float) and value != number:
        raise ValidationError(f"{label} must be a whole number.")
    if not low <= number <= high:
        raise ValidationError(f"{label} must be between {low} and {high}.")
    return number


def validate_ports_limit(value: object) -> int:
    return _bounded_int(value, 1, config.HARD_MAX_PORTS_PER_SCAN, "Maximum ports per scan")


def validate_history_limit(value: object) -> int:
    return _bounded_int(value, config.HARD_MIN_HISTORY_SCANS, config.HARD_MAX_HISTORY_SCANS, "History limit")


def validate_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{label} must be true or false.")
    return value


def validate_report_title(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("Report title must be text.")
    text = value.strip()
    if not 1 <= len(text) <= 80:
        raise ValidationError("Report title must be between 1 and 80 characters.")
    if _CONTROL_CHARS.search(text):
        raise ValidationError("Report title cannot contain control characters.")
    return text


def validate_search_text(value: object, max_len: int = 100) -> str:
    """Free-text search is always bound as a SQL parameter; this only bounds size and content."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("Search text must be text.")
    text = value.strip()[:max_len]
    return _CONTROL_CHARS.sub("", text)
