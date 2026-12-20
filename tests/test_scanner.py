"""Scanner tests. All network activity is restricted to 127.0.0.1."""
import errno
import socket

import pytest

from scanners import services as svc
from scanners import tcp
from tests.conftest import free_closed_port


# ---- Regression: the original bug -------------------------------------------

def test_open_port_with_unknown_service_name_is_reported_open(listener, monkeypatch):
    """Regression for the original app: getservbyport raised OSError for an
    unknown port, which the old code turned into 'closed_or_filtered'."""
    def no_service_entry(port, proto):
        raise OSError("port/proto not found")
    monkeypatch.setattr(socket, "getservbyport", no_service_entry)

    result = tcp.probe_port("127.0.0.1", listener.port, timeout=1.0)

    assert result.state == tcp.STATE_OPEN
    assert result.service_name is None
    assert result.service_source == "unknown"
    assert result.service_confidence == "unknown"


def test_open_port_with_unknown_service_name_real_lookup(listener):
    """Same guarantee using the real services database. Whatever the lookup
    returns, the state must be open because the handshake succeeded."""
    result = tcp.probe_port("127.0.0.1", listener.port, timeout=1.0)
    assert result.state == tcp.STATE_OPEN


def test_table_name_does_not_change_state(listener, monkeypatch):
    monkeypatch.setattr(tcp, "table_service_name", lambda port: "http")
    result = tcp.probe_port("127.0.0.1", listener.port, timeout=1.0)
    assert result.state == tcp.STATE_OPEN
    assert result.service_source == "port_table"
    assert result.service_confidence == "port_table_only"


# ---- Distinct states ---------------------------------------------------------

class _FakeSocket:
    """Stands in for socket.socket to force a specific connect() outcome."""
    outcome = None

    def __init__(self, *args, **kwargs):
        pass

    def settimeout(self, value):
        pass

    def connect(self, address):
        raise _FakeSocket.outcome

    def close(self):
        pass


def test_refused_port_is_closed(monkeypatch):
    _FakeSocket.outcome = OSError(errno.ECONNREFUSED, "connection refused")
    monkeypatch.setattr(tcp.socket, "socket", _FakeSocket)
    result = tcp.probe_port("127.0.0.1", 9, timeout=0.3)
    assert result.state == tcp.STATE_CLOSED
    assert "refused" in result.reason


def test_timeout_is_filtered_or_timeout(monkeypatch):
    _FakeSocket.outcome = TimeoutError("timed out")
    monkeypatch.setattr(tcp.socket, "socket", _FakeSocket)
    result = tcp.probe_port("127.0.0.1", 9, timeout=0.3)
    assert result.state == tcp.STATE_FILTERED
    assert "0.30s" in result.reason


def test_winsock_connection_refused_is_closed(monkeypatch):
    error = OSError("connection refused")
    error.winerror = 10061
    _FakeSocket.outcome = error
    monkeypatch.setattr(tcp.socket, "socket", _FakeSocket)
    result = tcp.probe_port("127.0.0.1", 9, timeout=0.3)
    assert result.state == tcp.STATE_CLOSED
    assert "refused" in result.reason


def test_timeout_is_never_labelled_closed(monkeypatch):
    _FakeSocket.outcome = socket.timeout("timed out")
    monkeypatch.setattr(tcp.socket, "socket", _FakeSocket)
    result = tcp.probe_port("127.0.0.1", 9, timeout=0.3)
    assert result.state != tcp.STATE_CLOSED


def test_unclear_os_error_is_error_state(monkeypatch):
    _FakeSocket.outcome = OSError(errno.EHOSTUNREACH, "No route to host")
    monkeypatch.setattr(tcp.socket, "socket", _FakeSocket)
    result = tcp.probe_port("127.0.0.1", 9, timeout=0.3)
    assert result.state == tcp.STATE_ERROR
    assert "No route to host" in result.reason


# ---- Banners and service confirmation ---------------------------------------

def test_banner_confirms_service(banner_listener):
    result = tcp.probe_port("127.0.0.1", banner_listener.port, timeout=1.0, grab_banner=True)
    assert result.state == tcp.STATE_OPEN
    assert result.banner.startswith("SSH-2.0")
    assert result.service_name == "ssh"
    assert result.service_source == "banner"
    assert result.service_confidence == "confirmed_by_banner"


def test_banner_not_requested_is_not_read(banner_listener):
    result = tcp.probe_port("127.0.0.1", banner_listener.port, timeout=1.0, grab_banner=False)
    assert result.banner is None


def test_silent_service_gives_no_banner(listener):
    result = tcp.probe_port("127.0.0.1", listener.port, timeout=0.5, grab_banner=True)
    assert result.state == tcp.STATE_OPEN
    assert result.banner is None


# ---- Concurrent scanning -----------------------------------------------------

def test_scan_ports_returns_sorted_results_and_progress(listener, monkeypatch):
    closed = free_closed_port()
    probe_port = tcp.probe_port

    def probe_with_refused_port(target, port, timeout, grab_banner=False):
        if port == closed:
            return tcp.PortResult(port=port, state=tcp.STATE_CLOSED, reason="connection refused")
        return probe_port(target, port, timeout, grab_banner)

    monkeypatch.setattr(tcp, "probe_port", probe_with_refused_port)
    ports = [closed, listener.port]
    progress_calls = []
    results = tcp.scan_ports(
        "127.0.0.1", ports, timeout=1.0, workers=4,
        progress=lambda done, total: progress_calls.append((done, total)),
    )
    assert [r.port for r in results] == sorted(ports)
    by_port = {r.port: r.state for r in results}
    assert by_port[listener.port] == tcp.STATE_OPEN
    assert by_port[closed] == tcp.STATE_CLOSED
    assert progress_calls[-1] == (2, 2)
    summary = tcp.summarize(results)
    assert summary["open"] == 1 and summary["closed"] == 1 and summary["total"] == 2


def test_scan_ports_empty_input():
    assert tcp.scan_ports("127.0.0.1", [], timeout=0.5, workers=4) == []


def test_ipv6_loopback_probe_runs_without_crashing():
    """Environments without IPv6 must still get a classified result, not a crash."""
    result = tcp.probe_port("::1", free_closed_port(), timeout=0.5)
    assert result.state in tcp.ALL_STATES


# ---- Helper functions ---------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"),
    (b"\x00\x01binary\xff", "binary\ufffd"),
    (b"", None),
    (b"   \r\n", None),
])
def test_sanitize_banner(raw, expected):
    assert svc.sanitize_banner(raw) == expected


def test_sanitize_banner_truncates_long_input():
    assert len(svc.sanitize_banner(b"A" * 1000)) == 120


def test_identify_from_banner_patterns():
    assert svc.identify_from_banner("HTTP/1.1 200 OK") == "http"
    assert svc.identify_from_banner("220 mail.example ESMTP") == "smtp"
    assert svc.identify_from_banner("+OK POP3 ready") == "pop3"
    assert svc.identify_from_banner("random text") is None
    assert svc.identify_from_banner(None) is None


def test_table_service_name_never_raises_for_unknown_port():
    assert svc.table_service_name(0) is None
    assert svc.table_service_name(70000) is None
    # Must return None or a string, never raise, for any port number.
    assert svc.table_service_name(54321) is None or isinstance(svc.table_service_name(54321), str)
