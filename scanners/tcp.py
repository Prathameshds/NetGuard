"""TCP connect probing.

A probe performs a normal TCP three-way handshake and then closes the socket.
No application data is sent (except the optional minimal HTTP HEAD request on
known plain-HTTP ports, used only to confirm the service type).

Port states, and the evidence each one requires:

* ``open``               The handshake completed.
* ``closed``             The peer actively refused the connection (RST, ECONNREFUSED).
                         This proves a host is reachable and nothing listens there.
* ``filtered_or_timeout``No response within the timeout. This is consistent with a
                         firewall dropping packets, but also with a slow or
                         overloaded host, so the two cannot be told apart.
* ``error``              Any other OS-level failure (e.g. host unreachable). The
                         reason string records the errno-derived message.
"""
from __future__ import annotations

import errno
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

from scanners.services import (
    HTTP_PROBE_PORTS,
    identify_from_banner,
    sanitize_banner,
    table_service_name,
)

STATE_OPEN = "open"
STATE_CLOSED = "closed"
STATE_FILTERED = "filtered_or_timeout"
STATE_ERROR = "error"
ALL_STATES = (STATE_OPEN, STATE_CLOSED, STATE_FILTERED, STATE_ERROR)

BANNER_READ_LIMIT = 512
BANNER_TIMEOUT_CAP = 1.0


@dataclass
class PortResult:
    port: int
    state: str
    reason: str
    service_name: str | None = None
    service_source: str = "unknown"      # "banner" | "port_table" | "unknown"
    service_confidence: str = "unknown"  # "confirmed_by_banner" | "port_table_only" | "unknown"
    banner: str | None = None
    elapsed_ms: float = 0.0
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _family_for(target: str) -> int:
    return socket.AF_INET6 if ipaddress.ip_address(target).version == 6 else socket.AF_INET


def _read_banner(sock: socket.socket, target: str, port: int, timeout: float) -> str | None:
    """Read at most one small chunk of data from an already-open connection.

    For known plain-HTTP ports a minimal HEAD request is sent first so that the
    server answers. For every other port we only listen. Any failure returns None.
    """
    read_timeout = min(timeout, BANNER_TIMEOUT_CAP)
    try:
        sock.settimeout(read_timeout)
        if port in HTTP_PROBE_PORTS:
            host_header = f"[{target}]" if ":" in target else target
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host_header}\r\n\r\n".encode("ascii"))
        return sanitize_banner(sock.recv(BANNER_READ_LIMIT))
    except OSError:
        return None


def probe_port(target: str, port: int, timeout: float, grab_banner: bool = False) -> PortResult:
    """Classify one TCP port on one address. Never raises for network failures."""
    start = time.monotonic()
    try:
        sock = socket.socket(_family_for(target), socket.SOCK_STREAM)
    except OSError as exc:
        # e.g. the host has no IPv6 support. This is an environment limit, not a port state.
        return PortResult(port=port, state=STATE_ERROR, reason=f"socket error: {exc.strerror or exc}")
    try:
        sock.settimeout(timeout)
        # Refused connections may arrive as a generic OSError on Windows.
        try:
            sock.connect((target, port))
        except OSError as exc:
            if (
                isinstance(exc, ConnectionRefusedError)
                or exc.errno == errno.ECONNREFUSED
                or getattr(exc, "winerror", None) == 10061
            ):
                state, reason = STATE_CLOSED, "connection refused (peer sent RST)"
            elif isinstance(exc, (TimeoutError, socket.timeout)):
                state, reason = STATE_FILTERED, f"no response within {timeout:.2f}s"
            else:
                state, reason = STATE_ERROR, f"socket error: {exc.strerror or exc}"
        else:
            state, reason = STATE_OPEN, "TCP handshake completed"

        result = PortResult(port=port, state=state, reason=reason)

        if state == STATE_OPEN:
            # The service lookup is applied AFTER the state is decided. Nothing
            # in this block can change the state.
            banner = _read_banner(sock, target, port, timeout) if grab_banner else None
            result.banner = banner
            banner_name = identify_from_banner(banner)
            table_name = table_service_name(port)
            if banner_name:
                result.service_name = banner_name
                result.service_source = "banner"
                result.service_confidence = "confirmed_by_banner"
            elif table_name:
                result.service_name = table_name
                result.service_source = "port_table"
                result.service_confidence = "port_table_only"
            else:
                result.service_name = None
                result.service_source = "unknown"
                result.service_confidence = "unknown"
        result.elapsed_ms = round((time.monotonic() - start) * 1000, 1)
        return result
    finally:
        sock.close()


def scan_ports(
    target: str,
    ports: Iterable[int],
    timeout: float,
    workers: int,
    grab_banners: bool = False,
    progress: Callable[[int, int], None] | None = None,
) -> list[PortResult]:
    """Probe many ports concurrently. Returns results sorted by port number.

    ``workers`` must already have been validated by the caller. ``progress`` is
    called as ``progress(done, total)`` after each completed probe.
    """
    port_list = sorted(set(ports))
    total = len(port_list)
    results: list[PortResult] = []
    if total == 0:
        return results
    pool_size = max(1, min(workers, total))
    with ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix="tcp-probe") as pool:
        futures = [pool.submit(probe_port, target, port, timeout, grab_banners) for port in port_list]
        for done, future in enumerate(as_completed(futures), start=1):
            results.append(future.result())
            if progress:
                progress(done, total)
    results.sort(key=lambda item: item.port)
    return results


def summarize(results: list[PortResult]) -> dict:
    """Count results per state. Every state key is always present."""
    counts = {state: 0 for state in ALL_STATES}
    for item in results:
        counts[item.state] = counts.get(item.state, 0) + 1
    counts["total"] = len(results)
    return counts
