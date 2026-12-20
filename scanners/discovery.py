"""Host discovery within an allowed private range.

Discovery sends TCP connection attempts to a small set of common ports. A host
is reported as:

* ``responded``    if any probe completed the handshake (open) or was refused (closed).
                   Either answer proves that something on that address is alive.
* ``no_response``  if every probe timed out or was filtered. The host may still
                   exist behind a firewall, so this is not proof of absence.
* ``unknown``      if the only results were OS errors (for example no route).

ICMP ping is not used because it requires elevated privileges on most systems.
"""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FutureTimeout
from typing import Callable

from scanners import arp
from scanners.tcp import STATE_CLOSED, STATE_ERROR, STATE_FILTERED, STATE_OPEN, probe_port

DISCOVERY_PORTS = (22, 80, 443, 445, 3389, 8080)
HOSTNAME_TIMEOUT = 2.0


def host_addresses(network: ipaddress._BaseNetwork) -> list[str]:
    """Usable host addresses. Network and broadcast addresses are excluded for IPv4 subnets."""
    if network.version == 4 and network.prefixlen < 31:
        return [str(ip) for ip in network.hosts()]
    return [str(ip) for ip in network]


def classify_host(port_results: list) -> tuple[str, str]:
    open_ports = [str(r.port) for r in port_results if r.state == STATE_OPEN]
    closed_ports = [str(r.port) for r in port_results if r.state == STATE_CLOSED]
    if open_ports:
        return "responded", f"open: {', '.join(open_ports)}"
    if closed_ports:
        return "responded", f"refused: {', '.join(closed_ports)}"
    if all(r.state == STATE_FILTERED for r in port_results):
        return "no_response", f"no response on {len(port_results)} probe ports"
    errors = [r for r in port_results if r.state == STATE_ERROR]
    if errors and len(errors) == len(port_results):
        return "unknown", errors[0].reason
    return "no_response", "no response on any probe port"


def probe_host(ip: str, timeout: float) -> tuple[str, str]:
    results = [probe_port(ip, port, timeout) for port in DISCOVERY_PORTS]
    return classify_host(results)


def reverse_lookup(ip: str, executor: ThreadPoolExecutor) -> tuple[str | None, str | None]:
    """Reverse DNS with a bounded wait. Returns (hostname, note)."""
    future = executor.submit(socket.gethostbyaddr, ip)
    try:
        name = future.result(timeout=HOSTNAME_TIMEOUT)[0]
        return name, None
    except FutureTimeout:
        return None, "lookup timed out"
    except OSError:
        return None, "no PTR record"


def discover_hosts(
    network: ipaddress._BaseNetwork,
    timeout: float,
    workers: int,
    progress: Callable[[int, int], None] | None = None,
) -> list[dict]:
    addresses = host_addresses(network)
    total = len(addresses)
    hosts: list[dict] = []
    if total == 0:
        return hosts

    with ThreadPoolExecutor(max_workers=max(1, min(workers, total)), thread_name_prefix="discover") as pool:
        futures = {pool.submit(probe_host, ip, timeout): ip for ip in addresses}
        done = 0
        statuses: dict[str, tuple[str, str]] = {}
        for future in as_completed(futures):
            statuses[futures[future]] = future.result()
            done += 1
            if progress:
                progress(done, total)

    arp_table = arp.read_arp_table()
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns") as dns_pool:
        for ip in sorted(addresses, key=lambda a: ipaddress.ip_address(a)):
            status, detail = statuses[ip]
            hostname, note = (None, None)
            if status == "responded":
                hostname, note = reverse_lookup(ip, dns_pool)
            hosts.append({
                "ip_address": ip,
                "status": status,
                "detail": detail if note is None else f"{detail}; {note}",
                "hostname": hostname,
                "mac_address": arp_table.get(ip) if status == "responded" else None,
            })
    return hosts
