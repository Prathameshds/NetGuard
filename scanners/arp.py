"""Read-only lookup of MAC addresses from the operating system's ARP cache.

No ARP requests are sent and no user input reaches the command line. Entries
exist only for hosts on the same Layer-2 network that have recently talked to
this machine, so a missing MAC address is normal and is reported as "unknown".
"""
from __future__ import annotations

import re
import subprocess
import sys

_MAC_RE = re.compile(r"^([0-9a-fA-F]{1,2})([:-])([0-9a-fA-F]{1,2})([:-])([0-9a-fA-F]{1,2})([:-])"
                     r"([0-9a-fA-F]{1,2})([:-])([0-9a-fA-F]{1,2})([:-])([0-9a-fA-F]{1,2})$")
_IGNORED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def normalize_mac(value: str) -> str | None:
    match = _MAC_RE.match(value.strip())
    if not match:
        return None
    octets = [match.group(i) for i in (1, 3, 5, 7, 9, 11)]
    mac = ":".join(o.zfill(2).lower() for o in octets)
    return None if mac in _IGNORED_MACS else mac


def parse_proc_net_arp(text: str) -> dict[str, str]:
    """Parse /proc/net/arp. Incomplete entries (flags 0x0) are skipped."""
    table: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        ip, flags, mac = fields[0], fields[2], fields[3]
        if flags == "0x0":
            continue
        normalized = normalize_mac(mac)
        if normalized:
            table[ip] = normalized
    return table


_WINDOWS_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\b")
_MACOS_RE = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9A-Fa-f:]{11,17})\b")


def parse_arp_command_output(text: str) -> dict[str, str]:
    """Parse the output of `arp -a` (Windows) or `arp -an` (macOS)."""
    table: dict[str, str] = {}
    for ip, mac in _WINDOWS_RE.findall(text):
        normalized = normalize_mac(mac)
        if normalized:
            table[ip] = normalized
    for ip, mac in _MACOS_RE.findall(text):
        normalized = normalize_mac(mac)
        if normalized:
            table[ip] = normalized
    return table


def read_arp_table() -> dict[str, str]:
    """Return {ip: mac} from the local ARP cache. Returns {} if unavailable."""
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/net/arp", encoding="ascii", errors="replace") as handle:
                return parse_proc_net_arp(handle.read())
        if sys.platform in ("win32", "darwin"):
            args = ["arp", "-a"] if sys.platform == "win32" else ["arp", "-an"]
            completed = subprocess.run(args, capture_output=True, text=True, timeout=5,
                                       shell=False, check=False)
            return parse_arp_command_output(completed.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return {}
    return {}
