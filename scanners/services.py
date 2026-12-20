"""Service identification helpers.

Two independent sources of evidence are used and kept separate:

1. The local services database (``socket.getservbyport``). This only maps a
   port number to a *conventional* name. It is a hint, not proof, and it may
   be missing entirely for many ports. A missing entry must never change the
   port state; it only means the service name is unknown.
2. A passive banner read from the open connection (see ``scanners.tcp``).
   A banner that matches a known protocol greeting is stronger evidence.
"""
import re
import socket

# Ports on which a plain-text HTTP request is sent during banner grabbing.
# Nothing else is ever transmitted to a remote service.
HTTP_PROBE_PORTS = frozenset({80, 8000, 8008, 8080, 8081, 8888})

# Protocol greetings that identify a service from the first bytes it sends.
_BANNER_PATTERNS = [
    (re.compile(r"^SSH-\d"), "ssh"),
    (re.compile(r"^HTTP/\d"), "http"),
    (re.compile(r"^220[ -].*\bFTP\b", re.I), "ftp"),
    (re.compile(r"^220[ -].*\bSMTP\b|^220[ -].*\bESMTP\b", re.I), "smtp"),
    (re.compile(r"^\+OK\b"), "pop3"),
    (re.compile(r"^\* OK\b"), "imap"),
    (re.compile(r"^220[ -].*\bVNC\b|^RFB \d{3}\.\d{3}", re.I), "vnc"),
]


def table_service_name(port: int) -> str | None:
    """Return the conventional TCP service name for a port, or None if unknown.

    Never raises. ``getservbyport`` raises ``OSError`` for ports with no entry;
    that is a normal situation and is reported as "unknown", not as a closed port.
    """
    if not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return None


def identify_from_banner(banner: str | None) -> str | None:
    """Return a service name if the banner matches a known protocol greeting."""
    if not banner:
        return None
    first_line = banner.splitlines()[0] if banner.splitlines() else banner
    for pattern, name in _BANNER_PATTERNS:
        if pattern.search(first_line):
            return name
    return None


def sanitize_banner(raw: bytes) -> str | None:
    """Turn raw bytes into a short, printable, single-line string.

    Banners are untrusted remote data. Control characters are removed (line
    endings are kept long enough to choose the first line), the result is
    truncated, and it is only ever rendered as text, never as HTML or commands.
    """
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    cleaned = "".join(ch for ch in text if ch.isprintable() or ch in "\r\n")
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    if not lines:
        return None
    return lines[0][:120]
