import os
import socket
import sys
import threading

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


class LocalListener:
    """A real TCP listener bound to 127.0.0.1 on an OS-assigned port.

    Optionally sends a fixed greeting to each accepted connection so banner
    handling can be tested end to end.
    """

    def __init__(self, greeting: bytes | None = None):
        self.greeting = greeting
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            self.sock.settimeout(0.2)
        except OSError:
            return
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if self.greeting:
                    conn.sendall(self.greeting)
                # Hold the connection briefly so the client can read.
                conn.settimeout(0.5)
                try:
                    conn.recv(1)
                except OSError:
                    pass
            finally:
                conn.close()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()


@pytest.fixture
def listener():
    server = LocalListener()
    yield server
    server.close()


@pytest.fixture
def banner_listener():
    server = LocalListener(greeting=b"SSH-2.0-NetGuardTest_1.0\r\n")
    yield server
    server.close()


def free_closed_port() -> int:
    """Return a loopback port that is currently not listening."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---- Flask application fixtures ---------------------------------------------

import time as _time  # noqa: E402


@pytest.fixture
def app(tmp_path):
    from app import create_app
    flask_app = create_app({
        "DB_PATH": str(tmp_path / "test.db"),
        "TESTING": True,
        "SCAN_RATE_LIMIT_PER_MINUTE": 1000,
        "SECRET_KEY": "test-secret-not-for-production",
    })
    yield flask_app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def csrf(client):
    """Return a valid CSRF token for this client's session."""
    return client.get("/api/session").get_json()["csrf_token"]


def wait_for_scan(client, scan_id, timeout=20.0):
    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        data = client.get(f"/api/scans/{scan_id}").get_json()
        if data["status"] in ("completed", "failed"):
            return data
        _time.sleep(0.1)
    raise AssertionError(f"scan {scan_id} did not finish within {timeout}s")
