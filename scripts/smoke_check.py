#!/usr/bin/env python3
"""End-to-end smoke check of a running NetGuard, for Windows, macOS or Linux.

It starts NetGuard as a separate process with a temporary database, opens a
deliberately listening test port on 127.0.0.1, then verifies over HTTP that:

  1. the application starts and answers /api/health
  2. a public address is refused
  3. a port scan of 127.0.0.1 detects the deliberately opened port as OPEN
  4. the JSON, CSV and PDF reports contain the real scan results
  5. discovery of 127.0.0.1/32 reports the loopback host as responding

Nothing outside 127.0.0.1 is contacted. Usage (from the project root):

    python scripts/smoke_check.py

Exit code 0 means every check passed.
"""
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.token = None

    def _open(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(req, timeout=30) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, err.read(), dict(err.headers)

    def session(self):
        status, body, _ = self._open("GET", "/api/session")
        self.token = json.loads(body)["csrf_token"]

    def get_json(self, path):
        status, body, _ = self._open("GET", path)
        return status, json.loads(body)

    def post_json(self, path, body):
        status, raw, _ = self._open("POST", path, body, {"X-CSRF-Token": self.token})
        return status, json.loads(raw)

    def get_raw(self, path):
        status, body, headers = self._open("GET", path)
        return status, body, headers


def wait_for_scan(client, scan_id, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _, data = client.get_json(f"/api/scans/{scan_id}")
        if data["status"] in ("completed", "failed"):
            return data
        time.sleep(0.2)
    raise TimeoutError(f"scan {scan_id} did not finish")


def main():
    workdir = tempfile.mkdtemp(prefix="netguard_smoke_")
    app_port = free_port()
    db_path = os.path.join(workdir, "smoke.db")

    # A deliberately opened test port on loopback. This is the "known open" target.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    target_port = listener.getsockname()[1]

    env = dict(os.environ, NETGUARD_PORT=str(app_port), NETGUARD_DB_PATH=db_path,
               NETGUARD_SECRET_KEY=os.environ.get("NETGUARD_SECRET_KEY", "smoke-test-secret"))
    log_path = os.path.join(workdir, "app.log")
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "app.py")], cwd=ROOT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{app_port}"
    try:
        # 1. Start-up
        client = Client(base)
        started = False
        for _ in range(60):
            try:
                status, health = client.get_json("/api/health")
                if status == 200 and health.get("status") == "ok":
                    started = True
                    break
            except (urllib.error.URLError, ConnectionError, OSError):
                pass
            if proc.poll() is not None:
                break
            time.sleep(0.25)
        check("application starts and answers /api/health", started,
              f"version {health.get('version')}" if started else "see app log")
        if not started:
            raise SystemExit(1)
        client.session()

        # 2. Public address refused
        status, body = client.post_json("/api/scans", {"target": "8.8.8.8", "start_port": 1, "end_port": 10})
        check("public address 8.8.8.8 is refused", status == 400 and "private" in body.get("error", "").lower(),
              f"HTTP {status}")

        # 3. Deliberately open port detected as OPEN
        start = max(1, target_port - 2)
        end = target_port + 1
        status, created = client.post_json("/api/scans", {
            "target": "127.0.0.1", "profile": "range", "start_port": start, "end_port": end, "timeout": 1.0})
        check("port scan accepted", status == 202, f"HTTP {status}")
        scan = wait_for_scan(client, created["scan_id"])
        check("port scan completed", scan["status"] == "completed", scan.get("error_message") or scan["status"])
        states = {p["port"]: p["state"] for p in scan.get("ports", [])}
        check(f"deliberately opened port {target_port} detected as OPEN",
              states.get(target_port) == "open", f"state={states.get(target_port)}")
        others = [p for p in states if p != target_port]
        check("other ports in the range are not reported as open",
              all(states[p] != "open" for p in others), f"checked {len(states)} ports")

        # 4. Reports contain the actual results
        sid = scan["id"]
        status, raw, headers = client.get_raw(f"/api/scans/{sid}/report?format=json")
        report = json.loads(raw) if status == 200 else {}
        json_ok = report.get("target") == "127.0.0.1" and any(
            p["port"] == target_port and p["state"] == "open" for p in report.get("port_results", []))
        check("JSON report contains the OPEN result", json_ok, f"HTTP {status}")
        check("JSON report includes disclaimer and limitations",
              "disclaimer" in report and "limitations" in report)

        status, raw, headers = client.get_raw(f"/api/scans/{sid}/report?format=csv&section=ports")
        text = raw.decode("utf-8", errors="replace")
        csv_ok = status == 200 and text.splitlines()[0].startswith("port,state") and \
            any(line.startswith(f"{target_port},open") for line in text.splitlines())
        check("CSV ports report contains the OPEN row", csv_ok, f"HTTP {status}")

        status, raw, headers = client.get_raw(f"/api/scans/{sid}/report?format=pdf")
        pdf_ok = status == 200 and raw.startswith(b"%PDF-") and raw.rstrip().endswith(b"%%EOF") and len(raw) > 2000
        check("PDF report is a valid PDF", pdf_ok, f"{len(raw)} bytes, HTTP {status}")

        # 5. Discovery of loopback
        status, created = client.post_json("/api/discovery", {"network": "127.0.0.1/32", "timeout": 0.5})
        dscan = wait_for_scan(client, created["scan_id"])
        hosts = dscan.get("hosts", [])
        check("discovery of 127.0.0.1 reports the host as responding",
              any(h["ip_address"] == "127.0.0.1" and h["status"] == "responded" for h in hosts),
              f"{len(hosts)} address(es) checked")

        # Stored results persist: they are listed in history
        status, history = client.get_json("/api/scans?type=port&status=completed")
        check("scan is stored and listed in history", any(s["id"] == sid for s in history.get("scans", [])))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        listener.close()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} checks passed.")
    if passed != len(results):
        print("Application log:", log_path)
        sys.exit(1)
    print("All smoke checks passed.")


if __name__ == "__main__":
    main()
