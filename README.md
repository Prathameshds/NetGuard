# NetGuard: Network Port Scanner and Security Assessment Platform

NetGuard is an educational web application for checking TCP services on **your own devices and private networks**. It discovers responding hosts, checks TCP ports with normal connections, identifies services where the evidence allows, produces explained exposure findings, keeps a scan history, and exports reports.

> **Authorized use only.** Scan only systems you own or have explicit written permission to assess. NetGuard refuses public addresses, hostnames and ranges outside private address space. It is not a penetration-testing tool and does not exploit, brute-force, or test credentials.

## Problem statement

Many people do not know which TCP services are accepting connections on their machines or on their home and small-office networks. Unneeded or misconfigured services enlarge the attack surface. NetGuard gives users a controlled, explained view of that exposure so that they can review it.

## Objectives

- Make reachable TCP services visible on authorized private networks.
- Report what was observed and what was **not** proven, separately.
- Keep every scan limit enforced on the server, not only in the browser.
- Store results so they can be reviewed and exported later.

## Features

| Area | What it does |
|---|---|
| Dashboard | Totals, severity counts, recent scans and the latest port assessment, all read from the local database |
| Network discovery | One private IP or CIDR range (up to 256 addresses) probed on six common ports; reports responded / no response / unknown, reverse-DNS hostname and ARP-cache MAC where available |
| Port scanner | Single private IP; **range**, **common-ports** (35 curated services) or **custom list** (e.g. `22, 80, 8000-8010`); configurable timeout; bounded concurrency; live progress |
| Port states | `open`, `closed` (connection refused), `filtered_or_timeout`, `error`, each with the reason observed |
| Service identification | Port-table name as a hint; banner-confirmed name where a known greeting is received (SSH, HTTP, FTP, SMTP, POP3, IMAP, VNC) |
| Security assessment | Rule-based findings with severity, confidence, evidence, impact, remediation and limitations |
| History | Searchable, paginated list of stored scans; full record page; deletion with confirmation |
| Reports | PDF, JSON, and CSV (ports, findings, hosts), each with scope, configuration, results, findings, limitations and disclaimer |
| Settings | Default timeout, maximum ports per scan, workers, history size, banner capture, report title. Validated on the server. Audit log viewer |
| Security | CSRF tokens, Host-header allow-list, security headers and CSP, rate limiting, input validation, audit logging, parameterized SQL |

### Assessment rules and their limits

Findings describe **exposure that needs review**. They are not confirmed vulnerabilities.

- A port that was not confirmed open never produces a finding.
- Findings based only on an open port are capped at **medium** severity.
- **High** requires a banner that confirms the protocol.
- Every finding lists its evidence and what the evidence does not prove.

The twelve port rules (NG-001 to NG-012) are in `security/assessment.py`. Two further rules cover a large number of open ports (NG-100, low) and open ports with no identified service (NG-101, informational).

### Port-state semantics

| State | Evidence required | Caveat |
|---|---|---|
| `open` | TCP handshake completed | Only proves a listener accepted the connection |
| `closed` | Peer sent a reset (connection refused) | Proves the host is reachable and nothing listens there |
| `filtered_or_timeout` | No response before the timeout | Could be a firewall, or a slow or overloaded host. The two cannot be distinguished |
| `error` | An OS error other than refused or timeout | The reason text records it |

## Technology stack

- Python 3.10+ (tested on 3.12), Flask 3, SQLite (standard library `sqlite3`), ReportLab for PDF
- Standard-library `socket`, `concurrent.futures`, `ipaddress`
- Vanilla HTML, CSS and JavaScript. No frontend frameworks and no external CDN, so the app works offline and the CSP stays strict
- pytest and pytest-cov for tests; Playwright (optional) for screenshots

## Architecture

```
app.py                 application factory, middleware (Host check, CSRF), entry point
config.py              environment configuration and hard server-side limits
models/
  db.py                SQLite schema and connections (foreign keys on, WAL)
  repository.py        all reads and writes; every SQL statement is parameterized
routes/
  pages.py             HTML pages
  api.py               JSON API and report downloads
services/
  scan_service.py      validate → store → run in background → assess → record
  settings_service.py  effective settings (defaults overridden by validated stored values)
  jobs.py              background job pool with a cap on concurrent scans
  audit.py             audit records (no secrets, no request bodies)
scanners/
  tcp.py               TCP connect probes and the four port states
  services.py          port-table lookup, banner classification, banner sanitization
  discovery.py         host discovery within allowed ranges
  arp.py               read-only ARP-cache lookup (no ARP requests sent)
security/
  validators.py        all input validation, server side
  assessment.py        rule-based findings
  csrf.py, headers.py, rate_limit.py
reports/generator.py   JSON, CSV (with formula-injection neutralization) and PDF
templates/, static/    UI
tests/                 automated tests (see Testing)
scripts/capture_screenshots.py   reproducible screenshots from the running app
docs/                  LAN testing guide, screenshot guide, sample reports
```

## Installation

### Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000**. The database is created automatically in `instance/netguard.db`.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `NETGUARD_HOST` | `127.0.0.1` | Bind address. Keep loopback unless you understand the exposure |
| `NETGUARD_PORT` | `5000` | Listen port |
| `NETGUARD_DB_PATH` | `instance/netguard.db` | SQLite database file |
| `NETGUARD_SECRET_KEY` | random per start | Signs the session cookie. Set it for a persistent session |
| `NETGUARD_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Host header values accepted (DNS-rebinding protection) |
| `NETGUARD_SCAN_RATE_LIMIT` | `20` | Scan-starting requests per minute per client |
| `NETGUARD_COOKIE_SECURE` | `0` | Set `1` only when served over HTTPS |
| `NETGUARD_DEBUG` | `0` | Keep `0`. Debug mode is never enabled by default |

Hard limits that no setting can exceed: 1024 ports per scan, 100 workers, timeout 0.1–5.0 s, 256 addresses per discovery, 2 concurrent scan jobs, history 10–1000 scans.

## Running the application

```bash
python app.py
```

If `NETGUARD_HOST` is set to a non-loopback address, the server logs a warning. Exposing the scanner to a network is a decision you should make deliberately.

## Quick test

1. Start a local service: `python -m http.server 8000 --bind 127.0.0.1`
2. In the Port Scanner, use target `127.0.0.1`, range `7995`–`8005`.
3. Port 8000 should appear open, with banner `HTTP/1.0 200 OK`. The other ports should show as closed.

## API

All JSON endpoints are under `/api`. Errors return `{"error": "..."}`. Mutating requests (`POST`, `PUT`, `DELETE`) require the `X-CSRF-Token` header.

To get a token from a script, call `GET /api/session` with a cookie jar, then send the token in the header on each mutating request. Browsers do this automatically.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Status and version |
| GET | `/api/session` | CSRF token for this session |
| GET | `/api/dashboard` | Stored totals, severity counts, recent scans, latest assessment |
| POST | `/api/scans` | Start a port scan. Body: `{"target","profile":"common"\|"range"\|"custom","start_port","end_port","custom_ports","timeout"}`. Returns `202` with `scan_id` |
| POST | `/api/discovery` | Start discovery. Body: `{"network","timeout"}`. Returns `202` with `scan_id` |
| POST | `/api/scan` | v1-compatible synchronous scan: `{"target","start_port","end_port"}` |
| GET | `/api/scans` | List. Query: `q`, `type`, `status`, `page`, `per_page` |
| GET | `/api/scans/{id}` | Full record with progress, ports, hosts, findings, limitations |
| DELETE | `/api/scans/{id}` | Delete a finished scan (`409` while running) |
| GET | `/api/scans/{id}/report` | Download. Query: `format=pdf\|json\|csv`, `section=ports\|findings\|hosts` (CSV) |
| GET | `/api/findings` | Findings. Query: `scan_id`, `severity` |
| GET | `/api/settings` | Effective settings and hard limits |
| PUT | `/api/settings` | Update settings. Each value is validated |
| GET | `/api/audit` | Recent audit events. Query: `limit` (max 200) |

**Changed from version 1:** `/api/scan` now returns the four explicit port states. The old `closed_or_filtered` label is removed.

Example:

```bash
# 1. Get a session cookie and CSRF token
TOKEN=$(curl -s -c jar.txt -b jar.txt http://127.0.0.1:5000/api/session | python -c "import json,sys;print(json.load(sys.stdin)['csrf_token'])")

# 2. Start a port scan with the token
curl -s -b jar.txt -H "X-CSRF-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"target":"127.0.0.1","profile":"range","start_port":7995,"end_port":8005}' \
  http://127.0.0.1:5000/api/scans
```

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest                       # full suite
python -m pytest --cov=. --cov-report=term-missing   # with coverage
python -m pyflakes app.py config.py models services scanners security reports routes tests
```

The suite uses real sockets on `127.0.0.1` for open, refused and banner cases. Timeout and OS-error branches use controlled fakes because a real timeout cannot be produced reliably on loopback. Test files:

| File | Covers |
|---|---|
| `test_scanner.py` | Port states, the open-port regression, banners, concurrency |
| `test_validation.py` | IPs, networks, port lists, settings bounds |
| `test_assessment.py` | Rules, severity caps, evidence and limitation fields |
| `test_discovery.py` | Host classification, ARP parsing |
| `test_persistence.py` | Reopen-after-restart, cascade delete, pruning, audit ordering |
| `test_reports.py` | JSON, CSV, PDF, escaping, formula neutralization |
| `test_api.py`, `test_api_reports_and_states.py` | Endpoints end to end |
| `test_security.py` | Headers, CSRF, Host check, error leakage, injection attempts |
| `test_jobs_and_failures.py` | Concurrency cap, failed scans, pruning |

Two end-to-end checks are also provided:

- `python scripts/smoke_check.py` starts NetGuard as a separate process, opens a test port on 127.0.0.1, and verifies detection and the JSON, CSV and PDF reports over HTTP. It is written to be portable to Windows and macOS. It has been run on Linux only; run it on your own platform to confirm.
- `docs/WINDOWS_CHECKLIST.md` walks through the Windows verification steps.

Testing LAN discovery on a real network needs a separate manual step: see `docs/LAN_TESTING.md`, and record results in `docs/LAN_TEST_RECORD.md`.

## Screenshots

Screenshots are in `screenshots/` and are produced by `scripts/capture_screenshots.py` from the running application. See `docs/SCREENSHOTS.md`.

![Dashboard](screenshots/01-dashboard.png)
![Port scan results](screenshots/02-scan-results.png)
![Validation refusing a public address](screenshots/03-validation-public-ip.png)
![Network discovery](screenshots/05-discovery.png)
![Security assessment](screenshots/06-assessment.png)
![Scan record](screenshots/08-scan-detail.png)

Sample exports from a real scan are in `docs/examples/`.

The capstone report can be regenerated after publishing with `docs/report_builder/build_report.py` (see `docs/WINDOWS_CHECKLIST.md`, step 8).

## Deployment notes

NetGuard is designed for **single-user local use**. For any other deployment:

- Put a production WSGI server in front of it (for example `waitress` on Windows or `gunicorn` on Linux). Do not run `app.py` as a public service.
- Set `NETGUARD_SECRET_KEY`, keep `NETGUARD_DEBUG=0`, and serve over HTTPS with `NETGUARD_COOKIE_SECURE=1`.
- Authentication is not implemented. Do not expose the application to untrusted users.
- Restrict the database file's permissions. It contains scan history.

No deployment has been performed. Nothing has been published.

## Limitations

- TCP connect checks only. No UDP, no SYN or stealth scanning, no ICMP.
- Discovery uses TCP probes, so hosts that drop all six probe ports appear as "no response".
- Banner matching covers a small set of protocols. Telnet is not banner-matched.
- Port-state results reflect the moment of the scan. Firewalls may change their behaviour between scans.
- Findings are exposure indicators. They do not check software versions, configurations, or credentials.
- No authentication, no multi-user support, no scheduling.
- Screenshots and LAN results depend on the machine they were captured on.
- Windows and macOS: the ARP parsers are tested against sample command output only. Live testing on those operating systems has not been performed by the author of this build; see docs/WINDOWS_CHECKLIST.md for how to verify on Windows.
- LAN discovery has not been tested on a real private network in the development environment. Results from your own network should be recorded in docs/LAN_TEST_RECORD.md.

## Future scope

- Authentication and role-based access for multi-user deployments
- Scheduled scans, with authorization and rate limits
- Richer service fingerprinting with more protocol matchers
- Remediation tracking and comparison between scans
- Packaging as a standalone executable

## Authorized-use disclaimer

NetGuard is provided for education and for assessing systems you own or are authorized to test. You are responsible for complying with the law and with the policies of any network you scan. Unauthorized scanning can be illegal.

## Author

Prathamesh Dattatray Shirguppe

## Project status

This repository is a capstone project.

**Repository:** https://github.com/Prathameshds/NetGuard

## Licence

MIT License. See [LICENSE](LICENSE). The licence permits reuse with attribution. It does not authorize scanning systems you do not own or have permission to assess.
