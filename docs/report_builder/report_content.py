"""Single source of truth for the capstone report, rendered to DOCX and PDF."""

TITLE = "NetGuard: Network Port Scanner and Security Assessment Platform"
SUBTITLE = "Cybersecurity Capstone Project"
META = [
    ("Submitted by", "Prathamesh Dattatray Shirguppe"),
    ("Course", "Cybersecurity Capstone Project"),
    ("Institution", "Leap NextGen Scholar"),
    ("Version", "NetGuard 2.0.0"),
    ("Repository", "REPO_URL"),
]

# Each section: (heading, list of blocks). Block kinds: ("p", text), ("ul", [items]),
# ("table", header, rows), ("img", path, caption), ("pagebreak",)
SECTIONS = [
 ("1. Selected Problem Statement and Reason for Selection", [
  ("p", "Selected area: Network security. Selected problem: many users have no routine visibility of which TCP services accept connections on their own devices or on the private networks they manage. Unneeded or misconfigured services enlarge the attack surface, and nothing in a typical home or small-office setup reports them."),
  ("p", "Reason for selection: port scanning and exposure review are core networking and penetration-testing fundamentals covered in the course. A project that implements them carefully, with explicit safety limits, lets the author demonstrate both technical skill and responsible design."),
 ]),
 ("2. Problem Statement", [
  ("p", "A reachable service that the owner does not know about may be unnecessary, outdated or misconfigured. Small organizations and individuals rarely have an affordable, explained way to check this on their own networks. A raw list of open ports is also misleading: an open port proves that something listens, not that anything is vulnerable, and a closed-looking port may simply be behind a firewall. A useful tool must make this distinction explicit."),
 ]),
 ("3. Project Objective", [
  ("ul", [
    "Build a web application that discovers responding hosts and checks TCP ports on authorized private addresses only.",
    "Report four port states (open, closed, filtered or timeout, error) and never label an unanswered probe as definitively closed.",
    "Identify services from the local services table and from banners, and state the confidence of each identification.",
    "Produce explained exposure findings, each with evidence, limitations and remediation, without claiming unconfirmed vulnerabilities.",
    "Store scans, export PDF, JSON and CSV reports, and enforce every limit on the server.",
  ]),
 ]),
 ("4. Proposed Solution", [
  ("p", "NetGuard is a Flask application with a SQLite database and a plain HTML, CSS and JavaScript interface. A scan is validated on the server, stored, and run in a background job with bounded concurrency. Each port is probed with a normal TCP connection. Only a minimal HTTP HEAD request is sent, and only to known plain-HTTP ports, to confirm a web server. Results pass through a rule engine that produces findings. Every finding records the evidence it used and the limits of that evidence."),
  ("p", "The application deliberately does not exploit services, guess or test credentials, perform stealth or half-open scanning, or accept hostnames or public addresses. Those restrictions are enforced in code and covered by tests."),
  ("p", "Intended users: students, learners and administrators checking devices and private networks they own or are authorized to assess."),
 ]),
 ("5. Project Features", [
  ("ul", [
    "Network discovery of a private IPv4 or IPv6 address or CIDR range of up to 256 addresses, using six probe ports, with reverse-DNS hostnames and ARP-cache MAC addresses where available.",
    "TCP port scanning with range, curated common-ports (35 services) and custom-list profiles, configurable timeout, up to 100 concurrent connections by default, and live progress.",
    "Port states: open, closed (refused), filtered_or_timeout, error, each with the observed reason.",
    "Service identification: table hint, plus banner-confirmed identification for SSH, HTTP, FTP, SMTP, POP3, IMAP and VNC.",
    "Twelve exposure rules plus two informational rules, with severity, confidence, evidence, impact, remediation and limitations.",
    "Dashboard with stored totals and severity bars; searchable scan history; full scan record pages; deletion with confirmation.",
    "PDF, JSON and CSV reports containing scope, configuration, results, findings, limitations and the disclaimer.",
    "Settings page with server-side validation and a viewable audit log.",
    "Security controls: CSRF tokens, Host-header allow-list, Content-Security-Policy and related headers, rate limiting, input validation, parameterized SQL, safe error responses, formula-injection protection in CSV, and escaping of untrusted text in PDF.",
  ]),
 ]),
 ("6. Technology Stack", [
  ("table", ["Layer", "Technology"], [
    ["Language", "Python 3.10+ (tested on 3.12)"],
    ["Web framework", "Flask 3"],
    ["Storage", "SQLite via the standard-library sqlite3 module"],
    ["Network", "Standard-library socket, ipaddress and concurrent.futures"],
    ["Reports", "ReportLab (PDF); csv and json from the standard library"],
    ["Frontend", "HTML, CSS and vanilla JavaScript; no external CDN"],
    ["Testing", "pytest, pytest-cov, pyflakes"],
    ["Screenshots", "Playwright with headless Chromium, driven through the UI"],
    ["Version control", "Git and GitHub"],
  ]),
 ]),
 ("7. Project Screenshots", [
  ("p", "All screenshots were captured from the running application by scripts/capture_screenshots.py, which drives the interface with a headless browser. Results shown are the results of real scans against a Python HTTP server listening on 127.0.0.1:8000 and against the loopback address. No image has been drawn, edited or mocked."),
  ("img", "screenshots/01-dashboard.png", "Figure 1. Dashboard after the scans, showing counts read from the database."),
  ("img", "screenshots/02-scan-results.png", "Figure 2. Port scan of 127.0.0.1 ports 7995 to 8005. Port 8000 is open with its banner; the others are refused."),
  ("img", "screenshots/03-validation-public-ip.png", "Figure 3. The server refuses a public address. The message is shown to the user."),
  ("img", "screenshots/04-validation-port-limit.png", "Figure 4. The server refuses a range over the configured port limit."),
  ("img", "screenshots/05-discovery.png", "Figure 5. Network discovery of 127.0.0.1/32."),
  ("img", "screenshots/06-assessment.png", "Figure 6. Security assessment: a banner-confirmed exposure, with severity, confidence and evidence available on expansion."),
  ("img", "screenshots/07-history.png", "Figure 7. Scan history with search and filters."),
  ("img", "screenshots/08-scan-detail.png", "Figure 8. A stored discovery record with its limitations."),
  ("img", "screenshots/09-reports.png", "Figure 9. Report export page."),
  ("img", "screenshots/10-settings.png", "Figure 10. Settings and the audit log."),
  ("img", "screenshots/11-dashboard-mobile.png", "Figure 11. Responsive layout at phone width."),
 ]),
 ("8. Open Source GitHub Repository", [
  ("p", "Repository: REPO_URL"),
  ("p", "The public repository contains the application, tests, documentation, requirements files, the MIT licence, a .gitignore that excludes databases and secrets, and the screenshots. The URL shown above is the published repository."),
 ]),
 ("9. Future Scope", [
  ("ul", [
    "Authentication and role-based access for multi-user deployments.",
    "Scheduled scans, with authorization records and rate limits.",
    "Richer service fingerprinting, with more protocol matchers, including Telnet.",
    "Comparison between scans to show newly opened and newly closed ports.",
    "Remediation tracking, and an optional Nmap integration using fixed argument lists.",
    "Packaging as a standalone executable for Windows.",
  ]),
 ]),
 ("10. Testing and Verification", [
  ("p", "Automated tests: 219 tests pass with pytest. Coverage measured with pytest-cov over all project Python files, including tests, is 98% of statements. Static analysis with pyflakes reports no issues. All JavaScript files parse without errors. The application starts with a fresh database and no environment variables, and writes no errors to its log."),
  ("p", "Browser verification: every page (dashboard, discovery, scanner, assessment, history, reports, settings, about) was loaded in headless Chromium with zero JavaScript errors after the defects below were fixed."),
  ("table", ["Area", "What is tested"], [
    ["Scanner", "Open, refused, timeout, OS error and banner states; open ports with unknown service names; concurrency and progress"],
    ["Validation", "Accepted and refused IPs and networks, port lists and limits, timeouts, workers, settings, report titles, search text"],
    ["Assessment", "Each rule's evidence; severity caps; banner confirmation; required fields on every finding; no finding from closed or filtered ports"],
    ["Discovery", "Host classification; ARP parsing for Linux, Windows and macOS formats; loopback discovery"],
    ["Persistence", "Reopen after restart; cascade deletion; history pruning; running scans never pruned; audit ordering"],
    ["Reports", "JSON, CSV and PDF content; formula-injection neutralization; escaping of hostile text in PDF"],
    ["API", "Endpoints end to end; error responses; pagination; 409 for running scans; legacy endpoint"],
    ["Security", "Security headers; CSRF enforcement; Host-header rejection; no leaked internal errors; SQL and command injection strings; oversized requests; no shell execution; no inline HTML sinks in scripts"],
    ["Jobs", "Concurrency cap returns 429; failed scans recorded with a generic message"],
  ]),
  ("p", "Defects found and fixed during development:"),
  ("ul", [
    "Open ports with no services-database name were reported as closed. This was reproduced on the original project and fixed. A regression test reproduces the original failure and passes on the fixed code.",
    "Banner text was corrupted because carriage returns were replaced with question marks.",
    "An IPv6 socket error on hosts without IPv6 support raised an exception instead of returning an error state.",
    "Port values given as decimals were silently truncated. They are now rejected.",
    "The Telnet rule claimed banner confirmation that no banner matcher could produce. The rule now states this limit.",
    "An audit race: a client could see a scan as completed before its audit entry existed. The audit entry is now written first.",
    "Inline style attributes were blocked by the Content-Security-Policy, so dashboard bars silently failed. Styles are now applied through the DOM API.",
    "The PDF report read a key that never existed, and its table headers were unreadable. Both are fixed.",
  ]),
 ]),
 ("11. Limitations", [
  ("ul", [
    "TCP connect checks only. There is no UDP, SYN, stealth or ICMP scanning.",
    "Discovery uses TCP probes, so a host that drops all six probe ports appears as no response.",
    "Banner matching covers seven protocols. Telnet is not banner-matched.",
    "Port states reflect the moment of the scan; firewalls may behave differently at other times.",
    "Findings are exposure indicators. They do not check software versions, configurations or credentials.",
    "There is no authentication and no multi-user support. The app is intended for single-user local use.",
    "LAN discovery was not tested on a real private network during development, because the development environment had no private address. Instructions for the author's own test are in docs/LAN_TESTING.md, and results should be recorded in docs/LAN_TEST_RECORD.md.",
    "Windows and macOS were not tested live during development. The ARP parsers for those systems are tested against sample command output only, and the smoke check and PowerShell commands were run on Linux only. Windows verification steps are in docs/WINDOWS_CHECKLIST.md.",
    "Screenshots depict the machine they were captured on.",
  ]),
 ]),
 ("12. Conclusion", [
  ("p", "NetGuard turns a basic TCP connection check into an explained, bounded and tested assessment tool. Most of the project's value lies in the constraints: it refuses what it should refuse, it reports uncertainty instead of hiding it, and every claim it makes is tied to recorded evidence. The original prototype had a correctness bug that misreported open ports; that bug was reproduced, fixed and locked down with a regression test."),
 ]),
]
