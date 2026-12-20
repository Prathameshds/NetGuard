# Windows verification checklist

Work through these steps on your Windows machine. Record what you actually see; do not copy results from this document.

## 0. Prerequisites

- Python 3.10 or newer from https://www.python.org/downloads/. During installation, tick **Add python.exe to PATH**.
- Git for Windows from https://git-scm.com/download/win (needed for publishing).

Check: `py --version` should print 3.10 or newer.

## 1. Get the code and install

```powershell
cd C:\path\to\NetGuard
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

If PowerShell refuses to run the activation script, run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, then try again.

## 2. Verification 1: the automated test suite

```powershell
python -m pytest
```

Expected: the summary line reports all tests passed, with no failures. Record the exact count shown on your machine in `docs/LAN_TEST_RECORD.md` (section "Windows verification").

Optional coverage run:

```powershell
python -m pytest --cov=. --cov-report=term
```

## 3. Set a persistent session secret

Generate a secret once:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Store it as a user environment variable (the value stays on your machine):

```powershell
[Environment]::SetEnvironmentVariable("NETGUARD_SECRET_KEY", "<paste the value here>", "User")
```

Close and reopen PowerShell so the variable is loaded. Verify it is set without printing the value:

```powershell
if ($env:NETGUARD_SECRET_KEY) { "set" } else { "not set" }
```

**Do not** commit this value, paste it into the README, or show it in screenshots.

## 4. Verification 2: the application starts

```powershell
python app.py
```

Expected output includes `Running on http://127.0.0.1:5000`. A Windows Defender Firewall prompt may appear. Choose **Private networks only** if you do not plan to use LAN discovery, or **Cancel** — NetGuard only listens on 127.0.0.1 by default, so no inbound firewall rule is needed for local use.

Open http://127.0.0.1:5000 in a browser. The top-right badge should read **Online**.

Stop the app with Ctrl+C.

## 5. Verification 3: detect a deliberately opened test port on 127.0.0.1

Terminal 1 (leave running):

```powershell
python -m http.server 8000 --bind 127.0.0.1
```

Terminal 2:

```powershell
python app.py
```

In the browser: **Port Scanner**, target `127.0.0.1`, range `7995` to `8005`, then **Start TCP scan**.

Expected: port **8000** shows **OPEN** with the banner `HTTP/1.0 200 OK`. The other ports show **CLOSED (REFUSED)**.

If port 8000 is already in use on your machine, choose another port for the test server, then scan a range that includes it.

Also run the automated end-to-end check, which opens its own test port and does not depend on the browser:

```powershell
python scripts\smoke_check.py
```

Expected: `12/12 checks passed` and `All smoke checks passed.`

Note: the script was developed and run on Linux. The Windows commands in this checklist have not been run by the author, so report any difference you observe.

## 6. Verification 4: reports contain the real results

On the scan record page (**Scan History**, open the scan), download:

- **PDF**: open it and confirm port 8000 appears in the port results table.
- **JSON**: open in a text editor and confirm `"state": "open"` for port 8000.
- **CSV**: in Reports, choose the scan and **CSV: ports**. Open in Excel or a text editor and confirm a row for port 8000 with state `open`.

Record what you saw in `docs/LAN_TEST_RECORD.md`.

## 7. Publish to GitHub

1. On GitHub, create a new **public** repository named **NetGuard**. Do **not** tick "Add a README", "Add .gitignore" or "Choose a licence", because the project already contains them.
2. In PowerShell, from the project folder:

```powershell
git init
git add .
git status
```

Read the `git status` output carefully before continuing. It must **not** list:
- anything under `instance/` other than `.gitkeep`
- `.venv/`, `__pycache__/`, `.pytest_cache/`
- any `.db` file
- any file containing the secret value

If any of these appear, stop and check `.gitignore`.

```powershell
git commit -m "NetGuard v2.0.0: capstone submission"
git branch -M main
git remote add origin https://github.com/<your-username>/NetGuard.git
git push -u origin main
```

GitHub may ask you to sign in. Use a personal access token or GitHub's browser sign-in, not your account password.

3. Open the repository page in a private browser window to confirm it is visible without signing in.

## 8. Rebuild the report with your repository URL

```powershell
pip install python-docx
python docs\report_builder\build_report.py --repo-url https://github.com/<your-username>/NetGuard --out .
```

This writes `NetGuard_Capstone_Report.docx` and `.pdf` into the project folder. Open both and check the cover page and section 8.

## 9. Screenshots

The bundled screenshots were captured on the development machine. If you want screenshots from your own Windows machine, follow `docs/SCREENSHOTS.md`. Only use genuine captures, and check each one for private addresses or anything you do not want public before committing.

## 10. Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `python` not found | Use `py` instead, or reinstall Python with **Add to PATH** ticked |
| Activation blocked | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Badge shows **Offline** | The app is not running, or another program uses port 5000. Set `$env:NETGUARD_PORT="5050"` before `python app.py` |
| Port 8000 shows CLOSED while the test server runs | The server was bound to a different address, or it stopped. Keep the `http.server` window open |
| Tests fail on IPv6 | Acceptable on machines without IPv6. The scanner records an error state rather than crashing |
