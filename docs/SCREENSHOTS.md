# Screenshots

The screenshots in `screenshots/` are produced by `scripts/capture_screenshots.py`. The script drives the running application with a headless browser: it fills in the forms, clicks the buttons, and captures what the app shows. No image is drawn, edited or mocked.

## Reproduce them

```bash
pip install -r requirements-screenshots.txt
python -m playwright install chromium

# Terminal 1: a genuine local target
python -m http.server 8000 --bind 127.0.0.1

# Terminal 2: the application (a fresh database is recommended)
NETGUARD_DB_PATH=./instance/screenshots.db python app.py

# Terminal 3
python scripts/capture_screenshots.py --base http://127.0.0.1:5000 --out screenshots
```

The results shown depend on what is actually running on your machine. If your target is not listening on port 8000, the scan will correctly show it as closed, and the screenshot will show that.

## Files

| File | Shows |
|---|---|
| 01-dashboard.png | Dashboard with stored counts, after the scans |
| 02-scan-results.png | Port scan of 127.0.0.1:7995-8005 |
| 03-validation-public-ip.png | Server refusing a public address |
| 04-validation-port-limit.png | Server refusing a range over the port limit |
| 05-discovery.png | Discovery of 127.0.0.1/32 |
| 06-assessment.png | Security findings with evidence and limits |
| 07-history.png | Scan history list |
| 08-scan-detail.png | A stored scan record |
| 09-reports.png | Report export page |
| 10-settings.png | Settings and audit log |
| 11-dashboard-mobile.png | Responsive layout at phone width |
