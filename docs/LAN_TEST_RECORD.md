# LAN discovery test record

Fill this in only from a real test on your own network. Leave a field as `not tested` if you did not run that step. Do not copy example values.

## Test environment

| Item | Value |
|---|---|
| Date and time of test | |
| Operating system and version | |
| Machine's private IPv4 address (last octet may be masked, e.g. 192.168.1.x) | |
| Subnet scanned (CIDR) | |
| Connection type (Wi-Fi / Ethernet) | |
| Number of devices you expected to see | |

## Discovery results

| Measure | Result |
|---|---|
| Addresses checked | |
| Responding (status "responded") | |
| No response | |
| Unknown | |
| Devices you recognised among responding hosts | |
| Responding hosts you did not recognise (describe; do not investigate unauthorized devices) | |
| Hostnames shown | |
| MAC addresses shown (and whether they match devices you know) | |

## Limitation observations

- Devices that did not respond but that you know are online (possible firewall):
- Any unexpected behaviour or error message (quote exactly):

## Windows verification

| Step | Result (record exact outcome) |
|---|---|
| `python -m pytest` summary line | |
| `python app.py` starts and shows the app | |
| Scan of 127.0.0.1 detects the test port as OPEN | |
| `python scripts\smoke_check.py` summary | |
| PDF report contains the open port | |
| JSON report contains the open port | |
| CSV report contains the open port | |

## macOS and Linux verification (optional)

| Step | Result |
|---|---|
| | |

## Sign-off

Tested by: ____________________   Date: ____________
