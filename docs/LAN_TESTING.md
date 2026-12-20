# Testing discovery on your own network

The automated tests only exercise loopback (127.0.0.1). To check host discovery on a real private network, do the following on a network you own or are authorized to test.

## 1. Find your private address

- **Windows (PowerShell):** `ipconfig` and note the IPv4 address of your active adapter.
- **Linux:** `ip -4 addr show` and note the `inet` address.
- **macOS:** `ipconfig getifaddr en0` (or `en1` for Wi-Fi on some Macs).

The address must be in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16. NetGuard refuses anything else.

## 2. Run discovery

1. Start NetGuard (`python app.py`) and open http://127.0.0.1:5000/discovery.
2. Enter your `/24`, for example `192.168.1.0/24` (use your own subnet).
3. Start discovery and wait for completion. A /24 takes a few seconds at the default timeout.

## 3. Interpret the results

| Status | Meaning |
|---|---|
| responded | A probe got an answer: the port was open, or the host actively refused the connection. Something is alive at that address. |
| no response | No probe got an answer. Firewalls often drop probes silently, so this does not prove the host is absent. |
| unknown | Only OS errors occurred (for example no route). |

Your own address and your router should normally show as responded. Compare the list with your device inventory.

## 4. Expected limitations

- Hostnames come from reverse DNS and may be blank.
- MAC addresses are read from the operating system's ARP cache. They appear only for devices on the same Layer-2 segment, and only if the device has recently communicated with your machine.
- Devices that block all six probe ports (22, 80, 443, 445, 3389, 8080) will show "no response" even when present.

## 5. Record the results

Copy the outcome into `docs/LAN_TEST_RECORD.md`. Keep only the last octet or mask other private addresses if you share the repository. Do not record details of devices you are not permitted to inspect.

## 6. Things NOT to do

- Do not widen the range to a public address block. NetGuard refuses it, and scanning networks you do not own may be illegal.
- Do not scan a neighbour's or an employer's network without written permission.
