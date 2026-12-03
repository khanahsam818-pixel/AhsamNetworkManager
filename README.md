# Ahsam Network Manager v5.0

Tenda-style professional dashboard for 3 home routers, from one place.
Python + FastAPI, Windows, local network only.

## Routers

- **Router 1 - Main** — Tenda F3, LAN `192.168.1.100`
- **Router 2 - Riaz Net** — Tenda, LAN `192.168.2.1`, WAN `192.168.1.102`, remote admin `http://192.168.1.102:8082`
- **Router 3 - Hamza Net** — Tenda F3, LAN `192.168.0.1`, WAN `192.168.2.100`, via Router 2 port forward `http://192.168.1.102:8080`

Topology: Router 1 → Router 2 → Router 3 (cascaded WAN/NAT).

## V5 — what's new (one big batch, audit §4-§6)

Professional Tenda-style UI: orange header, tabs Dashboard / Devices / Speed /
Wi-Fi / DHCP / Parental / Backup / Settings, router cards, totals bar, mobile-first.

- **Live speed (read-only):** per-router total down/up from the Tenda Status /
  Bandwidth page, scraped best-effort. If it cannot be read, the dashboard
  shows "—" — it never invents a number.
- **Speed history graph:** per-device samples stored in SQLite (7 days),
  inline canvas chart, no external CDN.
- **Speed limit (intent, guided):** 128 / 256 / 512 KB/s + Unlimited + custom.
  Saved in the dashboard, applied in the router (Bandwidth Control dropdown).
  Protected MACs (PC, routers) rejected.
- **Wi-Fi panel:** SSID, security, channel per router (read-only; Router 1 SSID
  filled from the live page when readable).
- **DHCP panel:** DHCP client list per router + guided reservation task
  (Router 3: CC:2D:21:94:BD:F0 → 192.168.2.100 on Router 2).
- **Parental panel:** hours + blocked sites per device, max 10 rules (Tenda limit),
  guided URL/Client Filter steps.
- **Port forwarding + Remote Management:** read-only display. The Router 2 rule
  8080 → 192.168.2.100 is load-bearing — never delete it.
- **Backup-all-3 checklist:** per-router backup date + firmware recorded.
- **Beyond Tenda:** unknown-device alert, health events (router offline/online),
  audit log for every block/limit/reboot request, full-report CSV, ping latency.

Kept from V4: login, rename, notes, online/offline, quick/full scan, dashboard
block, guided reboot, change password (session rotates), history, CSV export,
auto-start helper.

## Honest limits

Tenda F3 has no documented public API and no verified goform block/reboot/
speed-limit endpoint for firmware V12.01.01.42 / V5.07.49. So the dashboard
**does not send blind commands to any router**. Block / speed limit / parental
rules are stored as intent in the dashboard and applied via guided steps in
the router admin page. Reboot is guided only. Factory reset, firmware upload,
WAN/LAN changes are never offered. This is deliberate and safe.

## Run it (Windows)

1. Close the old black window first.
2. Extract the zip, replace files in the project folder — **keep history.db**
   (it holds names, notes, blocks, history; V5 migrates it, never deletes it).
3. Double-click `start.bat`
4. Open http://127.0.0.1:8000 — login `admin` / `AhsamNet2026`
5. Mobile on home Wi-Fi: http://192.168.1.106:8000

Auto-start (optional): run `auto_start.bat` once; it only creates a Startup
shortcut. Delete the shortcut to stop it.

## Files

- `app.py` — FastAPI dashboard (v5)
- `config.json` — routers, login, known device names
- `requirements.txt` — fastapi, uvicorn, python-multipart
- `start.bat` — Windows launcher
- `auto_start.bat` — optional auto-start helper
- `README.txt` — simple Urdu instructions

Do not expose this dashboard to the internet.
