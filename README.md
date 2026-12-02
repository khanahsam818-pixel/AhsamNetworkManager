# Ahsam Network Manager

Dashboard for 3 home routers, from one place. Python + FastAPI, Windows.

## Routers

- **Router 1 - Main** — Tenda F3, LAN `192.168.1.100`
- **Router 2 - Riaz Net** — Tenda, LAN `192.168.2.1`, WAN `192.168.1.102`, remote admin `http://192.168.1.102:8082`
- **Router 3 - Hamza Net** — Tenda F3, LAN `192.168.0.1`, WAN `192.168.2.100`, via Router 2 port forward `http://192.168.1.102:8080`

Topology: Router 1 → Router 2 → Router 3 (cascaded WAN/NAT).

## Version 4.0 — what it does

- Router Online/Offline check + history summary (% online)
- Device scan for Router 1 subnet (`192.168.1.x`) via ping + ARP:
  **Quick Scan** (known IPs + PC + routers only, fast) and **Full Scan** (1–254)
- Device Online/Offline: seen in the last 10 minutes = Online; first_seen + last_seen per device
- Friendly device names: `config.json` known devices + Rename button (saved in SQLite)
- Device notes, per-device history (sightings), devices grouped by router,
  search + filter by router / online / offline / blocked
- **Dashboard Block / Unblock (honest, safe):** blocked MACs are stored in
  SQLite and shown as Blocked. **No command is sent to any router** — no
  verified goform block/reboot endpoint exists for Tenda F3 firmware
  V12.01.01.42_multi / V5.07.49.en, so blind commands are deliberately
  NOT sent. To actually block a device, use the router admin page the
  dashboard links to: Bandwidth Control switch off, or
  Advanced > MAC Address Filter (Forbid Only). Block works only for
  Router 1 devices. PC and all three routers are protected and can
  never be blocked.
- **Reboot (no automatic command):** the Reboot button shows a warning
  (internet will be down 1–2 minutes), logs the request, and opens the
  router admin page (Tools > Reboot). No goform reboot endpoint is called.
- Change password from the dashboard (`/api/change-password`, old password
  required; the auth secret rotates, so old sessions end)
- Simple login, SQLite history, CSV export (now includes blocked + status + notes), auto-refresh 60s
- Auto-start helper `auto_start.bat` — only creates a Startup shortcut when
  you run it; reversible by deleting the shortcut. It does not enable itself.
- Mobile + PC, same home Wi-Fi only — NOT exposed to the internet

## Run it (Windows)

1. Install Python 3.14 from python.org
2. Extract this repo to a folder, e.g. `C:\Users\Ahsam khan\AhsamNetworkManager`
3. Double-click `start.bat`
4. Open http://127.0.0.1:8000 — login `admin` / `AhsamNet2026`
5. Mobile on home Wi-Fi: http://192.168.1.106:8000

Change the password from the dashboard (Password Change box) or in
`config.json` (`login_password`). Do not expose this dashboard to the
internet. Do not delete `history.db` on update — it holds your device
names, notes, blocks and history.

## Files

- `app.py` — FastAPI dashboard
- `config.json` — routers, login, known device names
- `requirements.txt` — fastapi, uvicorn, python-multipart
- `start.bat` — Windows launcher
- `auto_start.bat` — optional auto-start helper (creates a Startup shortcut)
- `README.txt` — simple Urdu instructions

## Notes / limits

- Router 2/3 devices are behind NAT, so the PC cannot scan them directly.
  Their device lists are best-effort via Tenda goform endpoints, with a direct
  link to each router's admin page.
- Dashboard Block is a dashboard record only. Real blocking happens in the
  router admin page. Reboot is also manual from the router admin page.
- Blocked devices, notes and renames live in `history.db` (SQLite, local only).
