# Ahsam Network Manager

Dashboard for 3 home routers, from one place. Python + FastAPI, Windows.

## Routers

- **Router 1 - Main** — Tenda F3, LAN `192.168.1.100`
- **Router 2 - Riaz Net** — Tenda, LAN `192.168.2.1`, WAN `192.168.1.102`, remote admin `http://192.168.1.102:8082`
- **Router 3 - Hamza Net** — Tenda F3, LAN `192.168.0.1`, WAN `192.168.2.100`, via Router 2 port forward `http://192.168.1.102:8080`

Topology: Router 1 → Router 2 → Router 3 (cascaded WAN/NAT).

## Version 3.0 — what it does

- Router Online/Offline check
- Device scan for Router 1 subnet (`192.168.1.x`) via ping + ARP
- Friendly device names: `config.json` known devices + Rename button (saved in SQLite)
- Simple login, SQLite history, CSV export, auto-refresh 60s
- Mobile + PC, same home Wi-Fi only — NOT exposed to the internet

## Run it (Windows)

1. Install Python 3.14 from python.org
2. Extract this repo to a folder, e.g. `C:\Users\Ahsam khan\AhsamNetworkManager`
3. Double-click `start.bat`
4. Open http://127.0.0.1:8000 — login `admin` / `AhsamNet2026`
5. Mobile on home Wi-Fi: http://192.168.1.106:8000

**Change the password first** in `config.json` (`login_password`).
Do not expose this dashboard to the internet.

## Files

- `app.py` — FastAPI dashboard
- `config.json` — routers, login, known device names
- `requirements.txt` — fastapi, uvicorn, python-multipart
- `start.bat` — Windows launcher
- `README.txt` — simple Urdu instructions

## Notes / limits

- Router 2/3 devices are behind NAT, so the PC cannot scan them directly.
  Their device lists are best-effort via Tenda goform endpoints, with a direct
  link to each router's admin page.
- Block / Reboot is NOT in v3. That is planned for v4, only after verifying
  which router actually supports it.
