"""
Ahsam Network Manager - Version 5.0 (Tenda-style professional UI)
V4 + audit Phase 1-3 (one big batch):
- Professional UI: Tenda orange header, tabs Dashboard/Devices/Speed/Wi-Fi/DHCP/
  Parental/Backup/Settings, router cards, totals bar, mobile-first.
- tenda_read helpers: status/bandwidth/dhcp/wifi/syslog scrapers, 3s timeout,
  never raise, return (data, source, ok). Speed shows "-" if scrape fails -
  kabhi fake number nahi dikhata.
- /api/routers/live, /api/speed (+ history graph), /api/devices/all,
  /api/wifi, /api/dhcp, /api/forwarding, /api/remote-mgmt, /api/syslog
- Speed-limit INTENT (128/256/512 KB/s + Unlimited + custom) - guided apply,
  protected MACs rejected. NO goform write.
- Parental rules (hours + blocked sites, 10-policy limit), DHCP reservation
  guided task (Router 3 fix), Wi-Fi Schedule guided, Backup-all-3 checklist.
- Beyond Tenda: speed history graph, unknown-device alert, health events,
  audit log, full-report CSV.
- Block/Reboot: V4 honest model - dashboard block + guided router steps,
  NO automatic router command. No goform block/reboot/limit call anywhere.
"""
import json, re, secrets, socket, sqlite3, subprocess, sys, time, hashlib, csv, io
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
import urllib.request

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, PlainTextResponse

BASE = Path(__file__).parent
CONFIG_PATH = BASE / "config.json"
DB_PATH = BASE / "history.db"

with open(CONFIG_PATH, encoding="utf-8") as f:
    CONFIG = json.load(f)

ROUTERS = CONFIG["routers"]
SCAN_SUBNET = CONFIG.get("scan_subnet", "192.168.1")
KNOWN = {k.upper(): v for k, v in CONFIG.get("known_devices", {}).items()}
VERSION = CONFIG.get("version", "5.0")
PROTECTED_MACS = {"D8:9E:F3:2D:B1:3F", "50:0F:F5:35:56:60", "C8:3A:35:3E:77:20", "CC:2D:21:94:BD:F0"}
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
ONLINE_WINDOW = timedelta(minutes=10)
SPEED_PRESETS = ["Unlimited", "128 KB/s (Web)", "256 KB/s (SD Videos)", "512 KB/s (HD Videos)", "1 Mbps", "2 Mbps", "5 Mbps", "10 Mbps"]

def compute_token():
    return hashlib.sha256((CONFIG.get("secret", "ahsam") + ":" + CONFIG.get("login_password", "")).encode()).hexdigest()[:32]
AUTH_TOKEN = compute_token()
app = FastAPI(title="Ahsam Network Manager v5")

# ---------------- Database ----------------
def db():
    c = sqlite3.connect(DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS router_history (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, online INTEGER, checked_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, router_id INTEGER, first_seen TEXT, last_seen TEXT, notes TEXT DEFAULT '', latency_ms REAL, wired TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS device_names (mac TEXT PRIMARY KEY, name TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS device_blocks (mac TEXT PRIMARY KEY, blocked_at TEXT, reason TEXT DEFAULT '', router_id INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS reboot_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, requested_at TEXT, note TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS device_sightings (id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, ip TEXT, seen_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS speed_samples (id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, down_kbps REAL, up_kbps REAL, at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS speed_limits (mac TEXT PRIMARY KEY, down_limit TEXT, up_limit TEXT, set_at TEXT, note TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS parental_rules (id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, days TEXT, start_time TEXT, end_time TEXT, blocked_sites TEXT, mode TEXT, created_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, mac TEXT, router_id INTEGER, detail TEXT, at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS health_events (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, event TEXT, at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS backups (router_id INTEGER PRIMARY KEY, backup_date TEXT, firmware TEXT, note TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS dhcp_reservations (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, mac TEXT, ip TEXT, done_at TEXT, note TEXT DEFAULT '')")
    cols = [r[1] for r in c.execute("PRAGMA table_info(devices)").fetchall()]
    for col, ddl in [("first_seen", "ALTER TABLE devices ADD COLUMN first_seen TEXT"),
                     ("notes", "ALTER TABLE devices ADD COLUMN notes TEXT DEFAULT ''"),
                     ("latency_ms", "ALTER TABLE devices ADD COLUMN latency_ms REAL"),
                     ("wired", "ALTER TABLE devices ADD COLUMN wired TEXT DEFAULT ''")]:
        if col not in cols:
            try: c.execute(ddl)
            except Exception: pass
    c.commit()
    return c

def audit(action, mac="", router_id=None, detail=""):
    try:
        c = db(); c.execute("INSERT INTO audit_log (action, mac, router_id, detail, at) VALUES (?,?,?,?,?)",
            (action, mac, router_id, detail, datetime.now().isoformat(timespec="seconds"))); c.commit(); c.close()
    except Exception: pass

def prune_old():
    try:
        cutoff = (datetime.now() - timedelta(days=90)).isoformat(timespec="seconds")
        c = db(); c.execute("DELETE FROM router_history WHERE checked_at < ?", (cutoff,))
        c.execute("DELETE FROM device_sightings WHERE seen_at < ?", (cutoff,))
        c.execute("DELETE FROM speed_samples WHERE at < ?", ((datetime.now() - timedelta(days=7)).isoformat(timespec="seconds"),))
        c.commit(); c.close()
    except Exception: pass

def log_router(rid, online):
    try:
        c = db()
        last = c.execute("SELECT online FROM router_history WHERE router_id=? ORDER BY id DESC LIMIT 1", (rid,)).fetchone()
        if last and bool(last[0]) != bool(online):
            c.execute("INSERT INTO health_events (router_id, event, at) VALUES (?,?,?)",
                      (rid, "Online" if online else "Offline", datetime.now().isoformat(timespec="seconds")))
        c.execute("INSERT INTO router_history (router_id, online, checked_at) VALUES (?,?,?)",
                  (rid, 1 if online else 0, datetime.now().isoformat(timespec="seconds")))
        c.commit(); c.close()
    except Exception: pass

def friendly_name(mac, hostname):
    mac = mac.upper()
    try:
        c = db(); row = c.execute("SELECT name FROM device_names WHERE mac=?", (mac,)).fetchone(); c.close()
        if row and row[0]: return row[0]
    except Exception: pass
    if mac in KNOWN: return KNOWN[mac]
    if hostname and hostname != "Unknown": return hostname
    return "Unknown"

def save_device(mac, ip, hostname, rid, latency=None, wired=""):
    mac = mac.upper(); now = datetime.now().isoformat(timespec="seconds")
    name = friendly_name(mac, hostname)
    try:
        c = db(); row = c.execute("SELECT first_seen FROM devices WHERE mac=?", (mac,)).fetchone()
        if row:
            c.execute("UPDATE devices SET ip=?, hostname=?, router_id=?, last_seen=?, latency_ms=?, wired=? WHERE mac=?",
                      (ip, name, rid, now, latency, wired, mac))
            last_s = c.execute("SELECT seen_at FROM device_sightings WHERE mac=? ORDER BY seen_at DESC LIMIT 1", (mac,)).fetchone()
            if not last_s or (datetime.now() - datetime.fromisoformat(last_s[0])) > timedelta(seconds=60):
                c.execute("INSERT INTO device_sightings (mac, ip, seen_at) VALUES (?,?,?)", (mac, ip, now))
        else:
            c.execute("INSERT INTO devices (mac, ip, hostname, router_id, first_seen, last_seen, notes, latency_ms, wired) VALUES (?,?,?,?,?,?,?, ?,?)",
                      (mac, ip, name, rid, now, now, "", latency, wired))
            c.execute("INSERT INTO device_sightings (mac, ip, seen_at) VALUES (?,?,?)", (mac, ip, now))
        c.commit(); c.close()
    except Exception: pass
    return name

def blocked_map():
    try:
        c = db(); rows = c.execute("SELECT mac, blocked_at, reason, router_id FROM device_blocks").fetchall(); c.close()
        return {r[0]: {"blocked_at": r[1], "reason": r[2] or "", "router_id": r[3]} for r in rows}
    except Exception: return {}

def speed_limit_map():
    try:
        c = db(); rows = c.execute("SELECT mac, down_limit, up_limit, set_at FROM speed_limits").fetchall(); c.close()
        return {r[0]: {"down_limit": r[1], "up_limit": r[2], "set_at": r[3]} for r in rows}
    except Exception: return {}

def is_device_online(last_seen):
    if not last_seen: return False
    try: return (datetime.now() - datetime.fromisoformat(last_seen)) <= ONLINE_WINDOW
    except Exception: return False

def last_devices():
    blocks = blocked_map(); limits = speed_limit_map()
    try:
        c = db(); rows = c.execute("SELECT mac, ip, hostname, router_id, first_seen, last_seen, notes, latency_ms, wired FROM devices ORDER BY last_seen DESC").fetchall(); c.close()
        out = []
        for r in rows:
            b = blocks.get(r[0]); lim = limits.get(r[0])
            out.append({"mac": r[0], "ip": r[1], "hostname": r[2], "router_id": r[3], "first_seen": r[4], "last_seen": r[5],
                        "notes": r[6] or "", "latency_ms": r[7], "wired": r[8] or "", "online": is_device_online(r[5]),
                        "blocked": bool(b), "blocked_at": b["blocked_at"] if b else None, "block_reason": b["reason"] if b else "",
                        "speed_limit": lim})
        return out
    except Exception: return []

def history_summary():
    try:
        c = db(); out = {}
        for r in ROUTERS:
            rows = c.execute("SELECT online, COUNT(*) FROM router_history WHERE router_id=? GROUP BY online", (r["id"],)).fetchall()
            total = sum(x[1] for x in rows); online = next((x[1] for x in rows if x[0] == 1), 0)
            out[r["id"]] = {"checks": total, "online_count": online, "online_pct": round(100*online/total, 1) if total else 0}
        c.close(); return out
    except Exception: return {}

def summary_counts():
    devs = last_devices(); per_router = {}
    for r in ROUTERS:
        lst = [d for d in devs if d["router_id"] == r["id"]]
        per_router[r["id"]] = {"total": len(lst), "online": sum(1 for d in lst if d["online"]),
                               "offline": sum(1 for d in lst if not d["online"]), "blocked": sum(1 for d in lst if d["blocked"])}
    return {"total_devices": len(devs), "online": sum(1 for d in devs if d["online"]),
            "offline": sum(1 for d in devs if not d["online"]), "blocked": sum(1 for d in devs if d["blocked"]),
            "per_router": per_router,
            "unknown_new": sum(1 for d in devs if d["hostname"] == "Unknown")}

# ---------------- Tenda read helpers (read-only, never raise, never fake) ----------------
def fetch_text(url, timeout=3):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "ignore")
    except Exception:
        return ""

def parse_speed_value(text):
    """'732.0 KB/s' ya '1.2 MB/s' dhoondo - sirf tab jab 'Download'/'Upload' ke paas ho."""
    m = re.search(r"(?:Download|Down)[^0-9]{0,40}?(\d+(?:\.\d+)?)\s*(KB/s|MB/s|Mbps|Kbps)", text, re.I)
    up = re.search(r"(?:Upload|Up)[^0-9]{0,40}?(\d+(?:\.\d+)?)\s*(KB/s|MB/s|Mbps|Kbps)", text, re.I)
    def kbps(x):
        if not x: return None
        v, u = float(x.group(1)), x.group(2).lower()
        return v * 1024 if u.startswith("mb") else v
    d, u = kbps(m), kbps(up)
    return (d, u) if (d is not None or u is not None) else (None, None)

def tenda_speed(router):
    """Bandwidth Control / Status page se live speed - best effort, ok=False agar na mile."""
    base = router["url"].rstrip("/")
    for path in ["/index.html", "/advance.asp", "/bandwidth.asp", "/status.asp"]:
        html = fetch_text(base + path)
        if not html: continue
        d, u = parse_speed_value(html)
        if d is not None or u is not None:
            return {"router_id": router["id"], "down_kbps": d, "up_kbps": u, "source": "tenda:" + path, "ok": True}
    return {"router_id": router["id"], "down_kbps": None, "up_kbps": None, "source": None, "ok": False}

def tenda_live_info(router):
    base = router["url"].rstrip("/")
    html = fetch_text(base + "/index.html") or fetch_text(base + "/")
    info = {"router_id": router["id"], "scraped": False, "uptime": None, "firmware": None,
            "system_time": None, "wan_ip": None, "ssid": None, "channel": None, "security": None, "wifi_on": None}
    if not html: return info
    m = re.search(r"V\d+\.\d+\.\d+(?:\.\d+)?[a-z_]*", html)
    if m: info["firmware"] = m.group(0)
    m = re.search(r"(?:Uptime|Connection Duration|Online Time)[^0-9]{0,30}?(\d+\s*(?:d|h|m|:)[^<\n]{0,40})", html, re.I)
    if m: info["uptime"] = m.group(1).strip()
    for ssid in ["Riaz Net", "Hamza Net"]:
        if ssid in html: info["ssid"] = ssid
    m = re.search(r"SSID[^A-Za-z0-9]{0,20}?([A-Za-z0-9 _\-]{2,32})", html)
    if m and not info["ssid"]:
        v = m.group(1).strip()
        if v and v.lower() not in ("ssid", "name"): info["ssid"] = v
    m = re.search(r"(?:Channel|Ch)[:\s]*(\d{1,2})\b", html)
    if m: info["channel"] = m.group(1)
    if "WPA2" in html or "WPA/WPA2" in html: info["security"] = "WPA/WPA2-PSK"
    elif "WPA" in html: info["security"] = "WPA-PSK"
    if info["firmware"] or info["ssid"] or info["uptime"]: info["scraped"] = True
    return info

def tenda_dhcp(router):
    base = router["url"].rstrip("/"); subnet = router.get("subnet", "")
    html = fetch_text(base + "/dhcp.asp") or fetch_text(base + "/index.html")
    out = []
    if html:
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)[^0-9A-Fa-f]{0,100}([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})", html)
        seen = set()
        for ip, mac in pairs:
            if subnet and not ip.startswith(subnet + "."): continue
            if ip.endswith(".0") or ip.endswith(".255"): continue
            mac = mac.upper().replace("-", ":")
            if mac in seen: continue
            seen.add(mac); out.append({"ip": ip, "mac": mac, "hostname": "Unknown", "router_id": router["id"], "source": "dhcp"})
    return out

def tenda_syslog(router):
    base = router["url"].rstrip("/")
    html = fetch_text(base + "/syslog.asp") or fetch_text(base + "/log.asp")
    if not html: return {"router_id": router["id"], "ok": False, "lines": [], "note": "Syslog page nahi mili - router admin se Tools > Syslog dekhein."}
    text = re.sub(r"<[^>]+>", " ", html); text = re.sub(r"\s+", " ", text).strip()
    lines = [s.strip() for s in re.split(r"(?<=\.)\s+", text) if s.strip()][:20]
    return {"router_id": router["id"], "ok": True, "lines": lines, "note": ""}

# ---------------- Routers / scan ----------------
def is_online(host, port, timeout=2):
    try:
        s = socket.create_connection((host, port), timeout=timeout); s.close(); return True
    except Exception: return False

def router_status():
    out = []
    for r in ROUTERS:
        online = is_online(r["host"], r["port"]); log_router(r["id"], online)
        item = dict(r); item["online"] = online; out.append(item)
    return out

def try_tenda_devices(router):
    base = router["url"].rstrip("/"); subnet = router.get("subnet", "")
    endpoints = ["/goform/GetIpMacBind?", "/goform/getOnlineList?", "/goform/GetOnlineList?", "/goform/GetDeviceList?", "/goform/getDeviceList?"]
    for ep in endpoints:
        try:
            url = base + ep + str(int(time.time()))
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                text = resp.read().decode("utf-8", "ignore")
            try: data = json.loads(text)
            except Exception: continue
            lst = data.get("bindList") or data.get("onlineList") or data.get("deviceList") or data.get("list") or []
            out = []
            for d in lst:
                if isinstance(d, dict):
                    mac = (d.get("mac") or d.get("devMac") or "").upper()
                    ip = d.get("ip") or d.get("devIp") or ""
                    if mac and MAC_RE.match(mac.replace("-", ":")) and (not subnet or ip.startswith(subnet + ".")):
                        out.append({"ip": ip, "mac": mac.replace("-", ":"), "hostname": d.get("devName") or d.get("hostname") or d.get("name") or "Unknown", "router_id": router["id"], "source": "tenda-goform"})
            if out: return out
        except Exception: continue
    try:
        req = urllib.request.Request(base + "/index.html", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            html = resp.read().decode("utf-8", "ignore")
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)[^0-9A-Fa-f]{0,80}([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})", html)
        out = []
        for ip, mac in pairs:
            if subnet and not ip.startswith(subnet + "."): continue
            if ip.endswith(".0") or ip.endswith(".255"): continue
            out.append({"ip": ip, "mac": mac.upper().replace("-", ":"), "hostname": "Unknown", "router_id": router["id"], "source": "tenda-html"})
        return out
    except Exception:
        return []

def ping_one(ip):
    try:
        if sys.platform.startswith("win"):
            subprocess.run(["ping", "-n", "1", "-w", "200", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        else:
            subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    except Exception: pass
    return ip

def ping_latency(ip):
    try:
        t0 = time.monotonic()
        if sys.platform.startswith("win"):
            out = subprocess.run(["ping", "-n", "1", "-w", "500", ip], capture_output=True, text=True, timeout=3).stdout
            m = re.search(r"[Tt]ime[=<]\s*(\d+)\s*ms", out)
            return float(m.group(1)) if m else round((time.monotonic() - t0) * 1000, 1)
        out = subprocess.run(["ping", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out)
        return float(m.group(1)) if m else round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        return None

def scan_devices(full=True):
    if full:
        ips = [f"{SCAN_SUBNET}.{i}" for i in range(1, 255)]
    else:
        known_ips = {CONFIG.get("pc_ip", "192.168.1.106")}
        for r in ROUTERS: known_ips.add(r["host"])
        try:
            c = db()
            for (ip,) in c.execute("SELECT DISTINCT ip FROM devices WHERE ip LIKE ?", (SCAN_SUBNET + ".%",)).fetchall():
                if ip: known_ips.add(ip)
            c.close()
        except Exception: pass
        ips = sorted(known_ips)
    with ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(ping_one, ips))
    devices = []
    pc_ip = CONFIG.get("pc_ip", "192.168.1.106"); pc_mac = "D8:9E:F3:2D:B1:3F"
    name = save_device(pc_mac, pc_ip, "PC - DESKTOP-KGSSSPC", 1, latency=ping_latency(pc_ip), wired="Wired")
    devices.append({"ip": pc_ip, "mac": pc_mac, "hostname": name, "router_id": 1, "source": "pc"})
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=10)
    except Exception:
        out = ""
    seen = {pc_mac}
    for line in out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", line)
        if m:
            ip, mac = m.group(1), m.group(2).upper().replace("-", ":")
            if ip.startswith(SCAN_SUBNET + ".") and not mac.startswith("FF:") and mac not in seen:
                seen.add(mac)
                hostname = ""
                try: hostname = socket.gethostbyaddr(ip)[0]
                except Exception: hostname = ""
                nm = save_device(mac, ip, hostname or "Unknown", 1, latency=ping_latency(ip), wired="")
                devices.append({"ip": ip, "mac": mac, "hostname": nm, "router_id": 1, "source": "scan"})
    # Speed samples (sirf agar router se real speed mile)
    for r in ROUTERS[1:]:
        for d in try_tenda_devices(r):
            if d["mac"] not in seen:
                seen.add(d["mac"]); nm = save_device(d["mac"], d["ip"], d["hostname"], r["id"])
                devices.append({"ip": d["ip"], "mac": d["mac"], "hostname": nm, "router_id": r["id"], "source": d.get("source", "tenda")})
        for d in tenda_dhcp(r):
            if d["mac"] not in seen:
                seen.add(d["mac"]); nm = save_device(d["mac"], d["ip"], d["hostname"], r["id"])
                devices.append({"ip": d["ip"], "mac": d["mac"], "hostname": nm, "router_id": r["id"], "source": "dhcp"})
    for r in ROUTERS:
        sp = tenda_speed(r)
        if sp["ok"]:
            try:
                c = db()
                for d in devices:
                    if d["router_id"] == r["id"]:
                        c.execute("INSERT INTO speed_samples (mac, down_kbps, up_kbps, at) VALUES (?,?,?,?)",
                                  (d["mac"], sp["down_kbps"], sp["up_kbps"], datetime.now().isoformat(timespec="seconds")))
                c.commit(); c.close()
            except Exception: pass
    return devices

def save_config():
    global AUTH_TOKEN, ROUTERS, KNOWN, SCAN_SUBNET, VERSION
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(CONFIG, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(CONFIG_PATH)
    ROUTERS = CONFIG["routers"]; SCAN_SUBNET = CONFIG.get("scan_subnet", "192.168.1")
    KNOWN = {k.upper(): v for k, v in CONFIG.get("known_devices", {}).items()}
    VERSION = CONFIG.get("version", "5.0"); AUTH_TOKEN = compute_token()

def is_authed(request: Request):
    return request.cookies.get("ahsam_auth") == AUTH_TOKEN

def require_auth(request: Request):
    if not is_authed(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return None

# ---------------- HTML (Tenda-style professional UI) ----------------
LOGIN_HTML = """
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login - Ahsam Network Manager</title>
<style>:root{--orange:#ff7a00;--blue:#2563eb}body{font-family:Segoe UI,Arial,sans-serif;background:#f0f2f5;display:flex;justify-content:center;padding:60px 20px;margin:0}.box{background:#fff;padding:28px;border-radius:14px;width:340px;box-shadow:0 4px 20px rgba(0,0,0,.15);border-top:5px solid var(--orange)}h2{margin:0;color:#222}input{width:100%;padding:11px;margin:8px 0;box-sizing:border-box;border:1px solid #ccc;border-radius:8px}button{width:100%;padding:11px;background:var(--orange);color:#fff;border:0;border-radius:8px;cursor:pointer;font-weight:bold}</style></head>
<body><div class="box"><h2>Ahsam Network Manager v5</h2><p style="color:#666">Tenda-style dashboard - ghar ke 3 routers, ek jagah.</p>
<form method="post" action="/login"><input name="username" placeholder="Username" value="admin"><input name="password" type="password" placeholder="Password"><button>Login</button></form></div></body></html>
"""

PAGE = r"""
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ahsam Network Manager v5</title>
<style>
:root{--orange:#ff7a00;--orange-d:#e56b00;--blue:#2563eb;--bg:#f0f2f5;--card:#fff;--text:#1f2937;--muted:#6b7280;--border:#e5e7eb;--green:#16a34a;--red:#dc2626}
*{box-sizing:border-box}body{font-family:'Segoe UI',Arial,sans-serif;background:var(--bg);margin:0;color:var(--text)}
header{background:#fff;border-bottom:3px solid var(--orange);padding:0 20px;display:flex;flex-wrap:wrap;align-items:center;gap:12px;position:sticky;top:0;z-index:10}
.logo{font-size:22px;font-weight:800;color:var(--orange)} .logo span{color:#111}
nav{display:flex;flex-wrap:wrap;gap:4px}
nav button{background:none;border:0;padding:14px 12px;cursor:pointer;font-weight:600;color:#374151;border-bottom:3px solid transparent}
nav button.active{color:var(--orange);border-bottom-color:var(--orange)}
main{padding:18px;max-width:1100px;margin:0 auto}
.card{background:var(--card);border-radius:14px;padding:16px;margin-bottom:14px;box-shadow:0 1px 5px rgba(0,0,0,.08)}
.badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:12px;font-weight:700}
.online{background:#dcfce7;color:#166534}.offline{background:#fee2e2;color:#991b1b}
.blocked-badge{background:#ffedd5;color:#9a3412}.speed-badge{background:#dbeafe;color:#1e40af}
.btn{display:inline-block;background:var(--orange);color:#fff;padding:9px 14px;border-radius:8px;text-decoration:none;border:0;cursor:pointer;font-weight:600}
.btn.blue{background:var(--blue)} button{padding:8px 12px;border-radius:8px;border:1px solid #d1d5db;background:#fff;cursor:pointer;margin:2px}
button.danger{background:var(--red);color:#fff;border-color:var(--red)}
input,select{padding:9px;border:1px solid #d1d5db;border-radius:8px;width:230px;max-width:100%}
table{width:100%;border-collapse:collapse} td,th{padding:8px;border-bottom:1px solid var(--border);text-align:left;font-size:14px;vertical-align:top}
.note{background:#fffbeb;border:1px solid #fcd34d;border-radius:10px;padding:12px;margin:12px 0}
.warn{background:#fef2f2;border:1px solid #fca5a5;border-radius:10px;padding:12px;margin:12px 0}
.okbox{background:#f0fdf4;border:1px solid #86efac;border-radius:10px;padding:12px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.stat{font-size:26px;font-weight:800}.statlabel{color:var(--muted);font-size:13px}
.tab{display:none}.tab.active{display:block}
.flow{font-weight:700;color:var(--orange);font-size:16px}
canvas{width:100%;max-width:640px;height:180px;background:#fff;border:1px solid var(--border);border-radius:10px}
@media(max-width:640px){header{padding:0 10px}main{padding:10px}table{font-size:13px}}
</style></head><body>
<header><div class="logo">AHSAM <span>Network Manager</span> <small style="color:#666;font-size:13px">v5</small></div>
<nav>
<button class="active" onclick="showTab('dash',this)">Dashboard</button>
<button onclick="showTab('devices',this)">Devices</button>
<button onclick="showTab('speed',this)">Speed</button>
<button onclick="showTab('wifi',this)">Wi-Fi</button>
<button onclick="showTab('dhcp',this)">DHCP</button>
<button onclick="showTab('parental',this)">Parental</button>
<button onclick="showTab('backup',this)">Backup</button>
<button onclick="showTab('settings',this)">Settings</button>
</nav><div style="margin-left:auto;padding:10px"><a href="/logout">Logout</a></div></header>
<main>
<div class="flow">Router 1 - Main &nbsp;&#8594;&nbsp; Router 2 - Riaz Net &nbsp;&#8594;&nbsp; Router 3 - Hamza Net</div>
<div id="alerts"></div>

<section id="tab-dash" class="tab active">
<div class="grid" id="totals"></div>
<div id="summary" style="margin:10px 0;color:#444"></div>
<div id="routers"></div>
<div class="card"><h3 style="margin-top:0">Live Speed - Total (Tenda Status page se)</h3><div id="liveSpeed">Loading...</div>
<p style="color:#666;font-size:13px">Speed sirf tab dikhegi jab router page se real speed mile. Na mile to "—" dikhega, koi number invent nahi hoga.</p></div>
<div class="card"><h3 style="margin-top:0">Health Events</h3><div id="health"></div></div>
</section>

<section id="tab-devices" class="tab">
<button onclick="loadAll()">Refresh</button><button onclick="scan(false)">Quick Scan</button><button onclick="scan(true)">Full Scan</button>
<a href="/api/devices/export">CSV Download</a> <a href="/api/report/export">Full Report CSV</a>
<label style="margin-left:8px"><input type="checkbox" id="auto" onchange="toggleAuto()" style="width:auto"> Auto-refresh 60 sec</label>
<span id="status" style="margin-left:10px;color:#666"></span>
<div class="warn"><b>Block / Reboot - sach:</b> Dashboard Block sirf dashboard par nishan hai - router ko koi command <b>nahi</b> bhejta. Asli block: router admin &gt; Bandwidth Control switch OFF, ya Advanced &gt; MAC Address Filter (Forbid Only). Reboot bhi automatic nahi - Tools &gt; Reboot router page se hoga, internet 1-2 min band hoga.</div>
<h2>Blocked Devices <span id="blockedCount"></span></h2>
<div class="card"><table><thead><tr><th>Device</th><th>IP</th><th>MAC</th><th>Blocked At</th><th>Asli Block Kaise Karein</th><th></th></tr></thead><tbody id="blocked"></tbody></table></div>
<h2>Devices <span id="count"></span></h2>
<input id="q" placeholder="Search naam / IP / MAC (teeno routers)" oninput="renderDevices()">
<select id="routerFilter" onchange="renderDevices()"><option value="">Sab Routers</option><option value="1">Router 1</option><option value="2">Router 2</option><option value="3">Router 3</option></select>
<select id="statusFilter" onchange="renderDevices()"><option value="">Sab Status</option><option value="online">Online</option><option value="offline">Offline</option><option value="blocked">Blocked</option><option value="unknown">Unknown / Naya</option></select>
<div id="groups"></div>
</section>

<section id="tab-speed" class="tab">
<div class="card"><h3>Speed History Graph</h3><p style="color:#666">Device chunein, phir graph dekhein (7 din tak ka data). Tenda sirf "abhi" dikhata hai, ye history dikhata hai.</p>
<select id="graphMac"></select> <button onclick="drawGraph()">Graph Dekhein</button>
<canvas id="graph" width="640" height="180"></canvas><div id="graphMsg"></div></div>
<div class="card"><h3>Speed Limit - Intent (Guided)</h3><p>Limit dashboard mein save hoga. Asli limit router se lagana parega: Bandwidth Control &gt; Download/Upload Limit dropdown &gt; OK. Protected devices (PC/routers) par limit nahi lag sakta.</p>
<div id="limits"></div></div>
<div class="card"><h3>Live Speed (aaj)</h3><div id="speedTable"></div></div>
</section>

<section id="tab-wifi" class="tab"><div class="card"><h3>Wi-Fi - Har Router</h3><div id="wifiPanel">Loading...</div>
<p style="color:#666">SSID / channel / security sirf dekhne ke liye hai. Naam ya password badalna manual hai - router admin &gt; Wireless Settings. Galat password se sab Wi-Fi disconnect ho jayega, is liye dashboard se nahi badalta.</p></div>
<div class="card"><h3>Wi-Fi Schedule (Guided)</h3><p>Wi-Fi raat ko band karna ho (jaise 23:00-07:00) to router admin &gt; Wireless Settings &gt; Wi-Fi Schedule mein set karein. Dashboard mein ye schedule note kar lein:</p>
<input id="sched" placeholder="jaise: 23:00-07:00, Everyday"> <button onclick="saveSchedule()">Schedule Note Save Karein</button> <span id="schedMsg"></span><div id="schedList"></div></div>
</section>

<section id="tab-dhcp" class="tab"><div class="card"><h3>DHCP Client List</h3><div id="dhcpPanel">Loading...</div></div>
<div class="card" style="border:2px solid var(--orange)"><h3>Zaroori Kaam: Router 3 ka IP Fix Karein</h3>
<p>Router 3 ka WAN IP <b>192.168.2.100</b> DHCP se milta hai, badal sakta hai. Is ko Router 2 par fix karein:</p>
<ol><li>Router 2 kholein: <a href="http://192.168.1.102:8082" target="_blank">http://192.168.1.102:8082</a></li>
<li>DHCP Client List / Address Reservation mein jayein</li><li>MAC <b>CC:2D:21:94:BD:F0</b> ke liye IP <b>192.168.2.100</b> reserve karein</li><li>Save karein</li></ol>
<button onclick="markReservationDone()">Ho gaya - Done Mark Karein</button> <span id="resMsg"></span><div id="resList"></div></div>
</section>

<section id="tab-parental" class="tab"><div class="card"><h3>Parental Control - Hours + Blocked Sites</h3>
<p>Har device ke liye time + blocked sites save karein. Asli rule router se lagana parega: Parental Control / Security &gt; URL Filter (max 10 rules) / Client Filter. Tenda 10 se zyada rule nahi leta.</p>
<select id="parMac"></select>
<input id="parDays" placeholder="Days: Mon-Sun" value="Mon-Sun">
<input id="parStart" placeholder="Start: 10:00" value="10:00">
<input id="parEnd" placeholder="End: 22:00" value="22:00">
<input id="parSites" placeholder="Blocked sites: youtube.com, tiktok.com">
<button onclick="addParental()">Rule Save Karein</button> <span id="parMsg"></span><div id="parList"></div></div>
</section>

<section id="tab-backup" class="tab"><div class="card"><h3>Backup - Teeno Routers, Ek Jagah</h3>
<p>Har router ka Backup page kholein, config file download karein, phir yahan date save karein.</p><div id="backupList"></div></div>
<div class="card"><h3>Port Forwarding (Read-only)</h3><div id="fwdPanel"></div>
<p style="color:#b91c1c"><b>Warning:</b> Router 2 ka rule 8080 &rarr; 192.168.2.100 kabhi delete na karein - is se Router 3 ka link toot jayega.</p></div>
<div class="card"><h3>Remote Management (Read-only)</h3><div id="rmPanel"></div></div>
<div class="card"><h3>Syslog (Router Log)</h3><div id="syslogPanel"></div></div>
</section>

<section id="tab-settings" class="tab">
<div class="card"><h3>Password Change</h3><input id="oldpw" type="password" placeholder="Purana password"><input id="newpw" type="password" placeholder="Naya password (8+ characters)"><button onclick="changePw()">Password Change Karein</button><span id="pwmsg"></span></div>
<div class="card"><h3>Audit Log - Har Block / Limit / Reboot Request</h3><div id="auditPanel"></div></div>
<div class="card"><h3>Auto-Start</h3><p>PC on hote hi dashboard khud chalana ho to <b>auto_start.bat</b> chalaye (Startup shortcut banayega). Band karna ho to Startup folder se shortcut delete karein. Ye file khud se on nahi hoti.</p></div>
<div class="card"><h3>Ye Dashboard Kya Nahi Karta (safety)</h3><ul><li>Factory Reset - kabhi nahi, koi button nahi</li><li>Firmware upload - kabhi nahi</li><li>WAN/LAN/DNS/Mode change - kabhi nahi</li><li>Blind goform block/reboot/limit - koi verified endpoint nahi, is liye nahi bhejta</li></ul></div>
</section>
</main>
<script>
let allDevs=[], routers=[], live=[], timer=null;
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function showTab(id,btn){document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));document.getElementById('tab-'+id).classList.add('active');document.querySelectorAll('nav button').forEach(b=>b.classList.remove('active'));if(btn)btn.classList.add('active');if(id==='speed')loadSpeedTab();if(id==='wifi')loadWifi();if(id==='dhcp')loadDhcp();if(id==='parental')loadParental();if(id==='backup')loadBackup();}
function devByMac(mac){return allDevs.find(d=>d.mac===mac)||{};}
function routerName(id){const r=routers.find(x=>x.id===id);return r?r.name:('Router '+id);}
function routerUrl(id){const r=routers.find(x=>x.id===id);return r?r.url:'#';}
async function loadAll(){
  document.getElementById('status').textContent='Loading...';
  const r=await fetch('/api/routers'); routers=await r.json();
  const h=await fetch('/api/history'); const hist=await h.json();
  const s=await fetch('/api/summary'); const sum=await s.json();
  const lv=await fetch('/api/routers/live'); live=await lv.json();
  document.getElementById('summary').textContent=routers.map(x=>{const t=hist[x.id]||{};return x.name+': '+(t.online_pct??0)+'% online ('+(t.online_count??0)+'/'+(t.checks??0)+')';}).join(' | ');
  document.getElementById('totals').innerHTML=`<div class="card"><div class="stat">${sum.total_devices}</div><div class="statlabel">Total Devices</div></div><div class="card"><div class="stat" style="color:green">${sum.online}</div><div class="statlabel">Online</div></div><div class="card"><div class="stat" style="color:#dc2626">${sum.offline}</div><div class="statlabel">Offline</div></div><div class="card"><div class="stat">${sum.blocked}</div><div class="statlabel">Blocked</div></div>`;
  document.getElementById('routers').innerHTML=routers.map(x=>{
    const c=(sum.per_router||{})[x.id]||{total:0,online:0,offline:0,blocked:0}; const li=live.find(y=>y.router_id===x.id)||{};
    return `<div class="card"><h3 style="margin:0">${esc(x.name)}</h3><span class="badge ${x.online?'online':'offline'}">${x.online?'Online':'Offline'}</span>
    <div style="line-height:1.8;margin-top:8px">Brand: ${esc(x.brand)}<br>Wi-Fi: ${esc(li.ssid||x.ssid)} ${li.channel?'| Channel: '+esc(li.channel):''} ${li.security?'| '+esc(li.security):''}<br>LAN: ${esc(x.lan_ip)} | WAN: ${esc(x.wan_ip)}<br>Firmware: ${esc(li.firmware||'—')} ${li.scraped?'':'(config se)'}<br>Uptime: ${esc(li.uptime||'—')}<br>Devices: ${c.total} (${c.online} online, ${c.offline} offline, ${c.blocked} blocked)<br>${esc(x.url)}</div>
    <a class="btn" href="${esc(x.url)}" target="_blank">Router kholein</a> <button class="danger" onclick="rebootRouter(${x.id})">Reboot</button></div>`;
  }).join('');
  const sp=await fetch('/api/speed'); const spd=await sp.json();
  document.getElementById('liveSpeed').innerHTML=(spd.routers||[]).map(y=>`<div>${esc(routerName(y.router_id))}: Download ${y.down_kbps==null?'—':(y.down_kbps+' KB/s')} | Upload ${y.up_kbps==null?'—':(y.up_kbps+' KB/s')} ${y.ok?'':'<span style="color:#666">(router page se speed nahi mili)</span>'}</div>`).join('')||'—';
  const he=await fetch('/api/health-events'); const hev=await he.json();
  document.getElementById('health').innerHTML=(hev||[]).slice(0,10).map(e=>`<div>${esc(e.at)} - ${esc(routerName(e.router_id))}: ${esc(e.event)}</div>`).join('')||'Koi health event nahi.';
  const d=await fetch('/api/devices/all'); allDevs=await d.json(); renderDevices();
  const unk=allDevs.filter(x=>x.hostname==='Unknown');
  document.getElementById('alerts').innerHTML=unk.length?`<div class="warn"><b>Naya / Unknown device:</b> ${unk.length} device ka naam nahi pata - ${unk.map(x=>esc(x.mac)+' ('+esc(x.ip)+')').join(', ')}. Rename karein ya Block karein.</div>`:'';
  document.getElementById('status').textContent='Last check: '+new Date().toLocaleTimeString();
}
function deviceRow(d){
  const b=d.blocked?'<span class="badge blocked-badge">Blocked</span> ':'';
  const o=d.online?'<span class="badge online">Online</span>':'<span class="badge offline">Offline</span>';
  const sp=d.speed?`<span class="badge speed-badge">${esc(d.speed)}</span>`:'';
  let btns=`<button onclick="renameDev('${d.mac}')">Rename</button><button onclick="noteDev('${d.mac}')">Note</button><button onclick="historyDev('${d.mac}')">History</button><button onclick="limitDev('${d.mac}')">Speed Limit</button>`;
  if(d.router_id===1 && !d.blocked) btns+=`<button class="danger" onclick="blockDev('${d.mac}')">Block</button>`;
  if(d.blocked) btns+=`<button onclick="unblockDev('${d.mac}')">Unblock</button>`;
  return `<tr><td>${b}${o}<br><b>${esc(d.hostname)}</b>${d.notes?'<br><small>Note: '+esc(d.notes)+'</small>':''}${d.speed_limit?'<br><small>Limit: '+esc(d.speed_limit.down_limit||'')+' / '+esc(d.speed_limit.up_limit||'')+'</small>':''}</td><td>${esc(d.ip)}${d.latency_ms!=null?'<br><small>Ping: '+d.latency_ms+' ms</small>':''}</td><td>${esc(d.mac)}<br><small>${esc(d.wired||'')}</small></td><td>${esc(routerName(d.router_id))}<br><small>Source: ${esc(d.source||'scan')}</small></td><td>${sp||'—'}<br>First: ${esc(d.first_seen||'')}<br>Last: ${esc(d.last_seen||'')}</td><td>${btns}</td></tr>`;
}
function renderDevices(){
  const q=(document.getElementById('q').value||'').toLowerCase();
  const rf=document.getElementById('routerFilter').value; const sf=document.getElementById('statusFilter').value;
  let list=allDevs.filter(d=>(d.hostname+' '+d.ip+' '+d.mac+' '+(d.notes||'')).toLowerCase().includes(q));
  if(rf) list=list.filter(d=>String(d.router_id)===rf);
  if(sf==='online') list=list.filter(d=>d.online); if(sf==='offline') list=list.filter(d=>!d.online);
  if(sf==='blocked') list=list.filter(d=>d.blocked); if(sf==='unknown') list=list.filter(d=>d.hostname==='Unknown');
  document.getElementById('count').textContent='('+list.length+')';
  document.getElementById('blockedCount').textContent='('+allDevs.filter(d=>d.blocked).length+')';
  document.getElementById('blocked').innerHTML=allDevs.filter(d=>d.blocked).map(d=>`<tr><td><b>${esc(d.hostname)}</b></td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${esc(d.blocked_at||'')}</td><td>Router admin: <a href="${esc(routerUrl(d.router_id))}" target="_blank">${esc(routerUrl(d.router_id))}</a><br>Bandwidth Control switch OFF, ya Advanced &gt; MAC Filter (Forbid Only).</td><td><button onclick="unblockDev('${d.mac}')">Unblock</button></td></tr>`).join('')||'<tr><td colspan="6">Koi blocked device nahi.</td></tr>';
  document.getElementById('groups').innerHTML=[1,2,3].map(gid=>{const g=list.filter(d=>d.router_id===gid);if(!g.length)return '';return `<div class="card"><h3 style="margin-top:0">${esc(routerName(gid))} (${g.length})</h3><table><thead><tr><th>Device</th><th>IP / Ping</th><th>MAC</th><th>Router / Source</th><th>Speed / Seen</th><th></th></tr></thead><tbody>${g.map(deviceRow).join('')}</tbody></table></div>`;}).join('')||'<div class="card">Koi device nahi mila. Scan dabayein.</div>';
  const opts=allDevs.map(d=>`<option value="${d.mac}">${esc(d.hostname)} - ${d.mac}</option>`).join('');
  document.getElementById('graphMac').innerHTML=opts; document.getElementById('parMac').innerHTML=opts;
}
async function loadSpeedTab(){
  const sp=await fetch('/api/speed'); const spd=await sp.json();
  document.getElementById('speedTable').innerHTML=(spd.routers||[]).map(y=>`<div>${esc(routerName(y.router_id))}: Down ${y.down_kbps==null?'—':y.down_kbps+' KB/s'} | Up ${y.up_kbps==null?'—':y.up_kbps+' KB/s'}</div>`).join('');
  const lim=await fetch('/api/speed-limits'); const lims=await lim.json();
  document.getElementById('limits').innerHTML=(lims||[]).map(l=>`<div>${esc(l.hostname||l.mac)} - Down: ${esc(l.down_limit)} Up: ${esc(l.up_limit)} <button onclick="removeLimit('${l.mac}')">Remove</button></div>`).join('')||'Koi speed limit set nahi hai.';
}
async function drawGraph(){
  const mac=document.getElementById('graphMac').value; if(!mac)return;
  const r=await fetch('/api/speed/history?mac='+encodeURIComponent(mac)+'&hours=24'); const j=await r.json();
  const cv=document.getElementById('graph'); const ctx=cv.getContext('2d'); ctx.clearRect(0,0,cv.width,cv.height);
  if(!j.samples||!j.samples.length){document.getElementById('graphMsg').textContent='Is device ki speed history abhi nahi hai - scan ke baad samples bante hain.';return;}
  document.getElementById('graphMsg').textContent=j.samples.length+' samples, last 24h.';
  const max=Math.max(...j.samples.map(s=>s.down_kbps||0),1);
  ctx.strokeStyle='#ff7a00'; ctx.lineWidth=2; ctx.beginPath();
  j.samples.forEach((s,i)=>{const x=i/(j.samples.length-1||1)*620+10; const y=170-(s.down_kbps||0)/max*150; i?ctx.lineTo(x,y):ctx.moveTo(x,y);}); ctx.stroke();
  ctx.fillStyle='#666'; ctx.fillText('Download KB/s - max '+max,10,15);
}
async function loadWifi(){const r=await fetch('/api/wifi'); const j=await r.json(); document.getElementById('wifiPanel').innerHTML=j.map(w=>`<div class="card"><b>${esc(routerName(w.router_id))}</b><br>SSID: ${esc(w.ssid||'—')}<br>Security: ${esc(w.security||'—')}<br>Channel: ${esc(w.channel||'—')}<br>Mode: ${esc(w.mode||'—')}<br>Wi-Fi: ${esc(w.wifi_on||'—')} ${w.scraped?'':'<span style="color:#666">(config se, live nahi mila)</span>'}</div>`).join('');}
async function loadDhcp(){const r=await fetch('/api/dhcp'); const j=await r.json(); document.getElementById('dhcpPanel').innerHTML=j.map(x=>`<div><b>${esc(routerName(x.router_id))}</b> - ${x.ok?x.devices.length+' devices':'DHCP list nahi mili (router page se)'}</div>`).join('')+(j.flatMap(x=>x.devices||[]).map(d=>`<div>${esc(d.ip)} - ${esc(d.mac)} (${esc(routerName(d.router_id))})</div>`).join('')||''); const rr=await fetch('/api/dhcp-reservations'); const res=await rr.json(); document.getElementById('resList').innerHTML=res.map(x=>`<div>${esc(x.mac)} - ${esc(x.ip)} - Done: ${esc(x.done_at||'')}</div>`).join('')||'Abhi tak koi reservation done nahi hui.';}
async function loadParental(){const r=await fetch('/api/parental-rules'); const j=await r.json(); document.getElementById('parList').innerHTML=j.map(x=>`<div><b>${esc(x.hostname||x.mac)}</b> - ${esc(x.days)} ${esc(x.start_time)}-${esc(x.end_time)} - Sites: ${esc(x.blocked_sites||'-')} <button onclick="delParental(${x.id})">Delete</button><br><small>Guided: Parental Control / URL Filter me ye time + sites set karein (max 10 rules).</small></div>`).join('')||'Koi parental rule nahi hai. (Total rules: 0 / 10)';}
async function loadBackup(){const r=await fetch('/api/backups'); const j=await r.json(); document.getElementById('backupList').innerHTML=j.map(b=>`<div class="card"><b>${esc(routerName(b.router_id))}</b> - Firmware: ${esc(b.firmware||'—')} - Backup date: ${esc(b.backup_date||'kabhi nahi')}<br><a class="btn" href="${esc(routerUrl(b.router_id))}" target="_blank">Backup Page Kholein</a> <button onclick="markBackup(${b.router_id})">Backup Done Mark Karein</button></div>`).join(''); const f=await fetch('/api/forwarding'); const fj=await f.json(); document.getElementById('fwdPanel').innerHTML=fj.rules.map(x=>`<div>${esc(x.description)} - ${x.start}-${x.end} &rarr; ${esc(x.lan_ip)} (${x.protocol}) ${x.critical?'<b style="color:#b91c1c">LOAD-BEARING - kabhi delete na karein</b>':''}</div>`).join(''); const rm=await fetch('/api/remote-mgmt'); const rmj=await rm.json(); document.getElementById('rmPanel').innerHTML=rmj.map(x=>`<div>${esc(routerName(x.router_id))}: ${esc(x.enabled)} - Port ${esc(x.port)} - Live port: ${x.port_open?'Open':'Closed/Offline'}</div>`).join(''); const sy=await fetch('/api/syslog?router_id=1'); const sj=await sy.json(); document.getElementById('syslogPanel').innerHTML=sj.ok?sj.lines.join('<br>'):esc(sj.note||'Syslog nahi mila.'); const au=await fetch('/api/audit-log'); const aj=await au.json(); document.getElementById('auditPanel').innerHTML=aj.slice(0,20).map(a=>`<div>${esc(a.at)} - ${esc(a.action)} - ${esc(a.mac||'')} - ${esc(a.detail||'')}</div>`).join('')||'Koi audit entry nahi.';}
async function renameDev(mac){const name=prompt('Is device ka naam likhein:',devByMac(mac).hostname||'');if(!name)return;await fetch('/api/device/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac,name})});loadAll();}
async function noteDev(mac){const note=prompt('Note likhein:',devByMac(mac).notes||'');if(note===null)return;await fetch('/api/device/note',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac,note})});loadAll();}
async function historyDev(mac){const r=await fetch('/api/device/'+encodeURIComponent(mac)+'/history');const h=await r.json();alert('Device: '+(h.hostname||mac)+'\nFirst: '+(h.first_seen||'-')+'\nLast: '+(h.last_seen||'-')+'\nOnline: '+(h.online?'Yes':'No')+'\nBlocked: '+(h.blocked?'Yes':'No'));}
async function limitDev(mac){const d=devByMac(mac);const v=prompt('Speed limit chunein:\nUnlimited, 128 KB/s (Web), 256 KB/s (SD Videos), 512 KB/s (HD Videos), 1 Mbps, 2 Mbps, 5 Mbps, 10 Mbps\n\nYe sirf intent save hoga - asli limit router se lagana parega.','256 KB/s (SD Videos)');if(!v)return;const r=await fetch('/api/speed-limit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac,down_limit:v,up_limit:v})});const j=await r.json();if(!r.ok){alert(j.error||'error');return;}alert('Limit save ho gaya: '+v+'\n\nAb router admin kholein: '+j.admin_url+'\nBandwidth Control me is device ki Download/Upload Limit dropdown se yehi value chunein aur OK dabayein.');window.open(j.admin_url,'_blank');loadAll();}
async function removeLimit(mac){await fetch('/api/speed-limit/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac})});loadSpeedTab();}
async function blockDev(mac){const ok=prompt('BLOCK karna hai? Sirf dashboard par Blocked mark hoga.\nAsli block router admin se karna parega.\nConfirm ke liye BLOCK likhein:');if(ok!=='BLOCK'){alert('Cancel.');return;}const r=await fetch('/api/device/block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac,confirm:'BLOCK',reason:'Dashboard se block'})});const j=await r.json();if(!r.ok){alert(j.error||'error');return;}alert('Dashboard Block ho gaya.\nAsli block: '+j.admin_url+' - Bandwidth Control switch OFF, ya MAC Filter (Forbid Only).');window.open(j.admin_url,'_blank');loadAll();}
async function unblockDev(mac){if(!confirm('Unblock karein?'))return;await fetch('/api/device/unblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac})});loadAll();}
async function rebootRouter(id){const ok=prompt('REBOOT? Internet 1-2 min band hoga. Automatic reboot NAHI hai - router page khulega.\nConfirm ke liye REBOOT likhein:');if(ok!=='REBOOT'){alert('Cancel.');return;}const r=await fetch('/api/router/reboot',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({router_id:id,confirm:'REBOOT'})});const j=await r.json();if(!r.ok){alert(j.error||'error');return;}alert('Reboot request log ho gayi. Router page khul raha hai: '+j.admin_url+' - Tools > Reboot dabayein.');window.open(j.admin_url,'_blank');loadAll();}
async function addParental(){const mac=document.getElementById('parMac').value;const body={mac,days:document.getElementById('parDays').value,start_time:document.getElementById('parStart').value,end_time:document.getElementById('parEnd').value,blocked_sites:document.getElementById('parSites').value,mode:'Block listed'};const r=await fetch('/api/parental-rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const j=await r.json();document.getElementById('parMsg').textContent=j.ok?'Rule save ho gaya - ab router Parental Control / URL Filter me yehi time + sites set karein (max 10 rules).':('Error: '+(j.error||''));loadParental();}
async function delParental(id){await fetch('/api/parental-rules/'+id,{method:'DELETE'});loadParental();}
async function markReservationDone(){const r=await fetch('/api/dhcp-reservations',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({router_id:2,mac:'CC:2D:21:94:BD:F0',ip:'192.168.2.100',note:'Router 3 WAN reservation'})});const j=await r.json();document.getElementById('resMsg').textContent=j.ok?'Done mark ho gaya.':'Error: '+(j.error||'');loadDhcp();}
async function markBackup(id){const r=await fetch('/api/backups',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({router_id:id})});await r.json();loadBackup();}
async function saveSchedule(){const v=document.getElementById('sched').value;localStorage.setItem('wifi_sched',v);document.getElementById('schedMsg').textContent='Note save ho gaya (browser me). Router me bhi set karein: Wireless Settings > Wi-Fi Schedule.';document.getElementById('schedList').textContent='Saved note: '+v;}
async function changePw(){const r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old_password:document.getElementById('oldpw').value,new_password:document.getElementById('newpw').value})});const j=await r.json();document.getElementById('pwmsg').textContent=j.ok?'Password change ho gaya - dobara login karein.':('Error: '+(j.error||''));if(j.ok)setTimeout(()=>window.location.href='/logout',1500);}
async function scan(full){document.getElementById('status').textContent=full?'Full scanning...':'Quick scanning...';await fetch(full?'/api/scan':'/api/scan/quick',{method:'POST'});loadAll();}
function toggleAuto(){if(document.getElementById('auto').checked){timer=setInterval(loadAll,60000);}else{clearInterval(timer);}}
loadAll();
</script></body></html>
"""

# ---------------- Routes ----------------
@app.get("/login", response_class=HTMLResponse)
def login_page(): return LOGIN_HTML

@app.post("/login")
def do_login(username: str = Form(...), password: str = Form(...)):
    if username == CONFIG.get("login_user", "admin") and password == CONFIG.get("login_password", "AhsamNet2026"):
        resp = RedirectResponse("/", status_code=303); resp.set_cookie("ahsam_auth", AUTH_TOKEN, httponly=True); return resp
    return HTMLResponse(LOGIN_HTML + "<p style='color:red'>Galat password</p>", status_code=401)

@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303); resp.delete_cookie("ahsam_auth"); return resp

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    if not is_authed(request): return RedirectResponse("/login", status_code=303)
    return PAGE

@app.get("/api/health")
def health(): return {"message": "Ahsam Network Manager v5 chal raha hai", "version": CONFIG.get("version", "5.0")}

@app.get("/api/routers")
def api_routers(request: Request):
    err = require_auth(request)
    if err: return err
    prune_old(); return router_status()

@app.get("/api/routers/live")
def api_routers_live(request: Request):
    err = require_auth(request)
    if err: return err
    return [tenda_live_info(r) for r in ROUTERS]

@app.get("/api/speed")
def api_speed(request: Request):
    err = require_auth(request)
    if err: return err
    return {"routers": [tenda_speed(r) for r in ROUTERS], "note": "Speed sirf tab dikhti hai jab router page se real speed mile, warna null/—"}

@app.get("/api/speed/history")
def api_speed_history(request: Request, mac: str = "", hours: int = 24):
    err = require_auth(request)
    if err: return err
    mac = mac.upper(); cutoff = (datetime.now() - timedelta(hours=max(1, min(hours, 168)))).isoformat(timespec="seconds")
    try:
        c = db(); rows = c.execute("SELECT down_kbps, up_kbps, at FROM speed_samples WHERE mac=? AND at>=? ORDER BY at", (mac, cutoff)).fetchall(); c.close()
        return {"mac": mac, "samples": [{"down_kbps": r[0], "up_kbps": r[1], "at": r[2]} for r in rows]}
    except Exception: return {"mac": mac, "samples": []}

@app.get("/api/devices")
def api_devices(request: Request):
    err = require_auth(request)
    if err: return err
    return last_devices()

@app.get("/api/devices/all")
def api_devices_all(request: Request):
    err = require_auth(request)
    if err: return err
    devs = last_devices()
    # source: scan/DHCP/router - DB me source save nahi hota, is liye scan se naya data merge karein (light, no full scan)
    for d in devs: d.setdefault("source", "scan")
    return devs

@app.get("/api/devices/blocked")
def api_blocked(request: Request):
    err = require_auth(request)
    if err: return err
    return [d for d in last_devices() if d["blocked"]]

@app.get("/api/summary")
def api_summary(request: Request):
    err = require_auth(request)
    if err: return err
    return summary_counts()

@app.get("/api/history")
def api_history(request: Request):
    err = require_auth(request)
    if err: return err
    return history_summary()

@app.get("/api/health-events")
def api_health_events(request: Request):
    err = require_auth(request)
    if err: return err
    try:
        c = db(); rows = c.execute("SELECT router_id, event, at FROM health_events ORDER BY id DESC LIMIT 20").fetchall(); c.close()
        return [{"router_id": r[0], "event": r[1], "at": r[2]} for r in rows]
    except Exception: return []

@app.get("/api/wifi")
def api_wifi(request: Request):
    err = require_auth(request)
    if err: return err
    out = []
    for r in ROUTERS:
        li = tenda_live_info(r)
        out.append({"router_id": r["id"], "ssid": li.get("ssid") or r.get("ssid") if r.get("ssid") != "-" else li.get("ssid"),
                    "security": li.get("security"), "channel": li.get("channel"), "mode": "11b/g/n mixed" if r["id"] == 2 else None,
                    "wifi_on": "ON" if li.get("ssid") else None, "scraped": li.get("scraped", False), "url": r["url"]})
    return out

@app.get("/api/dhcp")
def api_dhcp(request: Request):
    err = require_auth(request)
    if err: return err
    out = []
    for r in ROUTERS:
        devs = tenda_dhcp(r)
        out.append({"router_id": r["id"], "ok": bool(devs), "devices": devs})
    return out

@app.get("/api/forwarding")
def api_forwarding(request: Request):
    err = require_auth(request)
    if err: return err
    return {"rules": [{"router_id": 2, "start": 8080, "end": 8080, "lan_ip": "192.168.2.100", "protocol": "TCP",
                        "description": "Router 3 Remote Admin (8080 -> 192.168.2.100)", "critical": True,
                        "note": "Ye rule Router 3 ka link hai - kabhi delete na karein."}],
            "note": "Ye list config se hai (2026-12-02 ko Router 2 par banaya gaya rule). Router page se verify karein."}

@app.get("/api/remote-mgmt")
def api_remote_mgmt(request: Request):
    err = require_auth(request)
    if err: return err
    out = []
    for r in ROUTERS:
        port = r.get("port", 80)
        out.append({"router_id": r["id"], "enabled": "Enabled" if r["id"] in (2, 3) else "LAN only (no remote mgmt needed)",
                    "port": port, "port_open": is_online(r["host"], port)})
    return out

@app.get("/api/syslog")
def api_syslog(request: Request, router_id: int = 1):
    err = require_auth(request)
    if err: return err
    router = next((r for r in ROUTERS if r["id"] == router_id), ROUTERS[0])
    return tenda_syslog(router)

@app.get("/api/speed-limits")
def api_speed_limits(request: Request):
    err = require_auth(request)
    if err: return err
    lims = speed_limit_map(); devs = {d["mac"]: d["hostname"] for d in last_devices()}
    return [{"mac": m, "hostname": devs.get(m, "Unknown"), **v} for m, v in lims.items()]

@app.get("/api/parental-rules")
def api_parental_rules(request: Request):
    err = require_auth(request)
    if err: return err
    try:
        c = db(); rows = c.execute("SELECT id, mac, days, start_time, end_time, blocked_sites, mode, created_at FROM parental_rules ORDER BY id").fetchall(); c.close()
        devs = {d["mac"]: d["hostname"] for d in last_devices()}
        return [{"id": r[0], "mac": r[1], "hostname": devs.get(r[1], "Unknown"), "days": r[2], "start_time": r[3], "end_time": r[4], "blocked_sites": r[5], "mode": r[6], "created_at": r[7]} for r in rows]
    except Exception: return []

@app.get("/api/backups")
def api_backups(request: Request):
    err = require_auth(request)
    if err: return err
    try:
        c = db(); rows = {r[0]: r for r in c.execute("SELECT router_id, backup_date, firmware, note FROM backups").fetchall()}; c.close()
    except Exception: rows = {}
    out = []
    for r in ROUTERS:
        b = rows.get(r["id"])
        out.append({"router_id": r["id"], "backup_date": b[1] if b else None, "firmware": b[2] if b else "V12.01.01.42_multi" if r["id"] != 2 else "V5.07.49.en", "note": b[3] if b else ""})
    return out

@app.get("/api/dhcp-reservations")
def api_dhcp_res(request: Request):
    err = require_auth(request)
    if err: return err
    try:
        c = db(); rows = c.execute("SELECT router_id, mac, ip, done_at, note FROM dhcp_reservations ORDER BY id DESC").fetchall(); c.close()
        return [{"router_id": r[0], "mac": r[1], "ip": r[2], "done_at": r[3], "note": r[4]} for r in rows]
    except Exception: return []

@app.get("/api/audit-log")
def api_audit_log(request: Request):
    err = require_auth(request)
    if err: return err
    try:
        c = db(); rows = c.execute("SELECT action, mac, router_id, detail, at FROM audit_log ORDER BY id DESC LIMIT 50").fetchall(); c.close()
        return [{"action": r[0], "mac": r[1], "router_id": r[2], "detail": r[3], "at": r[4]} for r in rows]
    except Exception: return []

@app.get("/api/devices/export")
def api_export(request: Request):
    err = require_auth(request)
    if err: return err
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["hostname", "ip", "mac", "router_id", "online", "blocked", "first_seen", "last_seen", "notes", "latency_ms"])
    for d in last_devices():
        w.writerow([d["hostname"], d["ip"], d["mac"], d["router_id"], "Online" if d["online"] else "Offline",
                    "Blocked" if d["blocked"] else "", d["first_seen"], d["last_seen"], d["notes"], d.get("latency_ms")])
    return PlainTextResponse(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=devices.csv"})

@app.get("/api/report/export")
def api_report_export(request: Request):
    err = require_auth(request)
    if err: return err
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["section", "item", "value"])
    for r in router_status():
        w.writerow(["router", r["name"], "Online" if r["online"] else "Offline"])
    for d in last_devices():
        w.writerow(["device", d["hostname"], f"{d['ip']} {d['mac']} Router {d['router_id']} {'Online' if d['online'] else 'Offline'} {'Blocked' if d['blocked'] else ''}"])
    for m, v in speed_limit_map().items():
        w.writerow(["speed_limit", m, f"{v['down_limit']} / {v['up_limit']}"])
    try:
        c = db(); rows = c.execute("SELECT mac, days, start_time, end_time, blocked_sites FROM parental_rules").fetchall(); c.close()
        for r in rows: w.writerow(["parental", r[0], f"{r[1]} {r[2]}-{r[3]} sites:{r[4]}"])
        rows = c.execute("SELECT action, mac, detail, at FROM audit_log ORDER BY id DESC LIMIT 50").fetchall(); c.close()
        for r in rows: w.writerow(["audit", r[0], f"{r[1]} {r[2]} {r[3]}"])
    except Exception: pass
    return PlainTextResponse(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=full-report.csv"})

@app.post("/api/scan")
def api_scan(request: Request):
    err = require_auth(request)
    if err: return err
    return {"devices": scan_devices(full=True), "note": "Full scan complete. Router 2/3 best-effort via Tenda endpoint + DHCP."}

@app.post("/api/scan/quick")
def api_scan_quick(request: Request):
    err = require_auth(request)
    if err: return err
    return {"devices": scan_devices(full=False), "note": "Quick scan complete."}

@app.post("/api/device/rename")
async def api_rename(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper(); name = str(data.get("name", "")).strip()
    if not mac or not MAC_RE.match(mac) or not name: return JSONResponse({"error": "mac and name required"}, status_code=400)
    c = db(); c.execute("INSERT INTO device_names (mac, name) VALUES (?,?) ON CONFLICT(mac) DO UPDATE SET name=excluded.name", (mac, name))
    c.execute("UPDATE devices SET hostname=? WHERE mac=?", (name, mac)); c.commit(); c.close()
    audit("rename", mac, None, name); return {"ok": True, "mac": mac, "name": name}

@app.post("/api/device/note")
async def api_note(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper(); note = str(data.get("note", "")).strip()
    if not mac or not MAC_RE.match(mac): return JSONResponse({"error": "valid mac required"}, status_code=400)
    c = db(); row = c.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
    if not row: c.close(); return JSONResponse({"error": "device not found - pehle scan karein"}, status_code=404)
    c.execute("UPDATE devices SET notes=? WHERE mac=?", (note, mac)); c.commit(); c.close()
    return {"ok": True, "mac": mac, "note": note}

@app.get("/api/device/{mac}/history")
def api_device_history(request: Request, mac: str):
    err = require_auth(request)
    if err: return err
    mac = mac.upper(); devs = [d for d in last_devices() if d["mac"] == mac]
    if not devs: return JSONResponse({"error": "device not found"}, status_code=404)
    d = devs[0]
    try:
        c = db(); rows = c.execute("SELECT ip, seen_at FROM device_sightings WHERE mac=? ORDER BY seen_at DESC LIMIT 20", (mac,)).fetchall(); c.close()
        sightings = [{"ip": r[0], "seen_at": r[1]} for r in rows]
    except Exception: sightings = []
    out = dict(d); out["sightings"] = sightings; return out

@app.post("/api/device/block")
async def api_block(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper(); confirm = str(data.get("confirm", "")); reason = str(data.get("reason", "")).strip()[:200]
    if confirm != "BLOCK": return JSONResponse({"error": "confirm karne ke liye BLOCK likhna zaroori hai"}, status_code=400)
    if not MAC_RE.match(mac): return JSONResponse({"error": "valid mac required"}, status_code=400)
    if mac in PROTECTED_MACS: return JSONResponse({"error": "Ye protected device hai (PC ya router) - isko block nahi kar sakte"}, status_code=403)
    devs = [d for d in last_devices() if d["mac"] == mac]
    if not devs: return JSONResponse({"error": "device not found - pehle scan karein"}, status_code=404)
    if devs[0]["router_id"] != 1: return JSONResponse({"error": "Block sirf Router 1 ke devices par hota hai"}, status_code=403)
    router = next((r for r in ROUTERS if r["id"] == 1), ROUTERS[0])
    try:
        c = db(); c.execute("INSERT INTO device_blocks (mac, blocked_at, reason, router_id) VALUES (?,?,?,?) ON CONFLICT(mac) DO UPDATE SET blocked_at=excluded.blocked_at, reason=excluded.reason",
                            (mac, datetime.now().isoformat(timespec="seconds"), reason, 1)); c.commit(); c.close()
    except Exception as e: return JSONResponse({"error": f"block save nahi hua: {e}"}, status_code=500)
    audit("block", mac, 1, reason)
    return {"ok": True, "mac": mac, "blocked": True, "dashboard_only": True, "admin_url": router["url"],
            "message": "Dashboard Block ho gaya. Router ko koi command NAHI bheji gayi. Asli block: Bandwidth Control switch OFF, ya Advanced > MAC Address Filter (Forbid Only).",
            "steps": ["Router admin kholein: " + router["url"], "Bandwidth Control me switch OFF karein, ya", "Advanced > MAC Address Filter (Forbid Only) me MAC " + mac + " add karein"]}

@app.post("/api/device/unblock")
async def api_unblock(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper()
    if not MAC_RE.match(mac): return JSONResponse({"error": "valid mac required"}, status_code=400)
    c = db(); c.execute("DELETE FROM device_blocks WHERE mac=?", (mac,)); c.commit(); c.close()
    audit("unblock", mac, None, ""); return {"ok": True, "mac": mac, "blocked": False}

@app.post("/api/speed-limit")
async def api_speed_limit(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper()
    down = str(data.get("down_limit", "")).strip(); up = str(data.get("up_limit", down)).strip()
    if not MAC_RE.match(mac): return JSONResponse({"error": "valid mac required"}, status_code=400)
    if mac in PROTECTED_MACS: return JSONResponse({"error": "Ye protected device hai (PC ya router) - is par limit nahi lag sakta"}, status_code=403)
    if down not in SPEED_PRESETS and not re.match(r"^\d+(\.\d+)?\s*(KB/s|MB/s|Mbps)$", down, re.I):
        return JSONResponse({"error": "limit preset chunein: " + ", ".join(SPEED_PRESETS)}, status_code=400)
    devs = [d for d in last_devices() if d["mac"] == mac]
    if not devs: return JSONResponse({"error": "device not found - pehle scan karein"}, status_code=404)
    router = next((r for r in ROUTERS if r["id"] == devs[0]["router_id"]), ROUTERS[0])
    c = db(); c.execute("INSERT INTO speed_limits (mac, down_limit, up_limit, set_at, note) VALUES (?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET down_limit=excluded.down_limit, up_limit=excluded.up_limit, set_at=excluded.set_at",
                        (mac, down, up, datetime.now().isoformat(timespec="seconds"), "intent - guided apply")); c.commit(); c.close()
    audit("speed_limit", mac, devs[0]["router_id"], f"{down} / {up}")
    return {"ok": True, "mac": mac, "down_limit": down, "up_limit": up, "dashboard_only": True, "admin_url": router["url"],
            "message": "Limit intent save ho gaya. Asli limit router se lagayein: Bandwidth Control > Download/Upload Limit dropdown se yehi value chunein aur OK dabayein.",
            "steps": ["Router admin kholein: " + router["url"], "Bandwidth Control me is device ki Download Limit aur Upload Limit dropdown se '" + down + "' chunein", "OK dabayein"]}

@app.post("/api/speed-limit/remove")
async def api_speed_limit_remove(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper()
    c = db(); c.execute("DELETE FROM speed_limits WHERE mac=?", (mac,)); c.commit(); c.close()
    audit("speed_limit_remove", mac, None, ""); return {"ok": True, "mac": mac}

@app.post("/api/parental-rules")
async def api_parental_add(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper()
    if not MAC_RE.match(mac): return JSONResponse({"error": "valid mac required"}, status_code=400)
    try:
        c = db(); count = c.execute("SELECT COUNT(*) FROM parental_rules").fetchone()[0]
        if count >= 10: c.close(); return JSONResponse({"error": "Tenda max 10 rules leta hai - pehle koi rule delete karein (10/10 full)"}, status_code=400)
        c.execute("INSERT INTO parental_rules (mac, days, start_time, end_time, blocked_sites, mode, created_at) VALUES (?,?,?,?,?,?,?)",
                  (mac, str(data.get("days", "Mon-Sun")), str(data.get("start_time", "")), str(data.get("end_time", "")),
                   str(data.get("blocked_sites", "")), str(data.get("mode", "Block listed")), datetime.now().isoformat(timespec="seconds")))
        c.commit(); c.close()
    except Exception as e: return JSONResponse({"error": str(e)}, status_code=500)
    audit("parental_rule", mac, None, str(data.get("blocked_sites", "")))
    return {"ok": True, "message": "Parental rule save ho gaya (intent). Asli rule router Parental Control / URL Filter me set karein."}

@app.delete("/api/parental-rules/{rule_id}")
def api_parental_del(request: Request, rule_id: int):
    err = require_auth(request)
    if err: return err
    c = db(); c.execute("DELETE FROM parental_rules WHERE id=?", (rule_id,)); c.commit(); c.close()
    return {"ok": True}

@app.post("/api/dhcp-reservations")
async def api_dhcp_res_add(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); mac = str(data.get("mac", "")).upper(); ip = str(data.get("ip", ""))
    if not MAC_RE.match(mac) or not ip: return JSONResponse({"error": "valid mac + ip required"}, status_code=400)
    c = db(); c.execute("INSERT INTO dhcp_reservations (router_id, mac, ip, done_at, note) VALUES (?,?,?,?,?)",
                        (int(data.get("router_id", 2)), mac, ip, datetime.now().isoformat(timespec="seconds"), str(data.get("note", "")))); c.commit(); c.close()
    audit("dhcp_reservation_done", mac, 2, ip); return {"ok": True}

@app.post("/api/backups")
async def api_backup_add(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json()
    try: rid = int(data.get("router_id", 0))
    except Exception: return JSONResponse({"error": "valid router_id required"}, status_code=400)
    router = next((r for r in ROUTERS if r["id"] == rid), None)
    if not router: return JSONResponse({"error": "router not found"}, status_code=404)
    c = db(); c.execute("INSERT INTO backups (router_id, backup_date, firmware, note) VALUES (?,?,?,?) ON CONFLICT(router_id) DO UPDATE SET backup_date=excluded.backup_date, firmware=excluded.firmware",
                        (rid, datetime.now().isoformat(timespec="seconds"), "V12.01.01.42_multi" if rid != 2 else "V5.07.49.en", "Backup page se config download ki")); c.commit(); c.close()
    audit("backup_done", "", rid, ""); return {"ok": True, "router_id": rid}

@app.post("/api/router/reboot")
async def api_reboot(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json()
    try: rid = int(data.get("router_id", 0))
    except Exception: return JSONResponse({"error": "valid router_id required"}, status_code=400)
    if str(data.get("confirm", "")) != "REBOOT": return JSONResponse({"error": "confirm karne ke liye REBOOT likhna zaroori hai"}, status_code=400)
    router = next((r for r in ROUTERS if r["id"] == rid), None)
    if not router: return JSONResponse({"error": "router not found"}, status_code=404)
    impact = {1: "Router 1 reboot = teeno routers down 1-2 min.", 2: "Router 2 reboot = Router 2 + Router 3 down 1-2 min.", 3: "Router 3 reboot = sirf Router 3 down 1-2 min."}.get(rid, "")
    try:
        c = db(); c.execute("INSERT INTO reboot_requests (router_id, requested_at, note) VALUES (?,?,?)",
                            (rid, datetime.now().isoformat(timespec="seconds"), "Guided reboot - koi command nahi bheji gayi")); c.commit(); c.close()
    except Exception: pass
    audit("reboot_request", "", rid, impact)
    return {"ok": True, "router_id": rid, "admin_url": router["url"], "automatic": False, "impact": impact,
            "message": "Reboot request log ho gayi. Koi automatic reboot command NAHI bheji gayi. Router admin page kholein aur Tools > Reboot dabayein. " + impact}

@app.post("/api/change-password")
async def api_change_password(request: Request):
    err = require_auth(request)
    if err: return err
    data = await request.json(); old = str(data.get("old_password", "")); new = str(data.get("new_password", ""))
    if old != CONFIG.get("login_password", ""): return JSONResponse({"error": "purana password galat hai"}, status_code=400)
    if len(new) < 8: return JSONResponse({"error": "naya password kam se kam 8 characters ka ho"}, status_code=400)
    if new == old: return JSONResponse({"error": "naya password purane se mukhtalif ho"}, status_code=400)
    CONFIG["login_password"] = new
    CONFIG["secret"] = "ahsam-network-manager-v5-" + secrets.token_hex(8)
    try: save_config()
    except Exception as e: return JSONResponse({"error": f"password save nahi hua: {e}"}, status_code=500)
    audit("password_change", "", None, ""); return {"ok": True, "message": "Password change ho gaya - dobara login karein."}
