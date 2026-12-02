"""
Ahsam Network Manager - Version 4.0
V3 + :
- Dashboard Block / Unblock (SAFE, honest): blocked MACs SQLite me save hote
  hain, dashboard par Blocked dikhate hain. Router ko koi command NAHI
  bheji jati - koi goform block/reboot endpoint F3 ke liye verify nahi
  hua, is liye blind command bhejna khatarnak hota. Asli block router
  admin page se khud karna parega (Bandwidth Control / MAC Filter),
  uska link + steps dashboard deta hai. Protected MACs kabhi block nahi
  hote (PC, Router 1/2/3).
- Reboot: koi automatic reboot command NAHI. Sirf warning + log +
  router admin page khulta hai (Tools > Reboot).
- Device Online/Offline: last_seen + first_seen, 10 min ke andar dikha
  to Online, warna Offline. Per-router counts.
- Quick Scan (sirf known IPs + PC + routers, fast) + Full Scan (1-254)
- Dashboard se password change (/api/change-password, purana password
  zaroori, secret rotate hota hai, purane login khatam)
- Device notes (DB me save), per-device history (first/last seen +
  sightings), CSV export me blocked + status + notes
- Devices router ke hisab se grouped, search + router/blocked filter
- V3 bugs fixed: (1) AUTH_TOKEN sirf secret se banta tha, password
  change par purane session chalte rehte - ab token secret+password
  se banta hai aur password change par rotate hota hai; (2) Rename
  button me naam me single-quote ho to JS toot jata tha - ab sirf
  MAC pass hota hai, naam JS me lookup hota hai; (3) Tenda HTML
  fallback koi bhi IP/MAC utha leta tha - ab sirf us router ke subnet
  ke IP accept hote hain, .0/.255 nahi; (4) router_history bina limit
  badhta rehta tha - 90 din se purana data prune hota hai.
- Tenda goform device fetch Router 2/3 ke liye best-effort hi hai
  (V3 se barkarar), koi data invent nahi karta.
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
VERSION = CONFIG.get("version", "4.0")

# Protected MACs - inhe kabhi block nahi karna: PC, Router 1, Router 2 WAN, Router 3 WAN
PROTECTED_MACS = {
    "D8:9E:F3:2D:B1:3F",  # PC - DESKTOP-KGSSSPC
    "50:0F:F5:35:56:60",  # Router 1 - Tenda F3
    "C8:3A:35:3E:77:20",  # Router 2 WAN
    "CC:2D:21:94:BD:F0",  # Router 3 WAN
}
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
ONLINE_WINDOW = timedelta(minutes=10)

def compute_token():
    return hashlib.sha256(
        (CONFIG.get("secret", "ahsam") + ":" + CONFIG.get("login_password", "")).encode()
    ).hexdigest()[:32]

AUTH_TOKEN = compute_token()

app = FastAPI(title="Ahsam Network Manager v4")

# ---------------- Database ----------------

def db():
    c = sqlite3.connect(DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS router_history (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, online INTEGER, checked_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, router_id INTEGER, first_seen TEXT, last_seen TEXT, notes TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS device_names (mac TEXT PRIMARY KEY, name TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS device_blocks (mac TEXT PRIMARY KEY, blocked_at TEXT, reason TEXT DEFAULT '', router_id INTEGER)")
    c.execute("CREATE TABLE IF NOT EXISTS reboot_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, requested_at TEXT, note TEXT DEFAULT '')")
    c.execute("CREATE TABLE IF NOT EXISTS device_sightings (id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, ip TEXT, seen_at TEXT)")
    # Migrations for V3 databases (old devices table had no first_seen/notes)
    cols = [r[1] for r in c.execute("PRAGMA table_info(devices)").fetchall()]
    if "first_seen" not in cols:
        c.execute("ALTER TABLE devices ADD COLUMN first_seen TEXT")
    if "notes" not in cols:
        c.execute("ALTER TABLE devices ADD COLUMN notes TEXT DEFAULT ''")
    c.commit()
    return c

def prune_old():
    """90 din se purana history/sightings data saaf karein - DB bada na ho."""
    try:
        cutoff = (datetime.now() - timedelta(days=90)).isoformat(timespec="seconds")
        c = db()
        c.execute("DELETE FROM router_history WHERE checked_at < ?", (cutoff,))
        c.execute("DELETE FROM device_sightings WHERE seen_at < ?", (cutoff,))
        c.commit(); c.close()
    except Exception:
        pass

def log_router(rid, online):
    try:
        c = db()
        c.execute("INSERT INTO router_history (router_id, online, checked_at) VALUES (?,?,?)",
                  (rid, 1 if online else 0, datetime.now().isoformat(timespec="seconds")))
        c.commit(); c.close()
    except Exception:
        pass

def friendly_name(mac, hostname):
    mac = mac.upper()
    try:
        c = db(); row = c.execute("SELECT name FROM device_names WHERE mac=?", (mac,)).fetchone(); c.close()
        if row and row[0]:
            return row[0]
    except Exception:
        pass
    if mac in KNOWN:
        return KNOWN[mac]
    if hostname and hostname != "Unknown":
        return hostname
    return "Unknown"

def save_device(mac, ip, hostname, rid):
    mac = mac.upper()
    now = datetime.now().isoformat(timespec="seconds")
    name = friendly_name(mac, hostname)
    try:
        c = db()
        row = c.execute("SELECT first_seen, last_seen FROM devices WHERE mac=?", (mac,)).fetchone()
        if row:
            first = row[0] or now
            c.execute("UPDATE devices SET ip=?, hostname=?, router_id=?, last_seen=? WHERE mac=?",
                      (ip, name, rid, now, mac))
            # Sighting sirf tab log karein jab pichli sighting se 60 sec se zyada ho
            last_s = c.execute("SELECT seen_at FROM device_sightings WHERE mac=? ORDER BY seen_at DESC LIMIT 1", (mac,)).fetchone()
            if not last_s or (datetime.now() - datetime.fromisoformat(last_s[0])) > timedelta(seconds=60):
                c.execute("INSERT INTO device_sightings (mac, ip, seen_at) VALUES (?,?,?)", (mac, ip, now))
        else:
            c.execute("INSERT INTO devices (mac, ip, hostname, router_id, first_seen, last_seen, notes) VALUES (?,?,?,?,?,?,?)",
                      (mac, ip, name, rid, now, now, ""))
            c.execute("INSERT INTO device_sightings (mac, ip, seen_at) VALUES (?,?,?)", (mac, ip, now))
        c.commit(); c.close()
    except Exception:
        pass
    return name

def blocked_map():
    try:
        c = db()
        rows = c.execute("SELECT mac, blocked_at, reason, router_id FROM device_blocks").fetchall()
        c.close()
        return {r[0]: {"blocked_at": r[1], "reason": r[2] or "", "router_id": r[3]} for r in rows}
    except Exception:
        return {}

def is_device_online(last_seen):
    if not last_seen:
        return False
    try:
        return (datetime.now() - datetime.fromisoformat(last_seen)) <= ONLINE_WINDOW
    except Exception:
        return False

def last_devices():
    blocks = blocked_map()
    try:
        c = db()
        rows = c.execute("SELECT mac, ip, hostname, router_id, first_seen, last_seen, notes FROM devices ORDER BY last_seen DESC").fetchall()
        c.close()
        out = []
        for r in rows:
            b = blocks.get(r[0])
            out.append({
                "mac": r[0], "ip": r[1], "hostname": r[2], "router_id": r[3],
                "first_seen": r[4], "last_seen": r[5], "notes": r[6] or "",
                "online": is_device_online(r[5]),
                "blocked": bool(b),
                "blocked_at": b["blocked_at"] if b else None,
                "block_reason": b["reason"] if b else "",
            })
        return out
    except Exception:
        return []

def history_summary():
    try:
        c = db()
        out = {}
        for r in ROUTERS:
            rows = c.execute("SELECT online, COUNT(*) FROM router_history WHERE router_id=? GROUP BY online", (r["id"],)).fetchall()
            total = sum(x[1] for x in rows)
            online = next((x[1] for x in rows if x[0] == 1), 0)
            out[r["id"]] = {"checks": total, "online_count": online, "online_pct": round(100 * online / total, 1) if total else 0}
        c.close(); return out
    except Exception:
        return {}

def summary_counts():
    devs = last_devices()
    per_router = {}
    for r in ROUTERS:
        lst = [d for d in devs if d["router_id"] == r["id"]]
        per_router[r["id"]] = {
            "total": len(lst),
            "online": sum(1 for d in lst if d["online"]),
            "offline": sum(1 for d in lst if not d["online"]),
            "blocked": sum(1 for d in lst if d["blocked"]),
        }
    return {
        "total_devices": len(devs),
        "online": sum(1 for d in devs if d["online"]),
        "offline": sum(1 for d in devs if not d["online"]),
        "blocked": sum(1 for d in devs if d["blocked"]),
        "per_router": per_router,
    }

# ---------------- Routers / scan ----------------

def is_online(host, port, timeout=2):
    try:
        s = socket.create_connection((host, port), timeout=timeout); s.close(); return True
    except Exception:
        return False

def router_status():
    out = []
    for r in ROUTERS:
        online = is_online(r["host"], r["port"]); log_router(r["id"], online)
        item = dict(r); item["online"] = online; out.append(item)
    return out

def try_tenda_devices(router):
    base = router["url"].rstrip("/")
    subnet = router.get("subnet", "")
    endpoints = ["/goform/GetIpMacBind?", "/goform/getOnlineList?", "/goform/GetOnlineList?", "/goform/GetDeviceList?", "/goform/getDeviceList?"]
    for ep in endpoints:
        try:
            url = base + ep + str(int(time.time()))
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                text = resp.read().decode("utf-8", "ignore")
            try:
                data = json.loads(text)
            except Exception:
                continue
            lst = data.get("bindList") or data.get("onlineList") or data.get("deviceList") or data.get("list") or []
            out = []
            for d in lst:
                if isinstance(d, dict):
                    mac = (d.get("mac") or d.get("devMac") or "").upper()
                    ip = d.get("ip") or d.get("devIp") or ""
                    if mac and MAC_RE.match(mac.replace("-", ":")) and (not subnet or ip.startswith(subnet + ".")):
                        out.append({"ip": ip, "mac": mac.replace("-", ":"), "hostname": d.get("devName") or d.get("hostname") or d.get("name") or "Unknown", "router_id": router["id"]})
            if out:
                return out
        except Exception:
            continue
    # HTML fallback: sirf us router ke subnet ke IP + MAC accept karein
    try:
        req = urllib.request.Request(base + "/index.html", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            html = resp.read().decode("utf-8", "ignore")
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)[^0-9A-Fa-f]{0,80}([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})", html)
        out = []
        for ip, mac in pairs:
            if subnet and not ip.startswith(subnet + "."):
                continue
            if ip.endswith(".0") or ip.endswith(".255"):
                continue
            out.append({"ip": ip, "mac": mac.upper().replace("-", ":"), "hostname": "Unknown", "router_id": router["id"]})
        return out
    except Exception:
        return []

def ping_one(ip):
    try:
        if sys.platform.startswith("win"):
            subprocess.run(["ping", "-n", "1", "-w", "200", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        else:
            subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        pass
    return ip

def _arp_devices():
    """arp -a se devices nikalna (Router 1 subnet). PC khud alag se add hota hai."""
    devices = []
    pc_mac = "D8:9E:F3:2D:B1:3F"
    seen = {pc_mac}
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=10)
    except Exception:
        out = ""
    for line in out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", line)
        if m:
            ip, mac = m.group(1), m.group(2).upper().replace("-", ":")
            if ip.startswith(SCAN_SUBNET + ".") and not mac.startswith("FF:") and mac not in seen:
                seen.add(mac)
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except Exception:
                    hostname = ""
                name = save_device(mac, ip, hostname or "Unknown", 1)
                devices.append({"ip": ip, "mac": mac, "hostname": name, "router_id": 1})
    return devices, seen

def scan_devices(full=True):
    if full:
        ips = [f"{SCAN_SUBNET}.{i}" for i in range(1, 255)]
    else:
        # Quick scan: sirf known IPs + PC + routers
        known_ips = {CONFIG.get("pc_ip", "192.168.1.106")}
        for r in ROUTERS:
            known_ips.add(r["host"])
        try:
            c = db()
            for (ip,) in c.execute("SELECT DISTINCT ip FROM devices WHERE ip LIKE ?", (SCAN_SUBNET + ".%",)).fetchall():
                if ip:
                    known_ips.add(ip)
            c.close()
        except Exception:
            pass
        ips = sorted(known_ips)
    with ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(ping_one, ips))
    devices = []
    # PC khud
    pc_ip = CONFIG.get("pc_ip", "192.168.1.106")
    pc_mac = "D8:9E:F3:2D:B1:3F"
    name = save_device(pc_mac, pc_ip, "PC - DESKTOP-KGSSSPC", 1)
    devices.append({"ip": pc_ip, "mac": pc_mac, "hostname": name, "router_id": 1})
    arp_devs, seen = _arp_devices()
    devices.extend(arp_devs)
    for r in ROUTERS[1:]:
        for d in try_tenda_devices(r):
            if d["mac"] not in seen:
                seen.add(d["mac"])
                nm = save_device(d["mac"], d["ip"], d["hostname"], r["id"])
                devices.append({"ip": d["ip"], "mac": d["mac"], "hostname": nm, "router_id": r["id"]})
    return devices

# ---------------- Config save / auth ----------------

def save_config():
    """CONFIG ko file me atomically save karein + token dobara banayein."""
    global AUTH_TOKEN, ROUTERS, KNOWN, SCAN_SUBNET, VERSION
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(CONFIG, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(CONFIG_PATH)
    ROUTERS = CONFIG["routers"]
    SCAN_SUBNET = CONFIG.get("scan_subnet", "192.168.1")
    KNOWN = {k.upper(): v for k, v in CONFIG.get("known_devices", {}).items()}
    VERSION = CONFIG.get("version", "4.0")
    AUTH_TOKEN = compute_token()

def is_authed(request: Request):
    return request.cookies.get("ahsam_auth") == AUTH_TOKEN

def require_auth(request: Request):
    if not is_authed(request):
        return JSONResponse({"error": "login required"}, status_code=401)
    return None

# ---------------- HTML ----------------

LOGIN_HTML = """
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login - Ahsam Network Manager</title>
<style>body{font-family:Arial;background:#f2f4f7;display:flex;justify-content:center;padding:60px 20px} .box{background:#fff;padding:24px;border-radius:12px;width:320px;box-shadow:0 1px 6px rgba(0,0,0,.15)} input{width:100%;padding:10px;margin:8px 0;box-sizing:border-box} button{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;border-radius:8px;cursor:pointer}</style></head>
<body><div class="box"><h2>Ahsam Network Manager v4</h2><p>Login karein.</p>
<form method="post" action="/login"><input name="username" placeholder="Username" value="admin"><input name="password" type="password" placeholder="Password"><button>Login</button></form></div></body></html>
"""

PAGE = """
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ahsam Network Manager v4</title>
<style>
body{font-family:Arial,sans-serif;background:#f2f4f7;margin:0;padding:20px;color:#222}
h1{font-size:24px;margin:0} .sub{color:#666;margin:6px 0 16px}
.card{background:#fff;border-radius:12px;padding:16px;margin-bottom:12px;box-shadow:0 1px 4px rgba(0,0,0,.1)}
.badge{display:inline-block;padding:4px 10px;border-radius:20px;font-size:13px;font-weight:bold}
.online{background:#d9f7d9;color:#0a6b0a}.offline{background:#ffd9d9;color:#a00}
.blocked-badge{background:#ffe1c2;color:#8a4b00}
.btn{display:inline-block;margin-top:10px;background:#2563eb;color:#fff;padding:9px 14px;border-radius:8px;text-decoration:none}
button{padding:9px 14px;border-radius:8px;border:1px solid #ccc;background:#fff;cursor:pointer;margin-right:6px;margin-bottom:4px}
button.danger{background:#b91c1c;color:#fff;border-color:#b91c1c}
input,select{padding:9px;border:1px solid #ccc;border-radius:8px;width:220px;max-width:100%}
table{width:100%;border-collapse:collapse} td,th{padding:8px;border-bottom:1px solid #eee;text-align:left;font-size:14px;vertical-align:top}
.note{background:#fff7d6;border:1px solid #f0d060;border-radius:8px;padding:12px;margin:12px 0}
.warn{background:#fde8e8;border:1px solid #f0a0a0;border-radius:8px;padding:12px;margin:12px 0}
h2{margin-top:20px}
@media(max-width:640px){table{font-size:13px} button{padding:8px 10px}}
</style></head><body>
<h1>Ahsam Network Manager v4</h1><p class="sub">Teeno routers + devices, naam ke saath - ghar ke network par</p>
<button onclick="loadAll()">Refresh</button>
<button onclick="scan(false)">Quick Scan</button>
<button onclick="scan(true)">Full Scan</button>
<a href="/api/devices/export">CSV Download</a> |
<a href="/logout">Logout</a>
<label style="margin-left:10px"><input type="checkbox" id="auto" onchange="toggleAuto()" style="width:auto"> Auto-refresh 60 sec</label>
<span id="status" style="margin-left:10px;color:#666"></span>
<div id="summary" style="margin:12px 0;color:#444"></div>
<div id="routers"></div>

<div class="warn"><b>Block / Reboot - sach ye hai:</b><br>
<b>Dashboard Block</b> sirf dashboard par device ko Blocked mark karta hai - router ko koi command <b>nahi</b> bhejta, kyunke Tenda F3 ke liye koi verified block/reboot command nahi mili. Asli block ke liye router admin page khud kholna parega: <b>Bandwidth Control switch off</b> ya <b>Advanced &gt; MAC Address Filter (Forbid Only)</b>. Block dabane par steps + router ka link milega.<br>
<b>Reboot</b> bhi automatic nahi hota - sirf warning + log + router admin page khulta hai (Tools &gt; Reboot). Internet 1-2 minute band hoga.</div>

<div class="card"><h3 style="margin-top:0">Password Change</h3>
<input id="oldpw" type="password" placeholder="Purana password">
<input id="newpw" type="password" placeholder="Naya password (kam se kam 8 characters)">
<button onclick="changePw()">Password Change Karein</button>
<span id="pwmsg" style="color:#666"></span></div>

<div class="note"><b>Note:</b> Router 2 aur 3 ke devices PC se direct scan nahi hote, wo NAT ke peeche hain. Naam badalne ke liye device ke saamne <b>Rename</b> dabayein. Phone ka MAC badal jaye to naam dobara dena pare ga. Block sirf Router 1 ke devices par hota hai - PC aur routers kabhi block nahi hote.</div>

<h2>Blocked Devices <span id="blockedCount"></span></h2>
<div class="card"><table><thead><tr><th>Device</th><th>IP</th><th>MAC</th><th>Blocked At</th><th>Asli Block Kaise Karein</th><th></th></tr></thead><tbody id="blocked"></tbody></table></div>

<h2>Devices <span id="count"></span></h2>
<input id="q" placeholder="Search naam / IP / MAC" oninput="renderDevices()">
<select id="routerFilter" onchange="renderDevices()"><option value="">Sab Routers</option><option value="1">Router 1 - Main</option><option value="2">Router 2 - Riaz Net</option><option value="3">Router 3 - Hamza Net</option></select>
<select id="statusFilter" onchange="renderDevices()"><option value="">Sab Status</option><option value="online">Online</option><option value="offline">Offline</option><option value="blocked">Blocked</option></select>
<div id="groups"></div>

<script>
let allDevs=[]; let routers=[]; let timer=null;
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function devByMac(mac){return allDevs.find(d=>d.mac===mac)||{};}
function routerName(id){const r=routers.find(x=>x.id===id); return r?r.name:('Router '+id);}
function routerUrl(id){const r=routers.find(x=>x.id===id); return r?r.url:'#';}
async function loadAll(){
  document.getElementById('status').textContent='Loading...';
  const r=await fetch('/api/routers'); routers=await r.json();
  const h=await fetch('/api/history'); const hist=await h.json();
  const s=await fetch('/api/summary'); const sum=await s.json();
  document.getElementById('summary').textContent = routers.map(x=>{const t=hist[x.id]||{}; return x.name+': '+(t.online_pct??0)+'% online ('+(t.online_count??0)+'/'+(t.checks??0)+' checks)'}).join(' | ') + ' || Devices: '+sum.total_devices+' ('+sum.online+' online, '+sum.offline+' offline, '+sum.blocked+' blocked)';
  document.getElementById('routers').innerHTML=routers.map(x=>{
    const c=(sum.per_router||{})[x.id]||{total:0,online:0,offline:0,blocked:0};
    return `<div class="card"><h3 style="margin:0">${esc(x.name)}</h3><span class="badge ${x.online?'online':'offline'}">${x.online?'Online':'Offline'}</span><div style="line-height:1.7;margin-top:8px">Brand: ${esc(x.brand)}<br>Wi-Fi: ${esc(x.ssid)}<br>LAN: ${esc(x.lan_ip)} | WAN: ${esc(x.wan_ip)}<br>Devices: ${c.total} (${c.online} online, ${c.offline} offline, ${c.blocked} blocked)<br>${esc(x.url)}</div><a class="btn" href="${esc(x.url)}" target="_blank">Router kholein</a> <button class="danger" onclick="rebootRouter(${x.id})">Reboot</button></div>`;
  }).join('');
  const d=await fetch('/api/devices'); allDevs=await d.json(); renderDevices();
  document.getElementById('status').textContent='Last check: '+new Date().toLocaleTimeString();
}
function deviceRow(d){
  const b=d.blocked?'<span class="badge blocked-badge">Blocked</span> ':'';
  const o=d.online?'<span class="badge online">Online</span>':'<span class="badge offline">Offline</span>';
  let btns=`<button onclick="renameDev('${d.mac}')">Rename</button><button onclick="noteDev('${d.mac}')">Note</button><button onclick="historyDev('${d.mac}')">History</button>`;
  if(d.router_id===1 && !d.blocked) btns+=`<button class="danger" onclick="blockDev('${d.mac}')">Block</button>`;
  if(d.blocked) btns+=`<button onclick="unblockDev('${d.mac}')">Unblock</button>`;
  return `<tr><td>${b}${o}<br><b>${esc(d.hostname)}</b>${d.notes?'<br><small>Note: '+esc(d.notes)+'</small>':''}</td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${esc(routerName(d.router_id))}</td><td>First: ${esc(d.first_seen||'')}<br>Last: ${esc(d.last_seen||'')}</td><td>${btns}</td></tr>`;
}
function renderDevices(){
  const q=(document.getElementById('q').value||'').toLowerCase();
  const rf=document.getElementById('routerFilter').value;
  const sf=document.getElementById('statusFilter').value;
  let list=allDevs.filter(d=>(d.hostname+' '+d.ip+' '+d.mac+' '+(d.notes||'')).toLowerCase().includes(q));
  if(rf) list=list.filter(d=>String(d.router_id)===rf);
  if(sf==='online') list=list.filter(d=>d.online);
  if(sf==='offline') list=list.filter(d=>!d.online);
  if(sf==='blocked') list=list.filter(d=>d.blocked);
  document.getElementById('count').textContent='('+list.length+')';
  const blocked=list.filter(d=>d.blocked);
  document.getElementById('blockedCount').textContent='('+allDevs.filter(d=>d.blocked).length+')';
  document.getElementById('blocked').innerHTML=allDevs.filter(d=>d.blocked).map(d=>`<tr><td><b>${esc(d.hostname)}</b></td><td>${esc(d.ip)}</td><td>${esc(d.mac)}</td><td>${esc(d.blocked_at||'')}</td><td>Router admin kholein: <a href="${esc(routerUrl(d.router_id))}" target="_blank">${esc(routerUrl(d.router_id))}</a><br>Bandwidth Control switch OFF, ya Advanced &gt; MAC Address Filter (Forbid Only) me ye MAC add karein.</td><td><button onclick="unblockDev('${d.mac}')">Unblock</button></td></tr>`).join('') || '<tr><td colspan="6">Koi blocked device nahi hai.</td></tr>';
  const groups=[1,2,3];
  document.getElementById('groups').innerHTML=groups.map(gid=>{
    const g=list.filter(d=>d.router_id===gid);
    if(!g.length) return '';
    return `<div class="card"><h3 style="margin-top:0">${esc(routerName(gid))} (${g.length})</h3><table><thead><tr><th>Device</th><th>IP</th><th>MAC</th><th>Router</th><th>Seen</th><th></th></tr></thead><tbody>${g.map(deviceRow).join('')}</tbody></table></div>`;
  }).join('') || '<div class="card">Koi device nahi mila. Scan dabayein.</div>';
}
async function renameDev(mac){
  const old=devByMac(mac).hostname||'';
  const name=prompt('Is device ka naam likhein:', old);
  if(!name) return;
  await fetch('/api/device/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac,name:name})});
  loadAll();
}
async function noteDev(mac){
  const old=devByMac(mac).notes||'';
  const note=prompt('Is device ke liye note likhein (jaise: Ahmed ka phone):', old);
  if(note===null) return;
  await fetch('/api/device/note',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac,note:note})});
  loadAll();
}
async function historyDev(mac){
  const r=await fetch('/api/device/'+encodeURIComponent(mac)+'/history'); const h=await r.json();
  alert('Device: '+(h.hostname||mac)+'\nFirst seen: '+(h.first_seen||'-')+'\nLast seen: '+(h.last_seen||'-')+'\nOnline: '+(h.online?'Yes':'No')+'\nBlocked: '+(h.blocked?'Yes':'No')+'\nRecent sightings: '+(h.sightings||[]).length+'\n'+(h.sightings||[]).slice(0,5).map(s=>s.seen_at+' - '+s.ip).join('\n'));
}
async function blockDev(mac){
  const d=devByMac(mac);
  const ok=prompt('BLOCK karna hai? Ye sirf dashboard par Blocked mark karega.\nAsli block ke liye router admin page se khud karna parega.\nConfirm karne ke liye BLOCK likhein:');
  if(ok!=='BLOCK'){ alert('Block cancel ho gaya.'); return; }
  const r=await fetch('/api/device/block',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac,confirm:'BLOCK',reason:'Dashboard se block'})});
  const j=await r.json();
  if(!r.ok){ alert('Block nahi hua: '+(j.error||'error')); return; }
  alert('Dashboard Block ho gaya: '+(d.hostname||mac)+'\n\nAsli block ke liye ab ye karein:\n1. Router admin kholein: '+j.admin_url+'\n2. Bandwidth Control me is device ka switch OFF karein,\n   ya Advanced > MAC Address Filter (Forbid Only) me ye MAC add karein.\n\nRouter ko koi command nahi bheji gayi - ye jaan boojh kar safe rakha gaya hai.');
  window.open(j.admin_url,'_blank');
  loadAll();
}
async function unblockDev(mac){
  if(!confirm('Is device ko Unblock karein?')) return;
  await fetch('/api/device/unblock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac})});
  loadAll();
}
async function rebootRouter(id){
  const r0=routers.find(x=>x.id===id);
  const ok=prompt('REBOOT karna hai? Internet 1-2 minute band hoga.\nYe automatic reboot NAHI hai - sirf router admin page khulega, wahan se khud Reboot dabana parega.\nConfirm karne ke liye REBOOT likhein:');
  if(ok!=='REBOOT'){ alert('Reboot cancel ho gaya.'); return; }
  const r=await fetch('/api/router/reboot',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({router_id:id,confirm:'REBOOT'})});
  const j=await r.json();
  if(!r.ok){ alert('Reboot request nahi hui: '+(j.error||'error')); return; }
  alert('Reboot request log ho gayi.\nAb router admin page khul raha hai: '+j.admin_url+'\nWahan Tools > Reboot dabayein. Internet 1-2 minute band hoga.');
  window.open(j.admin_url,'_blank');
  loadAll();
}
async function changePw(){
  const oldpw=document.getElementById('oldpw').value;
  const newpw=document.getElementById('newpw').value;
  const r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old_password:oldpw,new_password:newpw})});
  const j=await r.json();
  document.getElementById('pwmsg').textContent=j.ok?'Password change ho gaya - dobara login karein.':('Error: '+(j.error||'error'));
  if(j.ok){ setTimeout(()=>{window.location.href='/logout';},1500); }
}
async function scan(full){
  document.getElementById('status').textContent=full?'Full scanning... 1-2 minute lag sakta hai, wait karein.':'Quick scanning...';
  await fetch(full?'/api/scan':'/api/scan/quick',{method:'POST'}); loadAll();
}
function toggleAuto(){ if(document.getElementById('auto').checked){ timer=setInterval(loadAll,60000);} else { clearInterval(timer);} }
loadAll();
</script></body></html>
"""

# ---------------- Routes ----------------

@app.get("/login", response_class=HTMLResponse)
def login_page():
    return LOGIN_HTML

@app.post("/login")
def do_login(username: str = Form(...), password: str = Form(...)):
    if username == CONFIG.get("login_user", "admin") and password == CONFIG.get("login_password", "AhsamNet2026"):
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie("ahsam_auth", AUTH_TOKEN, httponly=True)
        return resp
    return HTMLResponse(LOGIN_HTML + "<p style='color:red'>Galat password</p>", status_code=401)

@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("ahsam_auth")
    return resp

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    if not is_authed(request):
        return RedirectResponse("/login", status_code=303)
    return PAGE

@app.get("/api/health")
def health():
    return {"message": "Ahsam Network Manager v4 chal raha hai", "version": CONFIG.get("version", "4.0")}

@app.get("/api/routers")
def api_routers(request: Request):
    err = require_auth(request)
    if err:
        return err
    prune_old()
    return router_status()

@app.get("/api/devices")
def api_devices(request: Request):
    err = require_auth(request)
    if err:
        return err
    return last_devices()

@app.get("/api/devices/blocked")
def api_blocked(request: Request):
    err = require_auth(request)
    if err:
        return err
    return [d for d in last_devices() if d["blocked"]]

@app.get("/api/summary")
def api_summary(request: Request):
    err = require_auth(request)
    if err:
        return err
    return summary_counts()

@app.get("/api/history")
def api_history(request: Request):
    err = require_auth(request)
    if err:
        return err
    return history_summary()

@app.get("/api/devices/export")
def api_export(request: Request):
    err = require_auth(request)
    if err:
        return err
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["hostname", "ip", "mac", "router_id", "online", "blocked", "first_seen", "last_seen", "notes"])
    for d in last_devices():
        w.writerow([d["hostname"], d["ip"], d["mac"], d["router_id"],
                    "Online" if d["online"] else "Offline",
                    "Blocked" if d["blocked"] else "",
                    d["first_seen"], d["last_seen"], d["notes"]])
    return PlainTextResponse(out.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=devices.csv"})

@app.post("/api/scan")
def api_scan(request: Request):
    err = require_auth(request)
    if err:
        return err
    return {"devices": scan_devices(full=True), "note": "Full scan complete. Router 2/3 best-effort via Tenda endpoint."}

@app.post("/api/scan/quick")
def api_scan_quick(request: Request):
    err = require_auth(request)
    if err:
        return err
    return {"devices": scan_devices(full=False), "note": "Quick scan complete (known IPs + PC + routers only)."}

@app.post("/api/device/rename")
async def api_rename(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    mac = str(data.get("mac", "")).upper()
    name = str(data.get("name", "")).strip()
    if not mac or not MAC_RE.match(mac) or not name:
        return JSONResponse({"error": "mac and name required"}, status_code=400)
    c = db()
    c.execute("INSERT INTO device_names (mac, name) VALUES (?,?) ON CONFLICT(mac) DO UPDATE SET name=excluded.name", (mac, name))
    c.execute("UPDATE devices SET hostname=? WHERE mac=?", (name, mac))
    c.commit(); c.close()
    return {"ok": True, "mac": mac, "name": name}

@app.post("/api/device/note")
async def api_note(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    mac = str(data.get("mac", "")).upper()
    note = str(data.get("note", "")).strip()
    if not mac or not MAC_RE.match(mac):
        return JSONResponse({"error": "valid mac required"}, status_code=400)
    c = db()
    row = c.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
    if not row:
        c.close()
        return JSONResponse({"error": "device not found - pehle scan karein"}, status_code=404)
    c.execute("UPDATE devices SET notes=? WHERE mac=?", (note, mac))
    c.commit(); c.close()
    return {"ok": True, "mac": mac, "note": note}

@app.get("/api/device/{mac}/history")
def api_device_history(request: Request, mac: str):
    err = require_auth(request)
    if err:
        return err
    mac = mac.upper()
    devs = [d for d in last_devices() if d["mac"] == mac]
    if not devs:
        return JSONResponse({"error": "device not found"}, status_code=404)
    d = devs[0]
    try:
        c = db()
        rows = c.execute("SELECT ip, seen_at FROM device_sightings WHERE mac=? ORDER BY seen_at DESC LIMIT 20", (mac,)).fetchall()
        c.close()
        sightings = [{"ip": r[0], "seen_at": r[1]} for r in rows]
    except Exception:
        sightings = []
    out = dict(d)
    out["sightings"] = sightings
    return out

@app.post("/api/device/block")
async def api_block(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    mac = str(data.get("mac", "")).upper()
    confirm = str(data.get("confirm", ""))
    reason = str(data.get("reason", "")).strip()[:200]
    if confirm != "BLOCK":
        return JSONResponse({"error": "confirm karne ke liye BLOCK likhna zaroori hai"}, status_code=400)
    if not MAC_RE.match(mac):
        return JSONResponse({"error": "valid mac required"}, status_code=400)
    if mac in PROTECTED_MACS:
        return JSONResponse({"error": "Ye protected device hai (PC ya router) - isko block nahi kar sakte"}, status_code=403)
    devs = [d for d in last_devices() if d["mac"] == mac]
    if not devs:
        return JSONResponse({"error": "device not found - pehle scan karein"}, status_code=404)
    dev = devs[0]
    if dev["router_id"] != 1:
        return JSONResponse({"error": "Block sirf Router 1 ke devices par hota hai - ye device Router 2/3 ke peeche hai"}, status_code=403)
    router = next((r for r in ROUTERS if r["id"] == 1), ROUTERS[0])
    try:
        c = db()
        c.execute("INSERT INTO device_blocks (mac, blocked_at, reason, router_id) VALUES (?,?,?,?) ON CONFLICT(mac) DO UPDATE SET blocked_at=excluded.blocked_at, reason=excluded.reason",
                  (mac, datetime.now().isoformat(timespec="seconds"), reason, 1))
        c.commit(); c.close()
    except Exception as e:
        return JSONResponse({"error": f"block save nahi hua: {e}"}, status_code=500)
    return {
        "ok": True, "mac": mac, "blocked": True,
        "dashboard_only": True,
        "admin_url": router["url"],
        "message": "Dashboard Block ho gaya. Router ko koi command NAHI bheji gayi. Asli block ke liye router admin page kholein: Bandwidth Control switch OFF, ya Advanced > MAC Address Filter (Forbid Only) me ye MAC add karein.",
        "steps": [
            "Router admin kholein: " + router["url"],
            "Bandwidth Control me is device ka switch OFF karein, ya",
            "Advanced > MAC Address Filter (Forbid Only) me MAC " + mac + " add karein",
        ],
    }

@app.post("/api/device/unblock")
async def api_unblock(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    mac = str(data.get("mac", "")).upper()
    if not MAC_RE.match(mac):
        return JSONResponse({"error": "valid mac required"}, status_code=400)
    c = db()
    c.execute("DELETE FROM device_blocks WHERE mac=?", (mac,))
    c.commit(); c.close()
    return {"ok": True, "mac": mac, "blocked": False}

@app.post("/api/router/reboot")
async def api_reboot(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    try:
        rid = int(data.get("router_id", 0))
    except Exception:
        return JSONResponse({"error": "valid router_id required"}, status_code=400)
    if str(data.get("confirm", "")) != "REBOOT":
        return JSONResponse({"error": "confirm karne ke liye REBOOT likhna zaroori hai"}, status_code=400)
    router = next((r for r in ROUTERS if r["id"] == rid), None)
    if not router:
        return JSONResponse({"error": "router not found"}, status_code=404)
    # NO automatic reboot command - sirf log + admin page ka link
    try:
        c = db()
        c.execute("INSERT INTO reboot_requests (router_id, requested_at, note) VALUES (?,?,?)",
                  (rid, datetime.now().isoformat(timespec="seconds"), "Dashboard se reboot request - koi command nahi bheji gayi"))
        c.commit(); c.close()
    except Exception:
        pass
    return {
        "ok": True, "router_id": rid, "admin_url": router["url"],
        "automatic": False,
        "message": "Reboot request log ho gayi. Koi automatic reboot command NAHI bheji gayi. Router admin page kholein aur Tools > Reboot dabayein. Internet 1-2 minute band hoga.",
    }

@app.post("/api/change-password")
async def api_change_password(request: Request):
    err = require_auth(request)
    if err:
        return err
    data = await request.json()
    old = str(data.get("old_password", ""))
    new = str(data.get("new_password", ""))
    if old != CONFIG.get("login_password", ""):
        return JSONResponse({"error": "purana password galat hai"}, status_code=400)
    if len(new) < 8:
        return JSONResponse({"error": "naya password kam se kam 8 characters ka ho"}, status_code=400)
    if new == old:
        return JSONResponse({"error": "naya password purane se mukhtalif ho"}, status_code=400)
    CONFIG["login_password"] = new
    # Secret rotate karein taake purane login/session khatam ho jayein
    CONFIG["secret"] = "ahsam-network-manager-v4-" + secrets.token_hex(8)
    try:
        save_config()
    except Exception as e:
        return JSONResponse({"error": f"password save nahi hua: {e}"}, status_code=500)
    return {"ok": True, "message": "Password change ho gaya - dobara login karein."}
