"""
Ahsam Network Manager - Version 3.0
V2 + :
- Naam ab Unknown nahi: config known_devices + user Rename (DB me save)
- PC khud bhi list me aata hai
- Router history summary (/api/history) - kab online/offline raha
- Devices CSV export
- Auto-refresh (60 sec)
- Tenda goform endpoints zyada try karta hai, aur router HTML page
  me IP/MAC/naam ka pattern bhi dhoondta hai (best-effort, galat
  data nahi dikhata)
- Block / Reboot ABHI BHI NAHI - V4 me, check kar ke
"""
import json, re, socket, sqlite3, subprocess, sys, time, hashlib, csv, io
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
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
AUTH_TOKEN = hashlib.sha256(CONFIG.get("secret", "ahsam").encode()).hexdigest()[:32]

app = FastAPI(title="Ahsam Network Manager v3")

def db():
    c = sqlite3.connect(DB_PATH)
    c.execute("CREATE TABLE IF NOT EXISTS router_history (id INTEGER PRIMARY KEY AUTOINCREMENT, router_id INTEGER, online INTEGER, checked_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS devices (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, router_id INTEGER, last_seen TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS device_names (mac TEXT PRIMARY KEY, name TEXT)")
    c.commit()
    return c

def log_router(rid, online):
    try:
        c = db(); c.execute("INSERT INTO router_history (router_id, online, checked_at) VALUES (?,?,?)", (rid, 1 if online else 0, datetime.now().isoformat(timespec="seconds"))); c.commit(); c.close()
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

def save_device(mac, ip, hostname, rid):
    name = friendly_name(mac, hostname)
    try:
        c = db(); c.execute("INSERT INTO devices (mac, ip, hostname, router_id, last_seen) VALUES (?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname, router_id=excluded.router_id, last_seen=excluded.last_seen", (mac, ip, name, rid, datetime.now().isoformat(timespec="seconds"))); c.commit(); c.close()
    except Exception: pass
    return name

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
    base = router["url"].rstrip("/")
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
                    if mac: out.append({"ip": d.get("ip") or d.get("devIp") or "", "mac": mac, "hostname": d.get("devName") or d.get("hostname") or d.get("name") or "Unknown", "router_id": router["id"]})
            if out: return out
        except Exception: continue
    # HTML fallback: router page me IP + MAC pattern dhoondo
    try:
        req = urllib.request.Request(base + "/index.html", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            html = resp.read().decode("utf-8", "ignore")
        pairs = re.findall(r"(\d+\.\d+\.\d+\.\d+)[^0-9A-Fa-f]{0,80}([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})", html)
        out = []
        for ip, mac in pairs:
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
    except Exception: pass
    return ip

def scan_devices():
    ips = [f"{SCAN_SUBNET}.{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(ping_one, ips))
    devices = []
    # PC khud
    pc_ip = CONFIG.get("pc_ip", "192.168.1.106")
    pc_mac = "D8:9E:F3:2D:B1:3F"
    name = save_device(pc_mac, pc_ip, "PC - DESKTOP-KGSSSPC", 1)
    devices.append({"ip": pc_ip, "mac": pc_mac, "hostname": name, "router_id": 1})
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
                name = save_device(mac, ip, hostname or "Unknown", 1)
                devices.append({"ip": ip, "mac": mac, "hostname": name, "router_id": 1})
    for r in ROUTERS[1:]:
        for d in try_tenda_devices(r):
            if d["mac"] not in seen:
                seen.add(d["mac"]); name = save_device(d["mac"], d["ip"], d["hostname"], r["id"])
                devices.append({"ip": d["ip"], "mac": d["mac"], "hostname": name, "router_id": r["id"]})
    return devices

def last_devices():
    try:
        c = db(); rows = c.execute("SELECT mac, ip, hostname, router_id, last_seen FROM devices ORDER BY last_seen DESC").fetchall(); c.close()
        return [{"mac": r[0], "ip": r[1], "hostname": r[2], "router_id": r[3], "last_seen": r[4]} for r in rows]
    except Exception: return []

def history_summary():
    try:
        c = db()
        out = {}
        for r in ROUTERS:
            rows = c.execute("SELECT online, COUNT(*) FROM router_history WHERE router_id=? GROUP BY online", (r["id"],)).fetchall()
            total = sum(x[1] for x in rows); online = next((x[1] for x in rows if x[0]==1), 0)
            out[r["id"]] = {"checks": total, "online_count": online, "online_pct": round(100*online/total,1) if total else 0}
        c.close(); return out
    except Exception: return {}

def is_authed(request: Request):
    return request.cookies.get("ahsam_auth") == AUTH_TOKEN

LOGIN_HTML = """
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login - Ahsam Network Manager</title>
<style>body{font-family:Arial;background:#f2f4f7;display:flex;justify-content:center;padding:60px 20px} .box{background:#fff;padding:24px;border-radius:12px;width:320px;box-shadow:0 1px 6px rgba(0,0,0,.15)} input{width:100%;padding:10px;margin:8px 0;box-sizing:border-box} button{width:100%;padding:10px;background:#2563eb;color:#fff;border:0;border-radius:8px;cursor:pointer}</style></head>
<body><div class="box"><h2>Ahsam Network Manager v3</h2><p>Login karein. Default password <b>AhsamNet2026</b> hai - config.json me badal lein.</p>
<form method="post" action="/login"><input name="username" placeholder="Username" value="admin"><input name="password" type="password" placeholder="Password"><button>Login</button></form></div></body></html>
"""

PAGE = """
<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ahsam Network Manager v3</title>
<style>
body{font-family:Arial,sans-serif;background:#f2f4f7;margin:0;padding:20px;color:#222}
h1{font-size:24px;margin:0} .sub{color:#666;margin:6px 0 16px}
.card{background:#fff;border-radius:12px;padding:16px;margin-bottom:12px;box-shadow:0 1px 4px rgba(0,0,0,.1)}
.badge{display:inline-block;padding:4px 10px;border-radius:20px;font-size:13px;font-weight:bold}
.online{background:#d9f7d9;color:#0a6b0a}.offline{background:#ffd9d9;color:#a00}
.btn{display:inline-block;margin-top:10px;background:#2563eb;color:#fff;padding:9px 14px;border-radius:8px;text-decoration:none}
button{padding:9px 14px;border-radius:8px;border:1px solid #ccc;background:#fff;cursor:pointer;margin-right:6px}
input{padding:9px;border:1px solid #ccc;border-radius:8px;width:220px}
table{width:100%;border-collapse:collapse} td,th{padding:8px;border-bottom:1px solid #eee;text-align:left;font-size:14px}
.note{background:#fff7d6;border:1px solid #f0d060;border-radius:8px;padding:12px;margin:12px 0}
</style></head><body>
<h1>Ahsam Network Manager v3</h1><p class="sub">Teeno routers + devices, naam ke saath - ghar ke network par</p>
<button onclick="loadAll()">Refresh</button>
<button onclick="scan()">Scan Devices</button>
<a href="/api/devices/export">CSV Download</a> |
<a href="/logout">Logout</a>
<label style="margin-left:10px"><input type="checkbox" id="auto" onchange="toggleAuto()"> Auto-refresh 60 sec</label>
<span id="status" style="margin-left:10px;color:#666"></span>
<div id="summary" style="margin:12px 0;color:#444"></div>
<div id="routers"></div>
<div class="note"><b>Note:</b> Router 2 aur 3 ke devices PC se direct scan nahi hote, wo NAT ke peeche hain. Naam badalne ke liye device ke saamne <b>Rename</b> dabayein. Phone ka MAC badal jaye to naam dobara dena pare ga.</div>
<h2>Devices <span id="count"></span></h2>
<input id="q" placeholder="Search naam / IP / MAC" oninput="renderDevices()">
<div class="card"><table><thead><tr><th>Device</th><th>IP</th><th>MAC</th><th>Router</th><th>Last Seen</th><th></th></tr></thead><tbody id="devs"></tbody></table></div>
<script>
let allDevs=[]; let timer=null;
async function loadAll(){
  document.getElementById('status').textContent='Loading...';
  const r=await fetch('/api/routers'); const data=await r.json();
  const h=await fetch('/api/history'); const hist=await h.json();
  document.getElementById('summary').textContent = data.map(x=>{const s=hist[x.id]||{}; return x.name+': '+(s.online_pct??0)+'% online ('+(s.online_count??0)+'/'+(s.checks??0)+' checks)'}).join(' | ');
  document.getElementById('routers').innerHTML=data.map(x=>`<div class="card"><h3 style="margin:0">${x.name}</h3><span class="badge ${x.online?'online':'offline'}">${x.online?'Online':'Offline'}</span><div style="line-height:1.7;margin-top:8px">Brand: ${x.brand}<br>Wi-Fi: ${x.ssid}<br>LAN: ${x.lan_ip} | WAN: ${x.wan_ip}<br>${x.url}</div><a class="btn" href="${x.url}" target="_blank">Router kholein</a></div>`).join('');
  const d=await fetch('/api/devices'); allDevs=await d.json(); renderDevices();
  document.getElementById('status').textContent='Last check: '+new Date().toLocaleTimeString();
}
function renderDevices(){
  const q=(document.getElementById('q').value||'').toLowerCase();
  const list=allDevs.filter(d=>(d.hostname+' '+d.ip+' '+d.mac).toLowerCase().includes(q));
  document.getElementById('count').textContent='('+list.length+')';
  document.getElementById('devs').innerHTML=list.map(d=>`<tr><td>${d.hostname}</td><td>${d.ip}</td><td>${d.mac}</td><td>Router ${d.router_id}</td><td>${d.last_seen||''}</td><td><button onclick="renameDev('${d.mac}','${d.hostname}')">Rename</button></td></tr>`).join('') || '<tr><td colspan="6">Koi device nahi mila. Scan dabayein.</td></tr>';
}
async function renameDev(mac, old){
  const name=prompt('Is device ka naam likhein:', old);
  if(!name) return;
  await fetch('/api/device/rename',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac,name:name})});
  loadAll();
}
async function scan(){
  document.getElementById('status').textContent='Scanning... 1-2 minute lag sakta hai, wait karein.';
  await fetch('/api/scan',{method:'POST'}); loadAll();
}
function toggleAuto(){ if(document.getElementById('auto').checked){ timer=setInterval(loadAll,60000);} else { clearInterval(timer);} }
loadAll();
</script></body></html>
"""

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
def health(): return {"message": "Ahsam Network Manager v3 chal raha hai", "version": CONFIG.get("version", "3.0")}

@app.get("/api/routers")
def api_routers(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    return router_status()

@app.get("/api/devices")
def api_devices(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    return last_devices()

@app.get("/api/history")
def api_history(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    return history_summary()

@app.get("/api/devices/export")
def api_export(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    out = io.StringIO(); w = csv.writer(out); w.writerow(["hostname","ip","mac","router_id","last_seen"])
    for d in last_devices(): w.writerow([d["hostname"], d["ip"], d["mac"], d["router_id"], d["last_seen"]])
    return PlainTextResponse(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=devices.csv"})

@app.post("/api/scan")
def api_scan(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    return {"devices": scan_devices(), "note": "Scan complete. Router 2/3 best-effort via Tenda endpoint."}

@app.post("/api/device/rename")
async def api_rename(request: Request):
    if not is_authed(request): return JSONResponse({"error": "login required"}, status_code=401)
    data = await request.json(); mac = str(data.get("mac","")).upper(); name = str(data.get("name","")).strip()
    if not mac or not name: return JSONResponse({"error": "mac and name required"}, status_code=400)
    c = db(); c.execute("INSERT INTO device_names (mac, name) VALUES (?,?) ON CONFLICT(mac) DO UPDATE SET name=excluded.name", (mac, name)); c.execute("UPDATE devices SET hostname=? WHERE mac=?", (name, mac)); c.commit(); c.close()
    return {"ok": True, "mac": mac, "name": name}
