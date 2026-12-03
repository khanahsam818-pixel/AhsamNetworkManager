Ahsam Network Manager - Version 5.0 (Tenda-style professional UI)
===============================================================

V5 mein naya (ek hi badi upgrade, audit ke mutabiq):
- Professional UI: Tenda jaisa orange header, tabs (Dashboard / Devices /
  Speed / Wi-Fi / DHCP / Parental / Backup / Settings), router cards,
  totals bar, mobile par bhi saaf.
- Live Speed: router page se real down/up speed, agar na mile to "-" dikhega,
  koi number invent nahi hoga.
- Speed History Graph: har device ki speed history, 7 din tak.
- Speed Limit: 128 / 256 / 512 KB/s + Unlimited + custom. Dashboard mein
  save hoga, asli limit router se lagana parega (Bandwidth Control dropdown).
  PC aur routers par limit nahi lag sakta.
- Wi-Fi Panel: har router ka SSID, security, channel - sirf dekhne ke liye.
- DHCP Panel: DHCP client list + Router 3 ka IP fix karne ka guided kaam
  (MAC CC:2D:21:94:BD:F0 -> 192.168.2.100, Router 2 par).
- Parental Panel: time + blocked sites (youtube, tiktok...), max 10 rules.
  Asli rule router Parental Control / URL Filter se lagana parega.
- Port Forwarding + Remote Management: sirf dekhne ke liye. Router 2 ka
  8080 -> 192.168.2.100 wala rule kabhi delete NA karein.
- Backup-all-3 checklist: har router ka backup date + firmware ek jagah.
- Unknown device alert, Health Events, Audit Log, Full Report CSV,
  har device ki Ping latency (ms).

V4 wali cheezein barkarar hain: login, rename, notes, online/offline,
quick/full scan, dashboard block, guided reboot, password change,
history, CSV export, auto-start.

IMPORTANT - Block / Speed Limit / Reboot ki limit:
- Tenda F3 ke liye koi verified block/reboot/limit command nahi mili, is
  liye dashboard router ko blind command NAHI bhejta - ye safe hai.
- Dashboard Block = sirf dashboard par nishan + router ke steps/link.
  Asli block router admin se: Bandwidth Control switch OFF, ya MAC Filter.
- Factory Reset, Firmware upload, WAN/LAN change - dashboard mein kabhi nahi.

Install / Update:
1. Pehle purani kaali window band kar dein.
2. Zip extract karein, files ko project folder mein copy kar dein, replace karein.
   Purana history.db delete NAHI karein - usme naam, notes, blocks, history hai.
   V5 purani history.db ko migrate karta hai, delete nahi karta.
3. start.bat double-click karein.
4. Browser: http://127.0.0.1:8000
   Login: admin / AhsamNet2026
   Mobile: http://192.168.1.106:8000

Auto-Start (optional): auto_start.bat sirf tab chalaye jab PC on hote hi
dashboard khud chahiye. Ye Startup shortcut banata hai, khud se on nahi hota.

Dashboard sirf ghar ke network par chalega. Internet par expose NAHI karein.
