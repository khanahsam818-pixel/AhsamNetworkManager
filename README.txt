Ahsam Network Manager - Version 4.0
=====================================

V4 mein naya:
- Dashboard Block / Unblock: device ko Blocked mark karein (SQLite me save).
  IMPORTANT: Ye sirf dashboard par Blocked dikhata hai - router ko koi
  command NAHI bhejta. Asli block ke liye router admin page khud kholna
  parega: Bandwidth Control switch OFF, ya Advanced > MAC Address Filter
  (Forbid Only). Block dabane par steps + router ka link milega.
  Block sirf Router 1 ke devices par hota hai. PC aur routers kabhi
  block nahi hote (protected hain).
- Reboot: automatic reboot NAHI hota. Reboot button sirf warning deta hai,
  request log karta hai, aur router admin page kholta hai (Tools > Reboot).
  Internet 1-2 minute band hoga.
- Online/Offline: device 10 minute ke andar dikha to Online, warna Offline.
  First seen + Last seen har device ke liye.
- Quick Scan: sirf known IPs + PC + routers, fast. Full Scan: 1-254.
- Password Change: dashboard se password badlein (purana password zaroori).
  Naya password: admin / AhsamNet2026 (pehle se hi badla hua hai).
- Device Notes: har device par note likhein (jaise: Ahmed ka phone).
- Per-device History: first seen, last seen, recent sightings.
- Devices router ke hisab se grouped, search + router/blocked filter.
- CSV Download mein ab blocked + status + notes bhi hain.

Install / Update:
1. Pehle purani kaali window band kar dein.
2. Zip extract karein, files ko project folder mein copy kar dein, replace karein.
   Purana history.db delete NAHI karein - usme aapke naam aur history hai.
   (Nayi history.db khud ban jaye gi agar na ho.)
3. start.bat double-click karein.
4. Browser: http://127.0.0.1:8000
   Login: admin / AhsamNet2026
   Mobile: http://192.168.1.106:8000

Auto-Start (optional):
- auto_start.bat sirf tab chalaye jab PC on hote hi dashboard khud chahiye.
- Ye Startup folder me shortcut banata hai. Band karna ho to shortcut delete kar dein.
- Ye khud se on nahi hota.

Block / Reboot ki limit samajh lein:
- Tenda F3 ke liye koi verified block/reboot command nahi mili, is liye
  dashboard router ko blind command NAHI bhejta - ye jaan boojh kar safe hai.
- Dashboard Block = sirf dashboard par nishan. Asli block router se hota hai.

Dashboard sirf ghar ke network par chalega. Internet par expose NAHI karein.
