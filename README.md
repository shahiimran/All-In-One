# 🧰 All In One

**Created by Louris** · 📢 [Alpha Programmer — Telegram Channel](https://t.me/ceoAlphaProgrammer)

**একটাই প্রজেক্ট, সব cyber tools এক জায়গায়।**
যত টুল বানানো হবে, সব এটার ভিতরে module হিসেবে যোগ হবে — আলাদা আলাদা প্রজেক্ট নয়।

## Termux-এ চালানো

```bash
unzip all-in-one.zip
cd all-in-one
python app.py
```

তারপর ফোনের browser-এ খোলো: **http://127.0.0.1:8899**

> 👋 **প্রথমবার খুললেই** একটা welcome screen আসবে আর Alpha Programmer
> Telegram channel-টা নতুন tab-এ নিজে নিজে একবার খুলে যাবে — শুধু
> প্রথমবারই (`data/.welcomed` flag দিয়ে মনে রাখে)। এরপর থেকে সোজা
> dashboard খুলবে। Header-এর 📢 channel button-টা সবসময় থাকবে।

কোনো `pip install` লাগবে না — পুরোটা Python-এর standard library দিয়ে বানানো।

## এখন যা আছে

**মোট ২৪টা tool** — সর্বশেষ নতুন: Brute Force Shield। আগের batch-এ: Quick Tiles আর Sentinel Self Audit, তার আগে Number Info Lookup। v3-তে নতুন: Canary Files, Evil Twin Spotter, Breach DNA Lab, Cyber Escape Room, Anomaly Brain, Home Security Score।

| Module | কাজ |
|---|---|
| 🪤 **Honeypot Trap** | ভুয়া SSH (port 2222), ভুয়া admin login page (port 8081) আর ভুয়া Telnet (port 2323) সাজিয়ে রাখে। কেউ ঢোকার চেষ্টা করলেই — কোন IP, কখন, কোন username/password চেষ্টা করলো — সব SQLite-তে log হয়, dashboard-এ দেখা যায়। শুধু শোনে আর log করে; কিছু execute করে না, কোথাও proxy-ও করে না। |
| 🔗 **Phishing Link Guard** (:8901) | সন্দেহজনক লিংক দিলে short URL খুলে আসল ঠিকানা বের করে, domain-এর নকল বানান (g00gle জাতীয় typosquat), IP-literal, punycode, সন্দেহজনক TLD মিলিয়ে 0–100 risk score + কারণ দেখায়। |
| 🚨 **Scam Message Checker** (:8902) | Message paste করলেই 24টা নিয়মে যাচাই — OTP চাওয়া, লটারি/প্রাইজ, তাড়াহুড়া, account বন্ধের ভয়, bKash/Nagad সেজে প্রতারণা — কোন লাইন কেন বিপজ্জনক, ব্যাখ্যাসহ risk score। |
| 🔐 **Password Fortress** (:8903) | Password strength checker (entropy + common-password list), HaveIBeenPwned দিয়ে leak-check (k-anonymity — পুরো password কোথাও যায় না), আর master password দিয়ে encrypted নিজের vault (stdlib HMAC encryption — শেখার জন্য বানানো, AES নয়)। |
| 🤫 **Secret Chat** (:8904, chat :5550) | একই WiFi-তে দুটো device-এর মধ্যে encrypted chat — Diffie-Hellman key exchange দিয়ে নিজের বানানো encryption; CLI peer mode-ও আছে (`python modules/secretchat/module.py peer <host> <port>`)। |
| 🎯 **CTF Practice Bot** (:8905) | 9টা practice challenge — Base64/Hex/ROT13 decode, hash চেনা, দুর্বল MD5 crack, log file-এ লুকানো flag খোঁজা — hint আর score সহ, খেলতে খেলতে শেখা। |
| 👣 **Digital Footprint Scanner** (:8906) | একটা username 27টা site-এ খুঁজে দেখে কোথায় কোথায় account আছে (শুধু নিজের username যাচাইয়ের জন্য)। |
| 📒 **Device Diary** (:8907) | WiFi/LAN-এ কোন device কখন প্রথম/শেষ দেখা গেছে তার diary; নতুন device এলে NEW badge। Scan না চললে পরিষ্কার DEMO mode। |
| 🚪 **Door Knocker** (:8908) | নিজের device/host-এর 33টা common port scan করে কোনটা খোলা, প্রতিটা port কেন ঝুঁকির বা নিরাপদ — বাংলায় ব্যাখ্যাসহ (শুধু নিজের network-এ ব্যবহারের জন্য)। |
| 🛡️ **File Watchdog** (:8909) | ফাইল/ফোল্ডারের SHA-256 baseline রেখে দেয়; পরে scan করলেই Added/Changed/Deleted ধরা পড়ে — file integrity-র আসল ভিত্তি। |
| 📸 **Photo Detective** (:8910) | ছবির লুকানো EXIF তথ্য বের করে — ক্যামেরা মডেল, সময়, GPS location — আর বুঝিয়ে দেয় share করার আগে কোন তথ্য ফাঁস হচ্ছে। |
| 📶 **WiFi Signal Map** (:8911) | ঘর অনুযায়ী WiFi signal (dBm) রেকর্ড করে রঙিন report — কোন ঘরে signal দুর্বল, কোথায় repeater বসালে ভালো হবে। Termux:API থাকলে auto scan, নাহলে manual entry + DEMO data। |
| 🏠 **RoomVerse** (:8912) | Dashboard-এর ভিতরেই 3D room planner — room-এর মাপ দাও, furniture (খাট, টেবিল, চেয়ার, সোফা, আলমারি, ডেস্ক, TV stand) drag করে সাজাও, rotate করো, দেয়ালের রঙ বদলাও, মাপ আর খালি জায়গা দেখো, design save/load করো। পুরোটা offline, কোনো internet লাগে না। |
| 🐤 **Canary Files** (:8913) | লোভনীয় নামের ভুয়া file (passwords.txt, bank-info.docx) পেতে রাখো — কেউ খুললেই/বদলালেই/মুছলেই timestamp-সহ trip event log হয়। আসল canary-token ধারণাটা নিজের device-এ শেখার জন্য। |
| 📡 **Evil Twin Spotter** (:8914) | নিজের WiFi-র fingerprint (SSID/BSSID/gateway) সেভ করে রাখো; একই নামের WiFi অন্য BSSID/gateway নিয়ে এলে WARNING — নকল access point (evil twin) ধরার কৌশল, যাচাইয়ের উপায়সহ ব্যাখ্যা। Termux:API থাকলে বর্তমান WiFi নিজে থেকেই পড়ে নেয়। |
| 🧬 **Breach DNA Lab** (:8915) | Password-এর DNA পরীক্ষা — dictionary word, সাল, keyboard walk, leet বদল (P@ssw0rd) কোন pattern আছে আর cracker কোন পথে কত guess-এ ভাঙবে, graph-সহ simulation। Sample কখনোই plaintext-এ সেভ হয় না; শেষে uncrackable passphrase বানানো + generator। |
| 🔐 **Cyber Escape Room** (:8916) | গল্প-মোডে 5টা room — phishing চেনা, log পড়ে attacker ধরা, শক্ত password বাছাই, safe settings, রাত 3টার alarm-এ সঠিক সিদ্ধান্ত। শেষে তুমিই Network Defender! |
| 🧠 **Anomaly Brain** (:8917) | Device Diary + Honeypot-এর data থেকে তোমার network-এর ছন্দ শেখে — কোন device কখন আসে, কোন port-এ knock হয়। ছন্দের বাইরে কিছু হলেই (রাত 3টায় নতুন device, হঠাৎ login burst) flag করে। Data কম থাকলে পরিষ্কার DEMO dataset দিয়ে test করা যায়। |
| 🛡️ **Home Security Score** (:8918) | এক button-এ পুরো audit — honeypot চালু আছে তো, file baseline হালনাগাদ তো, password অভ্যাস, device review, canary পাতা আছে তো — সব মিলিয়ে A+ থেকে F grade-এর report card আর প্রতিটা দুর্বলতার fix suggestion। |
| 📱 **Number Info Lookup** (:8919) | সম্পূর্ণ offline নম্বর বিশ্লেষণ — calling code থেকে দেশ (~50টা), BD prefix থেকে আসল operator (GP/Robi/Banglalink/Airtel/Teletalk, বন্ধ Citycell-সহ), mobile/landline pattern, validity + কারণ, E.164/international/national format। কোনো API call নেই; history-তে শুধু masked নম্বর (017****321) সেভ হয়। সৎ সীমাবদ্ধতা panel-এ MNP সতর্কতা আর caller-ID spoofing-এর শিক্ষা। |
| 🧩 **Quick Tiles** (:8920) | এক ট্যাপের utility tile board — coin flip, dice roller, random picker, SQLite-তে persisted counter, stopwatch ও countdown timer, unit converter (length/weight/temperature/data), quick note, আর অন্য module-এ এক ট্যাপের action tile: Home Security Score চালানো, honeypot log-এর হিসাব, canary file পাতা, device scan। |
| 🛡️ **Sentinel Self Audit** (:8921) | নিজের network-এর staged audit — Stage 1 discovery (Device Diary থেকে) → Stage 2 port scan (Door Knocker-এর port তালিকা) → Stage 3 banner পড়ে service ID → Stage 4 safe config check (Telnet/FTP খোলা, LAN-এ database, নিজের honeypot-কে ফাঁদ হিসেবে চেনা) → Stage 5 একটাই report: severity, মানে কী, fix কী। শুধু localhost/LAN (10/8, 172.16/12, 192.168/16) — public IP দিলে tool নিজেই refuse করে। কোনো exploit, brute force বা login attempt নেই; শুধু connect করে banner পড়ে। |
| 🛡️ **Brute Force Shield** (:8922) | Brute-force login আক্রমণের বিরুদ্ধে প্রতিরক্ষা — তিন অংশে: (১) Live monitor: Honeypot-এর log পড়ে, এক IP ৫ মিনিটে ≥১০টা login চেষ্টা করলেই "brute force in progress" alert (fictional TEST-NET demo scenario-সহ); (২) Protected demo login: per-IP + per-account failure counter, প্রতিবার ব্যর্থতায় দ্বিগুণ delay, ৫ বার ব্যর্থতায় ৬০ সেকেন্ড lockout — shield OFF/ON করে পার্থক্য দেখা যায়; (৩) Self-attack simulator: নিজের demo login-এই dictionary attack চালিয়ে report — OFF-এ ১২টা চেষ্টাই মুহূর্তে শেষ, ON-এ ৫টার পর বাকি ৭টা lockout-এ আটকা। সাথে EN+BN lesson: credential stuffing, lockout-DoS trade-off, MFA, fail2ban-এর ধারণা। |
| ℹ️ **System Info** | ফোন/Python-এর তথ্য দেখায়। এটা module system-এর প্রমাণ — ফোল্ডারটা রাখলেই dashboard-এ এসে গেছে। |

## নতুন tool যোগ করা (module system)

1. `modules/`-এর ভিতরে নতুন ফোল্ডার: `modules/<tool_id>/`
2. তার ভিতরে `module.py`, যেখানে থাকবে:

```python
MODULE = {
    "id": "mytool",
    "name": "My Tool",
    "icon": "🔧",
    "description": "এক লাইনে কী করে",
    "start": start,          # function
    "stop": stop,            # function
    "is_running": is_running,  # function -> True/False
    "page": page,            # function -> HTML string
}
```

3. ব্যাস! `python app.py` আবার চালালেই নতুন tool dashboard-এ হাজির —
   core-এর কোনো ফাইল ছোঁয়ার দরকার নেই।

নিজের database লাগলে: `from core.db import connect` — ডেটা যাবে
`data/<name>.db`-তে (git-এ ওঠে না)।
