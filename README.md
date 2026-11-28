# 🧰 All In One

**Created by Louris** · 📢 [Alpha Programmer — Telegram Channel](https://t.me/ceoAlphaProgrammer)

![Tools](https://img.shields.io/badge/tools-50-brightgreen) ![Python](https://img.shields.io/badge/python-3.x%20stdlib%20only-blue) ![Platform](https://img.shields.io/badge/platform-Termux%20%2F%20Android-orange) ![Dependencies](https://img.shields.io/badge/dependencies-zero-success)

🎬 **Demo video:** [All In One — tools demo (YouTube)](https://youtu.be/0F9N4g3YUjY)

**একটাই প্রজেক্ট, সব cyber tools এক জায়গায়।**
যত টুল বানানো হবে, সব এটার ভিতরে module হিসেবে যোগ হবে — আলাদা আলাদা প্রজেক্ট নয়।

## ⚡ One-command Termux install

```bash
pkg install -y python unzip && curl -L -o all-in-one.zip https://github.com/shahiimran/All-In-One/archive/refs/heads/main.zip && unzip -o all-in-one.zip && cd All-In-One-main && python app.py
```

তারপর browser-এ খোলো: **http://127.0.0.1:8899** — কোনো `pip install` লাগবে না, পুরোটা Python standard library।

## Termux-এ চালানো (zip দিয়ে)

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

**মোট ৫০টা tool** — সর্বশেষ mega batch-এ 23টা নতুন: File Encryptor, Network Speed Test, System Monitor, Backup Manager, Link Cleaner, Email Header Analyzer, DNS Lookup Lab, Website Health Checker, TLS Cert Inspector, HTTP Headers Doctor, Secure Notes, JSON Studio, Regex Tester, File Shredder, Duplicate Finder, MAC Vendor Lookup, TOTP Authenticator, Log Analyzer, Firewall Simulator, Base & Bits Lab, Passphrase Generator, Cyber News Reader, Privacy Settings Guide। তার আগে: Proxy Maker, IP Info Lookup, Hash & Encode Lab, Brute Force Shield, Quick Tiles, Sentinel Self Audit, Number Info Lookup। v3-তে নতুন: Canary Files, Evil Twin Spotter, Breach DNA Lab, Cyber Escape Room, Anomaly Brain, Home Security Score।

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
| 🌐 **Proxy Maker** (:8923) | নিজের HTTP forwarding proxy + HTTPS CONNECT tunnel চালানো — default bind 127.0.0.1, LAN/public bind-এ username/password auth ছাড়া code-এই start refuse (open relay হবে না), password PBKDF2-hash-এ সংরক্ষিত, প্রতি request-এর live log (client, host, bytes) SQLite-তে। সাথে Proxy Checker: paste করা proxy (host:port বা host:port:user:pass) test URL-এর বিপরীতে যাচাই — alive/dead, latency, echo page হলে anonymity note। কোনো third-party proxy list scrape/fetch করে না; sample সব fictional TEST-NET। Lesson: proxy কী, HTTP vs CONNECT vs SOCKS, anonymity level (transparent/anonymous/elite), free public proxy-র ঝুঁকি, নিজের proxy কেন নিরাপদ। |
| 🔎 **IP Info Lookup** (:8924) | সম্পূর্ণ offline IP বিশ্লেষণ — IPv4/IPv6, loopback / private LAN / link-local / CGNAT / TEST-NET / multicast / reserved / public classification, প্রতিটা range মানে কী, আর সেটা আসল internet address হতে পারে কিনা। Public IP-র জন্য শুধু আলাদা button ("অনলাইন তথ্য আনার চেষ্টা") চাপলেই ip-api.com থেকে আনুমানিক country/city + ISP; network না থাকলে সৎ ব্যর্থতা। নিজের IP কখনো নিজে থেকে detect/lookup করে না; history-তে শুধু নিজের type করা IP। Lesson: IP কী ফাঁস করে আর কী করে না, বাংলাদেশে dynamic IP + CGNAT, VPN-এ ছবিটা কীভাবে বদলায়। |
| 🧪 **Hash & Encode Lab** (:8925) | Text বা device-এর file-এর MD5 / SHA-1 / SHA-256 / SHA-512 hash (hashlib); Base64 / Hex / URL encode+decode — ভুল input-এ traceback-এর বদলে বন্ধুসুলভ ব্যাখ্যা; length/charset দেখে hash-type identifier (bcrypt/PBKDF2 prefix-ও চেনে); আর "weak hash কেন ভাঙে" demo: নিজের paste করা hash ছোট্ট built-in common-password wordlist (~318টা) দিয়ে পরীক্ষা — found/not-found + সময়। পাশাপাশি PBKDF2 demo (200,000 rounds + random salt) — একই password ধীরে hash করে contrast। |
| 🔐 **File Encryptor** (:8926) | Password দিয়ে file encrypt করে .aioenc বানাও (PBKDF2 + encrypt-then-MAC); decrypt-এর সময় integrity check — এক byte বদলালেই বা ভুল password হলেই ধরা পড়ে। |
| 🚀 **Network Speed Test** (:8927) | Latency (3 ping-এর median) আর download throughput মাপো নিজের বাছাই করা test URL দিয়ে; history SQLite-তে থাকে, offline হলে পরিষ্কার error — crash না। |
| 📊 **System Monitor** (:8928) | CPU %, RAM, load average, disk আর (Termux:API থাকলে) battery-র snapshot; history table-এ আগের snapshot-গুলো — /proc থেকে সরাসরি, কোনো dependency নেই। |
| 💾 **Backup Manager** (:8929) | Folder-এর timestamped zip backup, ভিতরে SHA-256 MANIFEST.json; verify button-এ প্রতিটা file-এর hash মিলিয়ে দেখে — একটা file বদলালেই ধরা পড়ে। |
| 🧹 **Link Cleaner** (:8930) | Link থেকে tracking parameter (utm_*, fbclid, gclid...) ঝেড়ে ফেলো — before/after আর কী কী সরল তার list; short link-এর redirect chain HEAD দিয়ে নিরাপদে খুলে দেখায়। |
| 📧 **Email Header Analyzer** (:8931) | Raw email header paste করলেই Received hop-এর পথ, SPF/DKIM/DMARC result, আর spoofing-এর red flag (Reply-To mismatch, spf=fail...) — প্রতিটা EN+BN ব্যাখ্যাসহ। |
| 🔎 **DNS Lookup Lab** (:8932) | নিজের হাতে বানানো DNS wire-format client — UDP দিয়ে A/AAAA/MX/TXT/NS/CNAME query, compression pointer-সহ response parsing; প্রতিটা record type কী কাজে লাগে তার ব্যাখ্যা। |
| 🩺 **Website Health Checker** (:8933) | নিজের site-এর up/down check — redirect chain, response time, HTTPS হলে TLS certificate-এর মেয়াদ কতদিন বাকি; প্রতিটা check history-তে জমা থাকে। |
| 📜 **TLS Cert Inspector** (:8934) | যেকোনো host-এর TLS certificate খুলে দেখো — issuer, subject, SAN list, expiry countdown (days left), protocol version; self-signed হলেও DER parse করে দেখায়। |
| 🩻 **HTTP Headers Doctor** (:8935) | Site-এর 6টা security header (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) grade করে 0–100 score — কোনটা missing, fix কী, EN+BN-তে। |
| 🔐 **Secure Notes** (:8936) | Note শুধুই ciphertext আকারে জমা থাকে (master password শুধু memory-তে); lock থাকলে title ছাড়া কিছুই পড়া যায় না, unlock করে search-সহ পড়া যায়। |
| 🧩 **JSON Studio** (:8937) | JSON validate/format/minify, key search (path-সহ: $.a.b[0].name), flatten tree table; ভুল JSON-এ ঠিক কোন line/column-এ সমস্যা তা অপরাধী line-সহ দেখায়। |
| 🔤 **Regex Tester** (:8938) | Pattern বসিয়ে live match, span আর capture group দেখো; সাথে pattern-এর প্রতিটা token (\d, *, +, []...) সহজ ভাষায় EN+BN ব্যাখ্যা — regex শেখার সেরা উপায়। |
| 🗑️ **File Shredder** (:8939) | নিজের demo folder-এর file বহুবার random byte দিয়ে overwrite করে মুছে ফেলে; সৎ সতর্কতা — flash/SSD storage-এ wear-levelling-এর কারণে overwrite সব copy মুছতে নাও পারে। |
| 👯 **Duplicate Finder** (:8940) | Folder জুড়ে size + SHA-256 দিয়ে হুবহু duplicate file খোঁজে, কত জায়গা নষ্ট হচ্ছে তার report — শুধু report, নিজে থেকে কিছু delete করে না। |
| 🏷️ **MAC Vendor Lookup** (:8941) | Offline OUI table (66টা vendor prefix) থেকে MAC address-এর কোম্পানি বের করো; phone-এর randomised MAC (locally-administered bit) চেনা আর সেটা কেন হয় তার ব্যাখ্যা। |
| 🔑 **TOTP Authenticator** (:8942) | RFC 6238 TOTP — 2FA app কীভাবে কাজ করে নিজে বানিয়ে শেখো; secret শুধু encrypted আকারে জমা থাকে, vault lock থাকলে code বানানো যায় না। |
| 📜 **Log Analyzer** (:8943) | Log paste করলেই top talker IP, error count/sample, আর একই IP-র login burst (5 মিনিটে ≥10) highlight — Brute Force Shield-এর সঙ্গী। |
| 🔥 **Firewall Simulator** (:8944) | Allow/deny rule (port/proto/CIDR) সাজিয়ে packet simulate করো — first-match logic কীভাবে কাজ করে হাতে-কলমে শেখা; 3টা preset scenario-সহ। |
| 🔢 **Base & Bits Lab** (:8945) | Binary/octal/decimal/hex conversion আর AND/OR/XOR/NOT/shift-এর bit-row visual — computer science-এর ভিত্তি চোখে দেখে শেখা। |
| 🔑 **Passphrase Generator** (:8946) | 152 শব্দের list (English + transliterated বাংলা শব্দ) থেকে secrets দিয়ে memorable passphrase, সাথে entropy হিসাব — কতটা শক্ত নিজেই দেখো। |
| 📰 **Cyber News Reader** (:8947) | Krebs, The Hacker News, BleepingComputer-এর RSS reader — feed নিজে edit করা যায়, item cache থাকে বলে offline-এও পুরনো খবর পড়া যায়। |
| 🔒 **Privacy Settings Guide** (:8948) | Android/Facebook/Google/WhatsApp-এর privacy setting-এর guided checklist — প্রতিটা কেন জরুরি (EN+BN), progress save থাকে, category অনুযায়ী % দেখায়। |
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
