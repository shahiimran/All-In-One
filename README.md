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
