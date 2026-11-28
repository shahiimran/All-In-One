# 🧰 All In One

**একটাই প্রজেক্ট, সব cyber tools এক জায়গায়।**
যত টুল বানানো হবে, সব এটার ভিতরে module হিসেবে যোগ হবে — আলাদা আলাদা প্রজেক্ট নয়।

## Termux-এ চালানো

```bash
unzip all-in-one.zip
cd all-in-one
python app.py
```

তারপর ফোনের browser-এ খোলো: **http://127.0.0.1:8899**

কোনো `pip install` লাগবে না — পুরোটা Python-এর standard library দিয়ে বানানো।

## এখন যা আছে

| Module | কাজ |
|---|---|
| 🪤 **Honeypot Trap** | ভুয়া SSH (port 2222), ভুয়া admin login page (port 8081) আর ভুয়া Telnet (port 2323) সাজিয়ে রাখে। কেউ ঢোকার চেষ্টা করলেই — কোন IP, কখন, কোন username/password চেষ্টা করলো — সব SQLite-তে log হয়, dashboard-এ দেখা যায়। শুধু শোনে আর log করে; কিছু execute করে না, কোথাও proxy-ও করে না। |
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
