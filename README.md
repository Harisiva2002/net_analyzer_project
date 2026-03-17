# Network Traffic Analyzer & Scripts

A Python-based network monitoring toolset I built to practice packet analysis, network scanning, and threat detection. It includes standalone scripts for capturing/scanning, as well as a full Flask web dashboard that logs traffic to a local database and cross-references IPs against the AbuseIPDB threat intelligence API.

It's not meant to replace enterprise tools — it's a hands-on project to understand how network monitoring actually works under the hood.

---

## What's inside

### 1. The Real-Time Dashboard (`app.py` & `capture.py`)
- Sniffs live TCP/UDP packets off your network interface using [Scapy](https://scapy.net/)
- Logs every packet (timestamp, source/destination IP, protocol, port, byte length) to a local SQLite database
- Checks every unique public IP against the [AbuseIPDB API](https://www.abuseipdb.com/api) and flags anything with an abuse score above 25%
- Serves a Flask web dashboard at `localhost:5000` that auto-refreshes every 5 seconds
- Lets you filter packets by source IP, port, or protocol right in the browser
- Exports the full packet log as a CSV with one click

### 2. Standalone Network Capture (`network_capture.py`)
- A lightweight CLI script to sniff packets and display them in the terminal in real-time.
- Great for quick debugging without spinning up the full database/dashboard.

### 3. Network Scanner (`network_scanner.py`)
- An ARP-based network scanner built with Scapy.
- Discovers all active devices on your local network and prints their IP and MAC addresses.

---

## Screenshots (Dashboard)

### Live Dashboard
![Dashboard](screenshots/dashboard.png)

### Flagged IPs
![Flagged IPs](screenshots/flagged_ips.png)

---

## Project layout

```
net_analyzer_project/
├── .env                  ← your secrets go here (never commit this)
├── .gitignore
├── config.py             ← loads .env and exposes a Config class for the dashboard
├── capture.py            ← packet sniffer + AbuseIPDB checker for the dashboard
├── app.py                ← Flask dashboard (run this!)
├── database.py           ← SQLite read/write layer
├── network_scanner.py    ← Standalone ARP network scanner script
├── network_capture.py    ← Standalone lightweight packet sniffer script
├── requirements.txt
├── templates/
│   ├── index.html
│   └── flagged.html
└── README.md
```

---

## Getting started

### 1. Clone the repo and set up a virtual environment

```powershell
git clone https://github.com/Harisiva2002/net_analyzer_project.git
cd net_analyzer_project

python -m venv venv
venv\Scripts\activate
```

### 2. Install dependencies

```powershell
pip install -r requirements.txt
```

### 3. Create your `.env` file (Required for Dashboard)

Copy the example below, save it as `.env` in the project root, and fill in your values:

```env
FLASK_SECRET_KEY=your_random_secret_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here

ENABLE_EMAIL_ALERTS=false
ALERT_SENDER_EMAIL=your_gmail@gmail.com
ALERT_SENDER_PASSWORD=your_gmail_app_password
ALERT_RECEIVER_EMAIL=your_gmail@gmail.com
```

To generate a proper Flask secret key:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

For the AbuseIPDB key — register free at [abuseipdb.com](https://www.abuseipdb.com/register), then go to Account → API → create a key.

> `.env` is already in `.gitignore` so it won't be accidentally committed.

---

## Running it

### To run the Full Dashboard (Needs 2 Terminals)

**Terminal 1 — Packet capture (needs admin/root)**
```powershell
# Right-click PowerShell → Run as Administrator
venv\Scripts\activate
python capture.py
```

**Terminal 2 — Web dashboard**
```powershell
venv\Scripts\activate
python app.py
```
Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser. The table updates every 5 seconds automatically.

### To run the Standalone Scripts

**Network Scanner:**
```powershell
python network_scanner.py
```

**Lightweight Capture:**
```powershell
# Needs admin/root
python network_capture.py
```

---

## Suspicious ports the Dashboard watches

These show a warning in the terminal when traffic hits them:

| Port | Why it matters |
|------|---------------|
| 4444 | Metasploit default reverse shell |
| 1337 | Common backdoor port |
| 31337 | Back Orifice RAT |
| 6667 | IRC — frequently used by botnets for C2 |
| 6666 | IRC alternate |
| 9001 | Tor default ORPort |
| 8888 | Generic malware/C2 |
| 12345 | NetBus RAT |
| 27374 | Sub7 RAT |

---

## Security choices I made

- All secrets (API key, email password, Flask secret) live in `.env` — nothing is hardcoded in source files
- The Flask app injects security headers on every response (`X-Frame-Options`, `Content-Security-Policy`, `X-XSS-Protection`, etc.)
- API and export endpoints are rate-limited so the dashboard can't be DoS'd
- SQLite runs in WAL mode so the capture engine can write packets while the dashboard reads simultaneously without locking conflicts

---

## Stack

- **Scapy** — packet sniffing and network discovery
- **Flask + Flask-Limiter** — web dashboard with rate limiting
- **python-dotenv** — secret management
- **SQLite** (WAL mode) — local packet storage
- **AbuseIPDB API** — IP threat intelligence
- **Chart.js** — top talkers bar chart in the browser
