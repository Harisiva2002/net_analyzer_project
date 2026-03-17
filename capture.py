"""
capture.py — Packet capture engine for Net Analyzer.

Security hardening applied:
  - All secrets (API key, email credentials) loaded from config.py / .env
  - No credentials exist anywhere in this source file
"""

import threading
import requests
import smtplib
from email.mime.text import MIMEText
from datetime import datetime

from scapy.sendrecv import sniff
from scapy.layers.inet import IP, TCP, UDP

import database
from config import Config

# ── Ports commonly associated with malware / C2 / exploits ───────────────────
SUSPICIOUS_PORTS = {
    4444,   # Metasploit default reverse shell
    1337,   # "leet" port — used by many backdoors
    31337,  # Back Orifice RAT
    6667,   # IRC — commonly used by botnets
    6666,   # IRC alternate
    9001,   # Tor default ORPort
    8888,   # Common malware / C2 port
    12345,  # NetBus RAT
    27374,  # Sub7 RAT
}

# In-memory set of IPs already checked this session (avoids repeat API calls)
_checked_ips: set[str] = set()
_checked_ips_lock = threading.Lock()


def send_email_alert(ip: str, abuse_score: int, country: str, isp: str) -> None:
    """Send an email alert when a malicious IP is detected."""
    if not Config.ENABLE_EMAIL_ALERTS:
        return
    try:
        subject = f"[THREAT DETECTED] Malicious IP: {ip} (Score: {abuse_score}%)"
        body = (
            f"A malicious IP was detected on your network.\n\n"
            f"IP Address  : {ip}\n"
            f"Abuse Score : {abuse_score}%\n"
            f"Country     : {country}\n"
            f"ISP         : {isp}\n"
            f"Detected at : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"View full report: https://www.abuseipdb.com/check/{ip}"
        )
        msg            = MIMEText(body)
        msg["Subject"] = subject
        msg["From"]    = Config.ALERT_SENDER_EMAIL
        msg["To"]      = Config.ALERT_RECEIVER_EMAIL

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(Config.ALERT_SENDER_EMAIL, Config.ALERT_SENDER_PASSWORD)
            server.sendmail(Config.ALERT_SENDER_EMAIL, Config.ALERT_RECEIVER_EMAIL, msg.as_string())

        print(f"[📧 EMAIL ALERT SENT] Notified about {ip}")
    except Exception as e:
        print(f"[Email Error] {e}")


def check_abuseipdb(ip: str) -> None:
    """Check an IP against the AbuseIPDB API asynchronously."""
    if not Config.ABUSEIPDB_API_KEY:
        return  # API key not configured

    # Skip private / loopback ranges
    if (ip.startswith("192.168.") or ip.startswith("10.") or
            ip.startswith("172.") or ip == "127.0.0.1"):
        return

    # Deduplicate within this session
    with _checked_ips_lock:
        if ip in _checked_ips:
            return
        _checked_ips.add(ip)

    # Deduplicate against the persistent DB (previous sessions)
    if database.is_ip_checked(ip):
        return

    try:
        headers  = {"Key": Config.ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params   = {"ipAddress": ip, "maxAgeInDays": "90"}
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params=params,
            timeout=5,
        )

        if response.status_code == 200:
            data         = response.json()["data"]
            abuse_score  = data.get("abuseConfidenceScore", 0)
            country      = data.get("countryCode", "??")
            isp          = data.get("isp", "Unknown")
            last_checked = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            database.insert_flagged_ip(ip, abuse_score, country, isp, last_checked)

            if abuse_score > 25:
                print(
                    f"\n  [⚠️  THREAT DETECTED] IP: {ip} | "
                    f"Score: {abuse_score}% | Country: {country} | ISP: {isp}\n"
                )
                threading.Thread(
                    target=send_email_alert,
                    args=(ip, abuse_score, country, isp),
                    daemon=True,
                ).start()

    except Exception as e:
        print(f"[AbuseIPDB Error] {e}")


def packet_callback(packet) -> None:
    """Called for every captured packet — logs to DB and checks for threats."""
    if not packet.haslayer(IP):
        return

    src_ip    = packet[IP].src
    dst_ip    = packet[IP].dst
    length    = len(packet)
    port      = None
    protocol  = "OTHER"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if packet.haslayer(TCP):
        protocol = "TCP"
        port     = packet[TCP].dport
    elif packet.haslayer(UDP):
        protocol = "UDP"
        port     = packet[UDP].dport

    if port and port in SUSPICIOUS_PORTS:
        print(f"[⚠️  SUSPICIOUS PORT] {src_ip} -> {dst_ip} | Port: {port} ({protocol})")

    print(f"[{timestamp}] {src_ip:18} -> {dst_ip:18} | {protocol:4} | Port: {str(port):6} | Len: {length}")

    database.insert_packet(timestamp, src_ip, dst_ip, protocol, port, length)

    # Check both directions: inbound attacker + outbound C2 connection
    for ip_to_check in (src_ip, dst_ip):
        threading.Thread(target=check_abuseipdb, args=(ip_to_check,), daemon=True).start()


def start_capture(interface=None) -> None:
    api_status = "Enabled" if Config.ABUSEIPDB_API_KEY else "Disabled (add ABUSEIPDB_API_KEY to .env)"
    print("=" * 60)
    print("  Network Traffic Analyzer — Capture Engine")
    print("=" * 60)
    print(f"  Interface : {interface if interface else 'Default'}")
    print(f"  AbuseIPDB : {api_status}")
    print(f"  Email     : {'Enabled' if Config.ENABLE_EMAIL_ALERTS else 'Disabled'}")
    print("  Press Ctrl+C to stop.\n")

    try:
        sniff(iface=interface, prn=packet_callback, store=0, promisc=True)
    except PermissionError:
        print("\n[!] Run this script as Administrator!")
    except KeyboardInterrupt:
        print("\n[*] Capture stopped.")


if __name__ == "__main__":
    Config.validate()
    database.init_db()

    # Change interface name if needed, e.g. "Wi-Fi" or "Ethernet"
    start_capture(interface=None)
