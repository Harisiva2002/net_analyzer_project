"""
config.py — Central configuration loader for Net Analyzer.

All secrets and settings are read from the .env file (or from real
environment variables if deployed). No secrets live in source code.
"""

import os
import secrets
from dotenv import load_dotenv

# Load variables from .env into the process environment
load_dotenv()


class Config:
    # ── Flask ────────────────────────────────────────────────────────
    # Falls back to a random key if not set (fine for dev, not prod)
    SECRET_KEY: str = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)

    # ── Database ─────────────────────────────────────────────────────
    DB_PATH: str = os.path.join(os.path.dirname(__file__), "packets.db")

    # ── AbuseIPDB ────────────────────────────────────────────────────
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")

    # ── Email Alerts ─────────────────────────────────────────────────
    ENABLE_EMAIL_ALERTS: bool = os.getenv("ENABLE_EMAIL_ALERTS", "false").lower() == "true"
    ALERT_SENDER_EMAIL: str  = os.getenv("ALERT_SENDER_EMAIL", "")
    ALERT_SENDER_PASSWORD: str = os.getenv("ALERT_SENDER_PASSWORD", "")
    ALERT_RECEIVER_EMAIL: str = os.getenv("ALERT_RECEIVER_EMAIL", "")

    # ── Rate Limiting ────────────────────────────────────────────────
    RATELIMIT_DEFAULT: str       = "200 per minute"
    RATELIMIT_EXPORT_CSV: str    = "10 per minute"
    RATELIMIT_API: str           = "60 per minute"

    @classmethod
    def validate(cls) -> None:
        """Print startup warnings for missing / default configuration."""
        if not os.getenv("FLASK_SECRET_KEY"):
            print("[⚠️  CONFIG] FLASK_SECRET_KEY not set in .env — using a random key (sessions will reset on restart).")
        if not cls.ABUSEIPDB_API_KEY:
            print("[⚠️  CONFIG] ABUSEIPDB_API_KEY not set — threat detection disabled.")
        if cls.ENABLE_EMAIL_ALERTS and not cls.ALERT_SENDER_PASSWORD:
            print("[⚠️  CONFIG] ENABLE_EMAIL_ALERTS=true but ALERT_SENDER_PASSWORD is empty.")
