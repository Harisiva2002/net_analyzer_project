"""
app.py — Flask web dashboard for Net Analyzer.

Security hardening applied:
  - SECRET_KEY loaded from config (never hardcoded)
  - Security headers injected on every response
  - Rate limiting on heavy/export endpoints
"""

import csv
import io
from flask import Flask, render_template, jsonify, request, Response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import database
from config import Config

# ── App setup ────────────────────────────────────────────────────────────────
Config.validate()

app = Flask(__name__)
app.secret_key = Config.SECRET_KEY

# ── Rate Limiter ─────────────────────────────────────────────────────────────
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[Config.RATELIMIT_DEFAULT],
    storage_uri="memory://",
)

# ── Security Headers ─────────────────────────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["X-XSS-Protection"]         = "1; mode=block"
    response.headers["Referrer-Policy"]          = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"]  = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    return response

# ── Page Routes ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    flagged_ips = {row["ip"] for row in database.get_flagged_ips() if row["abuse_score"] > 25}
    packets     = database.get_all_packets(limit=200)
    return render_template("index.html", packets=packets, flagged_ips=flagged_ips)

@app.route("/flagged")
def flagged():
    flagged_ips = [row for row in database.get_flagged_ips() if row["abuse_score"] > 25]
    return render_template("flagged.html", flagged_ips=flagged_ips)

# ── API: Live packet feed with optional filters ───────────────────────────────
@app.route("/api/packets")
@limiter.limit(Config.RATELIMIT_API)
def api_packets():
    src_ip   = request.args.get("src_ip",   "").strip()
    port     = request.args.get("port",     "").strip()
    protocol = request.args.get("protocol", "ALL").strip()

    flagged_ip_set = {row["ip"] for row in database.get_flagged_ips() if row["abuse_score"] > 25}

    packets = database.get_filtered_packets(
        src_ip   = src_ip   or None,
        port     = port     or None,
        protocol = protocol or None,
    )
    for p in packets:
        p["flagged"] = p["src_ip"] in flagged_ip_set
    return jsonify(packets)

# ── API: Flagged IPs ──────────────────────────────────────────────────────────
@app.route("/api/flagged")
@limiter.limit(Config.RATELIMIT_API)
def api_flagged():
    return jsonify(database.get_flagged_ips())

# ── API: Top Talkers ──────────────────────────────────────────────────────────
@app.route("/api/top-talkers")
@limiter.limit(Config.RATELIMIT_API)
def api_top_talkers():
    return jsonify(database.get_top_talkers(limit=10))

# ── Export: CSV download ──────────────────────────────────────────────────────
@app.route("/export/csv")
@limiter.limit(Config.RATELIMIT_EXPORT_CSV)
def export_csv():
    packets = database.get_all_packets_for_export()
    output  = io.StringIO()
    writer  = csv.DictWriter(
        output,
        fieldnames=["id", "timestamp", "src_ip", "dst_ip", "protocol", "port", "length"]
    )
    writer.writeheader()
    writer.writerows(packets)
    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=packet_log.csv"}
    )

# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    database.init_db()
    print("[*] Dashboard running at http://127.0.0.1:5000")
    app.run(debug=False, use_reloader=False)
