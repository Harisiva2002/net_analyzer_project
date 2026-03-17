"""
database.py — SQLite data layer for Net Analyzer.

Security hardening applied:
  - DB path sourced from Config (single source of truth)
  - All connections use context-manager (`with`) for safe commit/rollback
  - WAL mode enabled for safe concurrent access from capture + Flask
  - All queries use parameterised statements (no string formatting)
"""

import sqlite3
import contextlib
from config import Config

DB_PATH = Config.DB_PATH


@contextlib.contextmanager
def _get_conn():
    """Context manager that opens a connection, enables WAL mode, and closes cleanly."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        # WAL mode: allows simultaneous reads from Flask while capture.py writes
        conn.execute("PRAGMA journal_mode=WAL;")
        # Enforce foreign-key constraints
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Initialize the SQLite database and create tables if they don't exist."""
    with _get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                src_ip    TEXT    NOT NULL,
                dst_ip    TEXT    NOT NULL,
                protocol  TEXT,
                port      INTEGER,
                length    INTEGER
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flagged_ips (
                ip           TEXT PRIMARY KEY,
                abuse_score  INTEGER,
                country      TEXT,
                isp          TEXT,
                last_checked TEXT
            )
        """)
    print("[DB] Database initialized (WAL mode).")


def insert_packet(timestamp: str, src_ip: str, dst_ip: str,
                  protocol: str, port, length: int) -> None:
    """Insert a captured packet record into the database."""
    with _get_conn() as conn:
        conn.execute(
            "INSERT INTO packets (timestamp, src_ip, dst_ip, protocol, port, length) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (timestamp, src_ip, dst_ip, protocol, port, length)
        )


def insert_flagged_ip(ip: str, abuse_score: int, country: str,
                      isp: str, last_checked: str) -> None:
    """Insert or update a flagged IP record."""
    with _get_conn() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO flagged_ips (ip, abuse_score, country, isp, last_checked) "
            "VALUES (?, ?, ?, ?, ?)",
            (ip, abuse_score, country, isp, last_checked)
        )


def get_all_packets(limit: int = 200) -> list[dict]:
    """Fetch the most recent captured packets."""
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def get_flagged_ips() -> list[dict]:
    """Fetch all flagged IPs ordered by abuse score (highest first)."""
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM flagged_ips ORDER BY abuse_score DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def is_ip_checked(ip: str) -> bool:
    """Return True if the IP already exists in the flagged_ips table."""
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT ip FROM flagged_ips WHERE ip = ?", (ip,)
        ).fetchone()
    return row is not None


def get_top_talkers(limit: int = 10) -> list[dict]:
    """Return the top N source IPs by packet count."""
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT src_ip, COUNT(*) AS packet_count "
            "FROM packets GROUP BY src_ip ORDER BY packet_count DESC LIMIT ?",
            (limit,)
        ).fetchall()
    return [{"ip": row["src_ip"], "count": row["packet_count"]} for row in rows]


def get_filtered_packets(src_ip=None, port=None, protocol=None,
                         limit: int = 200) -> list[dict]:
    """Fetch packets with optional filters on source IP, port, and protocol."""
    query  = "SELECT * FROM packets WHERE 1=1"
    params: list = []

    if src_ip:
        query += " AND src_ip LIKE ?"
        params.append(f"%{src_ip}%")
    if port:
        query += " AND port = ?"
        params.append(port)
    if protocol and protocol.upper() != "ALL":
        query += " AND protocol = ?"
        params.append(protocol.upper())

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with _get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def get_all_packets_for_export() -> list[dict]:
    """Fetch all packets (no row limit) for CSV export."""
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM packets ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows]
