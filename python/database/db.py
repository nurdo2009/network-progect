"""SQLite persistence helpers. Each operation owns its connection."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from config import DATABASE_PATH
from database.models import AlertRecord, PacketRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER,
    protocol TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    direction TEXT NOT NULL,
    dns_query TEXT,
    tls_sni TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('LIVE', 'DEMO'))
);
CREATE INDEX IF NOT EXISTS idx_packets_mode_time ON packets(mode, timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_mode_src ON packets(mode, src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_mode_dst ON packets(mode, dst_ip);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('Low', 'Medium', 'High')),
    rule TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    message TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('LIVE', 'DEMO'))
);
CREATE INDEX IF NOT EXISTS idx_alerts_mode_time ON alerts(mode, timestamp);
"""

PACKET_COLUMNS = (
    "timestamp, src_ip, src_port, dst_ip, dst_port, protocol, size, "
    "direction, dns_query, tls_sni, mode"
)


def connect() -> sqlite3.Connection:
    """Create a configured SQLite connection."""
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(DATABASE_PATH), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def init_db() -> None:
    """Create the database schema and required indexes."""
    with connect() as connection:
        connection.executescript(SCHEMA)
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(packets)")
        }
        if "tls_sni" not in columns:
            connection.execute("ALTER TABLE packets ADD COLUMN tls_sni TEXT")


def insert_packets(packets: Iterable[PacketRecord]) -> int:
    """Persist a batch of packet metadata atomically."""
    rows = [
        tuple(packet.get(key) for key in (
            "timestamp", "src_ip", "src_port", "dst_ip", "dst_port",
            "protocol", "size", "direction", "dns_query", "tls_sni", "mode",
        ))
        for packet in packets
    ]
    if not rows:
        return 0
    with connect() as connection:
        connection.executemany(
            f"INSERT INTO packets ({PACKET_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
    return len(rows)


def insert_alert(alert: AlertRecord) -> int:
    """Persist one validated detection alert and return its row ID."""
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO alerts (timestamp, level, rule, source_ip, message, mode)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            tuple(alert[key] for key in (
                "timestamp", "level", "rule", "source_ip", "message", "mode"
            )),
        )
        return int(cursor.lastrowid)


def _dict_rows(rows: Iterable[sqlite3.Row]) -> list[dict[str, Any]]:
    """Convert SQLite rows to ordinary dictionaries."""
    return [dict(row) for row in rows]


def dashboard_stats(mode: str) -> dict[str, Any]:
    """Return packet counters, protocol distribution, and top IPs."""
    with connect() as connection:
        counts = connection.execute(
            """
            SELECT COUNT(*) AS total,
                   COALESCE(SUM(CASE WHEN protocol IN ('TCP', 'HTTP', 'HTTPS') THEN 1 ELSE 0 END), 0) AS tcp,
                   COALESCE(SUM(CASE WHEN protocol IN ('UDP', 'DNS') THEN 1 ELSE 0 END), 0) AS udp,
                   COALESCE(SUM(CASE WHEN protocol = 'ICMP' THEN 1 ELSE 0 END), 0) AS icmp,
                   COALESCE(SUM(CASE WHEN protocol = 'DNS' THEN 1 ELSE 0 END), 0) AS dns,
                   COALESCE(SUM(size), 0) AS bytes
            FROM packets WHERE mode = ?
            """,
            (mode,),
        ).fetchone()
        protocols = connection.execute(
            "SELECT protocol, COUNT(*) AS count FROM packets WHERE mode = ? "
            "GROUP BY protocol ORDER BY count DESC",
            (mode,),
        ).fetchall()
        ips = connection.execute(
            """
            SELECT ip, SUM(count) AS count FROM (
                SELECT src_ip AS ip, COUNT(*) AS count FROM packets WHERE mode = ? GROUP BY src_ip
                UNION ALL
                SELECT dst_ip AS ip, COUNT(*) AS count FROM packets WHERE mode = ? GROUP BY dst_ip
            ) GROUP BY ip ORDER BY count DESC LIMIT 10
            """,
            (mode, mode),
        ).fetchall()
        return {
            "counters": dict(counts),
            "protocols": _dict_rows(protocols),
            "top_ips": _dict_rows(ips),
        }


def ip_activity(mode: str, limit: int = 50) -> list[dict[str, Any]]:
    """Return packet and distinct observed-flow counts for active IPs."""
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT ip, SUM(packet_count) AS packets, SUM(flow_count) AS connections
            FROM (
                SELECT src_ip AS ip, COUNT(*) AS packet_count,
                       COUNT(DISTINCT protocol || '|' || dst_ip || '|'
                             || COALESCE(dst_port, '')) AS flow_count
                FROM packets WHERE mode = ? GROUP BY src_ip
                UNION ALL
                SELECT dst_ip AS ip, COUNT(*) AS packet_count,
                       COUNT(DISTINCT protocol || '|' || src_ip || '|'
                             || COALESCE(src_port, '')) AS flow_count
                FROM packets WHERE mode = ? GROUP BY dst_ip
            )
            GROUP BY ip ORDER BY packets DESC LIMIT ?
            """,
            (mode, mode, limit),
        ).fetchall()
    return _dict_rows(rows)


def list_packets(
    mode: str,
    *,
    ip: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """Return one filtered packet page with its total count."""
    clauses = ["mode = ?"]
    params: list[Any] = [mode]
    if ip:
        clauses.append("(src_ip = ? OR dst_ip = ?)")
        params.extend((ip, ip))
    if port is not None:
        clauses.append("(src_port = ? OR dst_port = ?)")
        params.extend((port, port))
    if protocol:
        clauses.append("protocol = ?")
        params.append(protocol)
    where = " AND ".join(clauses)
    offset = (page - 1) * page_size
    with connect() as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM packets WHERE {where}", params
        ).fetchone()[0]
        rows = connection.execute(
            f"SELECT id, {PACKET_COLUMNS} FROM packets WHERE {where} "
            "ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, page_size, offset),
        ).fetchall()
    return {"items": _dict_rows(rows), "total": total, "page": page, "page_size": page_size}


def list_alerts(mode: str, limit: int = 100) -> list[dict[str, Any]]:
    """Return recent alerts for the selected data mode."""
    with connect() as connection:
        rows = connection.execute(
            "SELECT id, timestamp, level, rule, source_ip, message, mode "
            "FROM alerts WHERE mode = ? ORDER BY id DESC LIMIT ?",
            (mode, limit),
        ).fetchall()
    return _dict_rows(rows)


def report_rows(
    mode: str,
    start: str | None,
    end: str | None,
    limit: int,
) -> dict[str, list[dict[str, Any]]]:
    """Fetch packet and alert records in a bounded report period."""
    packet_clauses = ["mode = ?"]
    alert_clauses = ["mode = ?"]
    packet_params: list[Any] = [mode]
    alert_params: list[Any] = [mode]
    if start:
        packet_clauses.append("timestamp >= ?")
        alert_clauses.append("timestamp >= ?")
        packet_params.append(start)
        alert_params.append(start)
    if end:
        packet_clauses.append("timestamp <= ?")
        alert_clauses.append("timestamp <= ?")
        packet_params.append(end)
        alert_params.append(end)
    with connect() as connection:
        packets = connection.execute(
            f"SELECT id, {PACKET_COLUMNS} FROM packets WHERE {' AND '.join(packet_clauses)} "
            "ORDER BY id DESC LIMIT ?",
            (*packet_params, limit),
        ).fetchall()
        alerts = connection.execute(
            f"SELECT id, timestamp, level, rule, source_ip, message, mode FROM alerts "
            f"WHERE {' AND '.join(alert_clauses)} ORDER BY id DESC LIMIT ?",
            (*alert_params, limit),
        ).fetchall()
    return {"packets": _dict_rows(packets), "alerts": _dict_rows(alerts)}

