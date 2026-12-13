from __future__ import annotations

import argparse
import re
import ssl
import socket
import hashlib
from contextlib import contextmanager
import hmac
import ipaddress
import json
import mimetypes
import os
import secrets
import sqlite3
import sys
import threading
import time
import webbrowser
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
from sensor_contract import SENSOR_STATUSES
import accounts
import software_catalog
import security_policy
import reporting
from network_transport import private_ipv4, AGENT_GET, AGENT_POST
from contextvars import ContextVar
ACTIVE_DB = ContextVar("active_db", default=None)
SEED_DEMO = ContextVar("seed_demo", default=True)

ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
DB_PATH = Path(os.environ.get("BASTION_DB_PATH", str(ROOT / "data" / "bastion.sqlite3")))
HOST = os.environ.get("BASTION_HOST", "127.0.0.1")
PORT = int(os.environ.get("BASTION_PORT", "8765"))
ENROLLMENT_KEY = ""  # Enrollment is now company-specific; legacy global key is never accepted.
VERSION = "0.13.0"
AGENT_TARGET_VERSION = "0.13.0"
MAX_BODY_BYTES = 1_000_000
STALE_AFTER_SECONDS = 120


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


@contextmanager
def db_connect():
    path = ACTIVE_DB.get() or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def add_activity(conn: sqlite3.Connection, level: str, title: str, device: str, description: str) -> None:
    conn.execute(
        "INSERT INTO activity(level,title,device,description,created_at) VALUES(?,?,?,?,?)",
        (level, title, device, description, utc_now()),
    )


def initialize_database() -> None:
    with db_connect() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL UNIQUE,
                vendor TEXT NOT NULL DEFAULT 'Unknown',
                username TEXT NOT NULL DEFAULT '',
                os_family TEXT NOT NULL DEFAULT 'Windows',
                os_version TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'offline',
                ip TEXT NOT NULL DEFAULT '',
                cpu INTEGER NOT NULL DEFAULT 0,
                ram INTEGER NOT NULL DEFAULT 0,
                cpu_seen INTEGER NOT NULL DEFAULT 0,
                ram_seen INTEGER NOT NULL DEFAULT 0,
                threat TEXT NOT NULL DEFAULT 'low',
                serial TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'agent',
                last_seen TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agents (
                device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                last_seen TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                level TEXT NOT NULL,
                title TEXT NOT NULL,
                device TEXT NOT NULL,
                vendor TEXT NOT NULL DEFAULT 'Unknown',
                event_time TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL DEFAULT 'Open',
                source TEXT NOT NULL DEFAULT 'demo',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS software (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '',
                publisher TEXT NOT NULL DEFAULT 'Unknown',
                risk TEXT NOT NULL DEFAULT 'low',
                UNIQUE(name, version, publisher)
            );
            CREATE TABLE IF NOT EXISTS device_software (
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                software_id INTEGER NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                installed_at TEXT NOT NULL,
                PRIMARY KEY(device_id, software_id)
            );
            CREATE TABLE IF NOT EXISTS device_hardware (
                device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
                data_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS device_telemetry (
                device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
                cpu_percent REAL,
                ram_percent REAL,
                ram_used_bytes INTEGER,
                ram_total_bytes INTEGER,
                cpu_temp_c REAL,
                gpu_percent REAL,
                gpu_temp_c REAL,
                disk_read_bytes_sec REAL,
                disk_write_bytes_sec REAL,
                network_in_bytes_sec REAL,
                network_out_bytes_sec REAL,
                uptime_seconds INTEGER,
                sensor_provider TEXT NOT NULL DEFAULT '',
                sensor_status TEXT NOT NULL DEFAULT 'unknown',
                collected_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS telemetry_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                cpu_percent REAL,
                ram_percent REAL,
                ram_used_bytes INTEGER,
                ram_total_bytes INTEGER,
                cpu_temp_c REAL,
                gpu_percent REAL,
                gpu_temp_c REAL,
                disk_read_bytes_sec REAL,
                disk_write_bytes_sec REAL,
                network_in_bytes_sec REAL,
                network_out_bytes_sec REAL,
                uptime_seconds INTEGER,
                sensor_provider TEXT NOT NULL DEFAULT '',
                sensor_status TEXT NOT NULL DEFAULT 'unknown',
                collected_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_telemetry_history_device_time ON telemetry_history(device_id, collected_at DESC);
            CREATE TABLE IF NOT EXISTS activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                level TEXT NOT NULL,
                title TEXT NOT NULL,
                device TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
            CREATE INDEX IF NOT EXISTS idx_activity_created ON activity(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
            """
        )
        # Agent metadata is reported, not remotely inferred or attested.
        agent_columns = {r['name'] for r in conn.execute('PRAGMA table_info(agents)')}
        for field in ('reported_version', 'reported_mode', 'reported_at'):
            if field not in agent_columns:
                conn.execute(f"ALTER TABLE agents ADD COLUMN {field} TEXT NOT NULL DEFAULT ''")
        # Safe additive migration for users upgrading an existing 0.2.x SQLite database.
        software_columns = {row["name"] for row in conn.execute("PRAGMA table_info(device_software)").fetchall()}
        if "install_date" not in software_columns:
            conn.execute("ALTER TABLE device_software ADD COLUMN install_date TEXT NOT NULL DEFAULT ''")
        if "scope" not in software_columns:
            conn.execute("ALTER TABLE device_software ADD COLUMN scope TEXT NOT NULL DEFAULT ''")

        # Additive 0.4.0 migration: keep the endpoint hostname untouched and store
        # administrator-facing metadata separately.
        device_columns = {row["name"] for row in conn.execute("PRAGMA table_info(devices)").fetchall()}
        if "display_name" not in device_columns:
            conn.execute("ALTER TABLE devices ADD COLUMN display_name TEXT NOT NULL DEFAULT ''")
        if "department" not in device_columns:
            conn.execute("ALTER TABLE devices ADD COLUMN department TEXT NOT NULL DEFAULT ''")
        if "cpu_seen" not in device_columns:
            conn.execute("ALTER TABLE devices ADD COLUMN cpu_seen INTEGER NOT NULL DEFAULT 0")
        if "ram_seen" not in device_columns:
            conn.execute("ALTER TABLE devices ADD COLUMN ram_seen INTEGER NOT NULL DEFAULT 0")
        # Restore availability flags from real telemetry already present in older databases.
        conn.execute("UPDATE devices SET cpu=(SELECT cpu_percent FROM device_telemetry WHERE device_id=devices.id),cpu_seen=1 WHERE id IN (SELECT device_id FROM device_telemetry WHERE cpu_percent IS NOT NULL)")
        conn.execute("UPDATE devices SET ram=(SELECT ram_percent FROM device_telemetry WHERE device_id=devices.id),ram_seen=1 WHERE id IN (SELECT device_id FROM device_telemetry WHERE ram_percent IS NOT NULL)")
        conn.execute("UPDATE devices SET cpu_seen=1,ram_seen=1 WHERE source='demo'")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                comment TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                body TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                delivered_at TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_device_comments_device ON device_comments(device_id, id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_device_messages_pending ON device_messages(device_id, status, id)")
        for table in ('device_comments','device_messages'):
            if 'author' not in {r['name'] for r in conn.execute(f'PRAGMA table_info({table})')}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN author TEXT NOT NULL DEFAULT ''")
        count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        conn.execute("CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY, name TEXT NOT NULL, department TEXT NOT NULL DEFAULT '', UNIQUE(name,department))")
        conn.execute("CREATE TABLE IF NOT EXISTS chains(id TEXT PRIMARY KEY, room_id TEXT NOT NULL REFERENCES rooms(id), name TEXT NOT NULL, UNIQUE(room_id,name))")
        for column, definition in [("room_id","TEXT REFERENCES rooms(id)"),("chain_id","TEXT REFERENCES chains(id)"),("chain_position","INTEGER NOT NULL DEFAULT 0")]:
            if column not in device_columns:
                conn.execute(f"ALTER TABLE devices ADD COLUMN {column} {definition}")
        software_catalog.init(conn)
        security_policy.init(conn)
        reporting.init(conn)
        if count == 0 and SEED_DEMO.get():
            seed_demo_data(conn)


def seed_demo_data(conn: sqlite3.Connection) -> None:
    """Seed clearly marked demo records so the UI is useful on first launch."""
    now = utc_now()
    devices = [
        ("demo-001", "WS-FIN-014", "Dell", "m.kuznetsov", "Windows", "Windows 11 Pro 23H2", "online", "192.168.10.24", 18, 62, "low", "DL-4982-FN", "Office · Floor 2", "demo"),
        ("demo-002", "WS-DEV-008", "HP", "a.ivanova", "Windows", "Windows 11 Pro 24H2", "online", "192.168.10.38", 74, 81, "medium", "HP-2215-DEV", "Office · Floor 3", "demo"),
        ("demo-003", "LAP-SALES-03", "Lenovo", "i.petrov", "Windows", "Windows 10 Enterprise 22H2", "warning", "192.168.10.51", 9, 43, "high", "LN-9921-SL", "Remote", "demo"),
        ("demo-004", "WS-HR-002", "Dell", "e.smirnova", "Windows", "Windows 11 Pro 23H2", "online", "192.168.10.62", 22, 58, "low", "DL-1143-HR", "Office · Floor 2", "demo"),
        ("demo-005", "SRV-FILE-01", "Microsoft", "SYSTEM", "Windows", "Windows Server 2022", "online", "192.168.10.10", 31, 67, "medium", "MS-7780-SRV", "Server room", "demo"),
        ("demo-006", "WS-LEGAL-004", "HP", "n.volkova", "Windows", "Windows 11 Pro 23H2", "offline", "192.168.10.73", 0, 0, "low", "HP-4400-LG", "Office · Floor 1", "demo"),
        ("demo-007", "LAP-DESIGN-09", "Apple", "k.morozova", "macOS", "macOS Sonoma 14.7", "online", "192.168.10.104", 28, 54, "low", "AP-22D9-DS", "Office · Floor 3", "demo"),
        ("demo-008", "VM-LAB-01", "Generic", "devops", "Ubuntu", "Ubuntu 24.04 LTS", "online", "192.168.10.140", 14, 37, "medium", "VM-9001-LX", "Lab", "demo"),
    ]
    conn.executemany(
        """INSERT INTO devices(id,hostname,vendor,username,os_family,os_version,status,ip,cpu,ram,threat,serial,location,source,last_seen,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        [(*d, now, now, now) for d in devices],
    )
    conn.execute("UPDATE devices SET cpu_seen=1,ram_seen=1 WHERE source='demo'")
    alerts = [
        ("ALT-0005", "critical", "Suspicious PowerShell execution", "WS-OPS-001", "Microsoft", "10:42", "Demo event: unusual PowerShell process chain. Not a real detection.", "Open", "demo"),
        ("ALT-0004", "high", "Disk space critically low", "LAP-SALES-03", "Lenovo", "10:31", "System drive below 10% free space.", "Open", "demo"),
        ("ALT-0003", "medium", "High memory usage", "WS-DEV-008", "HP", "09:58", "RAM usage above the demonstration threshold.", "Investigating", "demo"),
        ("ALT-0002", "medium", "No heartbeat received", "WS-LEGAL-004", "HP", "09:12", "No heartbeat received for more than three hours.", "Open", "demo"),
        ("ALT-0001", "low", "Inventory updated", "WS-FIN-014", "Dell", "08:45", "Demo inventory snapshot received.", "Closed", "demo"),
    ]
    conn.executemany(
        "INSERT INTO alerts(id,level,title,device,vendor,event_time,description,state,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
        [(*a, now) for a in alerts],
    )
    software = [
        ("Microsoft Edge", "131.0.2903.112", "Microsoft", "low", ["demo-001", "demo-002", "demo-004", "demo-005"]),
        ("Google Chrome", "131.0.6778.205", "Google", "low", ["demo-001", "demo-002", "demo-003", "demo-004"]),
        ("7-Zip", "24.09", "7-Zip", "low", ["demo-001", "demo-002", "demo-003"]),
        ("OpenVPN Connect", "3.5.0", "OpenVPN", "medium", ["demo-003", "demo-007"]),
        ("Unknown Remote Tool", "1.0.0", "Unknown", "high", ["demo-003"]),
    ]
    for name, version, publisher, risk, device_ids in software:
        cur = conn.execute(
            "INSERT INTO software(name,version,publisher,risk) VALUES(?,?,?,?)",
            (name, version, publisher, risk),
        )
        software_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO device_software(device_id,software_id,installed_at) VALUES(?,?,?)",
            [(device_id, software_id, now) for device_id in device_ids],
        )
    events = [
        ("critical", "Security event created", "WS-OPS-001", "Suspicious PowerShell activity (demo)."),
        ("low", "Inventory updated", "WS-FIN-014", "Software inventory snapshot received (demo)."),
        ("medium", "Device offline", "WS-LEGAL-004", "No heartbeat received (demo)."),
        ("low", "Heartbeat received", "VM-LAB-01", "Demo endpoint responded."),
    ]
    conn.executemany(
        "INSERT INTO activity(level,title,device,description,created_at) VALUES(?,?,?,?,?)",
        [(*e, now) for e in events],
    )


def row_to_device(row: sqlite3.Row) -> dict:
    last_seen = row["last_seen"] or ""
    return {
        "id": row["id"], "host": row["hostname"], "displayName": row["display_name"],
        "department": row["department"], "roomId": row["room_id"], "chainId": row["chain_id"], "chainPosition": row["chain_position"], "vendor": row["vendor"],
        "user": row["username"], "os": row["os_family"], "osVersion": row["os_version"],
        "status": row["status"], "ip": row["ip"],
        "cpu": row["cpu"] if row["cpu_seen"] else None,
        "ram": row["ram"] if row["ram_seen"] else None,
        "threat": row["threat"], "serial": row["serial"], "location": row["location"],
        "source": row["source"], "lastSeen": last_seen,
    }


def stale_agent_status(conn: sqlite3.Connection) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=STALE_AFTER_SECONDS)
    rows = conn.execute(
        "SELECT d.id,d.hostname,d.last_seen FROM devices d JOIN agents a ON a.device_id=d.id WHERE d.status='online'"
    ).fetchall()
    for row in rows:
        last_seen = parse_time(row["last_seen"])
        if last_seen and last_seen < cutoff:
            conn.execute("UPDATE devices SET status='offline',updated_at=? WHERE id=?", (utc_now(), row["id"]))
            add_activity(conn, "medium", "Agent heartbeat timed out", row["hostname"], "No heartbeat received within the 120-second test window.")


def get_devices(query: str = "", status: str = "all") -> list[dict]:
    with db_connect() as conn:
        stale_agent_status(conn)
        sql = "SELECT * FROM devices WHERE 1=1"
        params: list[str] = []
        if status in ("online", "offline", "warning"):
            sql += " AND status=?"
            params.append(status)
        if query:
            pattern = f"%{query[:120]}%"
            sql += " AND (hostname LIKE ? OR display_name LIKE ? OR department LIKE ? OR username LIKE ? OR ip LIKE ? OR os_version LIKE ?)"
            params.extend([pattern] * 6)
        sql += " ORDER BY CASE source WHEN 'local-collector' THEN 0 WHEN 'agent-simulator' THEN 1 WHEN 'agent' THEN 2 ELSE 3 END, hostname"
        return [row_to_device(r) for r in conn.execute(sql, params).fetchall()]


def get_alerts() -> list[dict]:
    with db_connect() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY created_at DESC,id DESC").fetchall()
        return [{
            "id": r["id"], "level": r["level"], "title": r["title"], "device": r["device"],
            "vendor": r["vendor"], "time": r["event_time"], "desc": r["description"], "state": r["state"],
            "source": r["source"],
        } for r in rows]


def get_software() -> list[dict]:
    with db_connect() as conn:
        rows = conn.execute(
            """SELECT s.name,s.version,s.publisher,s.risk,COUNT(DISTINCT ds.device_id) AS devices
               FROM software s JOIN device_software ds ON ds.software_id=s.id
               GROUP BY s.id ORDER BY s.name COLLATE NOCASE"""
        ).fetchall()
        return [dict(r) for r in rows]


def get_activity() -> list[dict]:
    with db_connect() as conn:
        rows = conn.execute("SELECT * FROM activity ORDER BY id DESC LIMIT 100").fetchall()
        result = []
        for r in rows:
            created = parse_time(r["created_at"])
            display_time = created.astimezone().strftime("%H:%M:%S") if created else r["created_at"]
            result.append({
                "level": r["level"], "title": r["title"], "device": r["device"],
                "desc": r["description"], "time": display_time,
            })
        return result


def get_device_details(device_id: str) -> dict | None:
    with db_connect() as conn:
        device_row = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        if not device_row:
            return None
        hardware_row = conn.execute("SELECT data_json,updated_at FROM device_hardware WHERE device_id=?", (device_id,)).fetchone()
        telemetry_row = conn.execute("SELECT * FROM device_telemetry WHERE device_id=?", (device_id,)).fetchone()
        software_rows = conn.execute(
            """SELECT s.name,s.version,s.publisher,s.risk,ds.installed_at,ds.install_date,ds.scope
               FROM device_software ds JOIN software s ON s.id=ds.software_id
               WHERE ds.device_id=? ORDER BY s.name COLLATE NOCASE""",
            (device_id,),
        ).fetchall()
        history_rows = conn.execute(
            "SELECT * FROM telemetry_history WHERE device_id=? ORDER BY id DESC LIMIT 360",
            (device_id,),
        ).fetchall()
        comment_rows = conn.execute(
            "SELECT id,comment,created_at,author FROM device_comments WHERE device_id=? ORDER BY id DESC LIMIT 100",
            (device_id,),
        ).fetchall()
        message_rows = conn.execute(
            "SELECT id,body,status,created_at,delivered_at,author FROM device_messages WHERE device_id=? ORDER BY id DESC LIMIT 100",
            (device_id,),
        ).fetchall()
        agent_registered = conn.execute(
            "SELECT 1 FROM agents WHERE device_id=? LIMIT 1", (device_id,)
        ).fetchone() is not None
        hardware = None
        if hardware_row:
            try:
                hardware = json.loads(hardware_row["data_json"])
                hardware["_updated_at"] = hardware_row["updated_at"]
            except json.JSONDecodeError:
                hardware = None
        return {
            "device": row_to_device(device_row),
            "hardware": hardware,
            "telemetry": dict(telemetry_row) if telemetry_row else None,
            "software": [dict(r) for r in software_rows],
            "history": [dict(r) for r in history_rows],
            "comments": [dict(r) for r in comment_rows],
            "messages": [dict(r) for r in message_rows],
            "agent_registered": agent_registered,
        }


def get_agent_fleet() -> dict:
    now = datetime.now(timezone.utc)
    def freshness(value, limit):
        stamp = parse_time(value)
        if not stamp: return 'never'
        age = (now - stamp).total_seconds()
        return 'current' if 0 <= age <= limit else 'stale'
    def version_state(value):
        if not value: return 'unknown'
        observed = tuple(map(int, value.split('.')))
        target = tuple(map(int, AGENT_TARGET_VERSION.split('.')))
        return 'current' if observed == target else 'outdated' if observed < target else 'newer'
    with db_connect() as conn:
        rows = conn.execute('''SELECT d.id,d.hostname,d.display_name,d.department,d.source,d.ip,
          a.device_id AS registered,a.created_at AS enrolled_at,a.last_seen AS contact_at,
          a.reported_version,a.reported_mode,a.reported_at,
          h.updated_at AS hardware_at,t.collected_at AS telemetry_at,
          s.scanned_at AS software_at,sec.observed_at AS security_at
          FROM devices d LEFT JOIN agents a ON a.device_id=d.id
          LEFT JOIN device_hardware h ON h.device_id=d.id
          LEFT JOIN device_telemetry t ON t.device_id=d.id
          LEFT JOIN software_scans s ON s.device_id=d.id
          LEFT JOIN security_snapshots sec ON sec.device_id=d.id
          WHERE d.source NOT IN ('demo','agent-simulator') ORDER BY d.hostname COLLATE NOCASE''').fetchall()
    items=[]
    for r in rows:
        item=dict(r)
        item['registered']=bool(item['registered'])
        item['connection']='unregistered' if not item['registered'] else 'online' if freshness(item['contact_at'],120)=='current' else 'offline'
        item['version_state']=version_state(item['reported_version'])
        item['telemetry_state']=freshness(item['telemetry_at'],120)
        item['software_state']=freshness(item['software_at'],86400)
        item['security_state']=freshness(item['security_at'],900)
        items.append(item)
    return {'items':items,'target_version':AGENT_TARGET_VERSION,'observed_at':now.isoformat(),
            'thresholds_seconds':{'contact':120,'telemetry':120,'software':86400,'security':900}}


def get_overview() -> dict:
    devices = get_devices()
    alerts = get_alerts()
    return {
        "devices_total": len(devices),
        "online": sum(d["status"] == "online" for d in devices),
        "offline": sum(d["status"] == "offline" for d in devices),
        "attention": sum(d["status"] == "warning" for d in devices),
        "open_alerts": sum(a["state"] != "Closed" for a in alerts),
        "demo_devices": sum(d["source"] == "demo" for d in devices),
        "connected_test_agents": sum(d["source"] in ("agent-simulator", "local-collector") and d["status"] == "online" for d in devices),
    }


def clean_text(value, field: str, default: str = "", max_len: int = 180, required: bool = False) -> str:
    if value is None:
        value = default
    if not isinstance(value, (str, int, float)):
        raise ValueError(f"{field} must be a string")
    result = str(value).strip()
    if required and not result:
        raise ValueError(f"{field} is required")
    if len(result) > max_len:
        raise ValueError(f"{field} is too long (max {max_len})")
    return result


def bounded_percent(value, field: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be an integer from 0 to 100")
    if not 0 <= number <= 100:
        raise ValueError(f"{field} must be between 0 and 100")
    return number


def validated_ip(value: str) -> str:
    value = clean_text(value, "ip", max_len=64)
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("ip must be a valid IPv4 or IPv6 address")


def optional_number(value, field: str, minimum: float, maximum: float, integer: bool = False):
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be numeric")
    if number != number or number in (float("inf"), float("-inf")) or not minimum <= number <= maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}")
    return int(number) if integer else number


def bearer_token(handler: BaseHTTPRequestHandler) -> str | None:
    value = handler.headers.get("Authorization", "")
    if not value.startswith("Bearer "):
        return None
    token = value[7:].strip()
    return token if 20 <= len(token) <= 256 else None


def authenticate_agent(handler: BaseHTTPRequestHandler) -> sqlite3.Row | None:
    token = bearer_token(handler)
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db_connect() as conn:
        row = conn.execute(
            "SELECT a.device_id,d.hostname,d.vendor FROM agents a JOIN devices d ON d.id=a.device_id WHERE a.token_hash=?",
            (digest,),
        ).fetchone()
        return row


def json_response(handler: BaseHTTPRequestHandler, payload: dict | list, status: int = 200) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    if getattr(handler,"session_cookie",None) is not None:
        handler.send_header("Set-Cookie",handler.session_cookie)
    handler.end_headers()
    handler.wfile.write(body)


class BastionHandler(BaseHTTPRequestHandler):
    server_version = f"BASTION/{VERSION}"

    def log_message(self, fmt: str, *args) -> None:
        print("[BASTION] " + (fmt % args))

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        super().end_headers()

    def read_json(self) -> dict:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length <= 0 or length > MAX_BODY_BYTES:
            raise ValueError("request body is empty or too large")
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("request body must be valid UTF-8 JSON")
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    def local_request(self):
        host=self.headers.get("Host", "")
        port=self.server.server_address[1]
        if getattr(self.server, 'agent_only', False):
            return host==f"{self.server.server_address[0]}:{port}" and not self.headers.get('Origin') and not self.headers.get('Cookie')
        allowed={f"127.0.0.1:{port}", f"localhost:{port}"}
        if port==80: allowed.update({"localhost","127.0.0.1"})
        origin=self.headers.get("Origin")
        return host in allowed and (not origin or origin=="http://"+host)

    def set_session(self, token):
        self.session_cookie=f"{accounts.COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={accounts.TTL if token else 0}"

    def tenant_call(self, company, fn):
        ctx=ACTIVE_DB.set(accounts.company_path(DB_PATH,company))
        seed=SEED_DEMO.set(bool(company['legacy']))
        try: return fn()
        finally: SEED_DEMO.reset(seed); ACTIVE_DB.reset(ctx)

    def account_state(self):
        s=accounts.session(DB_PATH,self)
        return {"authenticated":bool(s),"username":s['username'] if s else None,"companies":s['companies'] if s else [],"company":s['company'] if s else None}

    def do_GET(self):
        if getattr(self.server, 'agent_only', False) and urlparse(self.path).path not in AGENT_GET:
            return json_response(self, {'error':'agent_listener_only'}, 403)
        if not self.local_request(): return json_response(self,{"error":"local_only"},403)
        path=urlparse(self.path).path
        if path=="/api/v1/auth/session": return json_response(self,self.account_state())
        if path=="/api/v1/health" or not path.startswith('/api/'): return self.route_get()
        if path.startswith('/api/v1/test-agent/'):
            company=accounts.company_by_agent(DB_PATH,bearer_token(self))
            if not company: return json_response(self,{"error":"unauthorized"},401)
            return self.tenant_call(company,self.route_get)
        session=accounts.session(DB_PATH,self)
        if not session: return json_response(self,{"error":"login_required"},401)
        if not session['company']: return json_response(self,{"error":"company_required"},403)
        expected=self.headers.get('X-BASTION-Company')
        if expected and expected!=session['company_id']: return json_response(self,{"error":"workspace_changed","message":"Refresh the page to continue in the active company."},409)
        if path=='/api/v1/company/agent-keys':
            if session['company']['role']!='owner': return json_response(self,{'error':'forbidden'},403)
            try: return json_response(self,accounts.list_agent_keys(DB_PATH,session))
            except PermissionError: return json_response(self,{'error':'forbidden'},403)
        if path=='/api/v1/company/team':
            if session['company']['role']!='owner': return json_response(self,{'error':'forbidden'},403)
            try: return json_response(self,accounts.team(DB_PATH,session))
            except PermissionError: return json_response(self,{'error':'forbidden'},403)
        return self.tenant_call(session['company'],self.route_get)

    def do_POST(self):
        if getattr(self.server, 'agent_only', False) and urlparse(self.path).path not in AGENT_POST:
            # Drain a bounded request body before closing TLS, avoiding a TCP reset
            # that can hide the intended rejection response from a client.
            try: length=int(self.headers.get('Content-Length','0'))
            except ValueError: length=0
            if 0 < length <= MAX_BODY_BYTES: self.rfile.read(length)
            return json_response(self, {'error':'agent_listener_only'}, 403)
        if not self.local_request(): return json_response(self,{"error":"local_only"},403)
        if self.headers.get_content_type()!='application/json': return json_response(self,{"error":"json_required"},415)
        path=urlparse(self.path).path
        try:
            payload=self.read_json()
            if path in ('/api/v1/auth/register','/api/v1/auth/login'):
                token=(accounts.register if path.endswith('/register') else accounts.login)(DB_PATH,payload.get('username'),payload.get('password'))
                if not token: return json_response(self,{"error":"invalid_credentials","message":"Incorrect credentials or too many attempts."},401)
                accounts.logout(DB_PATH,self)
                self.set_session(token); return json_response(self,{"ok":True})
            if path=='/api/v1/test-agent/enroll':
                claim = accounts.claim_agent_key(DB_PATH, payload.get('enrollment_key'))
                if claim:
                    self.agent_key_claim = claim
                    try:
                        return self.tenant_call(claim['company'], lambda:self.route_post(payload))
                    finally:
                        accounts.release_agent_key(DB_PATH, claim)
                # Backward compatibility for already-issued 0.11 company-wide keys.
                company=accounts.company_by_key(DB_PATH,payload.get('enrollment_key'))
                if not company: return json_response(self,{"error":"invalid_enrollment_key"},401)
                return self.tenant_call(company,lambda:self.route_post(payload))
            if path.startswith('/api/v1/test-agent/'):
                company=accounts.company_by_agent(DB_PATH,bearer_token(self))
                if not company: return json_response(self,{"error":"unauthorized"},401)
                return self.tenant_call(company,lambda:self.route_post(payload))
            session=accounts.session(DB_PATH,self)
            if not session: return json_response(self,{"error":"login_required"},401)
            if path=='/api/v1/auth/logout':
                accounts.logout(DB_PATH,self); self.set_session(''); return json_response(self,{"ok":True})
            if path=='/api/v1/company/create':
                company=accounts.create_company(DB_PATH,session,payload.get('name'))
                self.tenant_call(company,initialize_database)
                return json_response(self,{"ok":True,"company":company},201)
            if path=='/api/v1/company/select':
                if not accounts.select_company(DB_PATH,session,payload.get('company_id')): return json_response(self,{"error":"company_not_found"},404)
                return json_response(self,{"ok":True})
            if path=='/api/v1/company/join':
                return json_response(self,{'ok':True,**accounts.join_company(DB_PATH,session,payload.get('code'))})
            if not session['company']: return json_response(self,{"error":"company_required"},403)
            if self.headers.get('X-BASTION-Company')!=session['company_id']: return json_response(self,{"error":"workspace_changed","message":"Refresh the page to continue in the active company."},409)
            role=session['company']['role']
            owner_paths={'/api/v1/company/enrollment-key','/api/v1/company/agent-key','/api/v1/company/agent-key/revoke','/api/v1/company/legacy-key/disable','/api/v1/device/revoke-agent','/api/v1/company/invite','/api/v1/company/member/role','/api/v1/company/member/remove','/api/v1/company/invite/revoke'}
            admin_paths={'/api/v1/organization/room','/api/v1/organization/chain','/api/v1/device/update','/api/v1/software/policy','/api/v1/security/policy'}
            operator_paths={'/api/v1/device/comment','/api/v1/device/message'}
            if path in owner_paths: permitted=role=='owner'
            elif path in admin_paths: permitted=role in ('owner','admin')
            elif path in operator_paths: permitted=role in ('owner','admin','operator')
            else: return json_response(self,{'error':'not_found'},404)
            if not permitted: return json_response(self,{'error':'forbidden','message':'Your role does not permit this action.'},403)
            if path=='/api/v1/company/enrollment-key': return json_response(self,{'key':accounts.rotate_key(DB_PATH,session)})
            if path=='/api/v1/company/agent-key': return json_response(self,accounts.issue_agent_key(DB_PATH,session),201)
            if path=='/api/v1/company/agent-key/revoke':
                if not accounts.revoke_agent_key(DB_PATH,session,payload.get('id')):
                    return json_response(self,{'error':'key_not_pending'},409)
                return json_response(self,{'ok':True})
            if path=='/api/v1/company/legacy-key/disable':
                accounts.disable_legacy_key(DB_PATH,session)
                return json_response(self,{'ok':True})
            if path=='/api/v1/company/invite': return json_response(self,accounts.invite(DB_PATH,session,payload.get('username'),payload.get('role')),201)
            if path=='/api/v1/company/member/role':
                accounts.change_member(DB_PATH,session,payload.get('user_id'),accounts.role_value(payload.get('role')));return json_response(self,{'ok':True})
            if path=='/api/v1/company/member/remove':
                accounts.change_member(DB_PATH,session,payload.get('user_id'));return json_response(self,{'ok':True})
            if path=='/api/v1/company/invite/revoke':
                accounts.revoke_invite(DB_PATH,session,payload.get('id'));return json_response(self,{'ok':True})
            self.actor=session['username']
            return self.tenant_call(session['company'],lambda:self.route_post(payload))
        except PermissionError: return json_response(self,{"error":"forbidden"},403)
        except ValueError as exc: return json_response(self,{"error":"bad_request","message":str(exc)},400)
        except Exception as exc:
            print(f"[BASTION] Request error: {type(exc).__name__}")
            return json_response(self,{"error":"internal_error"},500)

    def route_get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/v1/health":
            return json_response(self, {"status": "ok", "product": "BASTION", "version": VERSION, "mode": "lan-agent-tls" if getattr(self.server,"agent_only",False) else "local-mvp", "agent_network": getattr(self.server,"agent_network",None), "database": "sqlite", "agent_protocol": "test-only-v1"})
        if path == "/api/v1/agents":
            return json_response(self,get_agent_fleet())
        if path == "/api/v1/organization":
            return self.organization()
        if path == "/api/v1/overview":
            return json_response(self, get_overview())
        if path == "/api/v1/devices":
            query = parse_qs(parsed.query)
            items = get_devices(query.get("q", [""])[0], query.get("status", ["all"])[0])
            return json_response(self, {"items": items, "count": len(items)})
        if path in ("/api/v1/reports", "/api/v1/reports/export"):
            query = parse_qs(parsed.query)
            days = query.get('days',['7'])[0]
            if days not in ('1','7','30'):
                return json_response(self,{'error':'invalid_period'},400)
            # Require the explicit workspace header for sensitive report downloads.
            if not self.headers.get('X-BASTION-Company'):
                return json_response(self,{'error':'workspace_required'},400)
            now=utc_now()
            try:
                with db_connect() as conn:
                    conn.execute('BEGIN')
                    if path.endswith('/export'):
                        kind=query.get('kind',[''])[0]
                        data=reporting.export(conn,now,int(days),kind)
                    else:
                        return json_response(self,reporting.summary(conn,now,int(days)))
                self.send_response(200)
                self.send_header('Content-Type','text/csv; charset=utf-8')
                self.send_header('Cache-Control','no-store')
                self.send_header('Content-Disposition',f'attachment; filename="bastion-{kind}-{now[:10]}.csv"')
                self.send_header('Content-Length',str(len(data)))
                self.end_headers();self.wfile.write(data);return
            except reporting.ExportTooLarge as e:
                return json_response(self,{'error':'export_too_large','message':str(e)},413)
            except ValueError as e:
                return json_response(self,{'error':'bad_request','message':str(e)},400)
        if path == "/api/v1/security":
            with db_connect() as conn:
                return json_response(self, security_policy.overview(conn,utc_now()))
        if path == "/api/v1/alerts":
            items = get_alerts()
            return json_response(self, {"items": items, "count": len(items)})
        if path in ("/api/v1/software/catalog", "/api/v1/software/detail", "/api/v1/software/history"):
            query = parse_qs(parsed.query)
            source = query.get("source", ["real"])[0]
            if source not in ('real','test','all'):
                return json_response(self, {'error':'invalid_source'},400)
            with db_connect() as conn:
                if path.endswith('/catalog'):
                    return json_response(self, software_catalog.catalog(conn,source))
                if path.endswith('/history'):
                    return json_response(self, {'items':software_catalog.history(conn,source)})
                fid=query.get('id',[''])[0]
                if len(fid)!=64 or any(c not in '0123456789abcdef' for c in fid):
                    return json_response(self,{'error':'invalid_id'},400)
                item=software_catalog.catalog(conn,source,fid)
                return json_response(self,item if item else {'error':'software_not_found'},200 if item else 404)
        if path == "/api/v1/software":
            items = get_software()
            return json_response(self, {"items": items, "count": len(items)})
        if path == "/api/v1/device":
            device_id = parse_qs(parsed.query).get("id", [""])[0]
            if not device_id or len(device_id) > 128:
                return json_response(self, {"error": "device_id_required"}, 400)
            details = get_device_details(device_id)
            if details is None:
                return json_response(self, {"error": "device_not_found"}, 404)
            return json_response(self, details)
        if path == "/api/v1/activity":
            items = get_activity()
            return json_response(self, {"items": items, "count": len(items)})
        if path == "/api/v1/test-agent/messages":
            return self.agent_pending_messages()
        if path == "/api/v1/contract":
            return json_response(self, {
                "name": "BASTION Test Agent API", "version": "test-only-v1", "not_compatible_with_legacy_agent_until_verified": True,
                "enroll": {"method": "POST", "path": "/api/v1/test-agent/enroll", "body": ["one-time enrollment_key", "hostname", "vendor", "username", "os_family", "os_version", "ip", "serial", "location", "agent_type"]},
                "heartbeat": {"method": "POST", "path": "/api/v1/test-agent/heartbeat", "auth": "Authorization: Bearer <token>", "body": ["cpu", "ram", "ip"]},
                "inventory": {"method": "POST", "path": "/api/v1/test-agent/inventory", "auth": "Authorization: Bearer <token>", "body": ["items: [{name,version,publisher,risk,install_date,scope}]"]},
                "hardware": {"method": "POST", "path": "/api/v1/test-agent/hardware", "auth": "Authorization: Bearer <token>", "body": ["hardware: {...}"]},
                "telemetry": {"method": "POST", "path": "/api/v1/test-agent/telemetry", "auth": "Authorization: Bearer <token>", "body": ["cpu_percent", "ram_percent", "ram_used_bytes", "ram_total_bytes", "cpu_temp_c", "gpu_percent", "gpu_temp_c", "disk_read_bytes_sec", "disk_write_bytes_sec", "network_in_bytes_sec", "network_out_bytes_sec", "uptime_seconds", "sensor_provider", "sensor_status"]},
                "finding": {"method": "POST", "path": "/api/v1/test-agent/finding", "auth": "Authorization: Bearer <token>", "body": ["title", "level", "description"]},
                "note": "This prototype contract is for the included Python local collector and simulator only. It is not the recovered C++ Agent/Core protocol. Do not change or point the recovered C++ Agent at it until its real CoreClient.cpp paths and payloads are inspected and mapped.",
            })
        if path.startswith("/api/"):
            return json_response(self, {"error": "not_found"}, 404)
        return self.serve_static(path)

    def route_post(self, payload) -> None:
        path = urlparse(self.path).path
        try:
            if path == "/api/v1/test-agent/security":
                agent=authenticate_agent(self)
                if not agent: return json_response(self,{'error':'unauthorized'},401)
                with db_connect() as conn:
                    security_policy.ingest(conn,agent['device_id'],payload.get('controls'),utc_now())
                return json_response(self,{'ok':True})
            if path == "/api/v1/security/policy":
                with db_connect() as conn:
                    security_policy.update(conn,payload.get('control'),payload.get('enabled'),payload.get('severity'),self.actor,utc_now())
                    add_activity(conn,'info','Security policy updated','Company',f"{self.actor}: {payload['control']} enabled={payload['enabled']} severity={payload['severity']}")
                return json_response(self,{'ok':True})
            if path == "/api/v1/software/policy":
                fid=clean_text(payload.get('id'),'id',max_len=64,required=True)
                policy=clean_text(payload.get('policy'),'policy',max_len=20,required=True)
                version=clean_text(payload.get('approved_version'),'approved_version',max_len=100)
                note=clean_text(payload.get('note'),'note',max_len=1000)
                with db_connect() as conn:
                    if not software_catalog.update_policy(conn,fid,policy,version,note,self.actor,utc_now()):
                        return json_response(self,{'error':'software_not_found'},404)
                    add_activity(conn,'info','Software policy updated','Company',f'{self.actor}: {policy}; expected version {version or "not set"}; package {fid[:12]}')
                return json_response(self,{'ok':True})
            if path == "/api/v1/device/revoke-agent": return self.revoke_agent(payload)
            if path == "/api/v1/organization/room": return self.create_room(payload)
            if path == "/api/v1/organization/chain": return self.create_chain(payload)
            if path == "/api/v1/test-agent/enroll":
                return self.enroll_agent(payload)
            if path == "/api/v1/test-agent/heartbeat":
                return self.agent_heartbeat(payload)
            if path == "/api/v1/test-agent/inventory":
                return self.agent_inventory(payload)
            if path == "/api/v1/test-agent/hardware":
                return self.agent_hardware(payload)
            if path == "/api/v1/test-agent/telemetry":
                return self.agent_telemetry(payload)
            if path == "/api/v1/test-agent/finding":
                return self.agent_finding(payload)
            if path == "/api/v1/device/update":
                return self.update_device_metadata(payload)
            if path == "/api/v1/device/comment":
                return self.add_device_comment(payload)
            if path == "/api/v1/device/message":
                return self.send_device_message(payload)
            if path == "/api/v1/test-agent/messages/ack":
                return self.acknowledge_agent_message(payload)
            return json_response(self, {"error": "not_found"}, 404)
        except ValueError as exc:
            return json_response(self, {"error": "bad_request", "message": str(exc)}, 400)
        except Exception as exc:  # Keep a bad request from crashing the local MVP server.
            print(f"[BASTION] Internal error: {type(exc).__name__}: {exc}")
            return json_response(self, {"error": "internal_error"}, 500)

    def revoke_agent(self,payload):
        device_id=clean_text(payload.get('device_id'),'device_id',max_len=128,required=True)
        with db_connect() as conn:
            row=conn.execute('SELECT hostname FROM devices WHERE id=?',(device_id,)).fetchone()
            if not row: return json_response(self,{'error':'device_not_found'},404)
            conn.execute('DELETE FROM agents WHERE device_id=?',(device_id,))
            conn.execute("UPDATE devices SET status='offline' WHERE id=?",(device_id,))
            add_activity(conn,'low','Agent credential revoked',row['hostname'],'Owner revoked the credential; new enrollment required.')
        return json_response(self,{'ok':True})

    def organization(self):
        with db_connect() as conn:
            rooms=[dict(r) for r in conn.execute('SELECT * FROM rooms ORDER BY department,name')]
            chains=[dict(r) for r in conn.execute('SELECT * FROM chains ORDER BY name')]
        return json_response(self,{'rooms':rooms,'chains':chains})

    def create_room(self,payload):
        name=clean_text(payload.get('name'),'name',max_len=100,required=True)
        department=clean_text(payload.get('department'),'department',max_len=80)
        rid=secrets.token_hex(12)
        with db_connect() as conn:
            try: conn.execute('INSERT INTO rooms VALUES(?,?,?)',(rid,name,department))
            except sqlite3.IntegrityError: raise ValueError('Room already exists in this department.')
        return json_response(self,{'ok':True,'id':rid},201)

    def create_chain(self,payload):
        name=clean_text(payload.get('name'),'name',max_len=100,required=True)
        room_id=clean_text(payload.get('room_id'),'room_id',max_len=128,required=True)
        cid=secrets.token_hex(12)
        with db_connect() as conn:
            if not conn.execute('SELECT 1 FROM rooms WHERE id=?',(room_id,)).fetchone(): raise ValueError('Select an existing room.')
            try: conn.execute('INSERT INTO chains VALUES(?,?,?)',(cid,room_id,name))
            except sqlite3.IntegrityError: raise ValueError('Chain already exists in this room.')
        return json_response(self,{'ok':True,'id':cid},201)

    def update_device_metadata(self, payload: dict) -> None:
        device_id = clean_text(payload.get("device_id"), "device_id", max_len=128, required=True)
        display_name = clean_text(payload.get("display_name"), "display_name", max_len=128)
        department = clean_text(payload.get("department"), "department", max_len=80)
        now = utc_now()
        with db_connect() as conn:
            row = conn.execute("SELECT hostname FROM devices WHERE id=?", (device_id,)).fetchone()
            if not row:
                return json_response(self, {"error": "device_not_found"}, 404)
            previous=conn.execute("SELECT room_id,chain_id,chain_position FROM devices WHERE id=?",(device_id,)).fetchone()
            room_id=payload.get('room_id',previous['room_id']) or None
            chain_id=payload.get('chain_id',previous['chain_id']) or None
            if any(v is not None and (not isinstance(v,str) or len(v)>128) for v in (room_id,chain_id)): raise ValueError('Invalid room or chain identifier.')
            position=payload.get('chain_position',previous['chain_position'])
            if not isinstance(position,int) or isinstance(position,bool) or not 0<=position<=100000: raise ValueError('Position must be an integer from 0 to 100000.')
            if room_id:
                room=conn.execute('SELECT * FROM rooms WHERE id=?',(room_id,)).fetchone()
                if not room: raise ValueError('Unknown room.')
                department=room['department']
            if chain_id:
                chain=conn.execute('SELECT * FROM chains WHERE id=?',(chain_id,)).fetchone()
                if not chain or chain['room_id']!=room_id: raise ValueError('Chain must belong to selected room.')
            else: position=0
            conn.execute("UPDATE devices SET display_name=?,department=?,room_id=?,chain_id=?,chain_position=?,updated_at=? WHERE id=?",(display_name,department,room_id,chain_id,position,now,device_id))
            label = display_name or row["hostname"]
            add_activity(conn, "low", "Device details updated", label,
                         f"Display name: {display_name or row['hostname']}; department: {department or 'Unassigned'}.")
            updated = conn.execute("SELECT * FROM devices WHERE id=?", (device_id,)).fetchone()
        return json_response(self, {"ok": True, "device": row_to_device(updated)})

    def add_device_comment(self, payload: dict) -> None:
        device_id = clean_text(payload.get("device_id"), "device_id", max_len=128, required=True)
        comment = clean_text(payload.get("comment"), "comment", max_len=2000, required=True)
        now = utc_now()
        with db_connect() as conn:
            row = conn.execute("SELECT hostname,display_name FROM devices WHERE id=?", (device_id,)).fetchone()
            if not row:
                return json_response(self, {"error": "device_not_found"}, 404)
            cursor = conn.execute(
                "INSERT INTO device_comments(device_id,comment,created_at,author) VALUES(?,?,?,?)",
                (device_id, comment, now, self.actor),
            )
            add_activity(conn, "info", "Administrator comment added", row["display_name"] or row["hostname"], comment[:180])
            comment_id = cursor.lastrowid
        return json_response(self, {"ok": True, "comment_id": comment_id, "created_at": now}, 201)

    def send_device_message(self, payload: dict) -> None:
        device_id = clean_text(payload.get("device_id"), "device_id", max_len=128, required=True)
        body = clean_text(payload.get("message"), "message", max_len=1000, required=True)
        now = utc_now()
        with db_connect() as conn:
            device = conn.execute(
                "SELECT id,hostname,display_name FROM devices WHERE id=?", (device_id,)
            ).fetchone()
            if not device:
                return json_response(self, {"error": "device_not_found"}, 404)
            agent = conn.execute("SELECT 1 FROM agents WHERE device_id=? LIMIT 1", (device_id,)).fetchone()
            if not agent:
                return json_response(self, {"error": "agent_not_registered",
                                            "message": "This computer has no registered BASTION endpoint agent."}, 409)
            pending = conn.execute(
                "SELECT COUNT(*) FROM device_messages WHERE device_id=? AND status='pending'",
                (device_id,),
            ).fetchone()[0]
            if pending >= 50:
                return json_response(self, {"error": "message_queue_full",
                                            "message": "This computer already has 50 pending messages."}, 429)
            cursor = conn.execute(
                "INSERT INTO device_messages(device_id,body,status,created_at,author) VALUES(?,?,'pending',?,?)",
                (device_id, body, now, self.actor),
            )
            label = device["display_name"] or device["hostname"]
            add_activity(conn, "info", "Message queued for computer", label, body[:180])
            message_id = cursor.lastrowid
        return json_response(self, {"ok": True, "message_id": message_id, "status": "pending", "created_at": now}, 201)

    def agent_pending_messages(self) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        with db_connect() as conn:
            rows = conn.execute(
                """SELECT id,body,created_at FROM device_messages
                   WHERE device_id=? AND status='pending' ORDER BY id ASC LIMIT 20""",
                (agent["device_id"],),
            ).fetchall()
        return json_response(self, {"items": [dict(row) for row in rows], "count": len(rows)})

    def acknowledge_agent_message(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        message_id = payload.get("message_id")
        try:
            message_id = int(message_id)
        except (TypeError, ValueError):
            raise ValueError("message_id must be an integer")
        if message_id <= 0:
            raise ValueError("message_id must be positive")
        now = utc_now()
        with db_connect() as conn:
            row = conn.execute(
                "SELECT id,status FROM device_messages WHERE id=? AND device_id=?",
                (message_id, agent["device_id"]),
            ).fetchone()
            if not row:
                return json_response(self, {"error": "message_not_found"}, 404)
            if row["status"] == "pending":
                conn.execute(
                    "UPDATE device_messages SET status='delivered',delivered_at=? WHERE id=? AND device_id=?",
                    (now, message_id, agent["device_id"]),
                )
                add_activity(conn, "low", "Message delivered to computer", agent["hostname"],
                             f"Administrator message #{message_id} was displayed by the endpoint agent.")
        return json_response(self, {"ok": True, "message_id": message_id, "status": "delivered"})

    def enroll_agent(self, payload: dict) -> None:
        # Enrollment key has already been resolved to this company by the router.
        hostname = clean_text(payload.get("hostname"), "hostname", max_len=128, required=True)
        if any(ch.isspace() for ch in hostname):
            raise ValueError("hostname must not contain spaces")
        vendor = clean_text(payload.get("vendor"), "vendor", default="Unknown", max_len=100)
        username = clean_text(payload.get("username"), "username", max_len=128)
        os_family = clean_text(payload.get("os_family"), "os_family", default="Windows", max_len=40)
        os_version = clean_text(payload.get("os_version"), "os_version", max_len=160)
        ip = validated_ip(payload.get("ip", ""))
        serial = clean_text(payload.get("serial"), "serial", max_len=128)
        location = clean_text(payload.get("location"), "location", max_len=160)
        agent_type = clean_text(payload.get("agent_type"), "agent_type", default="agent-simulator", max_len=40)
        if agent_type not in ("agent-simulator", "local-collector", "windows-service"):
            raise ValueError("agent_type must be agent-simulator, local-collector or windows-service")
        device_id = "dev-" + secrets.token_hex(8)
        token = secrets.token_urlsafe(32)
        now = utc_now()
        with db_connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT id FROM devices WHERE hostname=? COLLATE NOCASE", (hostname,)).fetchone()
            if existing:
                if conn.execute("SELECT 1 FROM agents WHERE device_id=?",(existing["id"],)).fetchone():
                    return json_response(self,{"error":"hostname_registered","message":"This hostname already has an agent. Keep its saved token or ask the owner to reset it."},409)
                device_id = existing["id"]
                conn.execute(
                    "UPDATE devices SET vendor=?,username=?,os_family=?,os_version=?,status='online',ip=?,serial=?,location=?,source=?,last_seen=?,updated_at=? WHERE id=?",
                    (vendor, username, os_family, os_version, ip, serial, location, agent_type, now, now, device_id),
                )
                conn.execute("DELETE FROM agents WHERE device_id=?", (device_id,))
            else:
                conn.execute(
                    """INSERT INTO devices(id,hostname,vendor,username,os_family,os_version,status,ip,cpu,ram,threat,serial,location,source,last_seen,created_at,updated_at)
                       VALUES(?,?,?,?,?,?, 'online', ?,0,0,'low',?,?, ?,?,?,?)""",
                    (device_id, hostname, vendor, username, os_family, os_version, ip, serial, location, agent_type, now, now, now),
                )
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            conn.execute("INSERT INTO agents(device_id,token_hash,created_at,last_seen) VALUES(?,?,?,?)", (device_id, digest, now, now))
            add_activity(conn, "low", "Test agent enrolled", hostname, "A BASTION endpoint agent registered with the company.")
        claim = getattr(self, "agent_key_claim", None)
        if claim:
            if not accounts.consume_agent_key(DB_PATH, claim, device_id):
                with db_connect() as conn:
                    conn.execute("DELETE FROM agents WHERE device_id=? AND token_hash=?", (device_id, hashlib.sha256(token.encode("utf-8")).hexdigest()))
                    if not existing:
                        conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
                    else:
                        conn.execute("UPDATE devices SET status='offline' WHERE id=?", (device_id,))
                return json_response(self, {"error":"enrollment_key_unavailable","message":"The one-time key could not be consumed. Generate a new device key."}, 409)
            self.agent_key_claim = None
        return json_response(self, {"ok": True, "device_id": device_id, "token": token, "protocol": "test-only-v1", "warning": "This endpoint credential is for the included BASTION Python agent only; it is not the recovered C++ Agent credential."}, 201)

    def agent_heartbeat(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        cpu = None if payload.get("cpu") is None else bounded_percent(payload.get("cpu"), "cpu")
        ram = None if payload.get("ram") is None else bounded_percent(payload.get("ram"), "ram")
        ip = validated_ip(payload.get("ip", ""))
        version=payload.get('agent_version')
        mode=payload.get('agent_mode')
        if version is not None and (not isinstance(version,str) or not re.fullmatch(r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}',version)):
            raise ValueError('agent_version must be a numeric major.minor.patch string')
        if mode is not None and mode not in ('interactive','service'):
            raise ValueError('agent_mode must be interactive or service')
        if (version is None) != (mode is None):
            raise ValueError('agent_version and agent_mode must be reported together')
        now = utc_now()
        with db_connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            if not conn.execute('SELECT 1 FROM agents WHERE device_id=? AND token_hash=?',(agent['device_id'],hashlib.sha256(bearer_token(self).encode()).hexdigest())).fetchone():
                return json_response(self,{'error':'unauthorized'},401)
            conn.execute(
                "UPDATE devices SET status='online',cpu=COALESCE(?,cpu),ram=COALESCE(?,ram),cpu_seen=CASE WHEN ? IS NULL THEN cpu_seen ELSE 1 END,ram_seen=CASE WHEN ? IS NULL THEN ram_seen ELSE 1 END,ip=CASE WHEN ?='' THEN ip ELSE ? END,last_seen=?,updated_at=? WHERE id=?",
                (cpu, ram, cpu, ram, ip, ip, now, now, agent["device_id"]),
            )
            conn.execute("UPDATE agents SET last_seen=?,reported_version=COALESCE(?,reported_version),reported_mode=COALESCE(?,reported_mode),reported_at=CASE WHEN ? IS NULL THEN reported_at ELSE ? END WHERE device_id=?", (now,version,mode,version,now,agent["device_id"]))
        return json_response(self, {"ok": True, "device_id": agent["device_id"], "received_at": now})

    def agent_inventory(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        items = payload.get("items")
        if not isinstance(items, list) or len(items) > 2000:
            raise ValueError("items must be an array with at most 2000 entries")
        now = utc_now()
        accepted = 0
        with db_connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            before = software_catalog.snapshot(conn, agent["device_id"])
            # Each upload is a complete snapshot, so removed applications disappear from this device.
            conn.execute("DELETE FROM device_software WHERE device_id=?", (agent["device_id"],))
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("each inventory item must be an object")
                name = clean_text(item.get("name"), "name", max_len=180, required=True)
                version = clean_text(item.get("version"), "version", max_len=100)
                publisher = clean_text(item.get("publisher"), "publisher", default="Unknown", max_len=160)
                risk = clean_text(item.get("risk"), "risk", default="low", max_len=16)
                if risk not in ("low", "medium", "high", "review"):
                    raise ValueError("risk must be low, medium, high or review")
                conn.execute(
                    "INSERT INTO software(name,version,publisher,risk) VALUES(?,?,?,?) ON CONFLICT(name,version,publisher) DO UPDATE SET risk=excluded.risk",
                    (name, version, publisher, risk),
                )
                software_id = conn.execute(
                    "SELECT id FROM software WHERE name=? AND version=? AND publisher=?", (name, version, publisher)
                ).fetchone()["id"]
                install_date = clean_text(item.get("install_date"), "install_date", max_len=20)
                scope = clean_text(item.get("scope"), "scope", max_len=40)
                conn.execute(
                    """INSERT OR REPLACE INTO device_software(device_id,software_id,installed_at,install_date,scope)
                       VALUES(?,?,?,?,?)""",
                    (agent["device_id"], software_id, now, install_date, scope),
                )
                accepted += 1
            conn.execute("UPDATE devices SET updated_at=? WHERE id=?", (now, agent["device_id"]))
            software_catalog.record_scan(conn, agent["device_id"], before, now)
            add_activity(conn, "low", "Software inventory received", agent["hostname"], f"Agent submitted {accepted} software records.")
        return json_response(self, {"ok": True, "accepted": accepted})

    def agent_hardware(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        hardware = payload.get("hardware")
        if not isinstance(hardware, dict):
            raise ValueError("hardware must be an object")
        encoded = json.dumps(hardware, ensure_ascii=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 900_000:
            raise ValueError("hardware payload is too large")
        now = utc_now()
        with db_connect() as conn:
            conn.execute(
                """INSERT INTO device_hardware(device_id,data_json,updated_at) VALUES(?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET data_json=excluded.data_json,updated_at=excluded.updated_at""",
                (agent["device_id"], encoded, now),
            )
            add_activity(conn, "low", "Hardware inventory received", agent["hostname"], "Hardware and system inventory snapshot updated.")
        return json_response(self, {"ok": True, "updated_at": now})

    def agent_telemetry(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        fields = {
            "cpu_percent": optional_number(payload.get("cpu_percent"), "cpu_percent", 0, 100),
            "ram_percent": optional_number(payload.get("ram_percent"), "ram_percent", 0, 100),
            "ram_used_bytes": optional_number(payload.get("ram_used_bytes"), "ram_used_bytes", 0, 2**60, True),
            "ram_total_bytes": optional_number(payload.get("ram_total_bytes"), "ram_total_bytes", 0, 2**60, True),
            "cpu_temp_c": optional_number(payload.get("cpu_temp_c"), "cpu_temp_c", -20, 150),
            "gpu_percent": optional_number(payload.get("gpu_percent"), "gpu_percent", 0, 100),
            "gpu_temp_c": optional_number(payload.get("gpu_temp_c"), "gpu_temp_c", -20, 150),
            "disk_read_bytes_sec": optional_number(payload.get("disk_read_bytes_sec"), "disk_read_bytes_sec", 0, 2**50),
            "disk_write_bytes_sec": optional_number(payload.get("disk_write_bytes_sec"), "disk_write_bytes_sec", 0, 2**50),
            "network_in_bytes_sec": optional_number(payload.get("network_in_bytes_sec"), "network_in_bytes_sec", 0, 2**50),
            "network_out_bytes_sec": optional_number(payload.get("network_out_bytes_sec"), "network_out_bytes_sec", 0, 2**50),
            "uptime_seconds": optional_number(payload.get("uptime_seconds"), "uptime_seconds", 0, 2**40, True),
        }
        sensor_provider = clean_text(payload.get("sensor_provider"), "sensor_provider", max_len=80)
        sensor_status = clean_text(payload.get("sensor_status"), "sensor_status", default="unknown", max_len=40)
        if sensor_status not in SENSOR_STATUSES:
            raise ValueError("sensor_status is invalid")
        now = utc_now()
        columns = [
            "cpu_percent","ram_percent","ram_used_bytes","ram_total_bytes","cpu_temp_c","gpu_percent","gpu_temp_c",
            "disk_read_bytes_sec","disk_write_bytes_sec","network_in_bytes_sec","network_out_bytes_sec","uptime_seconds",
            "sensor_provider","sensor_status","collected_at"
        ]
        values = [fields[k] for k in columns[:12]] + [sensor_provider, sensor_status, now]
        with db_connect() as conn:
            conn.execute(
                """INSERT INTO device_telemetry(device_id,cpu_percent,ram_percent,ram_used_bytes,ram_total_bytes,cpu_temp_c,
                   gpu_percent,gpu_temp_c,disk_read_bytes_sec,disk_write_bytes_sec,network_in_bytes_sec,network_out_bytes_sec,
                   uptime_seconds,sensor_provider,sensor_status,collected_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                   cpu_percent=excluded.cpu_percent,ram_percent=excluded.ram_percent,ram_used_bytes=excluded.ram_used_bytes,
                   ram_total_bytes=excluded.ram_total_bytes,cpu_temp_c=excluded.cpu_temp_c,gpu_percent=excluded.gpu_percent,
                   gpu_temp_c=excluded.gpu_temp_c,disk_read_bytes_sec=excluded.disk_read_bytes_sec,
                   disk_write_bytes_sec=excluded.disk_write_bytes_sec,network_in_bytes_sec=excluded.network_in_bytes_sec,
                   network_out_bytes_sec=excluded.network_out_bytes_sec,uptime_seconds=excluded.uptime_seconds,
                   sensor_provider=excluded.sensor_provider,sensor_status=excluded.sensor_status,collected_at=excluded.collected_at""",
                (agent["device_id"], *values),
            )
            conn.execute(
                """INSERT INTO telemetry_history(device_id,cpu_percent,ram_percent,ram_used_bytes,ram_total_bytes,cpu_temp_c,
                   gpu_percent,gpu_temp_c,disk_read_bytes_sec,disk_write_bytes_sec,network_in_bytes_sec,network_out_bytes_sec,
                   uptime_seconds,sensor_provider,sensor_status,collected_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (agent["device_id"], *values),
            )
            # Keep the local prototype database bounded to the latest 360 samples per endpoint.
            conn.execute(
                """DELETE FROM telemetry_history WHERE device_id=? AND id NOT IN
                   (SELECT id FROM telemetry_history WHERE device_id=? ORDER BY id DESC LIMIT 360)""",
                (agent["device_id"], agent["device_id"]),
            )
            cpu = fields["cpu_percent"]
            ram = fields["ram_percent"]
            conn.execute(
                "UPDATE devices SET cpu=COALESCE(?,cpu),ram=COALESCE(?,ram),cpu_seen=CASE WHEN ? IS NULL THEN cpu_seen ELSE 1 END,ram_seen=CASE WHEN ? IS NULL THEN ram_seen ELSE 1 END,status='online',last_seen=?,updated_at=? WHERE id=?",
                (cpu, ram, cpu, ram, now, now, agent["device_id"]),
            )
            conn.execute("UPDATE agents SET last_seen=? WHERE device_id=?", (now, agent["device_id"]))
        return json_response(self, {"ok": True, "received_at": now})

    def agent_finding(self, payload: dict) -> None:
        agent = authenticate_agent(self)
        if not agent:
            return json_response(self, {"error": "unauthorized"}, 401)
        title = clean_text(payload.get("title"), "title", max_len=180, required=True)
        level = clean_text(payload.get("level"), "level", default="medium", max_len=16)
        if level not in ("low", "medium", "high", "critical"):
            raise ValueError("level must be low, medium, high or critical")
        description = clean_text(payload.get("description"), "description", max_len=1000)
        now = utc_now()
        alert_id = "ALT-" + secrets.token_hex(4).upper()
        with db_connect() as conn:
            conn.execute(
                "INSERT INTO alerts(id,level,title,device,vendor,event_time,description,state,source,created_at) VALUES(?,?,?,?,?,?,?,'Open','agent-simulator',?)",
                (alert_id, level, title, agent["hostname"], agent["vendor"], datetime.now().astimezone().strftime("%H:%M:%S"), description, now),
            )
            severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            current = conn.execute("SELECT threat FROM devices WHERE id=?", (agent["device_id"],)).fetchone()
            if current and severity_rank[level] > severity_rank.get(current["threat"], 0):
                conn.execute("UPDATE devices SET threat=?,status=CASE WHEN ? IN ('high','critical') THEN 'warning' ELSE status END,updated_at=? WHERE id=?", (level, level, now, agent["device_id"]))
            add_activity(conn, level, "Finding received", agent["hostname"], title)
        return json_response(self, {"ok": True, "alert_id": alert_id}, 201)

    def serve_static(self, raw_path: str) -> None:
        decoded = unquote(raw_path)
        relative = "index.html" if decoded in ("", "/") else decoded.lstrip("/")
        target = (WEB_ROOT / relative).resolve()
        root = WEB_ROOT.resolve()
        if target != root and root not in target.parents:
            return json_response(self, {"error": "forbidden"}, 403)
        if not target.is_file():
            return json_response(self, {"error": "not_found"}, 404)
        try:
            data = target.read_bytes()
        except OSError:
            return json_response(self, {"error": "file_not_found"}, 404)
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript",):
            content_type += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


class AgentTLSListener(ThreadingHTTPServer):
    agent_only = True
    daemon_threads = True
    request_queue_size = 32
    def __init__(self,address,cert,key):
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(cert),str(key))
        self.slots=threading.BoundedSemaphore(32)
        super().__init__(address,BastionHandler)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try: super().process_request(request,address)
        except BaseException: self.slots.release();raise
    def process_request_thread(self,request,address):
        try:
            request.settimeout(15)
            with self.context.wrap_socket(request,server_side=True) as secure:
                self.finish_request(secure,address)
        except (ssl.SSLError,OSError,TimeoutError): pass
        except Exception: self.handle_error(request,address)
        finally:
            self.shutdown_request(request);self.slots.release()


def capture_company_reports():
    with accounts.registry(DB_PATH) as c:
        companies=[dict(r) for r in c.execute('SELECT id,legacy FROM companies')]
    for company in companies:
        ctx=ACTIVE_DB.set(accounts.company_path(DB_PATH,company))
        try:
            if not ACTIVE_DB.get().is_file(): continue
            with db_connect() as conn:
                reporting.capture(conn,utc_now())
        except (sqlite3.Error,ValueError) as exc:
            print(f'[BASTION] Report snapshot skipped: {type(exc).__name__}: {exc}')
        finally: ACTIVE_DB.reset(ctx)


def report_worker(stop):
    while not stop.is_set():
        try: capture_company_reports()
        except (sqlite3.Error,OSError) as exc: print(f'[BASTION] Report scheduler: {exc}')
        stop.wait(60)


def main() -> int:
    parser=argparse.ArgumentParser(description='BASTION local dashboard and optional agent-only TLS listener')
    parser.add_argument('--lan',action='store_true');args=parser.parse_args()
    if HOST not in ("127.0.0.1","localhost"):
        print("The dashboard must remain loopback-only."); return 2
    initialize_database()
    with accounts.registry(DB_PATH) as c:
        companies=[dict(r) for r in c.execute('SELECT id,legacy FROM companies WHERE legacy=0')]
    for company in companies:
        ctx=ACTIVE_DB.set(accounts.company_path(DB_PATH,company)); seed=SEED_DEMO.set(False)
        try: initialize_database()
        finally: SEED_DEMO.reset(seed); ACTIVE_DB.reset(ctx)
    server = ThreadingHTTPServer((HOST, PORT), BastionHandler)
    server.daemon_threads = True
    lan=None
    if args.lan:
        try:
            config=json.loads((ROOT/'data'/'lan-server.json').read_text(encoding='utf-8'))
            ip=private_ipv4(config['ip']);port=int(config['port'])
            if not 1024<=port<=65535: raise ValueError('Invalid LAN port')
            certs=ROOT/'data'/'tls'
            lan=AgentTLSListener((ip,port),certs/'server.pem',certs/'server-key.pem')
            server.agent_network={'url':f'https://{ip}:{port}','tls':True,'agent_only':True}
        except (OSError,ValueError,KeyError) as exc:
            print(f'LAN startup failed: {exc}');server.server_close();return 2
        threading.Thread(target=lan.serve_forever,daemon=True).start()
        print(f'Agent-only TLS listener: https://{ip}:{port}')
    url = f"http://{HOST if HOST != '0.0.0.0' else '127.0.0.1'}:{PORT}"
    print("=" * 64)
    print(f" BASTION Mini MVP {VERSION}")
    print(f" Dashboard: {url}")
    print(f" API health: {url}/api/v1/health")
    print(f" Database: {DB_PATH}")
    print(" Register an owner account and company in the dashboard.")
    print(" Local dashboard; optional agent-only TLS. Trusted private LAN pilot, not production.")
    print(" Press Ctrl+C to stop.")
    print("=" * 64)
    if os.environ.get("BASTION_NO_BROWSER") != "1":
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    report_stop=threading.Event()
    worker=threading.Thread(target=report_worker,args=(report_stop,),daemon=True)
    worker.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping BASTION...")
    finally:
        report_stop.set()
        worker.join(timeout=3)
        if lan:
            lan.shutdown();lan.server_close()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
