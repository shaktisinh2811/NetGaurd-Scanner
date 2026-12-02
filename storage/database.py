"""SQLite persistence layer for scan history, port results, settings, and activity logs."""

import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional

from config import (
    DB_PATH,
    DEFAULT_SETTINGS,
    MAX_TIMEOUT_SEC,
    MAX_WORKERS_LIMIT,
    MIN_TIMEOUT_SEC,
)
from scanner.insights import calculate_exposure_score


class Database:
    """Thread-safe SQLite repository for scanner persistence."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables if missing and seed default settings."""
        with self._session() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_uuid TEXT UNIQUE NOT NULL,
                    input_target TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port_spec TEXT NOT NULL,
                    speed TEXT NOT NULL,
                    timeout REAL NOT NULL,
                    max_workers INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    total_ports INTEGER NOT NULL,
                    scanned_ports INTEGER NOT NULL,
                    open_count INTEGER NOT NULL,
                    closed_count INTEGER NOT NULL,
                    filtered_count INTEGER NOT NULL,
                    unknown_count INTEGER NOT NULL,
                    duration_sec REAL NOT NULL,
                    insights_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    status TEXT NOT NULL,
                    service TEXT NOT NULL,
                    response_time_ms REAL NOT NULL,
                    info TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scan_ports_scan_id ON scan_ports(scan_id);

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    level TEXT NOT NULL,
                    action TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    port_spec TEXT NOT NULL,
                    protocol TEXT NOT NULL DEFAULT 'TCP',
                    speed TEXT NOT NULL DEFAULT 'normal',
                    interval_minutes INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_run_at TEXT,
                    next_run_at TEXT NOT NULL,
                    last_open_count INTEGER,
                    last_scan_db_id INTEGER,
                    created_at TEXT NOT NULL
                );
                """
            )
            # Safe schema migrations for existing SQLite databases
            existing_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(scans)").fetchall()
            }
            if "protocol" not in existing_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN protocol TEXT NOT NULL DEFAULT 'TCP'")
            if "note" not in existing_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN note TEXT NOT NULL DEFAULT ''")

            for key, val in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (key, json.dumps(val)),
                )

    def get_settings(self, include_secrets: bool = False) -> Dict[str, object]:
        """Return persisted settings merged with defaults (hiding passcode hash by default)."""
        result = dict(DEFAULT_SETTINGS)
        with self._session() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            for row in rows:
                try:
                    result[row["key"]] = json.loads(row["value"])
                except json.JSONDecodeError:
                    result[row["key"]] = row["value"]
        if not include_secrets:
            result.pop("auth_passcode_hash", None)
        return result

    def update_settings(self, payload: Dict[str, object]) -> Dict[str, object]:
        """Validate and save user settings."""
        current = self.get_settings(include_secrets=True)

        if "default_timeout" in payload:
            try:
                timeout_val = float(payload["default_timeout"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Default timeout must be a valid number.") from exc
            if timeout_val < MIN_TIMEOUT_SEC or timeout_val > MAX_TIMEOUT_SEC:
                raise ValueError(
                    f"Default timeout must be between {MIN_TIMEOUT_SEC}s and {MAX_TIMEOUT_SEC}s."
                )
            current["default_timeout"] = round(timeout_val, 2)

        if "max_workers" in payload:
            try:
                workers_val = int(payload["max_workers"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Max concurrent connections must be an integer.") from exc
            if workers_val < 1 or workers_val > MAX_WORKERS_LIMIT:
                raise ValueError(
                    f"Max concurrent connections must be between 1 and {MAX_WORKERS_LIMIT}."
                )
            current["max_workers"] = workers_val

        if "default_port_range" in payload:
            port_range = str(payload["default_port_range"]).strip()
            if not port_range:
                raise ValueError("Default port range cannot be empty.")
            current["default_port_range"] = port_range

        if "default_export_format" in payload:
            fmt = str(payload["default_export_format"]).strip().lower()
            if fmt not in ("csv", "txt", "json", "pdf"):
                raise ValueError("Default export format must be csv, txt, json, or pdf.")
            current["default_export_format"] = fmt

        if "restrict_private_only" in payload:
            current["restrict_private_only"] = bool(payload["restrict_private_only"])

        if "webhook_url" in payload:
            url = str(payload["webhook_url"] or "").strip()
            if url and not (url.startswith("http://") or url.startswith("https://")):
                raise ValueError("Webhook URL must start with http:// or https://.")
            current["webhook_url"] = url[:400]

        if "sound_alerts" in payload:
            current["sound_alerts"] = bool(payload["sound_alerts"])

        if "auth_enabled" in payload:
            want_auth = bool(payload["auth_enabled"])
            new_passcode = str(payload.get("passcode", "")).strip()
            if want_auth:
                if new_passcode:
                    if len(new_passcode) < 4:
                        raise ValueError("Passcode must be at least 4 characters.")
                    current["auth_passcode_hash"] = self._hash_passcode(new_passcode)
                elif not current.get("auth_passcode_hash"):
                    raise ValueError("Enter a passcode (at least 4 characters) to enable login lock.")
            elif new_passcode:
                if len(new_passcode) < 4:
                    raise ValueError("Passcode must be at least 4 characters.")
                current["auth_passcode_hash"] = self._hash_passcode(new_passcode)
            current["auth_enabled"] = want_auth

        with self._session() as conn:
            for key, val in current.items():
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, json.dumps(val)),
                )

        current.pop("auth_passcode_hash", None)
        return current

    @staticmethod
    def _hash_passcode(passcode: str) -> str:
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, 120_000)
        return f"{salt.hex()}:{digest.hex()}"

    def verify_passcode(self, passcode: str) -> bool:
        """Check whether passcode matches the stored salted PBKDF2 hash."""
        settings = self.get_settings(include_secrets=True)
        stored = str(settings.get("auth_passcode_hash", ""))
        if ":" not in stored:
            return False
        salt_hex, digest_hex = stored.split(":", 1)
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
        except ValueError:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", (passcode or "").encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(candidate, expected)

    def save_scan(self, scan_data: Dict[str, object]) -> int:
        """Persist a completed or stopped scan and its port rows, returning DB ID."""
        with self._session() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    scan_uuid, input_target, target_ip, hostname, port_spec,
                    protocol, speed, timeout, max_workers, status, total_ports, scanned_ports,
                    open_count, closed_count, filtered_count, unknown_count,
                    duration_sec, insights_json, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_data["scan_id"],
                    scan_data["input_target"],
                    scan_data["target_ip"],
                    scan_data["hostname"],
                    scan_data["port_spec"],
                    str(scan_data.get("protocol", "TCP")),
                    scan_data["speed"],
                    scan_data["timeout"],
                    scan_data["max_workers"],
                    scan_data["status"],
                    scan_data["total_ports"],
                    scan_data["scanned_ports"],
                    scan_data["open_count"],
                    scan_data["closed_count"],
                    scan_data["filtered_count"],
                    scan_data["unknown_count"],
                    scan_data["duration_sec"],
                    json.dumps(scan_data.get("insights", [])),
                    str(scan_data.get("note", "")),
                    scan_data["created_at"],
                ),
            )
            db_id = int(cursor.lastrowid)

            ports = scan_data.get("ports", [])
            if ports:
                conn.executemany(
                    """
                    INSERT INTO scan_ports (
                        scan_id, port, protocol, status, service, response_time_ms, info
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            db_id,
                            int(p["port"]),
                            str(p["protocol"]),
                            str(p["status"]),
                            str(p["service"]),
                            float(p["response_time_ms"]),
                            str(p["info"]),
                        )
                        for p in ports
                    ],
                )
            return db_id

    def list_scans(self, limit: int = 100) -> List[Dict[str, object]]:
        """Return scan history summaries ordered newest first."""
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT id, scan_uuid, input_target, target_ip, hostname, port_spec,
                       protocol, speed, timeout, max_workers, status, total_ports, scanned_ports,
                       open_count, closed_count, filtered_count, unknown_count,
                       duration_sec, note, created_at
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_scan(self, scan_id: int) -> Optional[Dict[str, object]]:
        """Return a single scan record with its port results and insights."""
        with self._session() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                return None

            scan_dict = dict(row)
            try:
                scan_dict["insights"] = json.loads(scan_dict.pop("insights_json", "[]"))
            except json.JSONDecodeError:
                scan_dict["insights"] = []

            port_rows = conn.execute(
                """
                SELECT port, protocol, status, service, response_time_ms, info
                FROM scan_ports
                WHERE scan_id = ?
                ORDER BY port ASC, protocol ASC
                """,
                (scan_id,),
            ).fetchall()
            scan_dict["ports"] = [dict(p) for p in port_rows]
            scan_dict["exposure"] = calculate_exposure_score(scan_dict["ports"])
            return scan_dict

    def update_scan_note(self, scan_id: int, note: str) -> bool:
        """Update custom user note/tag on a saved scan."""
        clean_note = (note or "").strip()[:160]
        with self._session() as conn:
            cur = conn.execute("UPDATE scans SET note = ? WHERE id = ?", (clean_note, scan_id))
            return cur.rowcount > 0

    def compare_scans(self, base_id: int, target_id: int) -> Optional[Dict[str, object]]:
        """Compare two saved scans and classify port state changes."""
        base_scan = self.get_scan(base_id)
        target_scan = self.get_scan(target_id)
        if base_scan is None or target_scan is None:
            return None

        base_map = {(int(p["port"]), str(p["protocol"])): p for p in base_scan["ports"]}
        target_map = {(int(p["port"]), str(p["protocol"])): p for p in target_scan["ports"]}
        all_keys = sorted(set(base_map.keys()) | set(target_map.keys()))

        newly_opened = []
        newly_closed = []
        status_changed = []
        unchanged_open = []

        for port_num, proto in all_keys:
            b = base_map.get((port_num, proto))
            t = target_map.get((port_num, proto))
            b_status = b["status"] if b else "Not Scanned"
            t_status = t["status"] if t else "Not Scanned"
            service = (t or b)["service"]

            entry = {
                "port": port_num,
                "protocol": proto,
                "service": service,
                "base_status": b_status,
                "target_status": t_status,
            }
            if t_status == "Open" and b_status != "Open":
                newly_opened.append(entry)
            elif b_status == "Open" and t_status != "Open":
                newly_closed.append(entry)
            elif b_status == "Open" and t_status == "Open":
                unchanged_open.append(entry)
            elif b_status != t_status:
                status_changed.append(entry)

        return {
            "base_scan": {
                "id": base_scan["id"],
                "target_ip": base_scan["target_ip"],
                "created_at": base_scan["created_at"],
                "open_count": base_scan["open_count"],
                "note": base_scan.get("note", ""),
            },
            "target_scan": {
                "id": target_scan["id"],
                "target_ip": target_scan["target_ip"],
                "created_at": target_scan["created_at"],
                "open_count": target_scan["open_count"],
                "note": target_scan.get("note", ""),
            },
            "summary": {
                "newly_opened": len(newly_opened),
                "newly_closed": len(newly_closed),
                "unchanged_open": len(unchanged_open),
                "other_changes": len(status_changed),
            },
            "newly_opened": newly_opened,
            "newly_closed": newly_closed,
            "unchanged_open": unchanged_open,
            "status_changed": status_changed,
        }

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a single scan record by ID."""
        with self._session() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    def clear_history(self) -> int:
        """Delete all stored scan records."""
        with self._session() as conn:
            cur = conn.execute("DELETE FROM scans")
            return cur.rowcount

    def get_dashboard_stats(self) -> Dict[str, object]:
        """Aggregate totals and latest scan metadata for the Home dashboard."""
        with self._session() as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(open_count), 0) AS total_open_ports,
                    COALESCE(SUM(scanned_ports), 0) AS total_ports_scanned
                FROM scans
                """
            ).fetchone()

            last_scan = conn.execute(
                """
                SELECT id, input_target, target_ip, hostname, status,
                       open_count, closed_count, filtered_count,
                       scanned_ports, duration_sec, created_at
                FROM scans
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

            recent = self.list_scans(limit=5)
            return {
                "total_scans": int(agg["total_scans"]),
                "total_open_ports": int(agg["total_open_ports"]),
                "total_ports_scanned": int(agg["total_ports_scanned"]),
                "last_scan": dict(last_scan) if last_scan else None,
                "recent_scans": recent,
            }

    def add_log(self, level: str, action: str, message: str) -> None:
        """Record an audit/activity log entry."""
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                "INSERT INTO activity_logs (level, action, message, created_at) VALUES (?, ?, ?, ?)",
                (level.upper(), action, message, now),
            )

    def get_logs(self, limit: int = 50) -> List[Dict[str, object]]:
        """Return recent activity log entries."""
        with self._session() as conn:
            rows = conn.execute(
                "SELECT id, level, action, message, created_at FROM activity_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_alerts(self, since_id: int = 0) -> List[Dict[str, object]]:
        """Return monitor alert log entries newer than since_id."""
        with self._session() as conn:
            rows = conn.execute(
                "SELECT id, level, action, message, created_at FROM activity_logs "
                "WHERE action = 'MONITOR_ALERT' AND id > ? ORDER BY id DESC LIMIT 20",
                (since_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # Scheduled monitoring CRUD
    def create_schedule(
        self,
        target: str,
        port_spec: str,
        protocol: str,
        speed: str,
        interval_minutes: int,
    ) -> Dict[str, object]:
        now = datetime.now(timezone.utc)
        next_run = (now + timedelta(minutes=interval_minutes)).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO schedules (
                    target, port_spec, protocol, speed, interval_minutes,
                    enabled, next_run_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (target, port_spec, protocol.upper(), speed, interval_minutes, next_run, now.isoformat()),
            )
            sched_id = int(cur.lastrowid)
        return self.get_schedule(sched_id)

    def get_schedule(self, sched_id: int) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            row = conn.execute("SELECT * FROM schedules WHERE id = ?", (sched_id,)).fetchone()
            return dict(row) if row else None

    def list_schedules(self) -> List[Dict[str, object]]:
        with self._session() as conn:
            rows = conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def update_schedule(self, sched_id: int, enabled: bool) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE schedules SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, sched_id),
            )
            if cur.rowcount == 0:
                return None
        return self.get_schedule(sched_id)

    def delete_schedule(self, sched_id: int) -> bool:
        with self._session() as conn:
            cur = conn.execute("DELETE FROM schedules WHERE id = ?", (sched_id,))
            return cur.rowcount > 0

    def get_due_schedules(self) -> List[Dict[str, object]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1 AND next_run_at <= ? ORDER BY id ASC",
                (now_iso,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_schedule_run(
        self,
        sched_id: int,
        interval_minutes: int,
        open_count: int,
        scan_db_id: Optional[int],
    ) -> None:
        now = datetime.now(timezone.utc)
        next_run = (now + timedelta(minutes=interval_minutes)).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                UPDATE schedules
                SET last_run_at = ?, next_run_at = ?, last_open_count = ?, last_scan_db_id = ?
                WHERE id = ?
                """,
                (now.isoformat(), next_run, open_count, scan_db_id, sched_id),
            )
