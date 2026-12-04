"""SQLite persistence layer for scan history, port results, settings, and activity logs."""

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

from config import (
    DB_PATH,
    DEFAULT_SETTINGS,
    MAX_TIMEOUT_SEC,
    MAX_WORKERS_LIMIT,
    MIN_TIMEOUT_SEC,
)
from scanner.insights import calculate_exposure_score


MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


class AccountLockedError(ValueError):
    """Raised when an account is temporarily locked due to failed login attempts."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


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

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    security_question TEXT NOT NULL DEFAULT '',
                    security_answer_hash TEXT NOT NULL DEFAULT '',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until INTEGER NOT NULL DEFAULT 0,
                    last_login_at TEXT,
                    login_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS visit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event TEXT NOT NULL,
                    visitor_ip TEXT NOT NULL,
                    user_email TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    details TEXT NOT NULL DEFAULT '',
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

            user_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "last_login_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
            if "login_count" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN login_count INTEGER NOT NULL DEFAULT 0")
            if "security_question" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN security_question TEXT NOT NULL DEFAULT ''")
            if "security_answer_hash" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN security_answer_hash TEXT NOT NULL DEFAULT ''")
            if "failed_attempts" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0")
            if "locked_until" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN locked_until INTEGER NOT NULL DEFAULT 0")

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
            for secret_key in (
                "auth_passcode_hash",
                "super_admin_hash",
                "super_admin_username",
                "admin_failed_attempts",
                "admin_locked_until",
            ):
                result.pop(secret_key, None)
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

        for secret_key in (
            "auth_passcode_hash",
            "super_admin_hash",
            "super_admin_username",
            "admin_failed_attempts",
            "admin_locked_until",
        ):
            current.pop(secret_key, None)
        return current

    @staticmethod
    def _hash_passcode(passcode: str) -> str:
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, 120_000)
        return f"{salt.hex()}:{digest.hex()}"

    @staticmethod
    def _verify_hash(secret: str, stored: str) -> bool:
        if ":" not in stored:
            return False
        salt_hex, digest_hex = stored.split(":", 1)
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
        except ValueError:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", (secret or "").encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(candidate, expected)

    def verify_passcode(self, passcode: str) -> bool:
        """Check whether passcode matches the stored salted PBKDF2 hash."""
        settings = self.get_settings(include_secrets=True)
        return self._verify_hash(passcode, str(settings.get("auth_passcode_hash", "")))

    # User Accounts (Registration & Login)
    def has_users(self) -> bool:
        """Return True if at least one user account exists."""
        with self._session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) > 0

    def create_user(
        self,
        email: str,
        first_name: str,
        last_name: str,
        password: str,
        security_question: str = "",
        security_answer: str = "",
    ) -> Dict[str, object]:
        """Validate and create a new user account with salted PBKDF2 password hash."""
        clean_email = (email or "").strip().lower()
        clean_first = (first_name or "").strip()
        clean_last = (last_name or "").strip()
        raw_pw = password or ""
        clean_question = (security_question or "").strip()[:160]
        clean_answer = (security_answer or "").strip().lower()

        if not clean_email or not EMAIL_RE.match(clean_email):
            raise ValueError("Please enter a valid email address.")
        if not clean_first or not clean_last:
            raise ValueError("First name and last name are required.")
        if len(raw_pw) < 6:
            raise ValueError("Password must be at least 6 characters long.")
        if bool(clean_question) != bool(clean_answer):
            raise ValueError("Please provide both a security question and an answer.")
        if clean_answer and len(clean_answer) < 2:
            raise ValueError("Security answer must be at least 2 characters long.")

        pw_hash = self._hash_passcode(raw_pw)
        ans_hash = self._hash_passcode(clean_answer) if clean_answer else ""
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            if self.is_super_admin_username(clean_email):
                raise ValueError("This email address is reserved.")
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing is not None:
                raise ValueError("An account with this email already exists.")
            cur = conn.execute(
                """
                INSERT INTO users (
                    email, first_name, last_name, password_hash,
                    security_question, security_answer_hash, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (clean_email, clean_first[:60], clean_last[:60], pw_hash, clean_question, ans_hash, now),
            )
            user_id = int(cur.lastrowid)
        return self.get_user(user_id)

    def authenticate_user(self, email: str, password: str) -> Optional[Dict[str, object]]:
        """Verify email and password with brute-force lockout, returning safe user dict on match."""
        clean_email = (email or "").strip().lower()
        if not clean_email or not password:
            return None
        lock_error: Optional[AccountLockedError] = None
        now_ts = int(time.time())
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, email, first_name, last_name, password_hash,
                       failed_attempts, locked_until, created_at
                FROM users WHERE email = ?
                """,
                (clean_email,),
            ).fetchone()
            if row is None:
                return None

            locked_until = int(row["locked_until"] or 0)
            if locked_until > now_ts:
                remaining = locked_until - now_ts
                raise AccountLockedError(
                    f"Too many failed login attempts. Try again in {remaining}s.",
                    retry_after=remaining,
                )

            if not self._verify_hash(password, row["password_hash"]):
                attempts = int(row["failed_attempts"] or 0) + 1
                if attempts >= MAX_FAILED_ATTEMPTS:
                    lock_exp = now_ts + LOCKOUT_SECONDS
                    conn.execute(
                        "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                        (lock_exp, row["id"]),
                    )
                    lock_error = AccountLockedError(
                        f"Account temporarily locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_SECONDS}s.",
                        retry_after=LOCKOUT_SECONDS,
                    )
                else:
                    conn.execute(
                        "UPDATE users SET failed_attempts = ?, locked_until = 0 WHERE id = ?",
                        (attempts, row["id"]),
                    )
                    return None
            else:
                now_iso = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    """
                    UPDATE users
                    SET last_login_at = ?, login_count = login_count + 1,
                        failed_attempts = 0, locked_until = 0
                    WHERE id = ?
                    """,
                    (now_iso, row["id"]),
                )
        if lock_error is not None:
            raise lock_error
        return self.get_user(row["id"])

    def get_user(self, user_id: Optional[int]) -> Optional[Dict[str, object]]:
        """Return safe user profile dict by ID without password or answer hashes."""
        if not user_id:
            return None
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, email, first_name, last_name, security_question,
                       last_login_at, login_count, created_at
                FROM users WHERE id = ?
                """,
                (int(user_id),),
            ).fetchone()
            if not row:
                return None
            data = dict(row)
            data["has_security_question"] = bool(data.get("security_question"))
            return data

    def get_user_security_question(self, email: str) -> Optional[Dict[str, object]]:
        """Look up a registered user's configured security question by email."""
        clean_email = (email or "").strip().lower()
        if not clean_email:
            return None
        with self._session() as conn:
            row = conn.execute(
                "SELECT email, security_question, security_answer_hash FROM users WHERE email = ?",
                (clean_email,),
            ).fetchone()
        if row is None:
            return None
        question = str(row["security_question"] or "")
        return {
            "email": row["email"],
            "has_question": bool(question and row["security_answer_hash"]),
            "security_question": question,
        }

    def reset_password_with_security_answer(
        self,
        email: str,
        security_answer: str,
        new_password: str,
    ) -> Dict[str, object]:
        """Reset a user's password after verifying their security question answer."""
        clean_email = (email or "").strip().lower()
        clean_answer = (security_answer or "").strip().lower()
        raw_pw = new_password or ""
        if len(raw_pw) < 6:
            raise ValueError("New password must be at least 6 characters long.")
        with self._session() as conn:
            row = conn.execute(
                "SELECT id, security_question, security_answer_hash FROM users WHERE email = ?",
                (clean_email,),
            ).fetchone()
            if row is None or not row["security_answer_hash"]:
                raise ValueError("Password recovery is not configured for this email. Contact Super Admin.")
            if not self._verify_hash(clean_answer, row["security_answer_hash"]):
                raise ValueError("Security answer does not match our records.")
            pw_hash = self._hash_passcode(raw_pw)
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (pw_hash, row["id"]),
            )
            user_id = int(row["id"])
        return self.get_user(user_id)

    def update_user_profile(
        self,
        user_id: int,
        first_name: str,
        last_name: str,
        security_question: Optional[str] = None,
        security_answer: Optional[str] = None,
    ) -> Optional[Dict[str, object]]:
        """Update a logged-in user's name and optional security question/answer."""
        clean_first = (first_name or "").strip()[:60]
        clean_last = (last_name or "").strip()[:60]
        if not clean_first or not clean_last:
            raise ValueError("First name and last name are required.")

        q_clean = (security_question or "").strip()[:160]
        a_clean = (security_answer or "").strip().lower()
        if a_clean and len(a_clean) < 2:
            raise ValueError("Security answer must be at least 2 characters long.")
        if a_clean and not q_clean:
            raise ValueError("Please select or enter a security question.")

        with self._session() as conn:
            if q_clean and a_clean:
                ans_hash = self._hash_passcode(a_clean)
                cur = conn.execute(
                    """
                    UPDATE users
                    SET first_name = ?, last_name = ?, security_question = ?, security_answer_hash = ?
                    WHERE id = ?
                    """,
                    (clean_first, clean_last, q_clean, ans_hash, int(user_id)),
                )
            else:
                cur = conn.execute(
                    "UPDATE users SET first_name = ?, last_name = ? WHERE id = ?",
                    (clean_first, clean_last, int(user_id)),
                )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def change_user_password(
        self,
        user_id: int,
        current_password: str,
        new_password: str,
    ) -> Dict[str, object]:
        """Verify current password and set a new password for the logged-in user."""
        if len(new_password or "") < 6:
            raise ValueError("New password must be at least 6 characters long.")
        with self._session() as conn:
            row = conn.execute(
                "SELECT id, password_hash FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
            if row is None:
                raise ValueError("User account not found.")
            if not self._verify_hash(current_password or "", row["password_hash"]):
                raise PermissionError("Current password is incorrect.")
            new_hash = self._hash_passcode(new_password)
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (new_hash, int(user_id)),
            )
        return self.get_user(user_id)

    def admin_reset_user_password(self, user_id: int, new_password: str) -> Optional[Dict[str, object]]:
        """Allow Super Admin to reset a user's password and clear any brute-force lockout."""
        if len(new_password or "") < 6:
            raise ValueError("New password must be at least 6 characters long.")
        new_hash = self._hash_passcode(new_password)
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (new_hash, int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    # Super Admin Credentials & Visitor / User Tracking
    def is_super_admin_username(self, username: str) -> bool:
        """Return True when username matches the configured Super Admin username."""
        s = self.get_settings(include_secrets=True)
        stored_user = str(s.get("super_admin_username") or "")
        if not stored_user:
            return False
        return hmac.compare_digest((username or "").strip().lower(), stored_user.lower())

    def has_super_admin(self) -> bool:
        """Return True if a Super Admin username and password hash are configured."""
        s = self.get_settings(include_secrets=True)
        return bool(s.get("super_admin_username")) and bool(s.get("super_admin_hash"))

    def setup_super_admin(self, username: str, password: str, allow_overwrite: bool = False) -> str:
        """Configure or update the owner-only Super Admin credentials."""
        clean_user = (username or "").strip()
        raw_pw = password or ""
        if len(clean_user) < 3 or len(clean_user) > 40 or " " in clean_user:
            raise ValueError("Super Admin username must be 3–40 characters with no spaces.")
        if len(raw_pw) < 6:
            raise ValueError("Super Admin password must be at least 6 characters.")
        if self.has_super_admin() and not allow_overwrite:
            raise PermissionError("Super Admin is already configured.")

        pw_hash = self._hash_passcode(raw_pw)
        with self._session() as conn:
            for k, v in (
                ("super_admin_username", clean_user),
                ("super_admin_hash", pw_hash),
                ("admin_failed_attempts", 0),
                ("admin_locked_until", 0),
            ):
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, json.dumps(v)),
                )
        return clean_user

    def _set_setting_pair(self, key: str, value: object) -> None:
        with self._session() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )

    def authenticate_super_admin(
        self,
        username: str,
        password: str,
        enforce_lockout: bool = False,
    ) -> Optional[str]:
        """Verify Super Admin username and password with optional brute-force lockout."""
        s = self.get_settings(include_secrets=True)
        stored_user = str(s.get("super_admin_username") or "")
        stored_hash = str(s.get("super_admin_hash") or "")
        if not stored_user or not stored_hash:
            return None

        now_ts = int(time.time())
        if enforce_lockout:
            locked_until = int(s.get("admin_locked_until") or 0)
            if locked_until > now_ts:
                remaining = locked_until - now_ts
                raise AccountLockedError(
                    f"Super Admin login temporarily locked. Try again in {remaining}s.",
                    retry_after=remaining,
                )

        user_ok = hmac.compare_digest((username or "").strip().lower(), stored_user.lower())
        pw_ok = self._verify_hash(password or "", stored_hash)
        if user_ok and pw_ok:
            if enforce_lockout:
                self._set_setting_pair("admin_failed_attempts", 0)
                self._set_setting_pair("admin_locked_until", 0)
            return stored_user

        if enforce_lockout:
            attempts = int(s.get("admin_failed_attempts") or 0) + 1
            if attempts >= MAX_FAILED_ATTEMPTS:
                self._set_setting_pair("admin_failed_attempts", 0)
                self._set_setting_pair("admin_locked_until", now_ts + LOCKOUT_SECONDS)
                raise AccountLockedError(
                    f"Super Admin locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_SECONDS}s.",
                    retry_after=LOCKOUT_SECONDS,
                )
            self._set_setting_pair("admin_failed_attempts", attempts)
            self._set_setting_pair("admin_locked_until", 0)
        return None

    def record_visit(
        self,
        event: str,
        visitor_ip: str,
        user_email: str = "",
        user_agent: str = "",
        details: str = "",
    ) -> None:
        """Record a page visit, registration, login, or admin access event."""
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO visit_logs (event, visitor_ip, user_email, user_agent, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(event)[:40],
                    str(visitor_ip or "unknown")[:64],
                    str(user_email or "")[:120],
                    str(user_agent or "")[:200],
                    str(details or "")[:240],
                    now,
                ),
            )

    def get_admin_overview(self) -> Dict[str, object]:
        """Return KPI totals, registered users (without hashes), and recent visitor logs."""
        now_ts = int(time.time())
        with self._session() as conn:
            users = []
            for r in conn.execute(
                """
                SELECT id, email, first_name, last_name, security_question,
                       locked_until, last_login_at, login_count, created_at
                FROM users ORDER BY id DESC
                """
            ).fetchall():
                u = dict(r)
                u["has_security_question"] = bool(u.get("security_question"))
                u["is_locked"] = int(u.get("locked_until") or 0) > now_ts
                users.append(u)
            visits = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, event, visitor_ip, user_email, user_agent, details, created_at "
                    "FROM visit_logs ORDER BY id DESC LIMIT 150"
                ).fetchall()
            ]
            total_visits = int(
                conn.execute("SELECT COUNT(*) AS c FROM visit_logs WHERE event = 'PAGE_VISIT'").fetchone()["c"]
            )
            total_logins = int(
                conn.execute("SELECT COUNT(*) AS c FROM visit_logs WHERE event = 'USER_LOGIN'").fetchone()["c"]
            )
            total_scans = int(conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"])

            visitors_summary = []
            for r in conn.execute(
                """
                SELECT
                    visitor_ip,
                    user_email,
                    user_agent,
                    COUNT(*) AS visit_count,
                    MIN(created_at) AS first_seen,
                    MAX(created_at) AS last_seen,
                    (
                        SELECT v2.event
                        FROM visit_logs v2
                        WHERE v2.visitor_ip = visit_logs.visitor_ip
                          AND v2.user_email = visit_logs.user_email
                          AND v2.user_agent = visit_logs.user_agent
                        ORDER BY v2.id DESC
                        LIMIT 1
                    ) AS last_event
                FROM visit_logs
                GROUP BY visitor_ip, user_email, user_agent
                ORDER BY MAX(id) DESC
                LIMIT 100
                """
            ).fetchall():
                visitors_summary.append(dict(r))

            unique_ips = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT visitor_ip || '|' || user_agent) AS c FROM visit_logs"
                ).fetchone()["c"]
            )

        return {
            "summary": {
                "total_users": len(users),
                "unique_visitors": unique_ips,
                "total_visits": total_visits,
                "total_logins": total_logins,
                "total_scans": total_scans,
            },
            "users": users,
            "visitors_summary": visitors_summary,
            "visits": visits,
        }

    def delete_user(self, user_id: int) -> bool:
        """Remove a registered user account by ID."""
        with self._session() as conn:
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return cur.rowcount > 0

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
