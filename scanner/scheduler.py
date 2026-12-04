"""Background recurring scan scheduler for authorized port monitoring."""

import json
import logging
import threading
import urllib.error
import urllib.request
from typing import Dict, Optional

from config import MAX_TIMEOUT_SEC, MAX_WORKERS_LIMIT, MIN_TIMEOUT_SEC, SPEED_PROFILES
from scanner.engine import ScanJob, ScanManager
from scanner.validator import ValidationError, parse_ports, resolve_target, validate_scan_parameters
from storage.database import Database


class ScanScheduler:
    """Polls SQLite schedules periodically and triggers due monitoring scans."""

    def __init__(self, db: Database, scan_manager: ScanManager, logger: logging.Logger) -> None:
        self.db = db
        self.scan_manager = scan_manager
        self.logger = logger
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="netguard-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        while not self._stop_event.wait(15.0):
            try:
                for sched in self.db.get_due_schedules():
                    self.trigger_schedule(sched)
            except Exception as exc:
                self.logger.exception("Scheduler loop error: %s", exc)

    def trigger_schedule(self, sched: Dict[str, object]) -> Optional[ScanJob]:
        """Launch a single scheduled scan job and record port-change alerts."""
        settings = self.db.get_settings()
        configured_cap = min(int(settings.get("max_workers", MAX_WORKERS_LIMIT)), MAX_WORKERS_LIMIT)
        try:
            target_info = resolve_target(
                str(sched["target"]),
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            ports = parse_ports(str(sched["port_spec"]))
            speed_key, resolved_timeout, resolved_workers = validate_scan_parameters(
                speed=str(sched.get("speed", "normal")),
                timeout=settings.get("default_timeout"),
                max_workers=None,
                speed_profiles=SPEED_PROFILES,
                min_timeout=MIN_TIMEOUT_SEC,
                max_timeout=MAX_TIMEOUT_SEC,
                max_workers_limit=configured_cap,
            )
        except ValidationError as exc:
            self.db.add_log("WARN", "SCHEDULE_SKIPPED", f"Schedule #{sched['id']} skipped: {exc}")
            self.db.mark_schedule_run(
                int(sched["id"]),
                int(sched["interval_minutes"]),
                int(sched.get("last_open_count") or 0),
                sched.get("last_scan_db_id"),
            )
            return None

        prev_open = sched.get("last_open_count")
        owner_uid = sched.get("user_id")

        def on_done(snap: Dict[str, object]) -> Optional[int]:
            db_id = self.db.save_scan(snap, user_id=owner_uid)
            new_open = int(snap["open_count"])
            self.db.mark_schedule_run(
                int(sched["id"]),
                int(sched["interval_minutes"]),
                new_open,
                db_id,
            )
            if prev_open is not None and int(prev_open) != new_open:
                alert_msg = (
                    f"Schedule #{sched['id']} ({snap['target_ip']}): open ports changed "
                    f"from {prev_open} to {new_open} (Scan #{db_id})"
                )
                self.db.add_log("WARN", "MONITOR_ALERT", alert_msg, user_id=owner_uid)
                webhook_url = str(settings.get("webhook_url", "") or "").strip()
                if webhook_url:
                    self._send_webhook(webhook_url, alert_msg)
            else:
                self.db.add_log(
                    "INFO",
                    "SCHEDULE_RUN",
                    f"Schedule #{sched['id']} completed on {snap['target_ip']} (Open={new_open}, Scan #{db_id})",
                    user_id=owner_uid,
                )
            return db_id

        job = ScanJob(
            target_info=target_info,
            ports=ports,
            port_spec=str(sched["port_spec"]),
            protocol=str(sched.get("protocol", "TCP")),
            speed=speed_key,
            timeout=resolved_timeout,
            max_workers=resolved_workers,
            note=f"Scheduled Monitor #{sched['id']}",
            owner_user_id=owner_uid,
            on_complete=on_done,
        )
        self.scan_manager.register(job)
        return job

    def _send_webhook(self, webhook_url: str, message: str) -> None:
        """Send JSON alert notification to configured Slack/Discord/generic webhook."""
        payload = json.dumps({"text": f"[NetGuard Alert] {message}", "content": f"[NetGuard Alert] {message}"}).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "NetGuard-Monitor/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=4.0):
                pass
            self.db.add_log("INFO", "WEBHOOK_SENT", f"Alert delivered to webhook ({webhook_url[:48]})")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self.db.add_log("WARN", "WEBHOOK_FAILED", f"Webhook delivery failed: {exc}")
