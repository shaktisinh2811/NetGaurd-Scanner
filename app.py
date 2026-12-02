"""Flask web application and REST API for the Network Port Scanner Tool."""

import json
import logging
import os
import socket
import urllib.error
import urllib.request
from logging.handlers import RotatingFileHandler
from typing import Dict

from flask import Flask, Response, jsonify, render_template, request, session

from config import (
    DATA_DIR,
    LOG_DIR,
    LOG_FILE,
    MAX_TIMEOUT_SEC,
    MAX_WORKERS_LIMIT,
    MIN_TIMEOUT_SEC,
    PORT_PRESETS,
    SPEED_PROFILES,
)
from scanner.diagnostics import lookup_ip_info, run_dns_lookup, run_ping
from scanner.discovery import detect_local_subnet, discover_subnet
from scanner.engine import ScanJob, ScanManager
from scanner.scheduler import ScanScheduler
from scanner.validator import (
    ValidationError,
    parse_ports,
    resolve_target,
    validate_protocol,
    validate_scan_parameters,
)
from storage.database import Database
from storage.exporter import EXPORTERS


def _configure_logging() -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("netscan")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        handler = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def _load_or_create_secret() -> bytes:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    secret_file = DATA_DIR / ".flask_secret"
    if secret_file.exists():
        return secret_file.read_bytes()
    secret = os.urandom(32)
    secret_file.write_bytes(secret)
    return secret


def create_app(db_path=None, start_scheduler: bool = True) -> Flask:
    """Application factory for the Network Port Scanner web app."""
    app = Flask(__name__)
    app.secret_key = os.urandom(32) if db_path else _load_or_create_secret()
    logger = _configure_logging()
    db = Database(db_path) if db_path else Database()
    scan_manager = ScanManager()
    scheduler = ScanScheduler(db, scan_manager, logger)
    if start_scheduler:
        scheduler.start()

    @app.before_request
    def enforce_passcode_lock():
        if not request.path.startswith("/api/") or request.path.startswith("/api/auth/"):
            return None
        settings = db.get_settings()
        if bool(settings.get("auth_enabled", False)) and not session.get("authenticated", False):
            return jsonify({"error": "Authentication required. Please unlock NetGuard with your passcode."}), 401
        return None

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/auth/status", methods=["GET"])
    def api_auth_status():
        settings = db.get_settings()
        auth_enabled = bool(settings.get("auth_enabled", False))
        return jsonify({
            "auth_enabled": auth_enabled,
            "authenticated": (not auth_enabled) or bool(session.get("authenticated", False)),
        })

    @app.route("/api/auth/login", methods=["POST"])
    def api_auth_login():
        data = request.get_json(silent=True) or {}
        passcode = str(data.get("passcode", ""))
        if not db.verify_passcode(passcode):
            db.add_log("WARN", "AUTH_FAILED", "Invalid passcode login attempt")
            return jsonify({"error": "Incorrect passcode."}), 401
        session["authenticated"] = True
        db.add_log("INFO", "AUTH_UNLOCKED", "Session unlocked with passcode")
        return jsonify({"authenticated": True})

    @app.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        session.pop("authenticated", None)
        return jsonify({"authenticated": False})

    @app.route("/api/meta", methods=["GET"])
    def api_meta():
        """Return speed profiles, port presets, and validation limits."""
        return jsonify({
            "speed_profiles": SPEED_PROFILES,
            "port_presets": PORT_PRESETS,
            "limits": {
                "min_timeout": MIN_TIMEOUT_SEC,
                "max_timeout": MAX_TIMEOUT_SEC,
                "max_workers": MAX_WORKERS_LIMIT,
            },
        })

    @app.route("/api/dashboard", methods=["GET"])
    def api_dashboard():
        """Return dashboard summary KPIs and recent scans."""
        stats = db.get_dashboard_stats()
        stats["active_scans"] = scan_manager.active_count()
        return jsonify(stats)

    @app.route("/api/my-ip", methods=["GET"])
    def api_my_ip():
        """Return the host's local LAN IP and external public IP (if internet is reachable)."""
        local_ip = "127.0.0.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
        except OSError:
            pass

        public_ip = None
        error = None
        try:
            req = urllib.request.Request(
                "https://api.ipify.org?format=json",
                headers={"User-Agent": "NetGuard-PortScanner/1.0"},
            )
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                public_ip = payload.get("ip")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            error = f"Could not reach public IP lookup service: {exc}"

        return jsonify({
            "local_ip": local_ip,
            "public_ip": public_ip,
            "error": error,
        })

    @app.route("/api/resolve", methods=["POST"])
    def api_resolve():
        """Validate and resolve an IPv4 address or hostname without starting a scan."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            info = resolve_target(
                target,
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            return jsonify({"valid": True, "target": info})
        except ValidationError as exc:
            return jsonify({"valid": False, "error": str(exc)}), 400

    def _launch_scan_job(target_raw: str, port_spec: str, protocol: object, note: str, speed: str, timeout: object, max_workers: object) -> ScanJob:
        settings = db.get_settings()
        configured_cap = min(int(settings.get("max_workers", MAX_WORKERS_LIMIT)), MAX_WORKERS_LIMIT)
        target_info = resolve_target(
            target_raw,
            restrict_private_only=bool(settings.get("restrict_private_only", False)),
        )
        ports = parse_ports(port_spec)
        proto_key = validate_protocol(protocol)
        speed_key, resolved_timeout, resolved_workers = validate_scan_parameters(
            speed=speed,
            timeout=timeout,
            max_workers=max_workers,
            speed_profiles=SPEED_PROFILES,
            min_timeout=MIN_TIMEOUT_SEC,
            max_timeout=MAX_TIMEOUT_SEC,
            max_workers_limit=configured_cap,
        )

        def handle_complete(snap: Dict[str, object]):
            try:
                db_id = db.save_scan(snap)
                db.add_log(
                    "INFO",
                    "SCAN_FINISHED",
                    f"Scan #{db_id} ({snap['target_ip']}) {snap['status']} in {snap['duration_sec']}s "
                    f"[Open={snap['open_count']}, Closed={snap['closed_count']}, Filtered={snap['filtered_count']}]",
                )
                logger.info(
                    "Completed scan %s -> db #%s target=%s status=%s open=%s",
                    snap["scan_id"], db_id, snap["target_ip"], snap["status"], snap["open_count"],
                )
                return db_id
            except Exception as exc:
                logger.exception("Failed persisting scan %s: %s", snap["scan_id"], exc)
                return None

        job = ScanJob(
            target_info=target_info,
            ports=ports,
            port_spec=port_spec,
            protocol=proto_key,
            note=note,
            speed=speed_key,
            timeout=resolved_timeout,
            max_workers=resolved_workers,
            on_complete=handle_complete,
        )
        scan_manager.register(job)
        scope = "PRIVATE/LOCAL" if target_info["is_private_or_local"] else "PUBLIC_AUTHORIZED"
        db.add_log(
            "INFO",
            "SCAN_STARTED",
            f"Started {speed_key} {proto_key} [{scope}] scan on {target_info['target_ip']} ({target_info['hostname']}) "
            f"for {len(ports)} port(s)",
        )
        logger.info("Started scan %s on %s (%d ports)", job.scan_id, target_info["target_ip"], len(ports))
        return job

    @app.route("/api/scans", methods=["POST"])
    def api_start_scan():
        """Validate input, enforce target authorization policy, and launch an async scan."""
        data: Dict[str, object] = request.get_json(silent=True) or {}
        if not data.get("authorized", False):
            return jsonify({
                "error": "Please confirm that you are authorized to scan the target network or host."
            }), 400

        settings = db.get_settings()
        target_raw = str(data.get("target", "")).strip()
        port_spec = str(data.get("ports", settings.get("default_port_range", "80"))).strip()
        try:
            job = _launch_scan_job(
                target_raw=target_raw,
                port_spec=port_spec,
                protocol=data.get("protocol", "TCP"),
                note=str(data.get("note", "")).strip()[:160],
                speed=str(data.get("speed", "normal")),
                timeout=data.get("timeout", settings.get("default_timeout")),
                max_workers=data.get("max_workers"),
            )
            return jsonify(job.snapshot()), 202
        except ValidationError as exc:
            db.add_log("WARN", "SCAN_REJECTED", f"Target='{target_raw}' Reason={exc}")
            logger.warning("Rejected scan request for '%s': %s", target_raw, exc)
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/scans/batch", methods=["POST"])
    def api_start_batch_scan():
        """Validate and launch scans across multiple authorized targets (max 20)."""
        data: Dict[str, object] = request.get_json(silent=True) or {}
        if not data.get("authorized", False):
            return jsonify({
                "error": "Please confirm authorization before launching a batch scan."
            }), 400

        raw_targets = data.get("targets", [])
        if isinstance(raw_targets, str):
            raw_targets = [t.strip() for t in raw_targets.replace("\n", ",").split(",") if t.strip()]
        if not isinstance(raw_targets, list) or not raw_targets:
            return jsonify({"error": "Provide at least one target IP or hostname."}), 400
        if len(raw_targets) > 20:
            return jsonify({"error": "Batch scan is limited to 20 targets at a time."}), 400

        settings = db.get_settings()
        port_spec = str(data.get("ports", settings.get("default_port_range", "80"))).strip()
        jobs = []
        errors = []
        for target_raw in raw_targets:
            try:
                job = _launch_scan_job(
                    target_raw=str(target_raw).strip(),
                    port_spec=port_spec,
                    protocol=data.get("protocol", "TCP"),
                    note=str(data.get("note", "Batch Scan")).strip()[:160],
                    speed=str(data.get("speed", "normal")),
                    timeout=data.get("timeout", settings.get("default_timeout")),
                    max_workers=data.get("max_workers"),
                )
                jobs.append(job.snapshot())
            except ValidationError as exc:
                errors.append({"target": str(target_raw), "error": str(exc)})

        if not jobs:
            return jsonify({"error": errors[0]["error"] if errors else "No valid targets."}), 400
        return jsonify({"jobs": jobs, "errors": errors}), 202

    @app.route("/api/scans/<scan_id>/status", methods=["GET"])
    def api_scan_status(scan_id: str):
        """Poll live progress of an in-memory scan job."""
        job = scan_manager.get(scan_id)
        if job is None:
            return jsonify({"error": "Active scan job not found."}), 404
        include_results = request.args.get("include_results", "0") == "1"
        return jsonify(job.snapshot(include_results=include_results))

    @app.route("/api/scans/<scan_id>/stop", methods=["POST"])
    def api_stop_scan(scan_id: str):
        """Stop an active scan gracefully."""
        job = scan_manager.stop(scan_id)
        if job is None:
            return jsonify({"error": "Scan job not found."}), 404
        db.add_log("INFO", "SCAN_STOPPED", f"User requested stop for scan {scan_id}")
        logger.info("Stop requested for scan %s", scan_id)
        return jsonify(job.snapshot())

    @app.route("/api/history", methods=["GET"])
    def api_history():
        """List saved scans from SQLite."""
        return jsonify({"scans": db.list_scans(limit=200)})

    @app.route("/api/history/<int:db_scan_id>", methods=["GET"])
    def api_history_detail(db_scan_id: int):
        """Return full saved scan details, ports, and security insights."""
        scan = db.get_scan(db_scan_id)
        if scan is None:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(scan)

    @app.route("/api/history/<int:db_scan_id>", methods=["DELETE"])
    def api_delete_scan(db_scan_id: int):
        """Delete a single saved scan record."""
        deleted = db.delete_scan(db_scan_id)
        if not deleted:
            return jsonify({"error": "Scan record not found."}), 404
        db.add_log("INFO", "HISTORY_DELETED", f"Deleted scan record #{db_scan_id}")
        return jsonify({"deleted": True, "id": db_scan_id})

    @app.route("/api/history/<int:db_scan_id>/note", methods=["PATCH"])
    def api_update_note(db_scan_id: int):
        """Update custom label/note on a saved scan."""
        data = request.get_json(silent=True) or {}
        note = str(data.get("note", ""))
        if not db.update_scan_note(db_scan_id, note):
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify({"updated": True, "id": db_scan_id, "note": note.strip()[:160]})

    @app.route("/api/compare", methods=["GET"])
    def api_compare():
        """Compare two saved scans to highlight newly opened/closed ports."""
        base_id = request.args.get("base", type=int)
        target_id = request.args.get("target", type=int)
        if not base_id or not target_id:
            return jsonify({"error": "Provide both 'base' and 'target' scan IDs."}), 400
        diff = db.compare_scans(base_id, target_id)
        if diff is None:
            return jsonify({"error": "One or both selected scan records were not found."}), 404
        return jsonify(diff)

    @app.route("/api/discover", methods=["POST"])
    def api_discover():
        """Discover active hosts on a local/private IPv4 subnet."""
        data = request.get_json(silent=True) or {}
        subnet = data.get("subnet")
        try:
            result = discover_subnet(subnet_cidr=subnet)
            db.add_log(
                "INFO",
                "SUBNET_DISCOVERY",
                f"Discovered {result['online_count']} host(s) in {result['subnet']} ({result['duration_sec']}s)",
            )
            return jsonify(result)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/discover/default", methods=["GET"])
    def api_discover_default():
        """Return detected local /24 subnet suggestion."""
        return jsonify({"subnet": detect_local_subnet()})

    @app.route("/api/schedules", methods=["GET", "POST"])
    def api_schedules():
        """List or create recurring port monitoring schedules."""
        if request.method == "GET":
            return jsonify({"schedules": db.list_schedules()})

        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        port_spec = str(data.get("ports", "80,443")).strip()
        speed = str(data.get("speed", "normal"))
        protocol = data.get("protocol", "TCP")
        try:
            interval = int(data.get("interval_minutes", 60))
        except (TypeError, ValueError):
            return jsonify({"error": "Interval must be an integer (minutes)."}), 400
        if interval < 1 or interval > 10080:
            return jsonify({"error": "Interval must be between 1 and 10080 minutes."}), 400

        settings = db.get_settings()
        try:
            resolve_target(target, restrict_private_only=bool(settings.get("restrict_private_only", False)))
            parse_ports(port_spec)
            proto_key = validate_protocol(protocol)
            speed_key, _, _ = validate_scan_parameters(
                speed=speed,
                timeout=None,
                max_workers=None,
                speed_profiles=SPEED_PROFILES,
                min_timeout=MIN_TIMEOUT_SEC,
                max_timeout=MAX_TIMEOUT_SEC,
                max_workers_limit=MAX_WORKERS_LIMIT,
            )
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        sched = db.create_schedule(target, port_spec, proto_key, speed_key, interval)
        db.add_log("INFO", "SCHEDULE_CREATED", f"Schedule #{sched['id']} for {target} every {interval}m")
        return jsonify(sched), 201

    @app.route("/api/schedules/<int:sched_id>", methods=["PATCH", "DELETE"])
    def api_schedule_item(sched_id: int):
        """Enable/disable or delete a monitoring schedule."""
        if request.method == "DELETE":
            if not db.delete_schedule(sched_id):
                return jsonify({"error": "Schedule not found."}), 404
            db.add_log("INFO", "SCHEDULE_DELETED", f"Deleted schedule #{sched_id}")
            return jsonify({"deleted": True, "id": sched_id})

        data = request.get_json(silent=True) or {}
        updated = db.update_schedule(sched_id, bool(data.get("enabled", True)))
        if updated is None:
            return jsonify({"error": "Schedule not found."}), 404
        return jsonify(updated)

    @app.route("/api/schedules/<int:sched_id>/run", methods=["POST"])
    def api_schedule_run_now(sched_id: int):
        """Trigger a scheduled scan immediately."""
        sched = db.get_schedule(sched_id)
        if sched is None:
            return jsonify({"error": "Schedule not found."}), 404
        job = scheduler.trigger_schedule(sched)
        if job is None:
            return jsonify({"error": "Scheduled target failed safety validation."}), 400
        return jsonify(job.snapshot()), 202

    @app.route("/api/history", methods=["DELETE"])
    def api_clear_history():
        """Clear all saved scan records."""
        count = db.clear_history()
        db.add_log("INFO", "HISTORY_CLEARED", f"Cleared {count} scan record(s) from history")
        return jsonify({"cleared": count})

    @app.route("/api/history/<int:db_scan_id>/export/<fmt>", methods=["GET"])
    def api_export_scan(db_scan_id: int, fmt: str):
        """Download scan results as CSV, TXT, JSON, or PDF."""
        fmt_key = fmt.strip().lower()
        if fmt_key not in EXPORTERS:
            return jsonify({"error": "Unsupported export format. Use csv, txt, json, or pdf."}), 400
        scan = db.get_scan(db_scan_id)
        if scan is None:
            return jsonify({"error": "Scan record not found."}), 404

        payload, mime_type, filename = EXPORTERS[fmt_key](scan)
        db.add_log("INFO", "EXPORT", f"Exported scan #{db_scan_id} as {fmt_key.upper()}")
        return Response(
            payload,
            mimetype=mime_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/settings", methods=["GET", "PUT"])
    def api_settings():
        """Read or update scanner configuration settings."""
        if request.method == "GET":
            return jsonify(db.get_settings())
        payload = request.get_json(silent=True) or {}
        try:
            updated = db.update_settings(payload)
            db.add_log("INFO", "SETTINGS_UPDATED", "Updated scanner configuration settings")
            return jsonify(updated)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/logs", methods=["GET"])
    def api_logs():
        """Return recent scan and security policy activity logs."""
        return jsonify({"logs": db.get_logs(limit=60)})

    @app.route("/api/alerts/recent", methods=["GET"])
    def api_recent_alerts():
        """Return recent MONITOR_ALERT entries newer than since_id for live UI alerts."""
        since_id = request.args.get("since_id", default=0, type=int)
        return jsonify({"alerts": db.get_recent_alerts(since_id=since_id)})

    @app.route("/api/ip-info", methods=["POST"])
    def api_ip_info():
        """Return ASN, ISP, and region metadata for an authorized IPv4/hostname."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            info = lookup_ip_info(
                target,
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            return jsonify(info)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/diagnostics/ping", methods=["POST"])
    def api_diag_ping():
        """Run ICMP ping diagnostic against an authorized IPv4 or hostname."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            res = run_ping(
                target,
                count=int(data.get("count", 4)),
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            return jsonify(res)
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/diagnostics/dns", methods=["POST"])
    def api_diag_dns():
        """Run DNS A/PTR/AAAA/MX/NS/TXT lookup for a hostname or IPv4."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        try:
            res = run_dns_lookup(target)
            return jsonify(res)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=False)
