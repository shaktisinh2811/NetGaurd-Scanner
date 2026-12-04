"""Command-line interface (CLI) for NetGuard Network Port Scanner."""

import argparse
import getpass
import sys
from pathlib import Path

from config import MAX_TIMEOUT_SEC, MAX_WORKERS_LIMIT, MIN_TIMEOUT_SEC, SPEED_PROFILES
from scanner.engine import ScanJob
from scanner.insights import calculate_exposure_score
from scanner.validator import (
    ValidationError,
    parse_ports,
    resolve_target,
    validate_protocol,
    validate_scan_parameters,
)
from storage.database import Database
from storage.exporter import EXPORTERS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="NetGuard CLI — Authorized TCP/UDP Network Port Scanner",
    )
    parser.add_argument("target", nargs="?", help="Authorized target IPv4 address or hostname")
    parser.add_argument("--setup-admin", action="store_true", help="Create or update the Super Admin username and password")
    parser.add_argument("--admin-user", default=None, help="Super Admin username (used with --setup-admin)")
    parser.add_argument("--admin-pass", default=None, help="Super Admin password (used with --setup-admin)")
    parser.add_argument(
        "-p", "--ports",
        default="21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
        help="Port spec (e.g. 80, 1-1000, 22,80,443)",
    )
    parser.add_argument(
        "--protocol",
        default="TCP",
        choices=["TCP", "UDP", "BOTH", "tcp", "udp", "both"],
        help="Protocol mode (default: TCP)",
    )
    parser.add_argument(
        "--speed",
        default="normal",
        choices=["slow", "normal", "fast"],
        help="Scan speed profile (default: normal)",
    )
    parser.add_argument("--timeout", type=float, default=None, help="Custom timeout in seconds (0.1–10.0)")
    parser.add_argument("--workers", type=int, default=None, help="Max concurrent threads (1–300)")
    parser.add_argument("--private-only", action="store_true", help="Restrict target to localhost/private IPs")
    parser.add_argument("--note", default="", help="Optional label/note when saving scan")
    parser.add_argument("--save-db", action="store_true", help="Save scan results into SQLite history")
    parser.add_argument("--export", choices=["csv", "txt", "json", "pdf"], default=None, help="Export format")
    parser.add_argument("-o", "--out", default=None, help="Output file path for --export")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.setup_admin:
        db = Database()
        username = args.admin_user or input("Super Admin Username: ").strip()
        password = args.admin_pass or getpass.getpass("Super Admin Password (min 6 chars): ")
        try:
            saved_user = db.setup_super_admin(username, password, allow_overwrite=True)
            db.add_log("INFO", "ADMIN_CLI_SETUP", f"Super Admin '{saved_user}' configured via CLI")
            print(f"Super Admin configured successfully for username: {saved_user}")
            return 0
        except ValueError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

    if not args.target:
        parser.error("target is required unless --setup-admin is specified")

    try:
        target_info = resolve_target(args.target, restrict_private_only=args.private_only)
        ports = parse_ports(args.ports)
        proto = validate_protocol(args.protocol)
        speed_key, timeout_val, workers_val = validate_scan_parameters(
            speed=args.speed,
            timeout=args.timeout,
            max_workers=args.workers,
            speed_profiles=SPEED_PROFILES,
            min_timeout=MIN_TIMEOUT_SEC,
            max_timeout=MAX_TIMEOUT_SEC,
            max_workers_limit=MAX_WORKERS_LIMIT,
        )
    except ValidationError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    print(
        f"NetGuard CLI Scanning {target_info['target_ip']} ({target_info['hostname']}) "
        f"| Ports: {args.ports} | Proto: {proto} | Speed: {speed_key} (timeout={timeout_val}s, threads={workers_val})"
    )

    job = ScanJob(
        target_info=target_info,
        ports=ports,
        port_spec=args.ports,
        protocol=proto,
        note=args.note,
        speed=speed_key,
        timeout=timeout_val,
        max_workers=workers_val,
    )
    job.start()
    job.wait()

    snap = job.snapshot(include_results=True)
    snap["id"] = 0
    exposure = calculate_exposure_score(snap["ports"])

    if args.save_db:
        db = Database()
        db_id = db.save_scan(snap)
        snap["id"] = db_id
        db.add_log("INFO", "CLI_SCAN", f"CLI scan #{db_id} on {snap['target_ip']} (Open={snap['open_count']})")

    print("-" * 78)
    print(
        f"Status: {snap['status'].upper()} | Duration: {snap['duration_sec']}s | "
        f"Open: {snap['open_count']} | Closed: {snap['closed_count']} | Filtered: {snap['filtered_count']}"
    )
    print(f"Exposure Hygiene Score: {exposure['score']}/100 ({exposure['grade']})")
    print("-" * 78)

    open_rows = [p for p in snap["ports"] if p["status"] == "Open"]
    if open_rows:
        print(f"{'PORT':<8} {'PROTO':<6} {'SERVICE':<15} {'RTT(ms)':<9} INFO")
        for p in open_rows:
            print(f"{p['port']:<8} {p['protocol']:<6} {p['service'][:14]:<15} {p['response_time_ms']:<9} {p['info']}")
    else:
        print("No open ports detected.")

    if args.export:
        payload, _, default_name = EXPORTERS[args.export](snap)
        out_path = Path(args.out) if args.out else Path(default_name)
        out_path.write_bytes(payload)
        print(f"\nExported {args.export.upper()} report to: {out_path.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
