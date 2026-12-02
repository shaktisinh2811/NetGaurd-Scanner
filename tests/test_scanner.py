"""Unit and integration tests for the Network Port Scanner Tool."""

import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from app import create_app
from cli import main as cli_main
from scanner.insights import calculate_exposure_score, generate_security_insights
from scanner.validator import ValidationError, parse_ports, resolve_target, validate_protocol


class TestValidator(unittest.TestCase):
    def test_parse_ports_variants(self):
        self.assertEqual(parse_ports("80"), [80])
        self.assertEqual(parse_ports("443, 22, 80, 22"), [22, 80, 443])
        self.assertEqual(parse_ports("20-23,80"), [20, 21, 22, 23, 80])

    def test_parse_ports_invalid(self):
        for bad in ("", "0", "65536", "100-50", "abc", "80-abc"):
            with self.assertRaises(ValidationError):
                parse_ports(bad)

    def test_validate_protocol(self):
        self.assertEqual(validate_protocol("tcp"), "TCP")
        self.assertEqual(validate_protocol("udp"), "UDP")
        self.assertEqual(validate_protocol("both"), "BOTH")
        with self.assertRaises(ValidationError):
            validate_protocol("icmp")

    def test_resolve_target_and_safety_policy(self):
        local = resolve_target("127.0.0.1", restrict_private_only=True)
        self.assertEqual(local["target_ip"], "127.0.0.1")
        self.assertTrue(local["is_private_or_local"])

        with self.assertRaises(ValidationError):
            resolve_target("999.999.1.1", restrict_private_only=True)

        with self.assertRaises(ValidationError):
            resolve_target("255.255.255.255", restrict_private_only=False)

        with self.assertRaises(ValidationError):
            resolve_target("8.8.8.8", restrict_private_only=True)

        allowed = resolve_target("8.8.8.8", restrict_private_only=False)
        self.assertEqual(allowed["target_ip"], "8.8.8.8")
        self.assertFalse(allowed["is_private_or_local"])


class TestSecurityInsights(unittest.TestCase):
    def test_detects_telnet_and_ftp_observations(self):
        ports = [
            {"port": 21, "status": "Open", "info": "FTP"},
            {"port": 23, "status": "Open", "info": "Telnet"},
            {"port": 443, "status": "Open", "info": "HTTPS | TLSv1.3 · EXPIRED (5d ago)"},
        ]
        insights = generate_security_insights(ports)
        titles = " ".join(i["title"] for i in insights)
        self.assertIn("FTP", titles)
        self.assertIn("Telnet", titles)
        self.assertIn("Expired SSL/TLS", titles)
        self.assertIn("Assessment Scope Notice", titles)

        # Firewall commands present on risky ports
        telnet_ins = next(i for i in insights if i["port"] == "23")
        self.assertIn("New-NetFirewallRule", telnet_ins["windows_cmd"])
        self.assertIn("ufw", telnet_ins["linux_cmd"])

        # Exposure score reflects high/medium/expired penalties
        score = calculate_exposure_score(ports)
        self.assertLess(score["score"], 70)
        self.assertIn(score["grade"], ("Elevated Exposure", "High Exposure"))


class TestAppIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test.db"
        self.app = create_app(db_path=self.db_path, start_scheduler=False)
        self.client = self.app.test_client()

        # Ephemeral TCP server
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.bind(("127.0.0.1", 0))
        self.server_sock.listen(5)
        self.open_port = self.server_sock.getsockname()[1]

        # Ephemeral UDP responder
        self.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp_sock.bind(("127.0.0.1", 0))
        self.udp_port = self.udp_sock.getsockname()[1]

        self._stop_server = False

        def accept_tcp():
            self.server_sock.settimeout(0.2)
            while not self._stop_server:
                try:
                    conn, _ = self.server_sock.accept()
                    conn.sendall(b"NETGUARD-TEST\r\n")
                    conn.close()
                except OSError:
                    pass

        def accept_udp():
            self.udp_sock.settimeout(0.2)
            while not self._stop_server:
                try:
                    _, addr = self.udp_sock.recvfrom(256)
                    self.udp_sock.sendto(b"UDP-OK", addr)
                except OSError:
                    pass

        self.server_thread = threading.Thread(target=accept_tcp, daemon=True)
        self.udp_thread = threading.Thread(target=accept_udp, daemon=True)
        self.server_thread.start()
        self.udp_thread.start()

        # Unused port for Closed check
        tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp.bind(("127.0.0.1", 0))
        self.closed_port = tmp.getsockname()[1]
        tmp.close()

    def tearDown(self):
        self._stop_server = True
        self.server_sock.close()
        self.udp_sock.close()
        self.server_thread.join(timeout=1.0)
        self.udp_thread.join(timeout=1.0)
        self.tmp_dir.cleanup()

    def _poll_scan(self, scan_id):
        for _ in range(60):
            r = self.client.get(f"/api/scans/{scan_id}/status")
            data = r.get_json()
            if data["status"] != "running":
                return data
            time.sleep(0.1)
        self.fail("Scan did not complete in time")

    def test_scan_lifecycle_history_notes_compare_and_exports(self):
        # Reject unauthorized request
        resp = self.client.post("/api/scans", json={"target": "127.0.0.1", "ports": str(self.open_port)})
        self.assertEqual(resp.status_code, 400)

        # Scan 1 (Baseline)
        resp1 = self.client.post(
            "/api/scans",
            json={
                "target": "127.0.0.1",
                "ports": f"{self.open_port},{self.closed_port}",
                "protocol": "TCP",
                "note": "Baseline Check",
                "speed": "normal",
                "timeout": 2.5,
                "authorized": True,
            },
        )
        self.assertEqual(resp1.status_code, 202)
        s1 = self._poll_scan(resp1.get_json()["scan_id"])
        self.assertEqual(s1["status"], "completed")
        self.assertEqual(s1["open_count"], 1)
        self.assertEqual(s1["closed_count"], 1)
        db_id_1 = s1["db_scan_id"]

        # Update note
        patch_note = self.client.patch(f"/api/history/{db_id_1}/note", json={"note": "Updated Label"})
        self.assertEqual(patch_note.status_code, 200)
        detail = self.client.get(f"/api/history/{db_id_1}").get_json()
        self.assertEqual(detail["note"], "Updated Label")

        # Scan 2 (Different port set for Compare diff)
        resp2 = self.client.post(
            "/api/scans",
            json={
                "target": "127.0.0.1",
                "ports": f"{self.closed_port}",
                "protocol": "TCP",
                "speed": "normal",
                "timeout": 2.5,
                "authorized": True,
            },
        )
        s2 = self._poll_scan(resp2.get_json()["scan_id"])
        db_id_2 = s2["db_scan_id"]

        diff = self.client.get(f"/api/compare?base={db_id_1}&target={db_id_2}").get_json()
        self.assertEqual(diff["summary"]["newly_closed"], 1)

        # Exports (CSV, TXT, JSON, Styled PDF)
        for fmt, prefix in [
            ("csv", b"# Target IP"),
            ("txt", b"NETGUARD NETWORK PORT SCANNER"),
            ("json", b"{"),
            ("pdf", b"%PDF-1.4"),
        ]:
            exp = self.client.get(f"/api/history/{db_id_1}/export/{fmt}")
            self.assertEqual(exp.status_code, 200)
            self.assertTrue(exp.data.startswith(prefix), f"{fmt} export invalid")
            if fmt == "json":
                parsed = json.loads(exp.data.decode("utf-8"))
                self.assertEqual(parsed["target_ip"], "127.0.0.1")

        # Delete & Clear All
        self.assertEqual(self.client.delete(f"/api/history/{db_id_1}").status_code, 200)
        self.assertEqual(self.client.get(f"/api/history/{db_id_1}").status_code, 404)
        self.assertEqual(self.client.delete("/api/history").status_code, 200)
        self.assertEqual(self.client.get("/api/history").get_json()["scans"], [])

    def test_udp_scan_and_smart_http_probe(self):
        # Test UDP open port detection
        resp = self.client.post(
            "/api/scans",
            json={
                "target": "127.0.0.1",
                "ports": str(self.udp_port),
                "protocol": "UDP",
                "speed": "normal",
                "timeout": 0.8,
                "authorized": True,
            },
        )
        self.assertEqual(resp.status_code, 202)
        s = self._poll_scan(resp.get_json()["scan_id"])
        self.assertEqual(s["open_count"], 1)
        detail = self.client.get(f"/api/history/{s['db_scan_id']}").get_json()
        self.assertEqual(detail["ports"][0]["protocol"], "UDP")
        self.assertIn("UDP-OK", detail["ports"][0]["info"])

    def test_discovery_schedules_and_passcode_lock(self):
        # Host discovery on loopback /32
        disc = self.client.post("/api/discover", json={"subnet": "127.0.0.1/32"})
        self.assertEqual(disc.status_code, 200)
        self.assertEqual(disc.get_json()["total_probed"], 1)

        # Schedule CRUD + Run Now
        sched_res = self.client.post(
            "/api/schedules",
            json={"target": "127.0.0.1", "ports": str(self.open_port), "protocol": "TCP", "interval_minutes": 30},
        )
        self.assertEqual(sched_res.status_code, 201)
        sched_id = sched_res.get_json()["id"]

        run_now = self.client.post(f"/api/schedules/{sched_id}/run")
        self.assertEqual(run_now.status_code, 202)
        self._poll_scan(run_now.get_json()["scan_id"])

        self.assertEqual(self.client.patch(f"/api/schedules/{sched_id}", json={"enabled": False}).status_code, 200)
        self.assertEqual(self.client.delete(f"/api/schedules/{sched_id}").status_code, 200)

        # Passcode Lock workflow
        enable_lock = self.client.put(
            "/api/settings",
            json={"auth_enabled": True, "passcode": "9876"},
        )
        self.assertEqual(enable_lock.status_code, 200)
        self.assertNotIn("auth_passcode_hash", enable_lock.get_json())

        # Unauthenticated session must now get 401 on protected endpoints
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"passcode": "0000"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"passcode": "9876"}).status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 200)
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

    def test_public_ip_allowed_by_default_and_policy_toggle(self):
        res_public = self.client.post("/api/resolve", json={"target": "8.8.8.8"})
        self.assertEqual(res_public.status_code, 200)
        self.assertFalse(res_public.get_json()["target"]["is_private_or_local"])

        toggle = self.client.put("/api/settings", json={"restrict_private_only": True})
        self.assertEqual(toggle.status_code, 200)
        self.assertEqual(self.client.post("/api/resolve", json={"target": "8.8.8.8"}).status_code, 400)

    def test_batch_diagnostics_alerts_and_cli(self):
        # Batch scan across 2 targets
        batch = self.client.post(
            "/api/scans/batch",
            json={
                "targets": "127.0.0.1, localhost",
                "ports": str(self.open_port),
                "protocol": "TCP",
                "speed": "fast",
                "authorized": True,
            },
        )
        self.assertEqual(batch.status_code, 202)
        jobs = batch.get_json()["jobs"]
        self.assertEqual(len(jobs), 2)
        for j in jobs:
            snap = self._poll_scan(j["scan_id"])
            self.assertEqual(snap["open_count"], 1)

        # IP Info (local) + Ping + DNS Diagnostics + Alerts
        ip_info = self.client.post("/api/ip-info", json={"target": "127.0.0.1"})
        self.assertEqual(ip_info.status_code, 200)
        self.assertEqual(ip_info.get_json()["scope"], "Private / Local Network")

        ping_res = self.client.post("/api/diagnostics/ping", json={"target": "127.0.0.1", "count": 1})
        self.assertEqual(ping_res.status_code, 200)
        self.assertTrue(ping_res.get_json()["reachable"])

        dns_res = self.client.post("/api/diagnostics/dns", json={"target": "127.0.0.1"})
        self.assertEqual(dns_res.status_code, 200)
        self.assertIn("127.0.0.1", dns_res.get_json()["A"])

        alerts = self.client.get("/api/alerts/recent?since_id=0")
        self.assertEqual(alerts.status_code, 200)
        self.assertIn("alerts", alerts.get_json())

        # Webhook URL validation & sound_alerts setting
        bad_hook = self.client.put("/api/settings", json={"webhook_url": "ftp://invalid"})
        self.assertEqual(bad_hook.status_code, 400)
        good_hook = self.client.put(
            "/api/settings",
            json={"webhook_url": "https://example.com/hook", "sound_alerts": False},
        )
        self.assertEqual(good_hook.status_code, 200)
        self.assertFalse(good_hook.get_json()["sound_alerts"])

        # Terminal CLI mode + PDF export
        cli_pdf = Path(self.tmp_dir.name) / "cli_out.pdf"
        rc = cli_main([
            "127.0.0.1",
            "-p", str(self.open_port),
            "--speed", "fast",
            "--export", "pdf",
            "-o", str(cli_pdf),
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(cli_pdf.exists() and cli_pdf.read_bytes().startswith(b"%PDF-1.4"))


if __name__ == "__main__":
    unittest.main()
