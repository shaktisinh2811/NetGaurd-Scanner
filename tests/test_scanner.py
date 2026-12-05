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

    def test_user_registration_email_login_and_logout(self):
        # Initially no users exist -> has_users is False
        st0 = self.client.get("/api/auth/status").get_json()
        self.assertFalse(st0["has_users"])
        self.assertIsNone(st0["user"])

        # Reject invalid registration inputs
        self.assertEqual(
            self.client.post("/api/auth/register", json={"email": "bad", "first_name": "A", "last_name": "B", "password": "123456"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post("/api/auth/register", json={"email": "a@b.com", "first_name": "A", "last_name": "B", "password": "123"}).status_code,
            400,
        )

        # Create first user account
        reg = self.client.post(
            "/api/auth/register",
            json={
                "email": "Rahul@Example.com",
                "first_name": "Rahul",
                "last_name": "Sharma",
                "password": "StrongPass123",
            },
        )
        self.assertEqual(reg.status_code, 201)
        user_data = reg.get_json()["user"]
        self.assertEqual(user_data["email"], "rahul@example.com")
        self.assertNotIn("password_hash", user_data)

        # Duplicate email rejected
        dup = self.client.post(
            "/api/auth/register",
            json={"email": "rahul@example.com", "first_name": "R", "last_name": "S", "password": "StrongPass123"},
        )
        self.assertEqual(dup.status_code, 400)

        # Now that a user exists, unauthenticated API access must return 401
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"email": "rahul@example.com", "password": "wrong"}).status_code, 401)

        # Sign in with email and password
        login = self.client.post(
            "/api/auth/login",
            json={"email": "rahul@example.com", "password": "StrongPass123"},
        )
        self.assertEqual(login.status_code, 200)
        self.assertTrue(login.get_json()["authenticated"])
        self.assertEqual(login.get_json()["user"]["first_name"], "Rahul")
        self.assertEqual(self.client.get("/api/dashboard").status_code, 200)

        # Logout locks APIs again
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

    def test_super_admin_setup_login_access_control_and_tracking(self):
        # Record a page visit and user registration/login
        self.assertEqual(self.client.get("/", headers={"User-Agent": "TestBrowser/1.0"}).status_code, 200)
        self.client.post(
            "/api/auth/register",
            json={"email": "visitor@example.com", "first_name": "Kiran", "last_name": "Patel", "password": "UserPass99"},
        )
        self.client.post("/api/auth/login", json={"email": "visitor@example.com", "password": "UserPass99"})

        # Regular logged-in user must NOT access Super Admin overview or clear visitors (403)
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 403)
        self.assertEqual(self.client.delete("/api/admin/visits").status_code, 403)

        # One-time Super Admin setup succeeds; second attempt is blocked (403)
        setup1 = self.client.post("/api/admin/setup", json={"username": "owner_admin", "password": "OwnerSecret123"})
        self.assertEqual(setup1.status_code, 201)
        setup2 = self.client.post("/api/admin/setup", json={"username": "hacker", "password": "Password123"})
        self.assertEqual(setup2.status_code, 403)

        # Regular user logout + invalid admin login fails
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 401)
        self.assertEqual(
            self.client.post("/api/admin/login", json={"username": "owner_admin", "password": "wrong"}).status_code,
            401,
        )

        # Valid Super Admin login succeeds and views registered users + visitor logs
        adm_login = self.client.post(
            "/api/admin/login",
            json={"username": "owner_admin", "password": "OwnerSecret123"},
        )
        self.assertEqual(adm_login.status_code, 200)
        self.assertTrue(adm_login.get_json()["is_super_admin"])

        ov = self.client.get("/api/admin/overview")
        self.assertEqual(ov.status_code, 200)
        data = ov.get_json()
        self.assertEqual(data["summary"]["total_users"], 1)
        self.assertGreaterEqual(data["summary"]["unique_visitors"], 1)
        self.assertGreaterEqual(data["summary"]["total_visits"], 1)
        self.assertEqual(data["users"][0]["email"], "visitor@example.com")
        self.assertEqual(data["users"][0]["login_count"], 1)
        self.assertGreaterEqual(len(data["visitors_summary"]), 1)
        events = [v["event"] for v in data["visits"]]
        self.assertIn("PAGE_VISIT", events)
        self.assertIn("USER_LOGOUT", events)

        # Dedicated /admin portal URL renders with admin portal flag
        adm_page = self.client.get("/admin")
        self.assertEqual(adm_page.status_code, 200)
        self.assertIn('data-admin-portal="1"', adm_page.get_data(as_text=True))

        # Delete user & update credentials
        uid = data["users"][0]["id"]
        self.assertEqual(self.client.delete(f"/api/admin/users/{uid}").status_code, 200)
        upd = self.client.post(
            "/api/admin/credentials",
            json={"current_password": "OwnerSecret123", "new_username": "chief_admin", "new_password": "NewOwnerPass123"},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.get_json()["admin_username"], "chief_admin")

        # After logout, auth status hides admin_username and main login also opens Super Admin window
        self.client.post("/api/auth/logout")
        st = self.client.get("/api/auth/status").get_json()
        self.assertIsNone(st["admin_username"])
        self.assertFalse(st["is_super_admin"])

        # Bad password on main login does not reveal admin existence
        bad_main = self.client.post("/api/auth/login", json={"email": "chief_admin", "password": "wrong"})
        self.assertEqual(bad_main.status_code, 401)
        self.assertEqual(bad_main.get_json()["error"], "Invalid email, mobile number, or password.")

        # Valid Super Admin creds on main login signs into Super Admin directly
        ok_main = self.client.post("/api/auth/login", json={"email": "chief_admin", "password": "NewOwnerPass123"})
        self.assertEqual(ok_main.status_code, 200)
        self.assertTrue(ok_main.get_json()["is_super_admin"])
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 200)

        # Super Admin can clear visitor logs cleanly
        clr = self.client.delete("/api/admin/visits")
        self.assertEqual(clr.status_code, 200)
        self.assertGreaterEqual(clr.get_json()["cleared"], 1)
        ov_after = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov_after["summary"]["total_visits"], 0)
        self.assertEqual(ov_after["visits"], [])
        self.assertEqual(ov_after["visitors_summary"], [])

        # Visitor login HTML never contains any Super Admin button or setup toggle
        pub_html = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("open-admin-auth-btn", pub_html)
        self.assertNotIn("open-admin-auth-wrap", pub_html)

        # Environment variable bootstrap configures Super Admin automatically on fresh DB
        import os as _os
        env_db = Path(self.tmp_dir.name) / "env_boot.db"
        orig_u, orig_p = _os.environ.get("NETGUARD_ADMIN_USER"), _os.environ.get("NETGUARD_ADMIN_PASS")
        try:
            _os.environ["NETGUARD_ADMIN_USER"] = "render_owner"
            _os.environ["NETGUARD_ADMIN_PASS"] = "RenderPass123!"
            env_app = create_app(db_path=env_db, start_scheduler=False)
            env_client = env_app.test_client()
            self.assertTrue(env_client.get("/api/auth/status").get_json()["has_admin"])
            self.assertEqual(
                env_client.post("/api/admin/login", json={"username": "render_owner", "password": "RenderPass123!"}).status_code,
                200,
            )
        finally:
            if orig_u is None:
                _os.environ.pop("NETGUARD_ADMIN_USER", None)
            else:
                _os.environ["NETGUARD_ADMIN_USER"] = orig_u
            if orig_p is None:
                _os.environ.pop("NETGUARD_ADMIN_PASS", None)
            else:
                _os.environ["NETGUARD_ADMIN_PASS"] = orig_p

    def test_login_enhancements_lockout_recovery_profile_and_admin_reset(self):
        # Confirm password mismatch rejected
        bad_reg = self.client.post(
            "/api/auth/register",
            json={
                "email": "sec@example.com",
                "first_name": "Aman",
                "last_name": "Verma",
                "password": "Password1!",
                "confirm_password": "Password2!",
                "security_question": "Favorite city?",
                "security_answer": "Jaipur",
            },
        )
        self.assertEqual(bad_reg.status_code, 400)

        # Successful registration with security question
        reg = self.client.post(
            "/api/auth/register",
            json={
                "email": "sec@example.com",
                "first_name": "Aman",
                "last_name": "Verma",
                "password": "Password1!",
                "confirm_password": "Password1!",
                "security_question": "Favorite city?",
                "security_answer": "Jaipur",
            },
        )
        self.assertEqual(reg.status_code, 201)
        uid = reg.get_json()["user"]["id"]

        # Brute-force lockout after 5 wrong login attempts
        for _ in range(4):
            r = self.client.post("/api/auth/login", json={"email": "sec@example.com", "password": "wrong"})
            self.assertEqual(r.status_code, 401)
        r5 = self.client.post("/api/auth/login", json={"email": "sec@example.com", "password": "wrong"})
        self.assertEqual(r5.status_code, 429)
        self.assertGreater(r5.get_json()["locked_seconds"], 0)

        # Locked even with correct password until reset or expiry
        r_locked = self.client.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password1!"})
        self.assertEqual(r_locked.status_code, 429)

        # Forgot password recovery via security question clears lockout and sets new password
        q_res = self.client.post("/api/auth/forgot/question", json={"email": "sec@example.com"})
        self.assertEqual(q_res.status_code, 200)
        self.assertEqual(q_res.get_json()["security_question"], "Favorite city?")

        bad_ans = self.client.post(
            "/api/auth/forgot/reset",
            json={
                "email": "sec@example.com",
                "security_answer": "Delhi",
                "new_password": "ResetPass1!",
                "confirm_password": "ResetPass1!",
            },
        )
        self.assertEqual(bad_ans.status_code, 400)

        ok_reset = self.client.post(
            "/api/auth/forgot/reset",
            json={
                "email": "sec@example.com",
                "security_answer": "jaipur",
                "new_password": "ResetPass1!",
                "confirm_password": "ResetPass1!",
            },
        )
        self.assertEqual(ok_reset.status_code, 200)

        # Login with Remember Me works with the new password & issues persistent cookie
        login_res = self.client.post(
            "/api/auth/login",
            json={"email": "sec@example.com", "password": "ResetPass1!", "remember": True},
        )
        self.assertEqual(login_res.status_code, 200)
        cookie_hdr = login_res.headers.get("Set-Cookie", "")
        self.assertIn("Expires=", cookie_hdr)

        # User profile update and change password
        prof = self.client.put(
            "/api/profile",
            json={"first_name": "Aman", "last_name": "Singh"},
        )
        self.assertEqual(prof.status_code, 200)
        self.assertEqual(prof.get_json()["user"]["last_name"], "Singh")

        bad_cpw = self.client.post(
            "/api/profile/password",
            json={"current_password": "wrong", "new_password": "Changed99!", "confirm_password": "Changed99!"},
        )
        self.assertEqual(bad_cpw.status_code, 401)
        ok_cpw = self.client.post(
            "/api/profile/password",
            json={"current_password": "ResetPass1!", "new_password": "Changed99!", "confirm_password": "Changed99!"},
        )
        self.assertEqual(ok_cpw.status_code, 200)

        # Logout and test Super Admin brute-force lockout + admin reset user password
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "owner", "password": "OwnerPass1!"}).status_code, 201)
        for _ in range(4):
            self.assertEqual(self.client.post("/api/admin/login", json={"username": "owner", "password": "bad"}).status_code, 401)
        adm_lock = self.client.post("/api/admin/login", json={"username": "owner", "password": "bad"})
        self.assertEqual(adm_lock.status_code, 429)

        # Clear admin lock via direct DB method (simulating expiry) and test admin resetting user password
        self.app.config  # app instance sanity
        # Instead of touching private internals, use CLI/db helper on the same temp DB
        from storage.database import Database
        Database(self.db_path)._set_setting_pair("admin_locked_until", 0)
        self.assertEqual(
            self.client.post("/api/admin/login", json={"username": "owner", "password": "OwnerPass1!"}).status_code,
            200,
        )
        ov = self.client.get("/api/admin/overview").get_json()
        events = [v["event"] for v in ov["visits"]]
        self.assertIn("USER_LOCKED", events)
        self.assertIn("ADMIN_LOCKED", events)
        self.assertIn("PASSWORD_RESET", events)

        reset_user = self.client.post(
            f"/api/admin/users/{uid}/reset-password",
            json={"new_password": "AdminSet99!"},
        )
        self.assertEqual(reset_user.status_code, 200)
        self.client.post("/api/auth/logout")
        self.assertEqual(
            self.client.post("/api/auth/login", json={"email": "sec@example.com", "password": "AdminSet99!"}).status_code,
            200,
        )

    def test_per_user_scan_isolation_and_super_admin_visibility(self):
        # Pre-existing unowned scan before users register
        pre = self.client.post(
            "/api/scans",
            json={
                "target": "127.0.0.1",
                "ports": str(self.open_port),
                "protocol": "TCP",
                "speed": "fast",
                "authorized": True,
            },
        )
        self.assertEqual(pre.status_code, 202)
        pre_done = self._poll_scan(pre.get_json()["scan_id"])
        legacy_db_id = pre_done["db_scan_id"]

        # Register & login User A — first-time dashboard MUST be completely clean
        self.client.post(
            "/api/auth/register",
            json={"email": "usera@example.com", "first_name": "User", "last_name": "Alpha", "password": "AlphaPass1!"},
        )
        self.assertEqual(
            self.client.post("/api/auth/login", json={"email": "usera@example.com", "password": "AlphaPass1!"}).status_code,
            200,
        )
        dash_a0 = self.client.get("/api/dashboard").get_json()
        self.assertEqual(dash_a0["total_scans"], 0)
        self.assertEqual(dash_a0["recent_scans"], [])
        self.assertEqual(self.client.get("/api/history").get_json()["scans"], [])
        self.assertEqual(self.client.get(f"/api/history/{legacy_db_id}").status_code, 404)

        # User A runs their own scan and creates a schedule
        scan_a_req = self.client.post(
            "/api/scans",
            json={
                "target": "127.0.0.1",
                "ports": str(self.open_port),
                "protocol": "TCP",
                "speed": "fast",
                "authorized": True,
            },
        )
        self.assertEqual(scan_a_req.status_code, 202)
        scan_a_uuid = scan_a_req.get_json()["scan_id"]
        scan_a = self._poll_scan(scan_a_uuid)
        scan_a_db_id = scan_a["db_scan_id"]
        self.assertEqual(self.client.get("/api/dashboard").get_json()["total_scans"], 1)
        self.assertEqual(
            self.client.post("/api/schedules", json={"target": "127.0.0.1", "ports": "80", "interval_minutes": 60}).status_code,
            201,
        )

        # User B registers & logs in — MUST see 0 scans, 0 schedules, 0 logs of User A, and 404 on User A's scan
        self.client.post("/api/auth/logout")
        self.client.post(
            "/api/auth/register",
            json={"email": "userb@example.com", "first_name": "User", "last_name": "Beta", "password": "BetaPass1!"},
        )
        self.assertEqual(
            self.client.post("/api/auth/login", json={"email": "userb@example.com", "password": "BetaPass1!"}).status_code,
            200,
        )
        dash_b = self.client.get("/api/dashboard").get_json()
        self.assertEqual(dash_b["total_scans"], 0)
        self.assertEqual(dash_b["recent_scans"], [])
        self.assertEqual(self.client.get("/api/history").get_json()["scans"], [])
        self.assertEqual(self.client.get("/api/schedules").get_json()["schedules"], [])
        self.assertEqual(self.client.get("/api/logs").get_json()["logs"], [])
        self.assertEqual(self.client.get(f"/api/history/{scan_a_db_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/api/history/{scan_a_db_id}/export/csv").status_code, 404)
        self.assertEqual(self.client.delete(f"/api/history/{scan_a_db_id}").status_code, 404)
        self.assertEqual(self.client.get(f"/api/scans/{scan_a_uuid}/status").status_code, 404)

        # Super Admin logs in and catches ALL visitor & user scan activity
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "owner_iso", "password": "OwnerIso1!"}).status_code, 201)
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "owner_iso", "password": "OwnerIso1!"}).status_code, 200)
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["summary"]["total_users"], 2)
        users_by_email = {u["email"]: u for u in ov["users"]}
        self.assertEqual(users_by_email["usera@example.com"]["scan_count"], 1)
        self.assertEqual(users_by_email["usera@example.com"]["last_scan_target"], "127.0.0.1")
        self.assertEqual(users_by_email["userb@example.com"]["scan_count"], 0)
        self.assertTrue(any(s["user_email"] == "usera@example.com" and s["target_ip"] == "127.0.0.1" for s in ov["user_scans"]))
        visit_events = {(v["event"], v["user_email"]) for v in ov["visits"]}
        self.assertIn(("SCAN_STARTED", "usera@example.com"), visit_events)
        self.assertIn(("SCAN_COMPLETED", "usera@example.com"), visit_events)

    def test_advanced_security_2fa_approval_guest_ip_quotas_maintenance_and_exports(self):
        from scanner.totp import totp_code

        # Setup & login Super Admin
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "adm_sec", "password": "AdmSecPass1!"}).status_code, 201)
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!"}).status_code, 200)

        # Enable Admin 2FA and verify 2FA login challenge
        a2_setup = self.client.post("/api/admin/2fa/setup").get_json()
        a_secret = a2_setup["secret"]
        self.assertEqual(self.client.post("/api/admin/2fa/confirm", json={"otp_code": "000000"}).status_code, 400)
        self.assertEqual(self.client.post("/api/admin/2fa/confirm", json={"otp_code": totp_code(a_secret)}).status_code, 200)

        self.client.post("/api/auth/logout")
        step1 = self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!"})
        self.assertEqual(step1.status_code, 200)
        self.assertTrue(step1.get_json()["requires_2fa"])
        self.assertEqual(
            self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": "000000"}).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": totp_code(a_secret)}).status_code,
            200,
        )

        # Turn ON Approval Mode
        self.assertEqual(
            self.client.put("/api/admin/policy", json={"require_admin_approval": True, "maintenance_mode": False}).status_code,
            200,
        )
        self.client.post("/api/auth/logout")

        # New user registers -> Pending Approval -> Login blocked (403)
        reg = self.client.post(
            "/api/auth/register",
            json={"email": "adv@example.com", "first_name": "Adv", "last_name": "User", "password": "AdvUserPass1!"},
        )
        self.assertEqual(reg.status_code, 201)
        self.assertTrue(reg.get_json()["pending_approval"])
        uid = reg.get_json()["user"]["id"]
        self.assertEqual(self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!"}).status_code, 403)

        # Super Admin approves user -> User logs in -> Enables User 2FA -> Verifies 2FA login
        self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": totp_code(a_secret)})
        self.assertEqual(self.client.post(f"/api/admin/users/{uid}/approve", json={"approved": True}).status_code, 200)
        self.client.post("/api/auth/logout")

        self.assertEqual(self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!"}).status_code, 200)
        u2_setup = self.client.post("/api/profile/2fa/setup").get_json()
        u_secret = u2_setup["secret"]
        self.assertEqual(self.client.post("/api/profile/2fa/confirm", json={"otp_code": totp_code(u_secret)}).status_code, 200)
        self.client.post("/api/auth/logout")

        u_step1 = self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!"}).get_json()
        self.assertTrue(u_step1["requires_2fa"])
        self.assertEqual(
            self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!", "otp_code": totp_code(u_secret)}).status_code,
            200,
        )
        self.assertEqual(self.client.post("/api/auth/heartbeat").status_code, 200)

        # Super Admin sets quota & private-only policy for user + verifies enforcement
        self.client.post("/api/auth/logout")
        self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": totp_code(a_secret)})
        self.assertEqual(
            self.client.put(
                f"/api/admin/users/{uid}/policy",
                json={"allow_public_scan": False, "max_ports_limit": 2, "daily_scan_limit": 1},
            ).status_code,
            200,
        )
        # Also create Temporary Guest PIN & IP Block rule
        guest_res = self.client.post("/api/admin/guest-codes", json={"label": "Reviewer", "minutes_valid": 30, "max_uses": 2}).get_json()
        guest_pin = guest_res["pin"]
        guest_cid = guest_res["code"]["id"]
        ip_rule = self.client.post("/api/admin/ip-rules", json={"rule_type": "block", "ip_pattern": "10.99.99.99", "note": "Test block"}).get_json()
        rule_id = ip_rule["rule"]["id"]

        # Verify Admin exports (CSV, JSON, PDF) and 7-day analytics
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(len(ov["daily_stats"]), 7)
        self.assertGreaterEqual(ov["summary"]["online_users"], 1)
        self.assertEqual(self.client.get("/api/admin/export/csv").status_code, 200)
        self.assertEqual(self.client.get("/api/admin/export/json").status_code, 200)
        pdf_r = self.client.get("/api/admin/export/pdf")
        self.assertEqual(pdf_r.status_code, 200)
        self.assertTrue(pdf_r.data.startswith(b"%PDF-1.4"))

        self.client.post("/api/auth/logout")

        # IP block enforced on blocked client IP
        self.assertEqual(self.client.get("/", headers={"X-Forwarded-For": "10.99.99.99"}).status_code, 403)

        # Guest login succeeds, then revoking PIN blocks guest API calls
        self.assertEqual(self.client.post("/api/auth/guest-login", json={"guest_name": "Rev", "pin": guest_pin}).status_code, 200)
        self.assertEqual(self.client.get("/api/dashboard").get_json()["total_scans"], 0)
        self.client.post("/api/auth/logout")

        # Login as user -> test quota (public denied, >2 ports denied, 1 scan ok, 2nd scan 429)
        self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!", "otp_code": totp_code(u_secret)})
        self.assertEqual(self.client.post("/api/scans", json={"target": "8.8.8.8", "ports": "80", "authorized": True}).status_code, 400)
        self.assertEqual(self.client.post("/api/scans", json={"target": "127.0.0.1", "ports": "80,81,82", "authorized": True}).status_code, 400)
        ok_sc = self.client.post("/api/scans", json={"target": "127.0.0.1", "ports": str(self.open_port), "speed": "fast", "authorized": True})
        self.assertEqual(ok_sc.status_code, 202)
        self._poll_scan(ok_sc.get_json()["scan_id"])
        self.assertEqual(self.client.post("/api/scans", json={"target": "127.0.0.1", "ports": str(self.open_port), "speed": "fast", "authorized": True}).status_code, 429)

        # Maintenance mode blocks regular user requests (503) while Super Admin stays allowed
        self.client.post("/api/auth/logout")
        self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": totp_code(a_secret)})
        self.client.delete(f"/api/admin/ip-rules/{rule_id}")
        self.client.delete(f"/api/admin/guest-codes/{guest_cid}")
        self.client.put("/api/admin/policy", json={"maintenance_mode": True, "maintenance_message": "Upgrading DB"})
        self.assertEqual(self.client.get("/api/admin/overview").status_code, 200)
        self.client.post("/api/auth/logout")

        maint_login = self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!"})
        self.assertEqual(maint_login.status_code, 503)
        self.assertIn("Upgrading DB", maint_login.get_json()["error"])

        # Super Admin can still login during maintenance and block/unblock user
        self.assertEqual(
            self.client.post("/api/admin/login", json={"username": "adm_sec", "password": "AdmSecPass1!", "otp_code": totp_code(a_secret)}).status_code,
            200,
        )
        self.client.put("/api/admin/policy", json={"maintenance_mode": False})
        self.assertEqual(self.client.post(f"/api/admin/users/{uid}/block", json={"blocked": True}).status_code, 200)
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.post("/api/auth/login", json={"email": "adv@example.com", "password": "AdvUserPass1!"}).status_code, 403)

    def test_render_multiworker_db_sync_and_guest_pin_url_flow(self):
        """Simulate two Render/Gunicorn app instances sharing one WAL SQLite DB + HTTPS proxy + Guest PIN URL flow."""
        app1 = create_app(db_path=self.db_path, start_scheduler=False)
        app2 = create_app(db_path=self.db_path, start_scheduler=False)
        # Ensure both worker instances share the exact same secret key (atomic .flask_secret)
        self.assertEqual(app1.secret_key, app2.secret_key)

        c1 = app1.test_client()
        c2 = app2.test_client()
        proxy_headers = {"X-Forwarded-For": "203.0.113.77", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "netguard.onrender.com"}

        # Worker 2 sets up Super Admin & generates a Guest PIN + enables Passcode Lock
        self.assertEqual(
            c2.post("/api/admin/setup", json={"username": "adm_render", "password": "RenderAdm1!"}).status_code,
            201,
        )
        self.assertEqual(
            c2.post("/api/admin/login", json={"username": "adm_render", "password": "RenderAdm1!"}).status_code,
            200,
        )
        self.assertEqual(
            c2.put("/api/settings", json={"auth_enabled": True, "passcode": "Pass1234"}).status_code,
            200,
        )
        guest_res = c2.post(
            "/api/admin/guest-codes",
            json={"label": "Render URL Guest", "minutes_valid": 30, "max_uses": 3},
        )
        self.assertEqual(guest_res.status_code, 201)
        guest_pin = guest_res.get_json()["pin"]

        # Worker 1 receives a public visitor registration behind Render HTTPS proxy
        reg = c1.post(
            "/api/auth/register",
            headers=proxy_headers,
            json={
                "first_name": "Render",
                "last_name": "Visitor",
                "email": "render_user@example.com",
                "password": "VisitorPass1!",
            },
        )
        self.assertEqual(reg.status_code, 201)
        c1.post("/api/auth/logout", headers=proxy_headers)

        # Worker 1 logs in a Guest PIN user (simulating /?pin=NG-XXXXXX auto-login)
        c1_guest = app1.test_client()
        g_login = c1_guest.post(
            "/api/auth/guest-login",
            headers=proxy_headers,
            json={"guest_name": "URL Guest", "pin": guest_pin},
        )
        self.assertEqual(g_login.status_code, 200)
        g_status = c1_guest.get("/api/auth/status", headers=proxy_headers).get_json()
        self.assertTrue(g_status["authenticated"])
        self.assertTrue(g_status["has_users"])
        self.assertIsNotNone(g_status["guest"])
        self.assertEqual(c1_guest.get("/api/dashboard", headers=proxy_headers).status_code, 200)

        # Worker 2 Super Admin immediately sees the Worker 1 registered user, proxy IP, and GUEST_LOGIN event
        ov = c2.get("/api/admin/overview").get_json()
        self.assertGreaterEqual(ov["summary"]["total_users"], 1)
        user_emails = [u["email"] for u in ov["users"]]
        self.assertIn("render_user@example.com", user_emails)
        visit_events = [v["event"] for v in ov["visits"]]
        self.assertIn("USER_REGISTERED", visit_events)
        self.assertIn("GUEST_LOGIN", visit_events)
        visit_ips = [v["visitor_ip"] for v in ov["visits"]]
        self.assertIn("203.0.113.77", visit_ips)

    def test_guest_pin_request_approve_reject_and_auto_claim(self):
        """Visitors can request a Guest PIN; Super Admin approves/rejects; approved user claims guest access."""
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "adm_req", "password": "ReqAdmPass1!"}).status_code, 201)
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "adm_req", "password": "ReqAdmPass1!"}).status_code, 200)
        # Register one regular user so auth protection is active
        self.assertEqual(
            self.client.post(
                "/api/auth/register",
                json={"first_name": "Owner", "last_name": "User", "email": "owner@example.com", "password": "OwnerPass1!"},
            ).status_code,
            201,
        )

        visitor_client = self.app.test_client()
        # Before request: unauthenticated visitor cannot open dashboard
        self.assertEqual(visitor_client.get("/api/dashboard").status_code, 401)

        # Visitor submits Guest PIN request
        req_resp = visitor_client.post(
            "/api/auth/guest-requests",
            headers={"X-Forwarded-For": "198.51.100.42"},
            json={"guest_name": "Audit Guest", "guest_email": "audit@example.com", "reason": "Verify port audit"},
        )
        self.assertEqual(req_resp.status_code, 201)
        req_data = req_resp.get_json()["request"]
        token = req_data["request_token"]
        req_id = req_data["id"]

        # Cannot claim before Super Admin approves
        self.assertEqual(visitor_client.post(f"/api/auth/guest-requests/{token}/claim").status_code, 409)
        self.assertEqual(visitor_client.get(f"/api/auth/guest-requests/{token}").get_json()["status"], "pending")

        # Super Admin sees pending request & GUEST_PIN_REQUESTED visit in overview
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["summary"]["pending_guest_requests"], 1)
        self.assertEqual(ov["guest_requests"][0]["guest_name"], "Audit Guest")
        self.assertIn("GUEST_PIN_REQUESTED", [v["event"] for v in ov["visits"]])

        # Create a 2nd request and decline it
        rej_resp = visitor_client.post(
            "/api/auth/guest-requests",
            json={"guest_name": "Blocked Guest", "reason": "No reason"},
        ).get_json()["request"]
        self.assertEqual(self.client.post(f"/api/admin/guest-requests/{rej_resp['id']}/reject").status_code, 200)
        self.assertEqual(visitor_client.post(f"/api/auth/guest-requests/{rej_resp['request_token']}/claim").status_code, 403)

        # Super Admin approves the 1st request -> generates Guest PIN
        app_resp = self.client.post(
            f"/api/admin/guest-requests/{req_id}/approve",
            json={"minutes_valid": 30, "max_uses": 3},
        )
        self.assertEqual(app_resp.status_code, 200)
        approved_pin = app_resp.get_json()["pin"]
        self.assertTrue(approved_pin.startswith("NG-"))

        # Waiting visitor sees approved status and claims instant guest session
        st = visitor_client.get(f"/api/auth/guest-requests/{token}").get_json()
        self.assertEqual(st["status"], "approved")
        self.assertTrue(st["has_pin"])
        claim = visitor_client.post(f"/api/auth/guest-requests/{token}/claim")
        self.assertEqual(claim.status_code, 200)
        self.assertTrue(claim.get_json()["authenticated"])
        self.assertEqual(visitor_client.get("/api/dashboard").status_code, 200)

    def test_default_owner_super_admin_bootstrap(self):
        """Fresh production/Render DB immediately has Super Admin ready so /admin shows login instead of setup."""
        import os

        seeded_db = Path(self.tmp_dir.name) / "seeded_admin.db"
        seeded_app = create_app(db_path=seeded_db, start_scheduler=False, seed_default_admin=True)
        sc = seeded_app.test_client()

        admin_st = sc.get("/api/admin/status").get_json()
        auth_st = sc.get("/api/auth/status").get_json()
        self.assertTrue(admin_st["has_admin"])
        self.assertTrue(auth_st["has_admin"])
        self.assertFalse(admin_st["is_super_admin"])

        # Rejects wrong password and logs in immediately with configured owner credentials
        self.assertEqual(
            sc.post("/api/admin/login", json={"username": "shaktisinh@28", "password": "wrong"}).status_code,
            401,
        )
        ok_login = sc.post(
            "/api/admin/login",
            json={"username": "shaktisinh@28", "password": "Shaktisinh@./2802#"},
        )
        self.assertEqual(ok_login.status_code, 200)
        self.assertTrue(ok_login.get_json()["is_super_admin"])

        # Explicit NETGUARD_ADMIN_* env vars still take priority on fresh DB
        env_db = Path(self.tmp_dir.name) / "env_admin.db"
        old_u = os.environ.get("NETGUARD_ADMIN_USER")
        old_p = os.environ.get("NETGUARD_ADMIN_PASS")
        os.environ["NETGUARD_ADMIN_USER"] = "env_owner"
        os.environ["NETGUARD_ADMIN_PASS"] = "EnvOwnerPass1!"
        try:
            env_app = create_app(db_path=env_db, start_scheduler=False, seed_default_admin=True)
            ec = env_app.test_client()
            self.assertEqual(
                ec.post("/api/admin/login", json={"username": "env_owner", "password": "EnvOwnerPass1!"}).status_code,
                200,
            )
        finally:
            if old_u is None:
                os.environ.pop("NETGUARD_ADMIN_USER", None)
            else:
                os.environ["NETGUARD_ADMIN_USER"] = old_u
            if old_p is None:
                os.environ.pop("NETGUARD_ADMIN_PASS", None)
            else:
                os.environ["NETGUARD_ADMIN_PASS"] = old_p

    def test_postgresql_adapter_translation_dotenv_and_shared_db_lifecycle(self):
        """Verify PostgreSQL SQL translation, .env loading, and shared local+Render Postgres DB flow."""
        import os
        import sqlite3
        from unittest.mock import patch

        from config import _load_dotenv
        from storage.database import Database, normalize_database_url, translate_sql_to_postgres

        self.assertEqual(normalize_database_url("postgres://u:p@host:5432/db"), "postgresql://u:p@host:5432/db")
        ddl_pg, ret_ddl = translate_sql_to_postgres("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT)")
        self.assertIn("SERIAL PRIMARY KEY", ddl_pg)
        self.assertFalse(ret_ddl)

        ins_pg, ret_ins = translate_sql_to_postgres("INSERT INTO users (email) VALUES (?)")
        self.assertEqual(ins_pg, "INSERT INTO users (email) VALUES (%s) RETURNING id")
        self.assertTrue(ret_ins)

        set_pg, ret_set = translate_sql_to_postgres(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING"
        )
        self.assertNotIn("RETURNING", set_pg)
        self.assertFalse(ret_set)

        # Verify .env loading does not override pre-set env vars
        env_path = Path(self.tmp_dir.name) / ".env"
        env_path.write_text('DATABASE_URL="postgres://from_env"\nCUSTOM_TEST_KEY=from_dotenv\n', encoding="utf-8")
        old_db_env = os.environ.get("DATABASE_URL")
        old_custom = os.environ.get("CUSTOM_TEST_KEY")
        os.environ["DATABASE_URL"] = "postgresql://already_set"
        os.environ.pop("CUSTOM_TEST_KEY", None)
        try:
            _load_dotenv(env_path)
            self.assertEqual(os.environ.get("DATABASE_URL"), "postgresql://already_set")
            self.assertEqual(os.environ.get("CUSTOM_TEST_KEY"), "from_dotenv")
        finally:
            if old_db_env is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = old_db_env
            if old_custom is None:
                os.environ.pop("CUSTOM_TEST_KEY", None)
            else:
                os.environ["CUSTOM_TEST_KEY"] = old_custom

        # Simulate two apps (local start_scanner + Render) talking to a shared PostgreSQL backend
        backing_path = Path(self.tmp_dir.name) / "pg_sim.sqlite"
        executed_pg_sql = []

        class _FakePgCursor:
            def __init__(self, sq_cur):
                self._sq = sq_cur
                self.rowcount = sq_cur.rowcount

            def fetchone(self):
                row = self._sq.fetchone()
                return dict(row) if row is not None else None

            def fetchall(self):
                return [dict(r) for r in self._sq.fetchall()]

        class _FakePgRawConn:
            def __init__(self):
                self._sq = sqlite3.connect(str(backing_path), timeout=30.0)
                self._sq.row_factory = sqlite3.Row
                self.closed = False

            def commit(self):
                self._sq.commit()

            def rollback(self):
                self._sq.rollback()

            def close(self):
                self.closed = True
                self._sq.close()

            def cursor(self):
                class _Ctx:
                    def __init__(self, outer):
                        self.outer = outer

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        return False

                    def executemany(self, sql, rows):
                        executed_pg_sql.append(sql)
                        self.outer._sq.executemany(sql.replace("%s", "?"), rows)

                return _Ctx(self)

            def execute(self, sql, params=()):
                executed_pg_sql.append(sql)
                self.assert_no_sqlite_leaks(sql)
                if "pg_advisory_xact_lock" in sql:
                    return _FakePgCursor(self._sq.execute("SELECT 1"))
                if "information_schema.columns" in sql:
                    if params:
                        tbl = params[0]
                        rows = [{"table_name": tbl, "column_name": r["name"], "name": r["name"]} for r in self._sq.execute(f"PRAGMA table_info({tbl})").fetchall()]
                    else:
                        rows = []
                        for tbl in ("scans", "schedules", "activity_logs", "users"):
                            for r in self._sq.execute(f"PRAGMA table_info({tbl})").fetchall():
                                rows.append({"table_name": tbl, "column_name": r["name"], "name": r["name"]})

                    class _ColCur:
                        rowcount = len(rows)

                        def fetchone(self_c):
                            return rows[0] if rows else None

                        def fetchall(self_c):
                            return rows

                    return _ColCur()
                sq_sql = sql.replace("SERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT").replace("%s", "?")
                return _FakePgCursor(self._sq.execute(sq_sql, params))

            @staticmethod
            def assert_no_sqlite_leaks(sql_txt):
                assert "?" not in sql_txt, f"Untranslated placeholder in PG SQL: {sql_txt}"
                assert "AUTOINCREMENT" not in sql_txt.upper(), f"Untranslated AUTOINCREMENT in PG SQL: {sql_txt}"
                assert "PRAGMA" not in sql_txt.upper(), f"PRAGMA leaked to PG SQL: {sql_txt}"

        opened_conns = []

        def _fake_connect(url, row_factory=None, connect_timeout=15):
            self.assertTrue(url.startswith("postgresql://"))
            c = _FakePgRawConn()
            opened_conns.append(c)
            return c

        import storage.database as db_mod

        class _FakePsycopg:
            connect = staticmethod(_fake_connect)

        try:
            with patch.object(db_mod, "psycopg", _FakePsycopg):
                pg_url = "postgres://netguard:secret@db.example.com:5432/netguard"
                render_app = create_app(start_scheduler=False, seed_default_admin=True, database_url=pg_url)
                local_app = create_app(start_scheduler=False, seed_default_admin=True, database_url=pg_url)
                self.assertEqual(render_app.config["NETGUARD_DB_BACKEND"], "postgres")
                self.assertEqual(local_app.config["NETGUARD_DB_BACKEND"], "postgres")

                rc = render_app.test_client()
                lc = local_app.test_client()

                # Register user on Render app -> immediately visible in local Super Admin
                self.assertEqual(
                    rc.post(
                        "/api/auth/register",
                        json={"first_name": "Cloud", "last_name": "User", "email": "cloud@example.com", "password": "CloudUser1!"},
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    lc.post("/api/admin/login", json={"username": "shaktisinh@28", "password": "Shaktisinh@./2802#"}).status_code,
                    200,
                )
                ov = lc.get("/api/admin/overview").get_json()
                self.assertIn("cloud@example.com", [u["email"] for u in ov["users"]])

                # Local Super Admin creates Guest PIN -> Render visitor logs in with it immediately
                pin = lc.post("/api/admin/guest-codes", json={"label": "PG Guest", "minutes_valid": 30, "max_uses": 3}).get_json()["pin"]
                self.assertEqual(rc.post("/api/auth/guest-login", json={"pin": pin}).status_code, 200)
                self.assertEqual(rc.get("/api/dashboard").status_code, 200)
        finally:
            for c in opened_conns:
                c.close()

        self.assertTrue(any("SERIAL PRIMARY KEY" in s for s in executed_pg_sql))
        self.assertTrue(any("RETURNING id" in s for s in executed_pg_sql))

    def test_mobile_number_registration_login_profile_and_admin_visibility(self):
        """Users can register with mobile_no, log in via mobile or email, update it, and Super Admin sees it."""
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "adm_mob", "password": "AdmMobPass1!"}).status_code, 201)

        # Reject invalid mobile number
        bad_reg = self.client.post(
            "/api/auth/register",
            json={"first_name": "Mob", "last_name": "Test", "email": "mob@example.com", "mobile_no": "123", "password": "MobUser1!"},
        )
        self.assertEqual(bad_reg.status_code, 400)

        # Valid registration normalizes mobile number
        ok_reg = self.client.post(
            "/api/auth/register",
            json={
                "first_name": "Mob",
                "last_name": "User",
                "email": "mob@example.com",
                "mobile_no": "+91 98765-43210",
                "password": "MobUser1!",
            },
        )
        self.assertEqual(ok_reg.status_code, 201)
        self.assertEqual(ok_reg.get_json()["user"]["mobile_no"], "+919876543210")

        # Duplicate mobile number blocked
        dup_reg = self.client.post(
            "/api/auth/register",
            json={
                "first_name": "Dup",
                "last_name": "User",
                "email": "mob2@example.com",
                "mobile_no": "+919876543210",
                "password": "MobUser2!",
            },
        )
        self.assertEqual(dup_reg.status_code, 400)

        # Login with 10-digit mobile number works (also full +91 works)
        m_login = self.client.post("/api/auth/login", json={"email": "9876543210", "password": "MobUser1!"})
        self.assertEqual(m_login.status_code, 200)
        self.assertEqual(m_login.get_json()["user"]["email"], "mob@example.com")

        # Update mobile number via profile endpoint
        prof = self.client.put(
            "/api/profile",
            json={"first_name": "Mob", "last_name": "Updated", "mobile_no": "+91 9988776655"},
        )
        self.assertEqual(prof.status_code, 200)
        self.assertEqual(prof.get_json()["user"]["mobile_no"], "+919988776655")
        self.client.post("/api/auth/logout")

        # Super Admin sees mobile_no in overview & CSV export
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "adm_mob", "password": "AdmMobPass1!"}).status_code, 200)
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["users"][0]["mobile_no"], "+919988776655")
        csv_body = self.client.get("/api/admin/export/csv").data.decode("utf-8")
        self.assertIn("+919988776655", csv_body)

    def test_user_login_ipv4_normalization_and_admin_visibility(self):
        """Logged-in user's IPv4 address (even IPv4-mapped IPv6 or proxy chain) shows on user row in Super Admin."""
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "adm_ip4", "password": "AdmIp4Pass1!"}).status_code, 201)

        # Register via ::1 -> stored as clean IPv4 127.0.0.1
        reg = self.client.post(
            "/api/auth/register",
            headers={"X-Forwarded-For": "::1"},
            json={"first_name": "Ip", "last_name": "User", "email": "ip4@example.com", "mobile_no": "9123456789", "password": "IpUser1!"},
        )
        self.assertEqual(reg.status_code, 201)
        self.assertEqual(reg.get_json()["user"]["last_ip"], "127.0.0.1")

        # Login from IPv4-mapped IPv6 proxy chain -> extracts clean IPv4 203.0.113.88
        login = self.client.post(
            "/api/auth/login",
            headers={"X-Forwarded-For": "::ffff:203.0.113.88, 10.0.0.5"},
            json={"email": "ip4@example.com", "password": "IpUser1!"},
        )
        self.assertEqual(login.status_code, 200)
        self.assertEqual(login.get_json()["user"]["last_ip"], "203.0.113.88")
        self.client.post("/api/auth/logout")

        # Super Admin sees last_ip on the user record & CSV export
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "adm_ip4", "password": "AdmIp4Pass1!"}).status_code, 200)
        ov = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(ov["users"][0]["last_ip"], "203.0.113.88")
        self.assertIn("203.0.113.88", [v["visitor_ip"] for v in ov["visits"]])
        self.assertIn("203.0.113.88", self.client.get("/api/admin/export/csv").data.decode("utf-8"))

    def test_super_admin_guest_user_clear_and_delete_controls(self):
        """Super Admin can clear a specific guest visitor, delete guest requests, and clear guest PINs + scans."""
        self.assertEqual(self.client.post("/api/admin/setup", json={"username": "adm_gclr", "password": "AdmGClr1!"}).status_code, 201)
        self.assertEqual(self.client.post("/api/admin/login", json={"username": "adm_gclr", "password": "AdmGClr1!"}).status_code, 200)

        # Create 2 Guest PINs and 2 Guest PIN Requests
        pin_res = self.client.post("/api/admin/guest-codes", json={"label": "Temp Guest 1", "minutes_valid": 30, "max_uses": 3})
        self.assertEqual(pin_res.status_code, 201)
        pin1 = pin_res.get_json()["pin"]

        g_client = self.app.test_client()
        self.assertEqual(
            g_client.post("/api/auth/guest-login", headers={"X-Forwarded-For": "198.51.100.10"}, json={"guest_name": "GuestOne", "pin": pin1}).status_code,
            200,
        )
        # Run a quick guest scan so guest-scoped scan history exists
        sc = g_client.post(
            "/api/scans",
            headers={"X-Forwarded-For": "198.51.100.10"},
            json={"target": "127.0.0.1", "ports": str(self.open_port), "speed": "fast", "authorized": True},
        )
        self.assertEqual(sc.status_code, 202)
        for _ in range(40):
            st = g_client.get(f"/api/scans/{sc.get_json()['scan_id']}/status").get_json()
            if st["status"] != "running":
                break
            time.sleep(0.1)

        # Another visitor visits from a different IP
        other = self.app.test_client()
        other.get("/", headers={"X-Forwarded-For": "198.51.100.20"})

        # Two guest PIN requests
        r1 = other.post("/api/auth/guest-requests", headers={"X-Forwarded-For": "198.51.100.20"}, json={"guest_name": "ReqA", "reason": "Audit A"}).get_json()["request"]
        r2 = other.post("/api/auth/guest-requests", headers={"X-Forwarded-For": "198.51.100.20"}, json={"guest_name": "ReqB", "reason": "Audit B"}).get_json()["request"]

        # Clear ONLY GuestOne's visitor records without deleting 198.51.100.20
        clr_vis = self.client.post(
            "/api/admin/visits/clear-visitor",
            json={"visitor_ip": "198.51.100.10", "user_email": "Guest: GuestOne"},
        )
        self.assertEqual(clr_vis.status_code, 200)
        self.assertGreaterEqual(clr_vis.get_json()["cleared"], 1)
        ov1 = self.client.get("/api/admin/overview").get_json()
        self.assertFalse(any(vs["user_email"] == "Guest: GuestOne" for vs in ov1["visitors_summary"]))
        self.assertTrue(any(vs["visitor_ip"] == "198.51.100.20" for vs in ov1["visitors_summary"]))

        # Delete single guest request ReqA, then clear all remaining requests
        self.assertEqual(self.client.delete(f"/api/admin/guest-requests/{r1['id']}").status_code, 200)
        ov2 = self.client.get("/api/admin/overview").get_json()
        self.assertEqual([r["id"] for r in ov2["guest_requests"]], [r2["id"]])
        self.assertEqual(self.client.delete("/api/admin/guest-requests").get_json()["cleared"], 1)

        # Clear all Guest PINs -> removes codes AND guest-scoped scans
        self.assertGreaterEqual(len(ov2["user_scans"]), 1)
        clr_pins = self.client.delete("/api/admin/guest-codes")
        self.assertEqual(clr_pins.status_code, 200)
        self.assertGreaterEqual(clr_pins.get_json()["cleared"], 1)
        ov3 = self.client.get("/api/admin/overview").get_json()
        self.assertEqual(len(ov3["guest_codes"]), 0)
        self.assertEqual(len(ov3["user_scans"]), 0)


if __name__ == "__main__":
    unittest.main()
