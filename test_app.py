import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

os.environ["MINISOC_IGNORE_LOCAL_ENV"] = "1"


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["FLASK_SECRET_KEY"] = "test-secret-only"
        os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(self.tmp.name) / "test.db")
        os.environ["INGEST_API_KEY"] = "test-ingest-key"
        os.environ["TELEGRAM_BOT_TOKEN"] = "test-token"
        os.environ["TELEGRAM_BOT_USERNAME"] = "test_bot"
        os.environ["TELEGRAM_WEBHOOK_SECRET"] = "test-webhook-secret"
        from app import create_app
        self.app = create_app({"TESTING": True})
        with closing(self.app.db_connect()) as db:
            with db:
                for user, role, chat in (("admin", "admin", None), ("analyst", "member", "12345")):
                    db.execute("INSERT INTO users (id,username,password_hash,role,telegram_chat_id,created_at,active) VALUES (?,?,?,?,?,?,?)", (user, user, generate_password_hash("correct-password"), role, chat, "2026-01-01T00:00:00+00:00", 1))
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def login(self, user="admin"):
        result = self.client.post("/api/auth/login", json={"username": user, "password": "correct-password"})
        self.assertEqual(result.status_code, 200)
        return result.json

    def test_polling_ack_reaches_backend_and_is_idempotent(self):
        from unittest.mock import Mock
        from bot_poll import Poller

        self.app.config["TELEGRAM_ALERT_CHAT_ID"] = ""
        alert = {"id": "polling-ack", "rule": {"id": "100011"},
                 "timestamp": datetime.now(timezone.utc).isoformat()}
        incident = self.client.post("/api/ingest", json=alert,
                                    headers={"X-Ingest-Key": "test-ingest-key"}).json["id"]
        self.app.config["TELEGRAM_ALERT_CHAT_ID"] = "42"

        def forward(url, **kwargs):
            result = self.client.post("/api/telegram/webhook", json=kwargs["json"], headers=kwargs["headers"])
            reply = Mock(status_code=result.status_code)
            reply.json.return_value = result.json
            return reply

        local = Mock()
        local.post.side_effect = forward
        poller = Poller(Mock(), local, "fixture-token", "test-webhook-secret", "http://127.0.0.1:5000")
        update = {"update_id": 42, "callback_query": {"id": "test", "data": f"incident_ack:{incident}",
                                                      "message": {"chat": {"id": 42}}}}
        def verify_saved_at_reply(*args, **kwargs):
            with closing(self.app.db_connect()) as db:
                self.assertIsNotNone(db.execute("SELECT telegram_ack_at FROM incidents WHERE id=?",
                                                (incident,)).fetchone()[0])
            return Mock()

        with patch("app.requests.post", side_effect=verify_saved_at_reply) as reply:
            poller.deliver(update)
            poller.deliver(update)
        self.assertEqual([call.kwargs["json"]["text"] for call in reply.call_args_list],
                         ["Acknowledged", "Already acknowledged; no new confirmation"])
        with closing(self.app.db_connect()) as db:
            self.assertIsNotNone(db.execute("SELECT telegram_ack_at FROM incidents WHERE id=?", (incident,)).fetchone()[0])
            self.assertEqual(db.execute("SELECT count(*) FROM metric_samples WHERE incident_id=? AND kind='telegram'",
                                        (incident,)).fetchone()[0], 1)
        csrf = self.login()["csrf_token"]
        before = self.client.get("/api/metrics").json
        self.assertEqual(before["telegram_ack_count"], 0)
        self.assertEqual(before["telegram_ack_delay_count"], 1)
        self.assertIsNone(before["telegram_ack_period_started_at"])
        with patch("app.requests.post"):
            pending = [
                self.client.post("/api/ingest", json={**alert, "id": f"pending-ack-{index}"},
                                 headers={"X-Ingest-Key": "test-ingest-key"}).json["id"]
                for index in range(2)
            ]
        reset_url = "/api/metrics/telegram-ack/reset"
        self.assertEqual(self.client.post(reset_url).status_code, 403)
        self.assertEqual(self.client.post(reset_url, headers={"X-CSRF-Token": csrf}).status_code, 200)
        reset = self.client.get("/api/metrics").json
        self.assertEqual(reset["telegram_ack_count"], 0)
        self.assertEqual(reset["telegram_ack_delay_count"], 1)
        self.assertIsNotNone(reset["telegram_ack_period_started_at"])
        with patch("app.requests.post") as reply:
            poller.deliver(update)
            self.assertEqual(reply.call_args.kwargs["json"]["text"], "Already acknowledged; no new confirmation")
            self.assertEqual(self.client.get("/api/metrics").json["telegram_ack_count"], 0)
            for count, pending_incident in enumerate(pending, start=1):
                update["callback_query"]["data"] = f"incident_ack:{pending_incident}"
                poller.deliver(update)
                poller.deliver(update)
                self.assertEqual(self.client.get("/api/metrics").json["telegram_ack_count"], count)

        from app import create_app
        restarted = create_app(dict(self.app.config)).test_client()
        with restarted.session_transaction() as session:
            session["uid"] = "admin"
        summary = restarted.get("/api/metrics").json
        self.assertEqual(summary["telegram_ack_count"], 2)
        self.assertEqual(summary["telegram_ack_period_started_at"], reset["telegram_ack_period_started_at"])
        self.assertEqual(summary["telegram_ack_delay_count"], 3)

    def test_admin_auth_csrf_and_ingest_policy(self):
        self.assertEqual(self.client.get("/api/incidents").status_code, 401)
        token = self.login()["csrf_token"]
        self.assertEqual(self.client.post("/api/whitelist", json={"ip": "192.168.1.20"}).status_code, 403)
        self.assertEqual(self.client.post("/api/whitelist", json={"ip": "192.168.1.21", "reason": "test"}, headers={"X-CSRF-Token": token}).status_code, 201)
        self.assertEqual(self.client.delete("/api/whitelist/192.168.1.20", headers={"X-CSRF-Token": token}).status_code, 403)
        alert = {"id": "alert-1", "rule": {"id": "100011", "description": "SSH brute force"}, "data": {"srcip": "192.168.1.20"}, "timestamp": datetime.now(timezone.utc).isoformat()}
        with patch("app.requests.post"):
            result = self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(result.status_code, 201)
        self.assertIn("Whitelisted", result.json["action"])
        self.assertEqual(self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "test-ingest-key"}).json["status"], "duplicate")
        self.assertEqual(self.client.get("/api/stats").json["total_alerts"], 1)
        self.assertEqual(self.client.get("/api/blocked_ips").json["blocked_ips"], [])

    def test_k1_blocks_only_target_agent_and_lab_source(self):
        self.app.config.update(K1_BLOCK_ENABLED=True, BLOCK_EXECUTOR="/tmp/fake-firewall", TARGET_AGENT_ID="001", LAB_CIDR="192.168.1.0/24")
        alerts = [
            {"id": "wrong-agent", "agent": {"id": "002"}, "data": {"srcip": "192.168.1.30"}},
            {"id": "outside-lab", "agent": {"id": "001"}, "data": {"srcip": "8.8.8.8"}},
            {"id": "lab-source", "agent": {"id": "001"}, "data": {"srcip": "192.168.1.30"}},
        ]
        with patch("app.subprocess.run") as run, patch("app.requests.post"):
            for alert in alerts:
                alert.update(rule={"id": "100011"}, timestamp=datetime.now(timezone.utc).isoformat())
                self.assertEqual(self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "test-ingest-key"}).status_code, 201)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], ["/tmp/fake-firewall", "add", "192.168.1.30"])
        self.login()
        self.assertEqual(len(self.client.get("/api/blocked_ips").json["blocked_ips"]), 1)
        self.assertEqual(self.client.get("/api/metrics").json["ttr_count"], 1)

        without_detection_time = {
            "id": "block-without-detection-time", "rule": {"id": "100011"},
            "agent": {"id": "001"}, "data": {"srcip": "192.168.1.31"},
        }
        with patch("app.subprocess.run"), patch("app.requests.post"):
            response = self.client.post("/api/ingest", json=without_detection_time,
                                        headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(response.status_code, 201)
        with closing(self.app.db_connect()) as db:
            row = db.execute("SELECT responded_at FROM incidents WHERE id=?", (response.json["id"],)).fetchone()
            self.assertIsNotNone(row["responded_at"])
        self.assertEqual(self.client.get("/api/metrics").json["ttr_count"], 1)

    def test_member_requires_telegram_code(self):
        with patch("app.requests.post") as send:
            send.return_value.json.return_value = {"ok": True, "result": {"message_id": 1}}
            send.return_value.raise_for_status.return_value = None
            pending = self.login("analyst")
            sent_text = send.call_args.kwargs["json"]["text"]
        self.assertEqual(pending["status"], "code_required")
        challenge = pending["challenge_id"]
        self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge}).status_code, 400)
        self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge, "code": "111111"}).status_code, 401)
        code = re.search(r"\b[0-9]{6}\b", sent_text).group()
        verified = self.client.post("/api/auth/verify", json={"challenge_id": challenge, "code": code})
        self.assertEqual(verified.json["status"], "authenticated")
        self.assertEqual(self.client.post("/api/unblock/192.168.1.1", headers={"X-CSRF-Token": verified.json["csrf_token"]}).status_code, 403)

    def test_profile_account_generation_and_one_time_telegram_link(self):
        token = self.login()["csrf_token"]
        headers = {"X-CSRF-Token": token}
        self.assertEqual(self.client.post("/api/users").status_code, 403)
        created = self.client.post("/api/users", headers=headers).json
        self.assertTrue(created["username"].startswith("member_"))
        self.assertGreaterEqual(len(created["password"]), 24)
        self.assertEqual(self.client.post("/api/auth/link", json={"password": "wrong"}, headers=headers).status_code, 401)
        link_result = self.client.post("/api/auth/link", json={"password": "correct-password"}, headers=headers).json
        link = link_result["url"]
        self.assertIn("https://t.me/test_bot?start=", link)
        start_token = link.split("start=", 1)[1]
        with patch("app.requests.post") as send:
            send.return_value.json.return_value = {"ok": True, "result": True}
            send.return_value.raise_for_status.return_value = None
            update = {"message": {"text": f"/start {start_token}", "chat": {"id": 76543}}}
            self.assertEqual(self.client.post("/api/telegram/webhook", json=update, headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"}).status_code, 200)
            code = re.search(r"\b[0-9]{6}\b", send.call_args.kwargs["json"]["text"]).group()
        challenge = self.client.get("/api/auth/me").json["user"]
        self.assertFalse(challenge["telegram_linked"])
        challenge_id = link_result["challenge_id"]
        self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge_id, "code": code}).json["status"], "linked")
        self.assertTrue(self.client.get("/api/auth/me").json["user"]["telegram_linked"])
        self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge_id, "code": code}).status_code, 401)

    def test_registration_requires_start_and_matching_code(self):
        with patch("app.requests.post") as send:
            send.return_value.json.return_value = {"ok": True, "result": {"message_id": 1}}
            send.return_value.raise_for_status.return_value = None
            registered = self.client.post("/api/auth/register", json={"username": "newperson", "password": "long-password-123"})
            self.assertEqual(registered.status_code, 201)
            challenge = registered.json["challenge_id"]
            self.assertEqual(self.client.get("/api/incidents").status_code, 401)
            self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge, "code": "123456"}).status_code, 409)
            start_token = registered.json["url"].split("start=", 1)[1]
            update = {"message": {"text": f"/start {start_token}", "chat": {"id": 99991}}}
            self.assertEqual(self.client.post("/api/telegram/webhook", json=update, headers={"X-Telegram-Bot-Api-Secret-Token": "test-webhook-secret"}).status_code, 200)
            code = re.search(r"\b[0-9]{6}\b", send.call_args.kwargs["json"]["text"]).group()
        wrong = "000000" if code != "000000" else "111111"
        self.assertEqual(self.client.post("/api/auth/verify", json={"challenge_id": challenge, "code": wrong}).status_code, 401)
        self.assertEqual(self.client.get("/api/incidents").status_code, 401)
        verified = self.client.post("/api/auth/verify", json={"challenge_id": challenge, "code": code})
        self.assertEqual(verified.json["status"], "authenticated")
        self.assertEqual(self.client.get("/api/incidents").status_code, 200)

    def test_existing_user_table_is_migrated(self):
        old_path = str(Path(self.tmp.name) / "old.db")
        with closing(sqlite3.connect(old_path)) as db:
            with db:
                db.execute("CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, telegram_chat_id TEXT UNIQUE, created_at TEXT NOT NULL)")
                db.execute("INSERT INTO users VALUES (?,?,?,?,?,?)", ("old", "oldmember", "hash", "member", None, "2026-01-01T00:00:00+00:00"))
        from app import create_app
        migrated = create_app({"DATABASE_URL": "sqlite:///" + old_path, "TESTING": True})
        with closing(migrated.db_connect()) as db:
            row = db.execute("SELECT active FROM users WHERE id='old'").fetchone()
        self.assertEqual(row[0], 1)

    def test_ingest_requires_approved_rule_and_records_k4_evidence(self):
        token = self.login()["csrf_token"]
        base = {"id": "bad-1", "rule": {"id": "100030"}, "scenario": "K1", "data": {"srcip": "192.168.1.30"}}
        self.assertEqual(self.client.post("/api/ingest", json=base, headers={"X-Ingest-Key": "test-ingest-key"}).status_code, 400)
        base.update(id="fim-1", rule={"id": "100041", "description": "/etc/passwd changed"}, scenario="K4", syscheck={"path": "/etc/passwd"})
        result = self.client.post("/api/ingest", json=base, headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(result.status_code, 201)
        evidence = self.client.get("/api/evidence/" + result.json["id"])
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(len(evidence.json["sha256"]), 64)
        self.assertEqual(self.client.get("/api/blocked_ips").json["blocked_ips"], [])

    def ingest_evidence_fixture(self, rule_id):
        from migrations.ai_foundation import migrate

        with closing(self.app.db_connect()) as db:
            migrate(db)
        response = self.client.post("/api/ingest", json={"id": rule_id, "rule": {"id": rule_id}},
                                    headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(response.status_code, 201)
        return response.json["id"]

    def test_evidence_falls_back_to_raw_for_k1_k2_k3(self):
        self.login()
        for rule_id in ("100011", "100020", "100031"):
            with self.subTest(rule_id=rule_id):
                incident_id = self.ingest_evidence_fixture(rule_id)
                with closing(self.app.db_connect()) as db:
                    raw = db.execute(
                        "SELECT incident_id, sha256, payload, received_at AS captured_at "
                        "FROM raw_alerts WHERE incident_id=?", (incident_id,)
                    ).fetchone()
                response = self.client.get("/api/evidence/" + incident_id)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json, dict(raw))

    def test_evidence_prefers_existing_k4_record(self):
        self.login()
        incident_id = self.ingest_evidence_fixture("100041")
        with closing(self.app.db_connect()) as db:
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM raw_alerts WHERE incident_id=?", (incident_id,)
            ).fetchone())
            expected = dict(db.execute(
                "SELECT * FROM incident_evidence WHERE incident_id=?", (incident_id,)
            ).fetchone())
            with db:
                db.execute("UPDATE raw_alerts SET sha256=? WHERE incident_id=?", ("0" * 64, incident_id))
        response = self.client.get("/api/evidence/" + incident_id)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, expected)

    def test_evidence_missing_on_legacy_incident(self):
        self.login()
        response = self.client.post("/api/ingest", json={"id": "legacy", "rule": {"id": "100031"}},
                                    headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(response.status_code, 201)
        path = "/api/evidence/" + response.json["id"]
        self.assertEqual(self.client.get(path).status_code, 404)
        self.ingest_evidence_fixture("100031")
        self.assertEqual(self.client.get(path).status_code, 404)

    def test_evidence_rejects_invalid_checksum(self):
        self.login()
        for rule_id, table in (("100031", "raw_alerts"), ("100041", "incident_evidence")):
            with self.subTest(table=table):
                incident_id = self.ingest_evidence_fixture(rule_id)
                with closing(self.app.db_connect()) as db:
                    with db:
                        db.execute(f"UPDATE {table} SET sha256=? WHERE incident_id=?",
                                   ("0" * 64, incident_id))
                response = self.client.get("/api/evidence/" + incident_id)
                self.assertEqual(response.status_code, 409)
                self.assertEqual(response.json, {"error": "Original evidence checksum mismatch"})

    def test_evidence_requires_active_authenticated_user(self):
        incident_id = self.ingest_evidence_fixture("100020")
        path = "/api/evidence/" + incident_id
        self.assertEqual(self.client.get(path).status_code, 401)
        self.login()
        with closing(self.app.db_connect()) as db:
            with db:
                db.execute("UPDATE users SET active=0 WHERE id='admin'")
        self.assertEqual(self.client.get(path).status_code, 401)

    def timing_run(self, run_id="run-001", scenario="K1", **overrides):
        data = {
            "run_id": run_id, "scenario_id": scenario,
            "attack_start_at": (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat(),
            "start_source": "operator_observed", "evidence_ref": "lab-record/001",
        }
        data.update(overrides)
        return self.client.post("/api/evaluations/timing-runs", json=data, headers=self.timing_headers)

    def timing_incident(self, rule="100011", timestamp=None, alert_id=None):
        from migrations.ai_foundation import migrate

        with closing(self.app.db_connect()) as db:
            migrate(db)
        with patch("app.requests.post") as send:
            send.return_value.json.return_value = {"ok": True, "result": {"message_id": 1}}
            self.app.config["TELEGRAM_ALERT_CHAT_ID"] = "fixture-chat"
            response = self.client.post("/api/ingest", headers={"X-Ingest-Key": "test-ingest-key"}, json={
                "id": alert_id or rule, "rule": {"id": rule, "level": 10},
                "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
                "attack_start_at": "2026-01-01T00:00:00+00:00",
            })
        self.assertEqual(response.status_code, 201)
        incident_id = response.json["id"]
        with closing(self.app.db_connect()) as db:
            incident = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            self.assertIsNone(incident["attack_start_at"])
            raw = db.execute("SELECT alert_id,sha256 FROM raw_alerts WHERE incident_id=?", (incident_id,)).fetchone()
        return {"incident_id": incident_id, "alert_id": raw["alert_id"], "alert_sha256": raw["sha256"],
                "verified": True, "link_evidence_ref": "cross-check/001"}

    def timing_link(self, evidence, run_id="run-001", **overrides):
        return self.client.post(f"/api/evaluations/timing-runs/{run_id}/link",
                                json={**evidence, **overrides}, headers=self.timing_headers)

    def test_timing_run_missing_milestones_duplicate_and_invalid_start(self):
        self.timing_headers = {"X-CSRF-Token": self.login()["csrf_token"]}
        empty = self.client.get("/api/metrics").json
        for key in ("ttd", "ttr", "telegram_send_delay", "telegram_ack_delay"):
            self.assertIsNone(empty[key])
        for invalid in (None, "2026-01-01T00:00:00", "2026-01-01T00:00:00+07:00", "2099-01-01T00:00:00Z"):
            self.assertEqual(self.timing_run(attack_start_at=invalid).status_code, 400)
        self.assertEqual(self.timing_run(evidence_ref="").status_code, 400)
        self.assertEqual(self.timing_run(scenario="K5").status_code, 400)
        self.assertEqual(self.timing_run().status_code, 201)
        self.assertEqual(self.timing_run().status_code, 409)

    def test_timing_link_rejects_wrong_evidence_order_and_historical_incidents(self):
        self.timing_headers = {"X-CSRF-Token": self.login()["csrf_token"]}
        historical = self.timing_incident(alert_id="older")
        self.assertEqual(self.timing_run().status_code, 201)
        early = self.timing_incident(timestamp=(datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat())
        wrong_scenario = self.timing_incident("100020")
        candidate = self.timing_incident(alert_id="new-k1")
        nearby = self.timing_incident(alert_id="nearby-k1")
        for evidence in (historical, early, wrong_scenario):
            self.assertEqual(self.timing_link(evidence).status_code, 409)
        self.assertEqual(self.timing_link(candidate, alert_id=nearby["alert_id"],
                                          alert_sha256=nearby["alert_sha256"]).status_code, 409)
        self.assertEqual(self.timing_link(candidate, alert_sha256="0" * 64).status_code, 409)
        self.assertEqual(self.timing_link(candidate, verified=False).status_code, 400)
        self.assertIsNone(self.client.get("/api/metrics").json["ttd"])
        with closing(self.app.db_connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents WHERE attack_start_at IS NOT NULL").fetchone()[0], 0)

    def test_timing_run_links_k1_to_k4_once_and_keeps_telegram_separate(self):
        self.timing_headers = {"X-CSRF-Token": self.login()["csrf_token"]}
        for index, rule in enumerate(("100011", "100020", "100031", "100041"), 1):
            with self.subTest(rule=rule):
                run_id = f"run-{index}"
                self.assertEqual(self.timing_run(run_id, f"K{index}").status_code, 201)
                incident = self.timing_incident(rule)
                result = self.timing_link(incident, run_id)
                self.assertEqual(result.status_code, 201)
                self.assertGreaterEqual(result.json["ttd"], 30)
                self.assertEqual(self.timing_link(incident, run_id).status_code, 409)
        with closing(self.app.db_connect()) as db:
            with db:
                db.execute("INSERT INTO metric_samples VALUES (?,?,?,?,?)",
                           ("test-ack", incident["incident_id"], "telegram", 123, datetime.now(timezone.utc).isoformat()))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents WHERE responded_at IS NOT NULL").fetchone()[0], 0)
        metrics = self.client.get("/api/metrics").json
        self.assertEqual(metrics["ttd_count"], 4)
        self.assertIsNone(metrics["ttr"])
        self.assertEqual(metrics["telegram_send_delay_count"], 4)
        self.assertEqual(metrics["telegram_ack_delay"], 123)
        self.assertEqual(metrics["telegram_delay"], 123)

    def test_evaluation_fpr_and_dashboard_visibility(self):
        token = self.login()["csrf_token"]
        headers = {"X-CSRF-Token": token}
        first = self.client.post("/api/evaluations", json={"test_id": "FP-01", "observed_alert": False, "observed_block": False}, headers=headers)
        second = self.client.post("/api/evaluations", json={"test_id": "FP-03", "observed_alert": True, "observed_block": False}, headers=headers)
        self.assertTrue(first.json["passed"])
        self.assertFalse(second.json["passed"])
        self.assertEqual(self.client.get("/api/metrics").json["false_positive_rate"], 50)
        alert = {"id": "visible-1", "rule": {"id": "100031"}, "data": {"srcip": "192.168.1.31"}, "timestamp": datetime.now(timezone.utc).isoformat()}
        result = self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "test-ingest-key"})
        self.assertEqual(result.status_code, 201)
        body = {"incident_ids": [result.json["id"]]}
        self.assertEqual(self.client.post("/api/metrics/dashboard-visible", json=body, headers=headers).json["recorded"], 1)
        self.assertEqual(self.client.post("/api/metrics/dashboard-visible", json=body, headers=headers).json["recorded"], 0)
        self.assertEqual(self.client.get("/api/metrics").json["dashboard_delay_count"], 1)
        self.assertIn("FP-01", self.client.get("/api/evaluations.csv").text)


if __name__ == "__main__":
    unittest.main()
