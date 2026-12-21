import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import call, patch

import requests

import timing
from forward_timing import forward_once
from collect_timing import collect_once
import target_firewall


class TimingTests(unittest.TestCase):
    def setUp(self):
        from app import create_app
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.app = create_app({
            "TESTING": True, "SECRET_KEY": "test", "DATABASE_URL": f"sqlite:///{folder}/timing.db",
            "INGEST_API_KEY": "ingest", "TIMING_SOURCE_KEY": "source", "K1_BLOCK_ENABLED": False,
            "BLOCK_EXECUTOR": "", "TELEGRAM_BOT_TOKEN": "test", "TELEGRAM_ALERT_CHAT_ID": "42",
        })
        self.client = self.app.test_client()
        self.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=10)
        self.telegram = self.enterContext(patch("app.requests.post"))
        self.telegram.return_value.json.return_value = {"ok": True, "result": {"message_id": 1}}

    def alert(self, rule):
        return {"id": f"alert-{rule}", "rule": {"id": rule}, "agent": {"id": "001"},
                "full_log": f"trigger {rule}", "timestamp": self.now.isoformat(),
                "data": {"srcip": "192.168.1.30"}}

    def episode(self, alert):
        rule = alert["rule"]["id"]
        return {
            "rule_id": rule, "agent_id": alert["agent"]["id"], "episode_id": alert["id"],
            "source": timing.RULES[rule],
            "events": [
                {"sequence": 0, "at": (self.now - timedelta(seconds=4)).isoformat(), "log": "observed start"},
                {"sequence": 1, "at": (self.now - timedelta(seconds=1)).isoformat(), "log": alert["full_log"]},
            ],
        }

    def ingest(self, alert):
        response = self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "ingest"})
        self.assertEqual(response.status_code, 201)
        return response.json["id"]

    def send(self, source, status=200):
        response = self.client.post("/api/timing/source", json=source, headers={"X-Timing-Key": "source"})
        self.assertEqual(response.status_code, status)
        return response.json

    def auth(self):
        from werkzeug.security import generate_password_hash
        from contextlib import closing
        with closing(self.app.db_connect()) as db, db:
            db.execute("INSERT INTO users (id,username,password_hash,role,created_at,active) VALUES (?,?,?,?,?,?)",
                       ("t", "timing-admin", generate_password_hash("test-password"), "admin", self.now.isoformat(), 1))
        self.assertEqual(self.client.post("/api/auth/login", json={
            "username": "timing-admin", "password": "test-password"}).status_code, 200)

    def measurements(self, incident):
        return self.client.get(f"/api/timing/incidents/{incident}").json["measurements"]

    def test_automatic_before_and_after_ingest_for_all_four_rules(self):
        self.auth()
        for i, rule in enumerate(timing.RULES):
            alert = self.alert(rule)
            episode = self.episode(alert)
            if i % 2:
                self.send(episode)
            incident = self.ingest(alert)
            if not i % 2:
                self.assertEqual(self.measurements(incident)["ttd"]["reason"], "missing_source")
                self.send(episode)
            self.assertEqual(self.send(episode)["status"], "duplicate")
            measured = self.measurements(incident)
            self.assertEqual(measured["ttd"]["seconds"], 4)
            self.assertGreaterEqual(measured["notification"]["seconds"], 10)
            self.assertIsNone(measured["block"]["seconds"])
        metrics = self.client.get("/api/metrics").json
        self.assertEqual(metrics["automatic_timing"]["ttd"]["count"], 4)
        self.assertEqual(metrics["automatic_timing"]["notification"]["count"], 4)
        self.assertEqual(metrics["telegram_send_delay_count"], 4)
        self.assertEqual(metrics["telegram_ack_delay_count"], 0)

    def test_overlap_wrong_agent_bad_time_and_telegram_failure(self):
        self.auth()
        self.telegram.side_effect = requests.ConnectionError()
        alert = self.alert("100011")
        incident = self.ingest(alert)
        payload = self.episode(alert)
        self.send({**payload, "agent_id": "wrong"})
        self.assertEqual(self.measurements(incident)["ttd"]["reason"], "missing_source")
        self.assertEqual(self.measurements(incident)["notification"]["reason"], "telegram_unconfirmed")
        self.send(payload)
        self.send({**payload, "episode_id": "overlap"})
        self.assertEqual(self.measurements(incident)["ttd"]["reason"], "ambiguous_source")
        payload["events"][0]["at"] = "2026-11-18T12:00:00"
        self.send(payload, 400)
        alert = self.alert("100020")
        alert["timestamp"] = "2026-11-18T12:00:00"
        self.assertEqual(self.measurements(self.ingest(alert))["notification"]["reason"],
                         "invalid_detection_timestamp")

    def test_firewall_verified_success_failure_and_deduplication(self):
        self.auth()
        self.app.config.update(K1_BLOCK_ENABLED=True, BLOCK_EXECUTOR="mock.py", TARGET_AGENT_ID="001")
        alert = self.alert("100011")
        with patch("app.subprocess.run") as run:
            incident = self.ingest(alert)
            self.assertIsNotNone(self.measurements(incident)["block"]["seconds"])
            replay = self.client.post("/api/ingest", json=alert, headers={"X-Ingest-Key": "ingest"})
            self.assertEqual(replay.json["status"], "duplicate")
            self.assertIsNone(self.measurements(self.ingest({**alert, "id": "already-blocked"}))["block"]["seconds"])
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], [sys.executable, "mock.py", "add", "192.168.1.30"])
            run.side_effect = subprocess.CalledProcessError(1, "mock")
            newer = self.ingest({**alert, "id": "failed-block", "data": {"srcip": "192.168.1.31"}})
            self.assertIsNone(self.measurements(newer)["block"]["seconds"])

    def test_real_2026_11_18_alert_excerpts_cannot_supply_start(self):
        self.auth()
        fixture = Path(__file__).parent / "fixtures/wazuh_timing_2026-11-18.json"
        rows = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertEqual(len(rows), 12)
        for alert in rows:
            result = self.measurements(self.ingest(alert))
            self.assertEqual(result["ttd"], {"seconds": None, "reason": "missing_source"})
        self.assertEqual(self.client.get("/api/metrics").json["automatic_timing"]["ttd"]["count"], 0)

    def test_legacy_telegram_ttr_requires_original_detection_provenance(self):
        from contextlib import closing

        self.auth()
        alert = self.alert("100041")
        incident = self.ingest(alert)
        with closing(self.app.db_connect()) as db, db:
            db.execute("DELETE FROM timing_alerts WHERE incident_id=?", (incident,))
            detected = self.now - timedelta(seconds=7)
            payload = json.dumps({**alert, "timestamp": detected.isoformat()})
            db.execute("UPDATE incident_evidence SET payload=?,sha256=? WHERE incident_id=?",
                       (payload, timing.digest(payload), incident))
            notified = db.execute("SELECT notified_at FROM incidents WHERE id=?", (incident,)).fetchone()[0]
        metrics = self.client.get("/api/metrics").json
        self.assertEqual(metrics["automatic_timing"]["notification"]["count"], 1)
        detail = self.measurements(incident)
        self.assertEqual(detail["notification"]["seconds"], timing.elapsed(detected.isoformat(), notified))
        self.assertIsNone(detail["ttd"]["seconds"])
        with closing(self.app.db_connect()) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM timing_alerts").fetchone()[0], 0)
            db.execute("UPDATE incident_evidence SET sha256='invalid' WHERE incident_id=?", (incident,))
        metrics = self.client.get("/api/metrics").json
        self.assertEqual(metrics["telegram_send_delay_count"], 1)
        self.assertEqual(metrics["automatic_timing"]["notification"]["count"], 0)
        self.assertEqual(self.measurements(incident)["notification"]["reason"], "missing_verified_alert")

    def test_forwarder_retries_and_quarantines(self):
        with tempfile.TemporaryDirectory() as tmp:
            spool = Path(tmp)
            path = spool / "event.json"
            path.write_text("{}", encoding="utf-8")
            self.telegram.return_value.status_code = 503
            forward_once(spool, "https://fixture.invalid", "source")
            self.assertTrue(path.exists())
            self.telegram.return_value.status_code = 400
            forward_once(spool, "https://fixture.invalid", "source")
            self.assertTrue(path.with_suffix(".rejected").exists())

    def test_source_log_collector_preserves_start_and_normalizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox, spool = Path(tmp) / "inbox", Path(tmp) / "spool"
            inbox.mkdir()
            spool.mkdir()
            alert = self.alert("100041")
            episode = self.episode(alert)
            events = episode.pop("events")
            events[0]["at"] = self.now.astimezone(timezone(timedelta(hours=7))).isoformat()
            events[0]["at"] = (datetime.fromisoformat(events[0]["at"]) - timedelta(seconds=4)).isoformat()
            record = inbox / "complete.jsonl"
            lines = [{"boundary": "observed-start-through-trigger", **episode}, *events]
            record.write_text("\n".join(map(json.dumps, lines)), encoding="utf-8")
            collect_once(inbox, spool)
            (output,) = spool.glob("*.json")
            self.send(json.loads(output.read_text(encoding="utf-8")))
            self.auth()
            self.assertEqual(self.measurements(self.ingest(alert))["ttd"]["seconds"], 4)

    def test_target_executor_checks_installed_rule_and_rolls_back_on_failed_verification(self):
        address = "192.168.1.30"
        rule = ("-s", address, "-j", "DROP")
        chain = target_firewall.CHAIN
        with patch("target_firewall.iptables") as iptables:
            iptables.side_effect = [
                subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0), subprocess.CalledProcessError(1, "iptables"),
                subprocess.CompletedProcess([], 0),
            ]
            with self.assertRaises(subprocess.CalledProcessError):
                target_firewall.apply("add", address)
            self.assertEqual(iptables.call_args_list[-2:], [
                call("-C", chain, *rule), call("-D", chain, *rule, check=False),
            ])
