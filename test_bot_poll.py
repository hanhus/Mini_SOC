import unittest
from unittest.mock import Mock

import requests

from bot_poll import PollError, Poller, run, transport_reason


def response(status, body):
    result = Mock(status_code=status)
    result.json.return_value = body
    return result


class PollingTests(unittest.TestCase):
    def setUp(self):
        self.remote, self.local = Mock(), Mock()
        self.poller = Poller(self.remote, self.local, "test-token", "test-secret", "http://127.0.0.1:5000")

    def test_webhook_is_preserved_and_conflict_stops(self):
        self.remote.get.return_value = response(200, {"ok": True, "result": {"url": "https://private.invalid"}})
        self.assertEqual(run(self.poller, sleep=Mock()), 78)
        self.assertEqual(self.remote.get.call_count, 1)
        self.remote.get.return_value = response(409, {"description": "other getUpdates request"})
        with self.assertRaisesRegex(PollError, "another poller"):
            self.poller.poll_once()

    def test_callback_failure_keeps_offset_and_success_advances(self):
        update = {"update_id": 42, "callback_query": {"data": "incident_ack:INC-TEST"}}
        self.remote.get.return_value = response(200, {"ok": True, "result": [update]})
        self.local.post.side_effect = [response(503, {}), response(200, {"ok": True})]
        with self.assertRaises(PollError):
            self.poller.poll_once()
        self.assertEqual(self.poller.offset, 0)
        self.poller.poll_once()
        self.assertEqual(self.poller.offset, 43)
        self.assertIn("callback_query", self.remote.get.call_args.kwargs["params"]["allowed_updates"])
        self.assertEqual(self.local.post.call_args.kwargs["json"], update)

    def test_rate_limit_and_safe_transport_classification(self):
        self.remote.get.return_value = response(429, {"parameters": {"retry_after": 25}})
        with self.assertRaises(PollError) as raised:
            self.poller.poll_once()
        self.assertEqual(raised.exception.retry_after, 25)
        self.assertFalse(raised.exception.fatal)
        error = requests.ConnectionError(PermissionError(13, "sensitive text"))
        self.assertEqual(transport_reason(error), "socket access denied by OS or execution policy")
        self.assertEqual(transport_reason(requests.exceptions.ProxyError("secret")), "proxy connection failed")
        self.assertIn("TLS", transport_reason(requests.exceptions.SSLError("secret")))

    def test_callback_secret_rejection_stops(self):
        self.local.post.return_value = response(403, {})
        with self.assertRaises(PollError) as raised:
            self.poller.deliver({"update_id": 1})
        self.assertTrue(raised.exception.fatal)
        self.assertIn("callback secret", raised.exception.reason)
