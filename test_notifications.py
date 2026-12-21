"""Delivery tests use mock transports and disposable databases only."""
import json
import smtplib
import os
import sys
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch,MagicMock
from concurrent.futures import ThreadPoolExecutor
import test_policy as policy_fixtures
from migrations.notification_outbox import migrate
from db import connection,row,execute
from notification_worker import run_once
from notifications.gmail import GmailConfig,deliver
from notifications.outbox import claim,finish,envelope


class DeliveryTests(unittest.TestCase):
    setUp=policy_fixtures.PolicyIntegrationTests.setUp
    install=policy_fixtures.PolicyIntegrationTests.install
    ingest=policy_fixtures.PolicyIntegrationTests.ingest
    login=policy_fixtures.PolicyIntegrationTests.login

    def setup_outbox(self):
        self.install()
        with connection(self.url) as db:
            migrate(db)
        self.ingest()

    def test_migration_idempotent_and_mock_delivery_deduplicated(self):
        self.setup_outbox()
        with connection(self.url) as db:
            migrate(db)
        cfg=GmailConfig(enabled=True,mode='mock')
        with patch('smtplib.SMTP',side_effect=AssertionError('No SMTP')):
            self.assertTrue(run_once(self.url,cfg))
            self.assertFalse(run_once(self.url,cfg))
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT COUNT(*) AS n FROM notification_outbox")['n'],2)
            self.assertEqual(row(db,"SELECT status FROM notification_outbox WHERE channel='gmail'")['status'],'dry_run')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_attempts')['n'],1)
            self.assertEqual(row(db,"SELECT status FROM notification_outbox WHERE channel='telegram'")['status'],'legacy_unknown')

    def test_disabled_default_never_calls_sender(self):
        self.setup_outbox()
        sender=MagicMock(side_effect=AssertionError('No delivery'))
        self.assertFalse(run_once(self.url,GmailConfig(),sender))
        sender.assert_not_called()
        self.assertFalse(run_once(self.url,GmailConfig(enabled=True,mode='mock'),sender))
        sender.assert_not_called()  # No retrospective promotion of disabled events.

    def test_bounded_retry_with_backoff(self):
        self.setup_outbox()
        cfg=GmailConfig(enabled=True,mode='mock')
        for attempt in range(3):
            self.assertTrue(run_once(self.url,cfg,lambda *a:('retry','smtp_connection_failed')))
            with connection(self.url) as db:
                item=row(db,"SELECT * FROM notification_outbox WHERE channel='gmail'")
                self.assertEqual(item['attempts'],attempt+1)
                self.assertEqual(item['status'],'failed' if attempt==2 else 'retry')
                with db:
                    execute(db,'UPDATE notification_outbox SET available_at=0')
        self.assertFalse(run_once(self.url,cfg))

    def test_ambiguous_timeout_is_not_retried(self):
        self.setup_outbox()
        cfg=GmailConfig(enabled=True,mode='mock')
        self.assertTrue(run_once(self.url,cfg,lambda *a:('uncertain_delivery','smtp_delivery_unknown')))
        self.assertFalse(run_once(self.url,cfg))

    def test_crashed_sender_lease_is_not_redelivered(self):
        self.setup_outbox()
        run_once(self.url,GmailConfig())
        with connection(self.url) as db:
            with db:
                execute(db,"UPDATE notification_outbox SET status='pending' WHERE channel='gmail'")
            old=claim(db)
            with db:
                execute(db,'UPDATE notification_outbox SET lease_until=0 WHERE id=?',(old['id'],))
            self.assertIsNone(claim(db))
            self.assertFalse(finish(db,old,'sent'))
            self.assertEqual(row(db,"SELECT status FROM notification_outbox WHERE channel='gmail'")['status'],'uncertain_delivery')

    def test_concurrent_claim_has_one_sender(self):
        self.setup_outbox()
        run_once(self.url,GmailConfig())
        with connection(self.url) as db:
            with db:
                execute(db,"UPDATE notification_outbox SET status='pending' WHERE channel='gmail'")
        def take(_):
            with connection(self.url) as db:
                return claim(db)
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(x is not None for x in pool.map(take,range(2))),1)

    def test_api_permissions_and_dashboard_reads(self):
        self.setup_outbox()
        run_once(self.url,GmailConfig(enabled=True,mode='mock'))
        for path in ('/api/notifications','/api/soc/overview','/api/soc/analysis','/api/soc/models'):
            self.assertEqual(self.client.get(path).status_code,401)
        self.login()
        data=self.client.get('/api/notifications').json
        self.assertEqual(data['total'],2)
        oid=data['notifications'][0]['id']
        self.assertEqual(self.client.get('/api/notifications/attempts/'+oid).status_code,200)
        self.assertEqual(self.client.get('/api/soc/analysis?q=policy-fixture').json['total'],0)
        incident=self.client.get('/api/soc/analysis').json['incidents'][0]['id']
        self.assertEqual(self.client.get('/api/soc/incidents/'+incident).status_code,200)
        self.assertEqual(self.client.get('/api/soc/overview').json['total_incidents'],1)
        with self.client.session_transaction() as session:
            session['uid']='member'
        self.assertEqual(self.client.get('/api/notifications/attempts/'+oid).status_code,403)
        self.assertNotIn('last_error',self.client.get('/api/notifications').json['notifications'][0])

    def test_gmail_runtime_reports_worker_config_without_replaying_history(self):
        self.setup_outbox()
        run_once(self.url, GmailConfig())
        self.login()
        secret = 'sentinel-password-should-never-be-returned'
        smtp = GmailConfig(True, 'smtp', True, 'sender@example.invalid', secret, 'recipient@example.invalid')
        with patch('soc_api.config_from_env', return_value=smtp):
            status = self.client.get('/api/notifications/status').json
            self.assertEqual(status['gmail']['readiness'], 'smtp_configured')
            self.assertEqual(status['gmail']['worker']['readiness'], 'disabled')
            with patch('notification_worker.deliver', side_effect=AssertionError('Historical events are not replayed')):
                self.assertFalse(run_once(self.url, smtp))
            status = self.client.get('/api/notifications/status').json
        self.assertEqual(status['gmail']['worker']['mode'], 'smtp')
        self.assertEqual(status['gmail']['worker']['readiness'], 'smtp_configured')
        self.assertIn({'channel': 'gmail', 'status': 'disabled', 'count': 1}, status['channels'])
        self.assertNotIn(secret, json.dumps(status))
        self.assertNotIn('example.invalid', json.dumps(status))

    def test_experimental_fp_reports_exclusion_reason_and_legacy_bypasses_ai(self):
        from ai_worker import run_once as ai_once

        self.setup_outbox()
        prediction = {'status': 'experimental_unverified', 'label': 'false_positive',
                      'probabilities_calibrated': False,
                      'probabilities': {'true_positive': .01, 'false_positive': .99}}
        def assess(*args):
            return {'analysis_status': 'unavailable', 'verdict': 'uncertain', 'risk_score': 70,
                    'experimental_prediction': prediction}
        self.assertTrue(ai_once(self.url, analyze_fn=assess))
        self.login()
        with patch('ai.rf_dashboard.baseline', return_value={'version': 'experimental-test', 'available': True}):
            status = self.client.get('/api/notifications/status').json
        self.assertTrue(status['ai']['experimental_available'])
        self.assertFalse(status['ai']['active_filtering_enabled'])
        self.assertEqual(status['telegram_mode'], 'legacy_direct')
        self.assertFalse(status['telegram']['checks_ai_before_send'])
        stats = self.client.get('/api/notifications/summary').json['experimental_fp']
        self.assertEqual(stats, {'predicted': 1, 'eligible_preview': 0, 'eligible_active': 0,
                                  'ineligible_reasons': [{'reason': 'protected_severity_rule_or_risk', 'count': 1}]})

    def test_policy_error_falls_back_without_waiting_for_ai(self):
        self.setup_outbox()
        with patch('notifications.routing.inputs',side_effect=RuntimeError('policy test error')):
            self.assertTrue(run_once(self.url,GmailConfig(enabled=True,mode='dry_run')))
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT proposed_decision FROM notification_outbox WHERE channel='gmail'")['proposed_decision'],'fallback_notify')

    def test_worker_stopped_does_not_hold_notification(self):
        self.setup_outbox()
        self.assertTrue(run_once(self.url,GmailConfig(enabled=True,mode='mock')))
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT status FROM ai_jobs')['status'],'pending')
            self.assertEqual(row(db,"SELECT status FROM notification_outbox WHERE channel='gmail'")['status'],'dry_run')

    def test_notification_worker_cli_mock(self):
        self.setup_outbox()
        env=dict(os.environ,GMAIL_ENABLED='1',GMAIL_SEND_MODE='mock',GMAIL_ALLOW_REAL_SEND='0')
        result=subprocess.run([sys.executable,'-B','notification_worker.py','--database-url',self.url,'--once'],
                              env=env,cwd=Path(__file__).parent,capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT status FROM notification_outbox WHERE channel='gmail'")['status'],'dry_run')
            self.assertEqual(row(db,"SELECT state FROM worker_heartbeats WHERE worker_name='notification'")['state'],'stopped')

    def test_outbox_cannot_send_telegram_or_suppress_otp(self):
        self.setup_outbox()
        with patch('requests.sessions.Session.request',side_effect=AssertionError('No Telegram HTTP')):
            run_once(self.url,GmailConfig(enabled=True,mode='mock'))
        policy_fixtures.PolicyIntegrationTests.test_member_otp_unaffected_by_policy_configuration(self)


class GmailTransportTests(unittest.TestCase):
    def payload(self):
        return envelope({'id':'TEST-ONLY','rule_id':'100041','scenario':'K4','timestamp':'2026-01-01',
                         'source_ip':None,'severity':'critical','description':'DO NOT INCLUDE SECRET RAW LOG'})

    def config(self):
        return GmailConfig(True,'smtp',True,'sender@example.invalid','test-only-password','recipient@example.invalid')

    def test_payload_allowlist_and_missing_confidence(self):
        text=json.dumps(self.payload())
        self.assertNotIn('DO NOT INCLUDE',text)
        self.assertIn('not calibrated',text)

    def test_real_send_requires_explicit_authorization(self):
        cfg=self.config()
        cfg.allow_real_send=False
        with patch('smtplib.SMTP',side_effect=AssertionError('No SMTP')):
            self.assertEqual(deliver(self.payload(),cfg),('failed','real_sending_not_authorized'))

    def test_tls_and_smtp_mock_success(self):
        with patch('smtplib.SMTP') as smtp:
            smtp.return_value.send_message.return_value={}
            self.assertEqual(deliver(self.payload(),self.config()),('sent',None))
            smtp.return_value.starttls.assert_called_once()
            smtp.return_value.login.assert_called_once()
            self.assertEqual(smtp.call_args.kwargs['timeout'],10)

    def test_implicit_tls_465(self):
        cfg=self.config()
        cfg.port=465
        with patch('smtplib.SMTP_SSL') as smtp:
            smtp.return_value.send_message.return_value={}
            self.assertEqual(deliver(self.payload(),cfg),('sent',None))
            smtp.return_value.starttls.assert_not_called()

    def test_connection_timeout_and_auth_failure(self):
        with patch('smtplib.SMTP',side_effect=TimeoutError('must not be logged')):
            self.assertEqual(deliver(self.payload(),self.config()),('retry','smtp_connection_failed'))
        with patch('smtplib.SMTP') as smtp:
            smtp.return_value.login.side_effect=smtplib.SMTPAuthenticationError(535,b'secret')
            self.assertEqual(deliver(self.payload(),self.config()),('failed','smtp_authentication_failed'))

    def test_send_timeout_unknown_and_explicit_rejection(self):
        with patch('smtplib.SMTP') as smtp:
            smtp.return_value.send_message.side_effect=TimeoutError()
            self.assertEqual(deliver(self.payload(),self.config()),('uncertain_delivery','smtp_delivery_unknown'))
        with patch('smtplib.SMTP') as smtp:
            smtp.return_value.send_message.side_effect=smtplib.SMTPDataError(451,b'temporary')
            self.assertEqual(deliver(self.payload(),self.config()),('retry','smtp_explicit_rejection'))
