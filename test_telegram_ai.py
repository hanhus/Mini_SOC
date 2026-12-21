"""Exercise the real queue against isolated SQLite and mocked Telegram."""
import time
import unittest
from unittest.mock import Mock, patch

import requests

from ai_worker import run_once as analyze_once
from ai.engine import analyze
from db import connection, execute, row
from migrations.all_ai import migrate_all
from notifications import telegram_ai
import test_policy


class TelegramAI(unittest.TestCase):
    setUp = test_policy.PolicyIntegrationTests.setUp
    login = test_policy.PolicyIntegrationTests.login
    ingest = test_policy.PolicyIntegrationTests.ingest

    def activate(self, worker=True):
        with connection(self.url) as db:
            migrate_all(db)
        self.app.config.update(AI_TELEGRAM_ENABLED=True, TELEGRAM_BOT_TOKEN='fixture', TELEGRAM_ALERT_CHAT_ID='42')
        if worker:
            telegram_ai.run_once(self.url,'.',Mock())

    def state(self, incident):
        with connection(self.url,readonly=True) as db:
            return row(db,'SELECT * FROM telegram_ai_delivery WHERE incident_id=?',(incident,))

    def test_unavailable_once_and_existing_ack_callback(self):
        self.activate()
        with patch('app.requests.post') as legacy:
            incident=self.ingest('100011')
            legacy.assert_not_called()
        sender=Mock(return_value=('sent',None,0))
        self.assertFalse(telegram_ai.run_once(self.url, '.', sender))
        sender.assert_not_called()
        self.assertTrue(analyze_once(self.url, analyze_fn=analyze))
        with connection(self.url) as db, db:
            execute(db, 'UPDATE telegram_ai_delivery SET available_at=0 WHERE incident_id=?', (incident,))
        self.assertTrue(telegram_ai.run_once(self.url, '.', sender))
        self.assertFalse(telegram_ai.run_once(self.url, '.', sender))
        sender.assert_called_once()
        self.assertEqual(self.state(incident)['ml_state'],'ML_UNAVAILABLE')
        self.login()
        result=self.client.get('/api/soc/analysis').json['incidents'][0]
        self.assertEqual(result['telegram_delivery']['status'],'sent')
        self.assertFalse(result['ai']['prediction_available'])
        self.assertEqual(self.client.get('/api/metrics').json['automatic_timing']['notification']['count'],1)
        update={'callback_query':{'id':'fixture','data':f'incident_ack:{incident}','message':{'chat':{'id':42}}}}
        with patch('app.requests.post'):
            self.client.post('/api/telegram/webhook',json=update,headers={'X-Telegram-Bot-Api-Secret-Token':'test-webhook'})
        with connection(self.url,readonly=True) as db:
            self.assertIsNotNone(row(db,'SELECT telegram_ack_at FROM incidents WHERE id=?',(incident,))['telegram_ack_at'])

    def test_default_queue_persists_without_delivery_worker(self):
        self.activate(worker=False)
        self.app.config['AI_TELEGRAM_ENABLED'] = False
        with patch('app.requests.post') as legacy:
            incident = self.ingest(alert_id='offline-worker')
            legacy.assert_not_called()
        self.assertEqual(self.state(incident)['status'], 'pending')
        self.login()
        state = self.client.get('/api/notifications/status').json
        self.assertTrue(state['telegram']['checks_ai_before_send'])
        self.assertFalse(state['telegram']['worker_recent'])
        with connection(self.url, readonly=True) as db:
            self.assertIsNotNone(row(db, 'SELECT id FROM incidents WHERE id=?', (incident,)))
            self.assertEqual(row(db, 'SELECT status FROM ai_jobs WHERE incident_id=?', (incident,))['status'], 'pending')

    def test_shadow_uses_common_proposals_and_still_sends(self):
        self.activate()
        cases = [
            ('tp', 'suspected_true_positive', None, 'ML_TP'),
            ('fp', 'uncertain', {'status': 'experimental_unverified', 'label': 'false_positive',
             'probabilities_calibrated': False, 'probabilities': {'true_positive': .01, 'false_positive': .99}}, 'ML_FP'),
            ('uncertain', 'uncertain', None, 'ML_UNCERTAIN'),
        ]
        for key, verdict, experiment, expected in cases:
            with self.subTest(case=key), patch('app.requests.post') as legacy:
                incident = self.ingest(alert_id=key)
                legacy.assert_not_called()
                sender = Mock(return_value=('sent', None, 0))
                self.assertFalse(telegram_ai.run_once(self.url, '.', sender))
                result = {'analysis_status': 'completed', 'verdict': verdict,
                          'risk_score': 20, 'experimental_prediction': experiment}
                self.assertTrue(analyze_once(self.url, analyze_fn=lambda *args: result))
                with connection(self.url) as db, db:
                    execute(db, 'UPDATE telegram_ai_delivery SET available_at=0 WHERE incident_id=?', (incident,))
                self.assertTrue(telegram_ai.run_once(self.url, '.', sender))
                self.assertEqual(self.state(incident)['ml_state'], expected)
                self.assertEqual(self.state(incident)['status'], 'sent')
                sender.assert_called_once()
        self.login()
        self.assertEqual(self.client.get('/api/notifications/summary').json['actual_suppressed'], 0)

    def test_active_shared_gate_and_transport_fallback(self):
        import json
        import os
        from notification_worker import run_once as gmail_once
        from notifications.gmail import GmailConfig

        self.activate()
        self.app.config['AI_TELEGRAM_ENABLED'] = False
        telegram_sender = Mock(return_value=('sent', None, 0))
        gmail_sender = Mock(return_value=('sent', None))
        smtp = GmailConfig(enabled=True, mode='smtp', allow_real_send=True)
        digest = 'a' * 64
        model = {'id': 'reviewed-test-only', 'status': 'approved', 'approved_by': 'admin',
                 'approved_at': 'test-time', 'feature_version': 'wazuh-v2', 'sha256': digest,
                 'metadata': {'confidence_calibrated': True, 'training_dataset_sha256': 'train',
                              'evaluation': {'holdout_checked': True, 'confidence_calibrated': True,
                                             'model_sha256': digest, 'model_id': 'reviewed-test-only',
                                             'dataset_sha256': 'independent-test',
                                             'policy_min_confidence': .95}}}
        fp = {'analysis_status': 'completed', 'verdict': 'suspected_false_positive',
              'confidence': .99, 'confidence_source': 'calibrated_model', 'ml_score': .01,
              'risk_score': 20, 'ml_available': True, 'model_version': model['id'],
              'model_sha256': digest, 'feature_version': 'wazuh-v2'}
        experiment = {'status': 'experimental_unverified', 'label': 'false_positive',
                      'probabilities_calibrated': False, 'probabilities': {'true_positive': .01, 'false_positive': .99}}
        with connection(self.url) as db, db:
            execute(db, 'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (model['id'], 'random_forest', 'wazuh-v2', 'fixture', digest,
                     json.dumps(model['metadata']), 'approved', 'admin', 'test-time', 'test-time'))
        with patch.dict(os.environ, {'POLICY_MODE': 'active', 'POLICY_ACTIVE_APPROVED': '1'}), \
                patch('notifications.routing.approved_registry', return_value=model), patch('app.requests.post') as legacy:
            cases = [
                ('approved-fp', fp, 'suppressed'),
                ('approved-tp', dict(fp, verdict='suspected_true_positive', ml_score=.99), 'sent'),
                ('experimental', dict(fp, analysis_status='unavailable', ml_available=False, model_version=None,
                                      verdict='uncertain', experimental_prediction=experiment), 'sent'),
                ('low-confidence', dict(fp, confidence=.90, ml_score=.10), 'sent'),
                ('inference-error', dict(fp, analysis_status='error', verdict='uncertain'), 'sent'),
            ]
            for name, assessment, expected in cases:
                incident = self.ingest(alert_id=name)
                self.assertFalse(telegram_ai.run_once(self.url, '.', telegram_sender))
                self.assertFalse(gmail_once(self.url, smtp, gmail_sender))
                with connection(self.url) as db, db:
                    self.assertIsNone(row(db, "SELECT id FROM notification_outbox WHERE incident_id=? AND channel='gmail'", (incident,)))
                    execute(db, 'UPDATE telegram_ai_delivery SET available_at=0 WHERE incident_id=?', (incident,))
                analyze_once(self.url, analyze_fn=lambda *args: assessment)
                if name == 'inference-error':
                    with connection(self.url) as db, db:
                        execute(db, "UPDATE ai_jobs SET status='failed' WHERE incident_id=?", (incident,))
                self.assertEqual(telegram_ai.run_once(self.url, '.', telegram_sender), expected=='sent')
                self.assertEqual(gmail_once(self.url, smtp, gmail_sender), expected=='sent')
                self.assertEqual(self.state(incident)['status'], expected)
                with connection(self.url) as db:
                    self.assertEqual(row(db, "SELECT status FROM notification_outbox WHERE incident_id=? AND channel='gmail'", (incident,))['status'], expected)
                self.assertFalse(telegram_ai.run_once(self.url, '.', telegram_sender))
                self.assertFalse(gmail_once(self.url, smtp, gmail_sender))

            expired = self.ingest(alert_id='deadline')
            with connection(self.url) as db, db:
                execute(db, 'UPDATE telegram_ai_delivery SET deadline=0 WHERE incident_id=?', (expired,))
                execute(db, "UPDATE incidents SET created_at='2020-01-01T00:00:00+00:00' WHERE id=?", (expired,))
            self.assertTrue(telegram_ai.run_once(self.url, '.', telegram_sender))
            self.assertTrue(gmail_once(self.url, smtp, gmail_sender))
            self.assertEqual(self.state(expired)['status'], 'sent')
            legacy.assert_not_called()
            self.assertEqual(telegram_sender.call_count, 5)
            self.assertEqual(gmail_sender.call_count, 5)
            self.login()
            summary = self.client.get('/api/notifications/summary').json
            self.assertEqual(summary['actual_suppressed'], 2)
            self.assertEqual(summary['projected_reduction'], {'incidents': 2, 'telegram': 2, 'gmail': 2})
            self.assertTrue(analyze_once(self.url, analyze_fn=analyze))
            with patch.dict(os.environ, {'POLICY_MIN_CONFIDENCE': '.90'}):
                incident = self.ingest(alert_id='threshold-below-review')
                self.assertTrue(analyze_once(self.url, analyze_fn=lambda *args: fp))
                self.assertTrue(telegram_ai.run_once(self.url, '.', telegram_sender))
                self.assertTrue(gmail_once(self.url, smtp, gmail_sender))
                self.assertEqual(self.state(incident)['reason'], 'policy_threshold_below_reviewed_evaluation')
                self.assertEqual(self.state(incident)['status'], 'sent')
                self.assertEqual(telegram_sender.call_count, 6)
                self.assertEqual(gmail_sender.call_count, 6)


    def test_safe_retry_and_expired_sender_are_distinct(self):
        self.activate()
        incident=self.ingest()
        self.assertTrue(analyze_once(self.url, analyze_fn=analyze))
        sender=Mock(side_effect=[('pending','rate_limited',10),('sent',None,0)])
        telegram_ai.run_once(self.url,'.',sender)
        self.assertFalse(telegram_ai.run_once(self.url,'.',sender))
        with connection(self.url) as db, db:
            execute(db,'UPDATE telegram_ai_delivery SET available_at=0 WHERE incident_id=?',(incident,))
        telegram_ai.run_once(self.url,'.',sender)
        self.assertEqual(self.state(incident)['attempts'],2)
        abandoned=self.ingest(alert_id='abandoned')
        self.assertTrue(analyze_once(self.url, analyze_fn=analyze))
        with connection(self.url) as db:
            self.assertEqual(telegram_ai.claim(db,'.')['incident_id'],abandoned)
            with db:
                execute(db,'UPDATE telegram_ai_delivery SET lease_until=? WHERE incident_id=?',(time.time()-1,abandoned))
        self.assertFalse(telegram_ai.run_once(self.url,'.',sender))
        self.assertEqual(self.state(abandoned)['error_code'],'delivery_unconfirmed')
        self.assertEqual(sender.call_count,2)

    def test_delivery_contract_and_errors(self):
        item={'incident_id':'fixture','message':'fixture'}
        with patch('notifications.telegram_ai.requests.post',side_effect=requests.ReadTimeout):
            self.assertEqual(telegram_ai.deliver('fixture','42',item)[0],'failed')
        with patch('notifications.telegram_ai.requests.post',side_effect=requests.ConnectTimeout):
            self.assertEqual(telegram_ai.deliver('fixture','42',item)[0],'pending')
        with patch('notifications.telegram_ai.requests.post') as send:
            send.return_value.status_code=429
            send.return_value.json.return_value={'ok':False,'parameters':{'retry_after':19}}
            self.assertEqual(telegram_ai.deliver('fixture','42',item),('pending','rate_limited',19))
            keyboard=send.call_args.kwargs['json']['reply_markup']
            self.assertEqual(keyboard['inline_keyboard'][0][0]['callback_data'],'incident_ack:fixture')
