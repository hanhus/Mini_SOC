"""Machine 4 acceptance contracts in temporary databases; no live delivery or firewall."""
import json
import logging
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch
import requests
import test_policy as fixture
from db import connection,row,rows
from migrations.all_ai import migrate_all
from notifications.outbox import scan
from notifications.gmail import GmailConfig


class OperationsTests(unittest.TestCase):
    setUp=fixture.PolicyIntegrationTests.setUp
    ingest=fixture.PolicyIntegrationTests.ingest
    login=fixture.PolicyIntegrationTests.login

    def test_admin_runtime_uses_live_connection_and_hides_credentials(self):
        self.assertEqual(self.client.get('/api/admin/runtime-db').status_code,401)
        self.login()
        response=self.client.get('/api/admin/runtime-db')
        self.assertEqual(response.status_code,200)
        self.assertEqual(Path(response.json['database']['file']).resolve(),Path(self.tmp.name)/'policy-test.db')
        self.assertEqual(response.json['schema_versions'],[])
        self.assertEqual(response.json['ai_mode'],'shadow')
        with connection(self.url) as db:
            migrate_all(db)
        self.assertEqual(self.client.get('/api/admin/runtime-db').json['schema_versions'],[1,2,3,4,5])
        body=json.dumps(response.json)
        for value in ('test-policy-only','test-policy-ingest','TELEGRAM_BOT_TOKEN','password'):
            self.assertNotIn(value,body)
        with self.client.session_transaction() as session:
            session['uid']='member'
        self.assertEqual(self.client.get('/api/admin/runtime-db').status_code,403)

    def test_database_outage_returns_sanitized_503_and_liveness_survives(self):
        self.assertEqual(self.client.get('/api/ready').status_code,200)
        self.login()
        with patch('app.sqlite3.connect',side_effect=sqlite3.OperationalError('private-path-secret')):
            self.assertEqual(self.client.get('/api/ready').status_code,503)
            self.assertEqual(self.client.get('/api/health').status_code,200)
            response=self.client.get('/api/incidents')
            self.assertEqual(response.status_code,503)
            self.assertNotIn('private-path-secret',response.get_data(as_text=True))
        self.assertEqual(self.client.get('/api/ready').status_code,200)

    def test_backend_recreation_preserves_incident_and_cors(self):
        self.ingest()
        with connection(self.url) as db:
            before=rows(db,'SELECT * FROM incidents')
        from app import create_app
        restarted=create_app({'TESTING':True})
        self.assertEqual(restarted.test_client().get('/api/ready').status_code,200)
        with connection(self.url) as db:
            self.assertEqual(rows(db,'SELECT * FROM incidents'),before)
        response=self.client.get('/api/health',headers={'Origin':'http://localhost:5173'})
        self.assertEqual(response.headers['Access-Control-Allow-Origin'],'http://localhost:5173')
        self.assertNotIn('Access-Control-Allow-Origin',self.client.get('/api/health',headers={'Origin':'http://untrusted.invalid'}).headers)

    def test_legacy_telegram_history_remains_visible_after_migration_before_worker_scan(self):
        incident=self.ingest();self.login()
        with connection(self.url) as db:
            migrate_all(db)
        view=self.client.get('/api/notifications').json
        self.assertEqual(view['total'],1)
        self.assertEqual(view['notifications'][0]['incident_id'],incident)
        self.assertTrue(view['notifications'][0]['derived_legacy'])
        self.assertIsNone(view['notifications'][0]['attempts'])
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_outbox')['n'],0)
            scan(db,GmailConfig(enabled=False))
        view=self.client.get('/api/notifications/'+incident).json
        self.assertEqual(view['total'],2)
        self.assertEqual(sum(v['channel']=='telegram' for v in view['notifications']),1)
        self.assertEqual(self.client.get('/api/notifications?page=1&per_page=1').json['total_pages'],2)

    def test_telegram_transport_exception_cannot_leak_bot_url_to_logs(self):
        self.app.config.update(TELEGRAM_BOT_TOKEN='private-token-test',TELEGRAM_ALERT_CHAT_ID='test-chat')
        with patch('app.requests.post',side_effect=requests.Timeout('https://api.telegram.org/botprivate-token-test/sendMessage')):
            with self.assertLogs(self.app.logger,level='WARNING') as logs:
                self.ingest()
        self.assertNotIn('private-token-test','\n'.join(logs.output))
        self.assertNotIn('api.telegram.org','\n'.join(logs.output))

    def test_daily_rotation_preserves_archives_and_configuration_is_idempotent(self):
        from ops.logging_setup import configure
        logger=logging.getLogger('rotation-'+Path(self.tmp.name).name)
        logger.setLevel(logging.INFO)
        configure(logger,self.tmp.name);configure(logger,self.tmp.name)
        self.assertEqual(len(logger.handlers),1)
        try:
            logger.info('first local operational record')
            logger.handlers[0].doRollover()
            logger.info('second local operational record')
            content=''.join(v.read_text(encoding='utf-8') for v in Path(self.tmp.name).glob('backend.log*'))
            self.assertIn('first local operational record',content)
            self.assertIn('second local operational record',content)
        finally:
            for handler in logger.handlers:
                handler.close()
            logger.handlers.clear()

    def test_configuration_preflight_does_not_emit_secret_values(self):
        from ops.machine4 import check
        root=Path(self.tmp.name)/'project';(root/'backend').mkdir(parents=True)
        (root/'backend/.env').write_text('FLASK_SECRET_KEY=secret-not-for-report\nINGEST_API_KEY=ingest-not-for-report\nDATABASE_URL=sqlite:///absent.db\nAI_MODE=shadow\nPOLICY_MODE=shadow\n',encoding='utf-8')
        with patch.dict(os.environ,{'MINISOC_IGNORE_LOCAL_ENV':'0'}),patch('ops.machine4.inventory',return_value={'processes':[],'complete':True}):
            report=check(root)
        self.assertTrue(report['backend_configured'])
        self.assertFalse(report['database_readable'])
        self.assertFalse((root/'backend/absent.db').exists())
        self.assertNotIn('secret-not-for-report',json.dumps(report))
        self.assertNotIn('ingest-not-for-report',json.dumps(report))

    def test_local_config_accepts_worker_flags_without_loading_app(self):
        path=Path(self.tmp.name)/'worker.env'
        path.write_text('AI_MODE=shadow\nPOLICY_MODE=shadow\nGMAIL_ENABLED=0\nGMAIL_SEND_MODE=dry_run\nMINISOC_EXTENDED_SCENARIOS_ENABLED=0\n',encoding='utf-8')
        from local_config import load_local_config
        with patch.dict(os.environ,{'MINISOC_IGNORE_LOCAL_ENV':'0'}),patch('local_config.Path') as mocked:
            mocked.return_value.with_name.return_value=path
            load_local_config()
            self.assertEqual(os.environ['GMAIL_ENABLED'],'0')
            self.assertEqual(os.environ['AI_MODE'],'shadow')
