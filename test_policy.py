"""Shadow policy tests. All model/confidence values here are contract fixtures only."""
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from werkzeug.security import generate_password_hash

from db import connection, row, rows, execute
from ai.engine import analyze
from ai.store import claim, finish
from ai_worker import run_once as ai_once
from migrations.ai_foundation import migrate as ai_migrate
from migrations.notification_policy import migrate
from notifications.policy import evaluate, PolicyConfig, load_config
from notifications.store import record, ready, current
from policy_worker import run_once as policy_once


def fixtures():
    context = {'severity':'low','raw_severity':'low','scenario':'K2','rule_id':'100020',
               'rule_level':3,'context_valid':True}
    assessment = {'analysis_status':'completed','verdict':'suspected_false_positive',
                  'confidence':.99,'confidence_source':'calibrated_model','risk_score':10,
                  'ml_available':True,'model_version':'fixture-only','feature_version':'wazuh-v1'}
    model = {'id':'fixture-only','status':'approved','approved_by':'test-reviewer',
             'approved_at':'2026-01-01T00:00:00+00:00','feature_version':'wazuh-v1',
             'metadata':{'confidence_calibrated':True,'evaluation':{'fixture_only':True},
                         'training_dataset_sha256':'fixture-only-not-training-evidence'}}
    return context,assessment,model


class PurePolicyTests(unittest.TestCase):
    def test_dashboard_only_requires_all_gates(self):
        context,assessment,model = fixtures()
        value = evaluate(context,assessment,model,PolicyConfig())
        self.assertEqual(value['decision'],'dashboard_only')
        self.assertFalse(value['proposed_should_notify'])
        self.assertEqual(value['effective_action'],'legacy_unchanged')
        self.assertTrue(value['proposal_only'])

    def test_severe_incident_cannot_be_downgraded_by_ai(self):
        context,assessment,model = fixtures()
        for change in ({'severity':'critical'},{'severity':'high'},{'raw_severity':'critical'},
                       {'scenario':'K1'},{'scenario':'K4'},{'rule_id':'100011'},
                       {'rule_id':'100041'},{'rule_level':10},{'rule_level':12}):
            with self.subTest(change=change):
                value = evaluate({**context,**change},assessment,model,PolicyConfig())
                self.assertEqual(value['decision'],'notify')
                self.assertTrue(value['proposed_should_notify'])
        self.assertEqual(evaluate(context,{**assessment,'risk_score':70},model,PolicyConfig())['decision'],'notify')

    def test_unavailable_error_pending_missing_uncertain_never_suppress(self):
        context,assessment,model = fixtures()
        cases = [None,{}, {**assessment,'verdict':'uncertain'}, {**assessment,'verdict':'unknown'}]
        cases += [{**assessment,'analysis_status':s} for s in ('unavailable','error','pending','unknown')]
        for value in cases:
            result = evaluate(context,value,model,PolicyConfig())
            self.assertEqual(result['decision'],'fallback_notify')
            self.assertTrue(result['proposed_should_notify'])

    def test_true_positive_notifies_at_any_risk(self):
        context,assessment,model = fixtures()
        self.assertEqual(evaluate(context,{**assessment,'verdict':'suspected_true_positive'},None,PolicyConfig())['decision'],'notify')

    def test_every_model_gate_is_required(self):
        context,assessment,model = fixtures()
        models = [None,{}, {**model,'status':'candidate'}, {**model,'status':'retired'},
                  {**model,'id':'different'}, {**model,'approved_by':None},
                  {**model,'approved_at':None}, {**model,'feature_version':'old'},
                  {**model,'metadata':{}}, {**model,'metadata':{**model['metadata'],'confidence_calibrated':False}}]
        for value in models:
            self.assertEqual(evaluate(context,assessment,value,PolicyConfig())['decision'],'fallback_notify')
        self.assertEqual(evaluate(context,{**assessment,'ml_available':False},model,PolicyConfig())['decision'],'fallback_notify')

    def test_confidence_is_not_raw_ml_probability(self):
        context,assessment,model = fixtures()
        for confidence in (None,.94,True,-1,1.1,float('nan'),float('inf'),'0.99'):
            result = evaluate(context,{**assessment,'confidence':confidence,'ml_score':.001},model,PolicyConfig())
            self.assertEqual(result['decision'],'fallback_notify')
        self.assertEqual(evaluate(context,{**assessment,'confidence_source':None},model,PolicyConfig())['decision'],'fallback_notify')

    def test_risk_boundaries_and_invalid_values(self):
        context,assessment,model = fixtures()
        for score in (None,35,40,-1,101,True,float('nan'),'10'):
            result = evaluate(context,{**assessment,'risk_score':score},model,PolicyConfig())
            self.assertEqual(result['decision'],'fallback_notify')
        self.assertEqual(evaluate(context,{**assessment,'risk_score':34},model,PolicyConfig())['decision'],'dashboard_only')
        self.assertEqual(evaluate(context,{**assessment,'confidence':.95},model,PolicyConfig())['decision'],'dashboard_only')

    def test_configurable_thresholds_and_invalid_config_fail_safe(self):
        context,assessment,model = fixtures()
        config = load_config({'POLICY_MIN_CONFIDENCE':'.999','POLICY_MAX_RISK':'5'})
        self.assertEqual(evaluate(context,assessment,model,config)['decision'],'fallback_notify')
        for env in ({'POLICY_MIN_CONFIDENCE':'bad'}, {'POLICY_MIN_CONFIDENCE':'nan'},
                    {'POLICY_MAX_RISK':'100'}, {'POLICY_MODE':'bad'}):
            cfg = load_config(env)
            self.assertEqual(evaluate(context,assessment,model,cfg)['decision'],'fallback_notify')
            json.dumps(cfg.snapshot(),allow_nan=False)

    def test_active_request_cannot_enable_filtering(self):
        context,assessment,model = fixtures()
        result = evaluate(context,assessment,model,load_config({'POLICY_MODE':'active'}))
        self.assertEqual(result['mode'],'shadow')
        self.assertFalse(result['live_filtering_enabled'])
        self.assertFalse(result['config']['active_filtering_supported'])

    def test_invalid_context_does_not_suppress(self):
        _,assessment,model = fixtures()
        for context in (None,{}, {'severity':'low','context_valid':False}):
            self.assertEqual(evaluate(context,assessment,model,PolicyConfig())['decision'],'fallback_notify')


class PolicyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.url = 'sqlite:///'+str(Path(self.tmp.name)/'policy-test.db')
        self.environment = patch.dict(os.environ,{
            'MINISOC_IGNORE_LOCAL_ENV':'1','DATABASE_URL':self.url,'FLASK_SECRET_KEY':'test-policy-only',
            'INGEST_API_KEY':'test-policy-ingest','TELEGRAM_BOT_TOKEN':'','TELEGRAM_BOT_USERNAME':'',
            'TELEGRAM_ALERT_CHAT_ID':'','TELEGRAM_WEBHOOK_SECRET':'test-webhook',
            'ABUSEIPDB_API_KEY':'','BLOCK_EXECUTOR':'','TARGET_AGENT_ID':'',
            'POLICY_MODE':'shadow','POLICY_MIN_CONFIDENCE':'.95','POLICY_MAX_RISK':'35'})
        self.environment.start()
        from app import create_app
        self.app = create_app({'TESTING':True})
        self.client = self.app.test_client()
        with connection(self.url) as db:
            with db:
                for user,role,chat in [('admin','admin',None),('member','member','test-chat')]:
                    execute(db,'INSERT INTO users VALUES (?,?,?,?,?,?,?)',
                            (user,user,generate_password_hash('test-policy-password'),role,chat,'2026-01-01',1))
        self.addCleanup(self.environment.stop)
        self.addCleanup(self.tmp.cleanup)

    def install(self):
        with connection(self.url) as db:
            ai_migrate(db)
        with connection(self.url) as db:
            migrate(db)

    def ingest(self,rule='100020',level=3,severity='low',alert_id='policy-fixture'):
        response = self.client.post('/api/ingest',json={
            'id':alert_id,'rule':{'id':rule,'level':level},'severity':severity,
            'data':{'srcip':'192.0.2.123'},'agent':{'id':'fixture-only'},
            'timestamp':'2026-11-17T00:00:00+00:00'},headers={'X-Ingest-Key':'test-policy-ingest'})
        self.assertEqual(response.status_code,201)
        return response.json['id']

    def login(self):
        response = self.client.post('/api/auth/login',json={'username':'admin','password':'test-policy-password'})
        self.assertEqual(response.status_code,200)
        return {'X-CSRF-Token':response.json['csrf_token']}

    def test_migration_requires_foundation_and_is_additive_idempotent(self):
        incident = self.ingest()
        with connection(self.url) as db:
            with self.assertRaises(ValueError):
                migrate(db)
        self.install()
        with connection(self.url) as db:
            migrate(db)
        with connection(self.url) as db:
            self.assertTrue(ready(db))
            self.assertEqual(row(db,'SELECT id FROM incidents')['id'],incident)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM users')['n'],2)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM whitelist')['n'],4)

    def test_legacy_and_ai_work_without_policy_migration(self):
        with connection(self.url) as db:
            ai_migrate(db)
        incident = self.ingest()
        self.assertTrue(ai_once(self.url,analyze_fn=analyze))
        self.login()
        self.assertEqual(self.client.get('/api/ai/results/'+incident).json['analysis_status'],'unavailable')
        self.assertFalse(self.client.get('/api/ai/policy/status').json['schema_ready'])
        self.assertEqual(self.client.get('/api/ai/policy/decisions').status_code,503)

    def test_old_database_without_any_migration_still_works(self):
        self.ingest()
        self.login()
        self.assertEqual(self.client.get('/api/incidents').status_code,200)
        self.assertFalse(self.client.get('/api/ai/policy/status').json['schema_ready'])

    def test_worker_persists_policy_and_deduplicates_scans(self):
        self.install()
        incident = self.ingest()
        with patch('requests.sessions.Session.request',side_effect=AssertionError('No network allowed')):
            ai_once(self.url,analyze_fn=analyze)
            self.assertEqual(policy_once(self.url),1)
            policy_once(self.url)
        with connection(self.url) as db:
            result = current(db,incident)
            self.assertEqual(result['proposal']['decision'],'fallback_notify')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)
            self.assertEqual(row(db,'SELECT status FROM incidents')['status'],'active')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incident_labels')['n'],0)

    def test_pending_to_completed_and_reanalysis_create_intentional_history(self):
        self.install()
        incident = self.ingest()
        policy_once(self.url)
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['proposal']['reason_codes'],['missing_assessment'])
        ai_once(self.url,analyze_fn=analyze)
        headers = self.login()
        self.client.post('/api/ai/analyze/'+incident,headers=headers)
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['policy_status'],'pending_policy')
        ai_once(self.url,analyze_fn=analyze)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],3)
            self.assertEqual(current(db,incident)['generation'],2)

    def test_policy_failure_does_not_rollback_assessment_or_legacy(self):
        self.install()
        self.ingest()
        with patch('notifications.store.record',side_effect=RuntimeError('fixture failure')):
            self.assertTrue(ai_once(self.url,analyze_fn=analyze))
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT status FROM ai_jobs')['status'],'completed')
            self.assertEqual(row(db,'SELECT analysis_status FROM ai_assessments')['analysis_status'],'unavailable')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],0)
        policy_once(self.url)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)

    def test_error_retry_and_expired_worker_produce_safe_proposals(self):
        self.install()
        self.ingest()
        with connection(self.url) as db:
            job = claim(db)
            result = analyze({'rule':{'id':'100020','level':3},'severity':'low'})
            result.update(analysis_status='error',reason='fixture_timeout')
            self.assertTrue(finish(db,job,result))
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT decision FROM notification_policy_decisions')['decision'],'fallback_notify')
            with db:
                execute(db,"UPDATE ai_jobs SET status='processing',attempts=3,lease_until=0")
            self.assertIsNone(claim(db))
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT COUNT(*) AS n FROM notification_policy_decisions WHERE decision='dashboard_only'")['n'],0)

    def test_duplicate_and_stale_worker_cannot_add_proposal(self):
        self.install()
        self.ingest()
        with connection(self.url) as db:
            job = claim(db)
            with db:
                execute(db,'UPDATE ai_jobs SET lease_until=0')
        ai_once(self.url,analyze_fn=analyze)
        with connection(self.url) as db:
            self.assertFalse(finish(db,job,analyze({})))
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)

    def test_approved_fp_proposal_stays_shadow_and_retires_safely(self):
        self.install()
        incident = self.ingest()
        _,assessment,model = fixtures()
        with connection(self.url) as db:
            with db:
                execute(db,'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                        (model['id'],'random_forest','wazuh-v1','fixture-not-a-real-model','fixture-checksum',
                         json.dumps(model['metadata']),'approved','admin',model['approved_at'],'2026-01-01'))
        ai_once(self.url,analyze_fn=lambda *args:assessment)
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['proposal']['decision'],'dashboard_only')
            self.assertEqual(row(db,'SELECT status FROM incidents')['status'],'active')
            with db:
                execute(db,"UPDATE model_versions SET status='retired'")
        policy_once(self.url)
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['proposal']['decision'],'fallback_notify')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],2)

    def test_severe_alerts_notify_even_with_fp_assessment(self):
        self.install()
        _,assessment,_ = fixtures()
        for rule,level in [('100011',12),('100020',10),('100031',10),('100041',12)]:
            self.ingest(rule,level,'low',rule)
            ai_once(self.url,analyze_fn=lambda *args:assessment)
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT COUNT(*) AS n FROM notification_policy_decisions WHERE decision='notify'")['n'],4)

    def test_api_auth_pagination_current_and_history(self):
        self.install()
        incident = self.ingest()
        paths = ['/api/ai/policy/status','/api/ai/policy/decisions',
                 '/api/ai/policy/decisions/'+incident,'/api/ai/policy/history/'+incident]
        for path in paths:
            self.assertEqual(self.client.get(path).status_code,401)
        self.login()
        self.assertEqual(self.client.get(paths[2]).json['policy_status'],'pending_policy')
        ai_once(self.url,analyze_fn=analyze)
        for path in paths:
            self.assertEqual(self.client.get(path).status_code,200)
        data = self.client.get(paths[1]+'?per_page=1').json
        self.assertEqual(data['total'],1)
        self.assertNotIn('input_snapshot',data['proposals'][0])
        self.assertEqual(self.client.get('/api/ai/policy/decisions/not-found').status_code,404)
        with self.client.session_transaction() as session:
            session['uid'] = 'member'
        self.assertEqual(self.client.get(paths[3]).status_code,200)

    def test_shadow_proposal_never_suppresses_old_telegram_send(self):
        self.install()
        self.app.config.update(TELEGRAM_BOT_TOKEN='test-token',TELEGRAM_ALERT_CHAT_ID='test-chat')
        _,assessment,model = fixtures()
        with connection(self.url) as db:
            with db:
                execute(db,'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                        (model['id'],'random_forest','wazuh-v1','fixture','fixture',json.dumps(model['metadata']),
                         'approved','admin',model['approved_at'],'2026-01-01'))
        with patch('app.requests.post') as send:
            send.return_value.json.return_value = {'ok':True,'result':{'message_id':1}}
            incident = self.ingest()
            self.assertEqual(send.call_count,1)  # Sent immediately, before AI worker.
            ai_once(self.url,analyze_fn=lambda *args:assessment)
            self.assertEqual(send.call_count,1)  # Worker cannot send or retract a message.
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['proposal']['decision'],'dashboard_only')
            self.assertIsNotNone(row(db,'SELECT notified_at FROM incidents')['notified_at'])

    def test_member_otp_unaffected_by_policy_configuration(self):
        self.install()
        self.app.config.update(TELEGRAM_BOT_TOKEN='test-token',TELEGRAM_BOT_USERNAME='test_bot')
        with patch.dict(os.environ,{'POLICY_MODE':'active','POLICY_MIN_CONFIDENCE':'bad'}), patch('app.requests.post') as send:
            send.return_value.json.return_value = {'ok':True,'result':{'message_id':1}}
            login = self.client.post('/api/auth/login',json={'username':'member','password':'test-policy-password'})
            self.assertEqual(login.json['status'],'code_required')
            code = re.search(r'\b[0-9]{6}\b',send.call_args.kwargs['json']['text']).group()
            verified = self.client.post('/api/auth/verify',json={'challenge_id':login.json['challenge_id'],'code':code})
            self.assertEqual(verified.json['status'],'authenticated')
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],0)

    def test_actual_cli_policy_worker_is_idempotent(self):
        self.install()
        self.ingest()
        for _ in range(2):
            result = subprocess.run([sys.executable,'-B','policy_worker.py','--database-url',self.url,'--once'],
                                    cwd=Path(__file__).parent,capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode())
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)

    def test_actual_ai_worker_cli_records_policy_with_assessment(self):
        self.install()
        incident = self.ingest()
        result = subprocess.run([sys.executable,'-B','ai_worker.py','--database-url',self.url,'--once'],
                                cwd=Path(__file__).parent,capture_output=True,timeout=40)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        with connection(self.url) as db:
            self.assertEqual(current(db,incident)['proposal']['decision'],'fallback_notify')
            self.assertEqual(row(db,'SELECT status FROM ai_jobs')['status'],'completed')

    def test_concurrent_scans_deduplicate_identical_decisions(self):
        self.install()
        self.ingest()
        with ThreadPoolExecutor(max_workers=2) as pool:
            counts = list(pool.map(lambda _:policy_once(self.url),range(2)))
        self.assertEqual(counts,[1,1])
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)

    def test_invalid_numeric_configuration_persists_fallback(self):
        self.install()
        incident = self.ingest()
        with patch.dict(os.environ,{'POLICY_MIN_CONFIDENCE':'nan'}):
            policy_once(self.url)
            with connection(self.url) as db:
                self.assertEqual(current(db,incident)['proposal']['decision'],'fallback_notify')


if __name__ == '__main__':
    unittest.main()
