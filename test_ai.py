"""Isolated foundation regression tests. Fixtures are NOT training evidence."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash
from db import connection, ai_ready, row, execute
from ai.engine import analyze
from ai.features import extract, FEATURE_VERSION
from ai.registry import artifact_bytes
from ai.store import claim, finish, result_for, enqueue
from ai_worker import run_once, isolated_analysis
from migrations.ai_foundation import migrate
from ml.export_dataset import export_records
from ml.common import load_dataset
from ml.evaluate import validate_holdout
from ml.registry import register, approve


class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'test.db'
        self.url = 'sqlite:///' + str(self.path)
        self.environment = patch.dict(os.environ, {
            'MINISOC_IGNORE_LOCAL_ENV': '1', 'DATABASE_URL': self.url,
            'FLASK_SECRET_KEY': 'test-only', 'INGEST_API_KEY': 'test-ingest',
            'TELEGRAM_BOT_TOKEN': 'test-token', 'TELEGRAM_BOT_USERNAME': 'test_bot',
            'TELEGRAM_WEBHOOK_SECRET': 'test-webhook', 'TELEGRAM_ALERT_CHAT_ID': '',
            'ABUSEIPDB_API_KEY': '', 'BLOCK_EXECUTOR': '', 'TARGET_AGENT_ID': '',
        })
        self.environment.start()
        from app import create_app
        self.app = create_app({'TESTING': True})
        self.client = self.app.test_client()
        with connection(self.url) as db:
            with db:
                for name, role in [('admin','admin'),('member','member')]:
                    execute(db, 'INSERT INTO users VALUES (?,?,?,?,?,?,?)',
                            (name,name,generate_password_hash('correct-password'),role,None,'2026-01-01',1))
        self.addCleanup(self.environment.stop)
        self.addCleanup(self.tmp.cleanup)

    def migrate(self):
        with connection(self.url) as db:
            migrate(db)

    def login(self):
        return self.client.post('/api/auth/login', json={'username':'admin','password':'correct-password'}).json['csrf_token']

    def ingest(self, rule='100020', alert_id='test-alert', **extra):
        alert = dict(id=alert_id, rule=extra.pop('rule_override', {'id':rule,'level':12}),
                     timestamp='2026-11-01T00:00:00+00:00', data={'srcip':'192.168.1.30'})
        alert.update(extra)
        response = self.client.post('/api/ingest', json=alert, headers={'X-Ingest-Key':'test-ingest'})
        self.assertEqual(response.status_code, 201)
        return response.json['id'], alert

    def test_migration_additive_idempotent_and_legacy_preserved(self):
        incident, _ = self.ingest()
        self.migrate()
        self.migrate()
        with connection(self.url) as db:
            self.assertTrue(ai_ready(db))
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM users')['n'], 2)
            self.assertEqual(row(db, 'SELECT id FROM incidents')['id'], incident)
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM whitelist')['n'], 4)

    def test_no_automatic_ai_migration_and_legacy_ingest_works(self):
        self.ingest()
        self.login()
        self.assertFalse(self.client.get('/api/ai/status').json['schema_ready'])
        self.assertEqual(self.client.get('/api/ai/results').status_code, 503)
        with connection(self.url) as db:
            self.assertFalse(ai_ready(db))

    def test_k1_to_k4_capture_raw_without_duplicate_jobs(self):
        self.migrate()
        for rule in ('100011','100020','100031','100041'):
            incident, alert = self.ingest(rule, rule)
            duplicate = self.client.post('/api/ingest', json=alert, headers={'X-Ingest-Key':'test-ingest'})
            self.assertEqual(duplicate.json, {'status':'duplicate'})
            with connection(self.url) as db:
                raw = row(db, 'SELECT * FROM raw_alerts WHERE incident_id=?', (incident,))
                self.assertEqual(json.loads(raw['payload']), alert)
                self.assertEqual(hashlib.sha256(raw['payload'].encode()).hexdigest(), raw['sha256'])
        with connection(self.url) as db:
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM ai_jobs')['n'], 4)

    def test_ai_insert_failure_does_not_rollback_incident(self):
        self.migrate()
        with patch('ai.store.enqueue', side_effect=RuntimeError('test failure')):
            incident, _ = self.ingest()
        with connection(self.url) as db:
            self.assertIsNotNone(row(db, 'SELECT id FROM incidents WHERE id=?', (incident,)))
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM raw_alerts')['n'], 0)

    def test_worker_unavailable_and_does_not_change_legacy_state(self):
        self.migrate()
        incident, _ = self.ingest()
        with patch('requests.post', side_effect=AssertionError('Worker must not send messages')):
            self.assertTrue(run_once(self.url, analyze_fn=analyze))
        with connection(self.url) as db:
            result = result_for(db, incident)
            self.assertEqual(result['analysis_status'], 'unavailable')
            self.assertEqual(result['verdict'], 'uncertain')
            self.assertIsNone(result['confidence'])
            self.assertEqual(row(db, 'SELECT status FROM incidents')['status'], 'active')
            self.assertEqual(result['job_status'], 'completed')
        self.assertFalse(run_once(self.url, analyze_fn=analyze))

    def test_actual_standalone_worker_spawn_and_cli(self):
        self.migrate()
        incident, _ = self.ingest()
        completed = subprocess.run([sys.executable,'-B','ai_worker.py','--database-url',self.url,'--once'],
                                   cwd=Path(__file__).parent, capture_output=True, timeout=40)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        with connection(self.url) as db:
            self.assertEqual(result_for(db, incident)['analysis_status'], 'unavailable')

    def test_experimental_rf_ingest_reanalysis_and_missing_features(self):
        from ai.experimental import ARTIFACT, MODEL_ROOT, ExperimentalInference

        if not (MODEL_ROOT / ARTIFACT['artifact_path']).is_file():
            self.skipTest('Local experimental artifact unavailable')
        sklearn = importlib.util.find_spec('sklearn')
        if sklearn is None:
            self.skipTest('Optional scikit-learn dependency unavailable')
        import sklearn
        if sklearn.__version__ != '1.9.1':
            self.skipTest('The experimental artifact requires scikit-learn 1.9.1')
        self.migrate()
        incident, alert = self.ingest()
        token = self.login()
        endpoint = '/api/ai/results/' + incident
        experimental = ExperimentalInference()
        self.addCleanup(experimental.close)
        with patch('requests.post', side_effect=AssertionError('AI worker must not send messages')):
            self.assertTrue(run_once(self.url, experimental=experimental))
            persisted = self.client.get(endpoint).json
            prediction = persisted['experimental_prediction']
            self.assertEqual(prediction['status'], 'experimental_unverified')
            self.assertEqual(prediction['feature_version'], 'wazuh-v2')
            self.assertIn(prediction['label'], ('true_positive', 'false_positive'))
            self.assertAlmostEqual(sum(prediction['probabilities'].values()), 1.0)
            self.assertEqual(prediction['probability'], prediction['probabilities'][prediction['label']])
            self.assertFalse(prediction['probabilities_calibrated'])
            self.assertEqual(persisted['mode'], 'shadow')
            self.assertFalse(persisted['ml_available'])
            self.assertIsNone(persisted['probabilities'])
            self.assertIsNone(persisted['model_version'])

            process = experimental.inference.process
            response = self.client.post('/api/ai/analyze/' + incident, headers={'X-CSRF-Token': token})
            self.assertEqual(response.status_code, 202)
            self.assertEqual(response.json['generation'], 2)
            self.assertTrue(run_once(self.url, experimental=experimental))
            self.assertIs(experimental.inference.process, process)
            self.assertEqual(self.client.get(endpoint).json['experimental_prediction'], prediction)

            incomplete, _ = self.ingest(alert_id='no-raw-level', rule_override={'id': '100020'})
            self.assertTrue(run_once(self.url, experimental=experimental))

        fallback = self.client.get('/api/ai/results/' + incomplete).json
        self.assertEqual(fallback['risk_source'], 'rule_based')
        self.assertEqual(fallback['job_status'], 'completed')
        self.assertNotIn('experimental_prediction', fallback)
        with connection(self.url) as db:
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM ai_assessments WHERE incident_id=?',
                                 (incident,))['n'], 2)
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM incident_labels')['n'], 0)
            payload = row(db, 'SELECT payload FROM raw_alerts WHERE incident_id=?', (incident,))['payload']
            self.assertEqual(json.loads(payload), alert)

    def test_provisional_rf_features_do_not_follow_runtime_scenario_routing(self):
        from ai.features import extract_provisional, FEATURE_VERSION_V2

        alert = {'rule': {'id': '100051', 'level': 10}, 'timestamp': '2026-11-26T10:00:00+00:00'}
        with patch.dict(os.environ, {'MINISOC_EXTENDED_SCENARIOS_ENABLED': '0'}):
            training = extract(alert, FEATURE_VERSION_V2)
        with patch.dict(os.environ, {
                'MINISOC_EXTENDED_SCENARIOS_ENABLED': '1',
                'MINISOC_READY_SCENARIOS': 'K5',
                'MINISOC_SCENARIO_RULE_IDS': '{"K5":["100051"]}'}):
            runtime = extract(alert, FEATURE_VERSION_V2)
            self.assertEqual((runtime['scenario'], runtime['severity']), ('K5', 'high'))
            self.assertEqual(extract_provisional(alert), training)
        self.assertEqual((training['scenario'], training['severity']), ('unknown', 'medium'))

    def test_experimental_artifact_failure_is_cached_and_preserves_assessment(self):
        from ai.experimental import _load_pipeline, predict

        self.migrate()
        incident, _ = self.ingest()
        _load_pipeline.cache_clear()
        self.addCleanup(_load_pipeline.cache_clear)

        class LocalInference:
            def predict(self, alert, timeout):
                return predict(alert)

        with patch('ai.experimental.ARTIFACT', {'artifact_path': 'missing.joblib', 'sha256': 'invalid'}):
            self.assertTrue(run_once(self.url, analyze_fn=analyze, experimental=LocalInference()))
            next_incident, _ = self.ingest(alert_id='next-alert')
            self.assertTrue(run_once(self.url, analyze_fn=analyze, experimental=LocalInference()))
        self.assertEqual(_load_pipeline.cache_info().misses, 1)
        for identifier in (incident, next_incident):
            with connection(self.url) as db:
                result = result_for(db, identifier)
            self.assertEqual(result['job_status'], 'completed')
            self.assertEqual(result['risk_source'], 'rule_based')
            self.assertNotIn('experimental_prediction', result)

    def test_worker_refuses_missing_schema(self):
        with self.assertRaises(RuntimeError):
            run_once(self.url, analyze_fn=analyze)

    def test_restart_reclaims_lease_and_fences_previous_worker(self):
        self.migrate()
        incident, alert = self.ingest()
        with connection(self.url) as db:
            old_job = claim(db)
            with db:
                execute(db, 'UPDATE ai_jobs SET lease_until=? WHERE id=?', (time.time()-1, old_job['id']))
        self.assertTrue(run_once(self.url, analyze_fn=analyze))
        with connection(self.url) as db:
            self.assertFalse(finish(db, old_job, analyze(alert)))
            self.assertEqual(result_for(db,incident)['attempts'], 2)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_assessments')['n'],1)

    def test_concurrent_claim_has_one_owner(self):
        self.migrate()
        self.ingest()
        def take():
            with connection(self.url) as db:
                return claim(db)
        with ThreadPoolExecutor(max_workers=2) as pool:
            values = list(pool.map(lambda _: take(), range(2)))
        self.assertEqual(sum(value is not None for value in values), 1)

    def test_retry_and_terminal_error(self):
        self.migrate()
        incident, _ = self.ingest()
        for attempt in range(3):
            with connection(self.url) as db:
                with db:
                    execute(db, 'UPDATE ai_jobs SET available_at=0')
            self.assertTrue(run_once(self.url, analyze_fn=lambda *args: (_ for _ in ()).throw(RuntimeError('test'))))
        with connection(self.url) as db:
            result = result_for(db, incident)
            self.assertEqual(result['job_status'], 'failed')
            self.assertEqual(result['analysis_status'], 'error')
            self.assertEqual(result['attempts'], 3)

    def test_exhausted_crashed_worker_is_finalized(self):
        self.migrate()
        incident, _ = self.ingest()
        with connection(self.url) as db:
            with db:
                execute(db, "UPDATE ai_jobs SET status='processing',attempts=3,lease_until=0")
            self.assertIsNone(claim(db))
            self.assertEqual(result_for(db, incident)['analysis_status'], 'error')

    def test_child_timeout_closes_ipc_and_does_not_respawn(self):
        from ai.inference_process import InferenceProcess, InferenceUnavailable

        inference = InferenceProcess(time.sleep)
        self.addCleanup(inference.close)
        self.assertIsNone(inference.call(10, 0))
        with self.assertRaisesRegex(InferenceUnavailable, 'analysis_timeout'):
            inference.call(0.05, 3)
        self.assertTrue(inference.disabled)
        self.assertIsNone(inference.channel)
        self.assertIsNone(inference.process)
        with self.assertRaisesRegex(InferenceUnavailable, 'analysis_process_disabled'):
            inference.call(10, 0)

    def test_retry_failed_preserves_history_and_ignores_invalid_raw(self):
        from ops.retry_failed_ai import retry_failed

        self.migrate()
        incident, _ = self.ingest()
        invalid, _ = self.ingest(alert_id='corrupt-raw')
        for _ in range(2):
            with connection(self.url) as db:
                with db:
                    execute(db, 'UPDATE ai_jobs SET max_attempts=1')
            run_once(self.url, analyze_fn=lambda *args: (_ for _ in ()).throw(RuntimeError('test')))
        with connection(self.url) as db:
            with db:
                execute(db, 'UPDATE raw_alerts SET sha256=? WHERE incident_id=?', ('invalid', invalid))
            earlier = row(db, 'SELECT id,payload FROM ai_assessments WHERE incident_id=?', (incident,))
            self.assertEqual(retry_failed(db), dict(matched=2, eligible=1, invalid_raw=1, requeued=0))
            self.assertEqual(retry_failed(db, apply=True)['requeued'], 1)
            self.assertEqual(retry_failed(db, apply=True)['requeued'], 0)
        self.assertTrue(run_once(self.url, analyze_fn=analyze))
        with connection(self.url) as db:
            result = result_for(db, incident)
            self.assertEqual((result['job_status'], result['generation']), ('completed', 2))
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM ai_jobs')['n'], 2)
            self.assertEqual(row(db, 'SELECT id,payload FROM ai_assessments WHERE incident_id=? AND generation=1',
                                 (incident,)), earlier)
            self.assertEqual(result_for(db, invalid)['job_status'], 'failed')

    def test_hard_process_timeout(self):
        result = isolated_analysis({'rule':{'id':'100041'}}, None, 'models', .000001)
        self.assertEqual(result['analysis_status'], 'error')
        self.assertEqual(result['reason'], 'analysis_timeout')

    def test_api_auth_csrf_and_member_permissions(self):
        self.migrate()
        incident, _ = self.ingest()
        for path in ('status','results','results/'+incident,'models'):
            self.assertEqual(self.client.get('/api/ai/'+path).status_code,401)
        token = self.login()
        self.assertEqual(self.client.post('/api/ai/analyze/'+incident).status_code,403)
        self.assertEqual(self.client.post('/api/ai/analyze/'+incident,headers={'X-CSRF-Token':token}).status_code,202)
        with self.client.session_transaction() as session:
            session['uid'] = 'member'
        self.assertEqual(self.client.get('/api/ai/results').status_code,200)
        self.assertEqual(self.client.post('/api/ai/analyze/'+incident,headers={'X-CSRF-Token':token}).status_code,403)
        self.assertEqual(self.client.post('/api/ai/labels',json={},headers={'X-CSRF-Token':token}).status_code,403)

    def test_reanalysis_is_idempotent_pending_and_preserves_history(self):
        self.migrate()
        incident, _ = self.ingest()
        token = self.login()
        url = '/api/ai/analyze/'+incident
        headers = {'X-CSRF-Token':token}
        self.assertEqual(self.client.post(url,headers=headers).json['generation'],1)
        run_once(self.url,analyze_fn=analyze)
        self.assertEqual(self.client.post(url,headers=headers).json['generation'],2)
        self.assertEqual(self.client.post(url,headers=headers).json['generation'],2)
        self.assertEqual(self.client.get('/api/ai/results/'+incident).json['analysis_status'],'pending')
        run_once(self.url,analyze_fn=analyze)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_assessments')['n'],2)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_jobs')['n'],1)

    def test_rf_workspace_admin_queue_progress_and_deduplication(self):
        from ai.operations import history, tick, workspace

        self.migrate()
        incident, _ = self.ingest()
        run_once(self.url, analyze_fn=analyze)
        state_folder = str(Path(self.tmp.name) / 'operations')
        summary_url = '/api/ai/random-forest'
        action_url = '/api/ai/operations/analyze'
        self.assertEqual(self.client.get(summary_url).status_code, 401)
        token = self.login()
        headers = {'X-CSRF-Token': token}
        self.assertEqual(self.client.post(action_url).status_code, 403)
        with patch.dict(os.environ, {'MINISOC_AI_WORKSPACE_ROOT': state_folder}):
            with self.client.session_transaction() as session:
                session['uid'] = 'member'
            self.assertEqual(self.client.post(action_url, headers=headers).status_code, 403)
            with self.client.session_transaction() as session:
                session['uid'] = 'admin'
            response = self.client.post(action_url, headers=headers)
            self.assertEqual(response.status_code, 202)
            duplicate = self.client.post(action_url, headers=headers)
            self.assertEqual(duplicate.status_code, 409)
            self.assertEqual(response.json['operation']['id'], duplicate.json['operation']['id'])
            tick(self.url, experimental_enabled=True)
            current = history(workspace(self.url))[0]
            self.assertEqual((current['status'], current['phase'], current['total']), ('running', 'analyzing', 1))
            with connection(self.url) as db:
                self.assertEqual(result_for(db, incident)['generation'], 2)
            run_once(self.url, analyze_fn=analyze)
            tick(self.url, experimental_enabled=True)
            with patch('ai.rf_dashboard.baseline', return_value=None):
                result = self.client.get(summary_url).json
            self.assertEqual(result['queue'], {'completed': 1})
            self.assertEqual(result['prediction_counts'], {'rule_based': 1})
            operation = result['operations'][0]
            self.assertEqual((operation['status'], operation['finished'], operation['predicted']), ('completed', 1, 0))
            self.assertNotIn('targets', operation)
        with connection(self.url) as db:
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM ai_jobs')['n'], 1)
            self.assertEqual(row(db, 'SELECT COUNT(*) AS n FROM ai_assessments')['n'], 2)

    def test_bulk_reanalysis_waits_for_sqlite_writer_and_preserves_history(self):
        from ai.operations import queue_existing

        self.migrate()
        incident, _ = self.ingest()
        self.assertTrue(run_once(self.url, analyze_fn=analyze))
        with connection(self.url) as writer, ThreadPoolExecutor(max_workers=1) as pool:
            before = row(writer, 'SELECT * FROM ai_jobs WHERE incident_id=?', (incident,))
            raw = row(writer, 'SELECT * FROM raw_alerts WHERE incident_id=?', (incident,))
            assessment = row(writer, 'SELECT * FROM ai_assessments WHERE incident_id=?', (incident,))
            writer.execute('BEGIN IMMEDIATE')
            try:
                pending = pool.submit(queue_existing, self.url)
                with self.assertRaises(TimeoutError):
                    pending.result(timeout=0.25)
            finally:
                writer.rollback()

            result = pending.result(timeout=5)
            after = row(writer, 'SELECT * FROM ai_jobs WHERE incident_id=?', (incident,))
            self.assertEqual(result['targets'], {before['id']: before['generation'] + 1})
            self.assertEqual((after['id'], after['status'], after['generation']),
                             (before['id'], 'pending', before['generation'] + 1))
            self.assertEqual(row(writer, 'SELECT * FROM raw_alerts WHERE incident_id=?', (incident,)), raw)
            self.assertEqual(row(writer, 'SELECT * FROM ai_assessments WHERE incident_id=?', (incident,)), assessment)
            self.assertEqual(row(writer, 'SELECT COUNT(*) AS n FROM ai_jobs')['n'], 1)

    def test_workspace_traceback_omits_exception_message(self):
        from ai.operations import log_failure

        with self.assertLogs(level='WARNING') as entries:
            try:
                raise ValueError('private message containing credentials')
            except ValueError as error:
                log_failure('operation analyze', error)
        log = '\n'.join(entries.output)
        self.assertIn('ValueError', log)
        self.assertIn('Traceback (sanitized)', log)
        self.assertIn('test_ai.py', log)
        self.assertNotIn('containing credentials', log)
        self.assertNotIn(str(Path(__file__).parent), log)

    def test_historical_incident_not_reconstructed(self):
        incident, _ = self.ingest()
        self.migrate()
        token = self.login()
        self.assertEqual(self.client.post('/api/ai/analyze/'+incident,headers={'X-CSRF-Token':token}).status_code,404)

    def test_verified_labels_only_and_latest_uncertain_revokes_export(self):
        self.migrate()
        incident, _ = self.ingest()
        token = self.login()
        label = {'incident_id':incident,'label':'true_positive','verified':True,
                 'reason':'Analyst reviewed lab evidence','evidence':'Lab case reference', 'event_group':'case-a'}
        headers = {'X-CSRF-Token':token}
        self.assertEqual(self.client.post('/api/ai/labels',json={**label,'verified':False},headers=headers).status_code,400)
        self.assertEqual(self.client.post('/api/ai/labels',json=label,headers=headers).status_code,201)
        with connection(self.url) as db:
            records = export_records(db)
            self.assertEqual(len(records),1)
            self.assertNotIn('source_ip', records[0]['features'])
            self.assertEqual(row(db,'SELECT status FROM incidents')['status'],'active')
        self.assertEqual(self.client.post('/api/ai/labels',json={**label,'label':'uncertain'},headers=headers).status_code,201)
        with connection(self.url) as db:
            self.assertEqual(export_records(db),[])
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incident_labels')['n'],2)

    def test_false_positive_status_is_not_training_label(self):
        self.migrate()
        incident, _ = self.ingest()
        token = self.login()
        self.client.post('/api/mark_fp/'+incident,headers={'X-CSRF-Token':token})
        with connection(self.url) as db:
            self.assertEqual(export_records(db),[])

    def test_old_telegram_alert_still_sent_in_shadow(self):
        self.migrate()
        self.app.config['TELEGRAM_ALERT_CHAT_ID'] = 'test-chat'
        with patch('app.requests.post') as send:
            send.return_value.json.return_value = {'ok':True,'result':{'message_id':1}}
            self.ingest()
            self.assertEqual(send.call_count,1)
            self.assertIn('incident_ack:',str(send.call_args.kwargs['json']))

    def test_migrated_k1_still_blocks_and_respects_whitelist(self):
        self.migrate()
        self.app.config.update(K1_BLOCK_ENABLED=True, BLOCK_EXECUTOR='test-firewall', TARGET_AGENT_ID='001')
        with patch('app.subprocess.run') as firewall:
            self.ingest('100011','block',agent={'id':'001'})
            self.ingest('100011','trusted',agent={'id':'001'},data={'srcip':'192.168.1.20'})
            self.assertEqual(firewall.call_count,1)
            self.assertEqual(firewall.call_args.args[0],['test-firewall','add','192.168.1.30'])
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM blocked_ips')['n'],1)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_jobs')['n'],2)

    def test_registry_requires_review_and_retires_previous_model(self):
        self.migrate()
        root = Path(self.tmp.name)/'models'
        root.mkdir()
        def candidate(model_id):
            # Opaque bytes exercise the registry; this is NOT a trained model.
            content = b'registry-test-only'
            (root/(model_id+'.joblib')).write_bytes(content)
            metadata = {'id':model_id,'algorithm':'random_forest','feature_version':FEATURE_VERSION,
                        'artifact_path':model_id+'.joblib','sha256':hashlib.sha256(content).hexdigest(),
                        'training_dataset_sha256':'test-only-training-fingerprint'}
            (root/(model_id+'.json')).write_text(json.dumps(metadata))
            return metadata
        for model_id in ('test-a','test-b'):
            metadata = candidate(model_id)
            report = {'model_id':model_id,'model_sha256':metadata['sha256'],'dataset_sha256':'holdout', 'holdout_checked':True}
            path = Path(self.tmp.name)/(model_id+'-evaluation.json')
            path.write_text(json.dumps(report))
            with connection(self.url) as db:
                register(db,root,model_id)
                self.assertEqual(row(db,'SELECT status FROM model_versions WHERE id=?',(model_id,))['status'],'candidate')
                with self.assertRaises(ValueError):
                    approve(db,root,model_id,path,'member','not authorized')
                approve(db,root,model_id,path,'admin','Registry unit test; no actual model approval evidence')
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT COUNT(*) AS n FROM model_versions WHERE status='approved'")['n'],1)
            self.assertEqual(row(db,"SELECT status FROM model_versions WHERE id='test-a'")['status'],'retired')
        self.login()
        summaries = self.client.get('/api/ai/models').json['models']
        self.assertEqual(len(summaries),2)
        self.assertNotIn('artifact_path',summaries[0])
        self.assertNotIn('metadata',summaries[0])


class EngineAndPipelineTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec('sklearn') and importlib.util.find_spec('joblib'),
                         'Optional ML libraries unavailable; no Random Forest training executed')
    def test_optional_random_forest_pipeline_fixture_only(self):
        # Integration fixture ONLY. Scores from this fixture prove no real SOC efficacy.
        from ml.train import train
        from ml.evaluate import evaluate
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            def fixture(name, per_class, timestamp):
                records = []
                for label in ('true_positive','false_positive'):
                    for i in range(per_class):
                        records.append({'incident_id':f'{name}-{label}-{i}', 'label_id':f'label-{name}-{label}-{i}',
                                        'label':label, 'label_source':'human_verified',
                                        'event_group':f'{name}-{label}-{i}', 'timestamp':timestamp,
                                        'feature_version':FEATURE_VERSION,
                                        'features':extract({'rule':{'id':'100011' if label == 'true_positive' else '100020'}})})
                path = root/(name+'.jsonl')
                path.write_text(''.join(json.dumps(r)+'\n' for r in records),encoding='utf-8')
                return path
            training = fixture('fixture-train',20,'2026-01-01T00:00:00+00:00')
            holdout = fixture('fixture-holdout',5,'2026-02-01T00:00:00+00:00')
            metadata = train(training,root/'models','fixture-only')
            self.assertEqual(metadata['status'],'candidate')
            report = evaluate(holdout,root/'models','fixture-only')
            self.assertTrue(report['holdout_checked'])
            tn, fp, fn, tp = report['confusion_matrix'][0] + report['confusion_matrix'][1]
            self.assertEqual(report['accuracy'], (tp + tn) / (tp + tn + fp + fn))
            self.assertAlmostEqual(report['policy_fp_probability_limit_tp'], .05)
            self.assertGreaterEqual(report['tp_in_policy_fp_probability_band'], 0)
            self.assertFalse(report['suppression_enabled'])

    def test_risk_range_and_no_confidence_for_untrained_model(self):
        for level in (-100,0,10,12,16,999,float('nan'),'bad'):
            for rule in ('100011','100020','100031','100041'):
                result = analyze({'rule':{'id':rule,'level':level}})
                self.assertTrue(0 <= result['risk_score'] <= 100)
                self.assertEqual(result['risk_source'],'rule_based')
                self.assertIsNone(result['confidence'])
                self.assertIsNone(result['ml_score'])
                self.assertEqual(result['verdict'],'uncertain')

    def test_features_ignore_later_actions_and_status(self):
        base = {'rule':{'id':'100020'},'data':{'srcip':'192.168.1.30'}}
        self.assertEqual(extract(base), extract(dict(base,status='false_positive',notified_at='later',action='blocked',abuse_score=100)))
        self.assertEqual(extract({'timestamp':'2026-01-01T07:00:00+07:00'})['hour'],0)

    def test_malformed_nested_input_is_safe(self):
        result = analyze({'rule':[], 'data':'bad', 'agent':None,'syscheck':3,'timestamp':'invalid'})
        self.assertEqual(result['analysis_status'],'unavailable')

    def test_approved_model_predictions_are_separate_from_rule_score(self):
        class Pipeline:
            classes_ = ['false_positive','true_positive']
            def predict_proba(self, values):
                return [[.05,.95]]
        with patch('ai.engine.load_approved',return_value={'pipeline':Pipeline()}):
            result = analyze({'rule':{'id':'100020'}},{'id':'mock-model'})
        self.assertEqual(result['analysis_status'],'completed')
        self.assertEqual(result['verdict'],'suspected_true_positive')
        self.assertEqual(result['ml_score'],.95)
        self.assertIsNone(result['confidence'])
        self.assertEqual(result['risk_source'],'rule_based')

    def test_fp_and_uncertain_model_output_contract(self):
        class Pipeline:
            classes_ = ['false_positive','true_positive']
            def __init__(self,tp):
                self.tp = tp
            def predict_proba(self, values):
                return [[1-self.tp,self.tp]]
        for probability, verdict in ((.05,'suspected_false_positive'),(.5,'uncertain')):
            with patch('ai.engine.load_approved',return_value={'pipeline':Pipeline(probability)}):
                result = analyze({'rule':{'id':'100020'}},{'id':'mock-model'})
            self.assertEqual(result['verdict'],verdict)
            self.assertIsNone(result['confidence'])

    def test_unapproved_model_is_never_deserialized(self):
        from ai.registry import load_approved
        with self.assertRaises(ValueError):
            load_approved({'status':'candidate'},'not-read')

    def test_empty_training_data_is_rejected_before_dependency_import(self):
        from ml.train import train
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'empty.jsonl'
            path.write_text('')
            with self.assertRaises(ValueError):
                train(path,Path(folder)/'models','test-only')
            self.assertFalse((Path(folder)/'models').exists())

    def test_broken_model_returns_error_without_fake_confidence(self):
        result = analyze({'rule':{'id':'100011'}},{'id':'broken','status':'candidate'})
        self.assertEqual(result['analysis_status'],'error')
        self.assertEqual(result['verdict'],'uncertain')
        self.assertIsNone(result['confidence'])

    def test_artifact_checksum_and_directory_guard(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'model.joblib'
            path.write_bytes(b'test-only-not-a-model')
            record = {'artifact_path':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
            self.assertEqual(artifact_bytes(record,folder),path.read_bytes())
            with self.assertRaises(ValueError):
                artifact_bytes(dict(record,sha256='bad'),folder)
            with self.assertRaises(ValueError):
                artifact_bytes(dict(record,artifact_path='../outside'),folder)

    def test_dataset_rejects_active_and_unverified_ground_truth(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'data.jsonl'
            path.write_text(json.dumps({'label':'active','features':extract({})})+'\n')
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_reviewed_model_rejects_feature_routing_drift(self):
        from ai.features import FEATURE_VERSION_V2
        from ml.common import dataset_routing_digest

        digest = 'a' * 64
        self.assertEqual(dataset_routing_digest([{'feature_routing_sha256': digest}]), digest)
        with self.assertRaisesRegex(ValueError, 'inconsistent feature routing'):
            dataset_routing_digest([{'feature_routing_sha256': digest}, {}])
        model = {'id': 'reviewed', 'feature_version': FEATURE_VERSION_V2,
                 'metadata': {'feature_routing_sha256': digest}}
        with patch('ai.engine.feature_routing_digest', return_value='b' * 64), patch('ai.engine.load_approved') as load:
            result = analyze({'rule': {'id': '100020', 'level': 3}}, model)
        self.assertFalse(result['ml_available'])
        self.assertEqual(result['reason'], 'model_feature_routing_mismatch')
        load.assert_not_called()

    def test_dashboard_only_projects_bound_independent_report(self):
        from ai.rf_dashboard import approved_evaluation

        report = {'model_id': 'reviewed', 'model_sha256': 'artifact', 'dataset_sha256': 'holdout',
                  'holdout_checked': True, 'confusion_labels': ['false_positive', 'true_positive'],
                  'confusion_matrix': [[5, 0], [1, 4]], 'count': 10,
                  'precision_tp': 1., 'recall_tp': .8, 'f1_tp': .888,
                  'tp_in_policy_fp_probability_band': 1}
        model = {'id': 'reviewed', 'sha256': 'artifact',
                 'metadata': {'evaluation': report, 'training_dataset_sha256': 'train'}}
        with patch('ai.rf_dashboard.approved_registry', return_value=model):
            output = approved_evaluation(None, None)
            self.assertEqual(output['metrics']['accuracy'], .9)
            self.assertEqual(output['tp_in_policy_fp_probability_band'], 1)
            report['dataset_sha256'] = 'train'
            self.assertIsNone(approved_evaluation(None, None))

    def test_holdout_rejects_group_incident_time_and_raw_leakage(self):
        metadata = {'training_dataset_sha256':'train','training_incidents':['old'],
                    'training_groups':['old-group'],'training_raw_sha256':['raw-reused'],'training_latest_at':'2026-01-01T00:00:00+00:00'}
        good = [{'incident_id':'new','event_group':'new-group','timestamp':'2026-02-01T00:00:00+00:00'}]
        validate_holdout(good,'test',metadata)
        for change in ({'incident_id':'old'},{'event_group':'old-group'},{'timestamp':'2025-01-01T00:00:00+00:00'},
                       {'raw_sha256':'raw-reused'}):
            with self.assertRaises(ValueError):
                validate_holdout([{**good[0],**change}],'test',metadata)


if __name__ == '__main__':
    unittest.main()
