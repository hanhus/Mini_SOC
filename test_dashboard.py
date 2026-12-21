"""Focused dashboard contracts; fixtures stay in disposable DBs, never production."""
import csv
import hashlib
import json
from pathlib import Path
import unittest
import test_policy as fixture_setup
from ai.dashboard import csv_summary,present_assessment,approved_registry
from db import connection,execute,row
from ai_worker import run_once


class DashboardTests(unittest.TestCase):
    setUp=fixture_setup.PolicyIntegrationTests.setUp
    install=fixture_setup.PolicyIntegrationTests.install
    ingest=fixture_setup.PolicyIntegrationTests.ingest
    login=fixture_setup.PolicyIntegrationTests.login

    def model(self,status='approved',calibrated=False):
        from importlib.metadata import version

        root=Path(self.tmp.name)
        self.app.config['AI_MODEL_ROOT']=root
        artifact=root/'contract.joblib'
        artifact.write_bytes(b'dashboard contract artifact; inference is mocked')
        metadata={'training_dataset_sha256':'b'*64,'evaluation':{'contract_test_only':True},
                  'training_count':40,'confidence_calibrated':calibrated,
                  'sklearn_version':version('scikit-learn')}
        with connection(self.url) as db:
            with db:
                execute(db,'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                    ('contract-model','random_forest','wazuh-v1',artifact.name,hashlib.sha256(artifact.read_bytes()).hexdigest(),json.dumps(metadata),
                     status,'admin','2026-01-01','2026-01-01'))

    def test_changed_artifact_is_not_ready(self):
        self.install()
        self.model()
        self.login()
        self.assertTrue(self.client.get('/api/soc/readiness').json['approved_model_available'])
        (Path(self.tmp.name)/'contract.joblib').write_bytes(b'changed artifact')
        self.assertFalse(self.client.get('/api/soc/readiness').json['approved_model_available'])

    def test_worker_retries_corrupt_payload_without_inference(self):
        self.install()
        incident=self.ingest()
        with connection(self.url) as db, db:
            execute(db,"UPDATE raw_alerts SET payload='broken' WHERE incident_id=?", (incident,))
        def reject_inference(*args):
            self.fail('Corrupt alert reached inference')
        self.assertTrue(run_once(self.url,analyze_fn=reject_inference))
        with connection(self.url,readonly=True) as db:
            job=row(db,'SELECT status,last_error,attempts FROM ai_jobs WHERE incident_id=?',(incident,))
            assessment=json.loads(row(db,'SELECT payload FROM ai_assessments')['payload'])
        self.assertEqual(job,{'status':'pending','last_error':'invalid_raw_alert','attempts':1})
        self.assertFalse(assessment['ml_available'])

    def test_readiness_inventory_and_queue_distinguish_unverified_data(self):
        self.install()
        self.ingest('100020')
        self.login()
        readiness=self.client.get('/api/soc/readiness').json
        self.assertEqual(readiness['labels_by_scenario']['K2']['unverified'],1)
        self.assertEqual(readiness['sample_shortfall'],{'tp':30,'fp':30})
        self.assertEqual(self.client.get('/api/soc/overview').json['queue'],{'pending':1})

    def prediction(self,confidence=None):
        return {'analysis_status':'completed','verdict':'suspected_true_positive','ml_available':True,
                'feature_version':'wazuh-v1','model_version':'contract-model','ml_score':.93,
                'confidence':confidence,'confidence_source':'calibrated_model','risk_score':70,'risk_source':'rule_based'}

    def test_actual_csv_snapshot_counts_and_source_unchanged(self):
        path=Path(__file__).resolve().parent.parent/'tmp/k1-k4-incidents.csv'
        before=hashlib.sha256(path.read_bytes()).hexdigest()
        value=csv_summary(path)
        self.assertTrue(value['available'])
        self.assertEqual(value['total'],14)
        self.assertEqual(value['scenarios'],{'K1':10,'K2':3,'K3':1,'K4':0})
        self.assertFalse(value['contains_verified_labels'])
        self.assertEqual(value['missing_scenarios'],['K4'])
        self.assertEqual(before,hashlib.sha256(path.read_bytes()).hexdigest())

    def test_csv_duplicates_and_status_never_become_labels(self):
        path=Path(self.tmp.name)/'source.csv'
        with path.open('w',newline='',encoding='utf-8') as output:
            writer=csv.writer(output)
            writer.writerow(['id','scenario','rule_id','status'])
            writer.writerows([['A','K1','100011','true_positive'],['A','K1','100011','true_positive'],['B','K4','100020','false_positive']])
        value=csv_summary(path)
        self.assertEqual(value['total'],1)
        self.assertEqual(value['duplicates'],1)
        self.assertEqual(value['rejected'],1)
        self.assertFalse(value['contains_verified_labels'])

    def test_missing_and_invalid_csv_have_explicit_state(self):
        self.assertFalse(csv_summary(Path(self.tmp.name)/'missing.csv')['available'])
        path=Path(self.tmp.name)/'invalid.csv'
        path.write_text('not,an,incident,catalog\n')
        self.assertEqual(csv_summary(path)['error'],'csv_snapshot_invalid')

    def test_unmigrated_database_lists_k1_k4_without_fake_predictions(self):
        for rule in ('100011','100020','100031','100041'):
            self.ingest(rule,12,'high',rule)
        self.login()
        response=self.client.get('/api/soc/analysis')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['total'],4)
        for item in response.json['incidents']:
            self.assertFalse(item['ai']['prediction_available'])
            self.assertIsNone(item['ai']['ml_score'])
            self.assertIsNone(item['ai']['confidence'])
            self.assertIsNone(item['ai']['verdict'])
        self.assertFalse(self.client.get('/api/soc/models').json['approved_model_available'])

    def test_readiness_joins_live_database_and_csv_snapshot_without_writing(self):
        self.ingest()
        self.login()
        path=Path(self.url.removeprefix('sqlite:///'))
        before=hashlib.sha256(path.read_bytes()).hexdigest()
        value=self.client.get('/api/soc/readiness').json
        self.assertEqual(value['incidents'],1)
        self.assertEqual(value['csv_snapshot']['total'],14)
        self.assertEqual(value['exportable_tp'],0)
        self.assertEqual(value['exportable_fp'],0)
        self.assertFalse(value['approved_model_available'])
        self.assertEqual(before,hashlib.sha256(path.read_bytes()).hexdigest())

    def test_pending_filters_and_pagination_use_displayed_state(self):
        self.install()
        for i in range(3):
            self.ingest(alert_id=str(i))
        self.login()
        value=self.client.get('/api/soc/analysis?analysis_status=pending&scenario=K2&page=2&per_page=1').json
        self.assertEqual(value['total'],3)
        self.assertEqual(len(value['incidents']),1)
        self.assertFalse(value['incidents'][0]['ai']['prediction_available'])

    def test_approved_model_exposes_probabilities_but_not_uncalibrated_confidence(self):
        self.install()
        self.model()
        self.ingest()
        run_once(self.url,analyze_fn=lambda *args:self.prediction(.93))
        self.login()
        value=self.client.get('/api/soc/analysis').json['incidents'][0]['ai']
        self.assertTrue(value['prediction_available'])
        self.assertAlmostEqual(value['probabilities']['true_positive'],.93)
        self.assertAlmostEqual(value['probabilities']['false_positive'],.07)
        self.assertIsNone(value['confidence'])
        self.assertEqual(value['model_version'],'contract-model')

    def test_calibrated_confidence_only_for_approved_model(self):
        self.install()
        self.model(calibrated=True)
        self.ingest()
        run_once(self.url,analyze_fn=lambda *args:self.prediction(.93))
        self.login()
        self.assertEqual(self.client.get('/api/soc/analysis').json['incidents'][0]['ai']['confidence'],.93)

    def test_retired_model_results_are_hidden_without_overwriting_history(self):
        self.install()
        self.model()
        incident=self.ingest()
        run_once(self.url,analyze_fn=lambda *args:self.prediction())
        with connection(self.url) as db:
            with db:
                execute(db,"UPDATE model_versions SET status='retired'")
        self.login()
        value=self.client.get('/api/soc/analysis').json['incidents'][0]['ai']
        self.assertFalse(value['prediction_available'])
        self.assertIsNone(value['ml_score'])
        self.assertEqual(self.client.get('/api/soc/analysis?verdict=suspected_true_positive').json['total'],0)
        self.assertEqual(self.client.get('/api/soc/analysis?analysis_status=unavailable').json['total'],1)
        history=self.client.get('/api/soc/incidents/'+incident).json['assessment_history'][0]
        self.assertFalse(history['prediction_available'])
        overview=self.client.get('/api/soc/overview').json
        self.assertFalse(any(item['verdict']=='suspected_true_positive' for item in overview['assessments']))
        with connection(self.url) as db:
            self.assertEqual(json.loads(row(db,'SELECT payload FROM ai_assessments')['payload'])['verdict'],'suspected_true_positive')

    def test_candidate_and_bad_probability_cannot_produce_predictions(self):
        self.install()
        self.model('candidate')
        with connection(self.url) as db:
            self.assertIsNone(approved_registry(db))
        value=present_assessment(self.prediction(),None)
        self.assertFalse(value['prediction_available'])
        for bad in (True,float('nan'),2,-1):
            value=present_assessment({**self.prediction(),'ml_score':bad},
                {'id':'contract-model','feature_version':'wazuh-v1','metadata':{}})
            self.assertFalse(value['prediction_available'])

    def test_fp_probability_and_calibrated_confidence_are_distinct_fields(self):
        value=present_assessment({**self.prediction(.93),'verdict':'suspected_false_positive','ml_score':.07},
            {'id':'contract-model','feature_version':'wazuh-v1','metadata':{'confidence_calibrated':True}})
        self.assertTrue(value['prediction_available'])
        self.assertAlmostEqual(value['probabilities']['false_positive'],.93)
        self.assertEqual(value['confidence'],.93)

    def test_notifications_without_outbox_derive_only_recorded_telegram_facts(self):
        incident=self.ingest()
        self.login()
        response=self.client.get('/api/notifications')
        self.assertEqual(response.status_code,200)
        value=response.json['notifications'][0]
        self.assertEqual(value['status'],'legacy_unknown')
        self.assertIsNone(value['attempts'])
        self.assertEqual(value['proposed_decision'],'not_evaluated')
        self.assertFalse(value['attempt_history_available'])
        self.assertEqual(self.client.get('/api/notifications/'+incident).json['total'],1)

    def test_new_dashboard_endpoints_require_authentication(self):
        for endpoint in ('/api/soc/readiness','/api/soc/analysis','/api/soc/models','/api/notifications'):
            self.assertEqual(self.client.get(endpoint).status_code,401)
