"""Phase 10 contracts: disposable artifacts/DB, synthetic fixtures, no live transport."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
import requests
import test_policy as fixtures
from ai.engine import analyze
from ai.features import extract,FEATURE_VERSION
from ai.registry import load_approved
from db import connection,execute,row
from notifications.policy import evaluate,PolicyConfig
from notifications.links import incident_link
from notifications.store import record,current
from migrations.wazuh_training import migrate


class Phase10Tests(unittest.TestCase):
    setUp=fixtures.PolicyIntegrationTests.setUp
    install=fixtures.PolicyIntegrationTests.install
    ingest=fixtures.PolicyIntegrationTests.ingest
    login=fixtures.PolicyIntegrationTests.login

    def test_missing_and_broken_models_are_safe(self):
        result=analyze({'rule':{'id':'100020'}})
        self.assertEqual(result['inference_status'],'AI_UNAVAILABLE')
        self.assertIsNone(result['confidence'])
        result=analyze({'rule':{'id':'100020'}},{'id':'missing','feature_version':FEATURE_VERSION})
        self.assertEqual(result['inference_status'],'AI_UNAVAILABLE')
        self.assertFalse(result['ml_available'])
        self.assertIsNone(result['ml_score'])

    def test_inference_failure_clears_predictions(self):
        class Broken:
            classes_=['true_positive','false_positive']
            def predict_proba(self,_):
                raise RuntimeError('fixture failure')
        with patch('ai.engine.load_approved',return_value={'pipeline':Broken()}):
            result=analyze({}, {'id':'fixture','feature_version':FEATURE_VERSION})
        self.assertEqual(result['analysis_status'],'error')
        self.assertIsNone(result['probabilities'])
        self.assertFalse(result['ml_available'])

    def test_bad_probability_sum_is_not_a_prediction(self):
        class Invalid:
            classes_=['true_positive','false_positive']
            def predict_proba(self,_):
                return [[.8,.8]]
        with patch('ai.engine.load_approved',return_value={'pipeline':Invalid()}):
            self.assertFalse(analyze({}, {'id':'fixture'})['ml_available'])

    def test_string_calibration_flags_never_create_confidence(self):
        class Pipeline:
            classes_=['true_positive','false_positive']
            def predict_proba(self,_):
                return [[.99,.01]]
        with patch('ai.engine.load_approved',return_value={'pipeline':Pipeline(),'confidence_calibrated':'false'}):
            result=analyze({}, {'id':'fixture','metadata':{'confidence_calibrated':'false'}})
        self.assertTrue(result['ml_available'])
        self.assertIsNone(result['confidence'])

    @unittest.skipUnless(importlib.util.find_spec('sklearn'),'ML dependency unavailable')
    def test_real_rf_artifact_inference_temporary_contract_only(self):
        # This is NOT lab training/evaluation; no candidate is registered or approved in any DB.
        import joblib
        import sklearn
        from sklearn.pipeline import Pipeline
        from sklearn.feature_extraction import DictVectorizer
        from sklearn.ensemble import RandomForestClassifier
        root=Path(self.tmp.name)
        alert={'rule':{'id':'100020','level':3},'severity':'low'}
        other={'rule':{'id':'100011','level':12}}
        pipeline=Pipeline([('features',DictVectorizer()),('classifier',RandomForestClassifier(n_estimators=5,random_state=7))])
        pipeline.fit([extract(alert)]*10+[extract(other)]*10,['false_positive']*10+['true_positive']*10)
        path=root/'unit-test-only.joblib'
        joblib.dump({'algorithm':'random_forest','feature_version':FEATURE_VERSION,'pipeline':pipeline},path)
        record={'id':'unit-test-only','status':'approved','approved_by':'test-contract','approved_at':'test-only',
            'artifact_path':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
            'algorithm':'random_forest','feature_version':FEATURE_VERSION,
            'metadata':json.dumps({'evaluation':{'unit_test_contract_only':True},
                'training_dataset_sha256':'fixture-only','sklearn_version':sklearn.__version__})}
        self.assertIsNotNone(load_approved(record,root))
        for payload,verdict in ((alert,'suspected_false_positive'),(other,'suspected_true_positive')):
            result=analyze(payload,record,root)
            self.assertEqual(result['inference_status'],'AI_READY')
            self.assertEqual(result['verdict'],verdict)
            self.assertAlmostEqual(sum(result['probabilities'].values()),1)
            self.assertIsNone(result['confidence'])
        for change in ({'sha256':'0'*64},{'feature_version':'incompatible'},{'approved_by':None},
                       {'metadata':json.dumps({'technical_only':True})}):
            self.assertEqual(analyze(alert,{**record,**change},root)['inference_status'],'AI_UNAVAILABLE')

    def test_policy_actions_and_human_verified_fp_are_advisory(self):
        context={'severity':'low','rule_level':3,'context_valid':True,'scenario':'K6',
            'verified_label':{'label':'false_positive','evidence_verified':True,'verified_by':'admin','confirmed_at':'test-only'}}
        config=PolicyConfig(verified_fp_dashboard_only=True,requested_mode='active')
        result=evaluate(context,config=config)
        self.assertEqual(result['action'],'DASHBOARD_ONLY')
        self.assertFalse(result['live_filtering_enabled'])
        self.assertEqual(result['mode'],'shadow')
        self.assertEqual(evaluate(context)['action'],'REVIEW_REQUIRED')
        for severity in ('high','critical'):
            self.assertEqual(evaluate({**context,'severity':severity},config=config)['action'],'NOTIFY')

    def test_verified_label_changes_policy_history_but_never_incident(self):
        self.install()
        with connection(self.url) as db:
            migrate(db)
        incident=self.ingest()
        headers=self.login()
        response=self.client.post('/api/ai/labels',headers=headers,json={'incident_id':incident,
            'label':'false_positive','verified':True,'reason':'Unit-test benign activity investigation',
            'evidence':'UNIT-TEST-ONLY','event_group':'test-fixture',
            'verification_method':'benign_activity_review'})
        self.assertEqual(response.status_code,201)
        cfg=PolicyConfig(verified_fp_dashboard_only=True)
        with connection(self.url) as db:
            with db:
                record(db,incident,cfg); record(db,incident,cfg)
            proposal=current(db,incident,cfg)['proposal']
            self.assertEqual(proposal['action'],'DASHBOARD_ONLY')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],1)
            self.assertEqual(row(db,'SELECT status FROM incidents')['status'],'active')
        response=self.client.post('/api/ai/labels',headers=headers,json={'incident_id':incident,
            'label':'uncertain','verified':True,'reason':'Unit-test revocation of previous finding',
            'evidence':'UNIT-TEST-ONLY','event_group':'test-fixture',
            'verification_method':'benign_activity_review'})
        self.assertEqual(response.status_code,201)
        with connection(self.url) as db:
            with db:
                record(db,incident,cfg)
            self.assertEqual(current(db,incident,cfg)['proposal']['action'],'REVIEW_REQUIRED')

    def test_telegram_mock_success_failure_history_and_no_duplicate(self):
        self.app.config.update(TELEGRAM_BOT_TOKEN='test-token',TELEGRAM_ALERT_CHAT_ID='test-chat')
        for identifier,success in (('success',True),('unconfirmed',False)):
            with patch('app.requests.post') as send:
                if success:
                    send.return_value.json.return_value={'ok':True,'result':{'message_id':1}}
                else:
                    send.side_effect=requests.Timeout('test timeout')
                incident=self.ingest(alert_id=identifier)
                response=self.client.post('/api/ingest',json={'id':identifier,'rule':{'id':'100020'}},headers={'X-Ingest-Key':'test-policy-ingest'})
                self.assertEqual(response.json['status'],'duplicate')
                self.assertEqual(send.call_count,1)
            with connection(self.url) as db:
                self.assertEqual(row(db,"SELECT detail FROM audit_log WHERE subject=? AND action='telegram_alert_result'",(incident,))['detail'],'sent' if success else 'unconfirmed')
        self.login()
        summary=self.client.get('/api/notifications/summary').json
        self.assertEqual(sum(v['count'] for v in summary['channels']),2)
        self.assertEqual(summary['actual_suppressed'],0)
        self.assertIn('legacy_unconfirmed',[v['status'] for v in summary['channels']])

    def test_safe_detail_links_never_include_credentials(self):
        for base in ('https://user:password@example.test/','javascript:bad','https://example.test/?token=secret'):
            with patch.dict(os.environ,{'MINISOC_DASHBOARD_URL':base}):
                self.assertIsNone(incident_link('INC-TEST'))
        with patch.dict(os.environ,{'MINISOC_DASHBOARD_URL':'https://example.test/soc/'}):
            self.assertEqual(incident_link('INC-TEST'),'https://example.test/soc/?incident=INC-TEST')
