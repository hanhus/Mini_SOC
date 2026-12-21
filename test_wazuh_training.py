"""Wazuh-shaped contract fixtures only; no real lab training or production labels."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import test_policy as foundation_fixtures
from db import connection,execute,row
from ai.features import extract,FEATURE_VERSION_V2
from ai.wazuh_context import context
from ai.engine import analyze
from migrations.wazuh_training import migrate
from ml.import_wazuh import import_file,file_digest
from ml.export_dataset import export_records
from ml.audit_data import inventory
from ml.common import load_dataset


def alert(identifier='technical-fixture-1',rule='100011'):
    return {'id':identifier,'timestamp':'2026-11-17T07:00:00+0700',
            'rule':{'id':rule,'level':'12','description':'Unit test fixture, not lab evidence','groups':['authentication_failed']},
            'agent':{'id':'001','name':'fixture-target','ip':'192.0.2.10'},
            'data':{'srcip':'192.0.2.33','dstip':'192.0.2.10','dstport':'22'},
            'full_log':'Technical fixture only; password=fixture-secret token=fixture-token'}


class WazuhCollectionTests(unittest.TestCase):
    setUp=foundation_fixtures.PolicyIntegrationTests.setUp
    install=foundation_fixtures.PolicyIntegrationTests.install
    ingest=foundation_fixtures.PolicyIntegrationTests.ingest
    login=foundation_fixtures.PolicyIntegrationTests.login

    def prepare(self):
        self.install()
        with connection(self.url) as db:
            migrate(db)

    def collect(self,values=None):
        path=Path(self.tmp.name)/'technical-fixtures.jsonl'
        values=values if values is not None else [alert()]
        path.write_text(''.join(json.dumps(value)+'\n' for value in values),encoding='utf-8')
        with connection(self.url) as db:
            result=import_file(db,path,'UNIT TEST FIXTURE','Technical test reference only')
            incident=row(db,'SELECT id FROM incidents')['id'] if result['imported'] or result['recovered_raw'] or result['duplicates'] else None
        return result,incident,path

    def label(self,incident,kind='true_positive'):
        headers=self.login()
        return self.client.post('/api/ai/labels',headers=headers,json={
            'incident_id':incident,'label':kind,'verified':True,'reason':'Technical contract test only',
            'evidence':'UNIT-TEST-REFERENCE','event_group':'fixture-investigation',
            'verification_method':'manual_investigation'})

    def test_import_no_side_effects_and_duplicate_safe(self):
        self.prepare()
        with patch('requests.sessions.Session.request',side_effect=AssertionError('Network prohibited')), \
             patch('subprocess.run',side_effect=AssertionError('Firewall prohibited')):
            result,incident,path=self.collect()
            original_hash=file_digest(path)
            with connection(self.url) as db:
                second=import_file(db,path,'UNIT TEST FIXTURE','Technical test reference only')
                self.assertEqual(second['duplicates'],1)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],1)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_jobs')['n'],1)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM alert_provenance')['n'],1)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM blocked_ips')['n'],0)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incident_labels')['n'],0)
                value=row(db,'SELECT notified_at,responded_at,action FROM incidents')
                self.assertIsNone(value['notified_at'])
                self.assertIsNone(value['responded_at'])
                self.assertIn('no response',value['action'])
            self.assertEqual(original_hash,file_digest(path))
            self.assertEqual(result['imported'],1)

    def test_conflicting_id_never_overwrites_original(self):
        self.prepare()
        _,incident,path=self.collect()
        with connection(self.url) as db:
            before=row(db,'SELECT * FROM incidents')
            path.write_text(json.dumps({**alert(),'full_log':'different conflicting content'})+'\n')
            result=import_file(db,path,'conflict fixture','unit test only')
            self.assertEqual(result['rejected'],1)
            self.assertEqual(row(db,'SELECT * FROM incidents'),before)

    def test_source_changed_during_import_rolls_back_entire_file(self):
        self.prepare()
        path=Path(self.tmp.name)/'fixture.jsonl'
        path.write_text(json.dumps(alert())+'\n')
        with connection(self.url) as db:
            with patch('ml.import_wazuh.file_digest',side_effect=['first','changed']):
                with self.assertRaises(RuntimeError):
                    import_file(db,path,'unit test','unit test')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],0)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM wazuh_sources')['n'],0)

    def test_invalid_missing_and_simulation_are_rejected(self):
        self.prepare()
        values=[{**alert('missing-rule'),'rule':{}},{**alert('bad-time'),'timestamp':'yesterday'},
                {**alert('simulation'),'simulation':True},['not-an-object']]
        result,_,_=self.collect(values)
        self.assertEqual(result['rejected'],4)
        self.assertEqual(result['imported'],0)

    def test_optional_bad_ip_is_normalized_with_issue(self):
        self.prepare()
        value=alert()
        value['data']['srcip']='invalid-ip'
        result,_,_=self.collect([value])
        self.assertEqual(result['imported'],1)
        self.assertEqual(result['issues'][0]['code'],'optional_fields_normalized')
        with connection(self.url) as db:
            self.assertIsNone(row(db,'SELECT source_ip FROM incidents')['source_ip'])

    def test_indexer_array_and_malformed_jsonl_formats(self):
        self.prepare()
        path=Path(self.tmp.name)/'indexer.json'
        path.write_text(json.dumps({'hits':{'hits':[{'_source':alert()}]}},indent=2))
        with connection(self.url) as db:
            self.assertEqual(import_file(db,path,'unit test','unit test')['imported'],1)
        path=Path(self.tmp.name)/'lines.jsonl'
        path.write_text('not-json\n'+json.dumps(alert('second'))+'\n')
        with connection(self.url) as db:
            result=import_file(db,path,'unit test','unit test')
            self.assertEqual(result['imported'],1)
            self.assertEqual(result['rejected'],1)

    def test_recover_missing_raw_only_when_legacy_fields_match(self):
        incident=self.ingest(alert_id='legacy-fixture')
        self.prepare()
        value=alert('legacy-fixture','100020')
        value['timestamp']='2026-11-17T00:00:00+00:00'
        value['data']['srcip']='192.0.2.123'
        result,recovered,_=self.collect([value])
        self.assertEqual(result['recovered_raw'],1)
        self.assertEqual(recovered,incident)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],1)

    def test_admin_evidence_redacts_and_label_binds_checksum(self):
        self.prepare()
        _,incident,_=self.collect()
        self.assertEqual(self.client.get('/api/ai/evidence/'+incident).status_code,401)
        self.login()
        proof=self.client.get('/api/ai/evidence/'+incident)
        self.assertEqual(proof.status_code,200)
        self.assertNotIn('fixture-secret',json.dumps(proof.json))
        self.assertNotIn('fixture-token',json.dumps(proof.json))
        self.assertEqual(proof.json['context']['destination_ip'],'192.0.2.10')
        self.assertEqual(self.label(incident).status_code,201)
        with connection(self.url) as db:
            raw=row(db,'SELECT sha256 FROM raw_alerts')
            binding=row(db,'SELECT * FROM label_evidence')
            self.assertEqual(raw['sha256'],binding['raw_sha256'])
            exported=export_records(db,feature_version=FEATURE_VERSION_V2,include_context=True)
            self.assertEqual(len(exported),1)
            self.assertEqual(exported[0]['context']['source_ip'],'192.0.2.33')
            self.assertEqual(exported[0]['verified_by'],'admin')
            self.assertEqual(exported[0]['features']['agent_id'],'001')
            self.assertNotIn('192.0.2.33',json.dumps(exported[0]['features']))
        with self.client.session_transaction() as session:
            session['uid']='member'
        self.assertEqual(self.client.get('/api/ai/evidence/'+incident).status_code,403)
        details=self.client.get('/api/soc/incidents/'+incident).json
        self.assertEqual(details['labels'][0]['reviewer'],'admin')

    def test_unlabeled_one_class_and_uncertain_are_not_trainable(self):
        self.prepare()
        _,incident,_=self.collect()
        with connection(self.url) as db:
            self.assertEqual(export_records(db),[])
        self.label(incident)
        with connection(self.url) as db:
            status=inventory(db)
            self.assertEqual(status['exportable_tp'],1)
            self.assertEqual(status['exportable_fp'],0)
            self.assertFalse(status['can_attempt_split'])
        self.label(incident,'uncertain')
        with connection(self.url) as db:
            self.assertEqual(export_records(db),[])

    def test_corrupt_raw_is_not_labelable_or_exportable(self):
        self.prepare()
        _,incident,_=self.collect()
        self.assertEqual(self.label(incident).status_code,201)
        with connection(self.url) as db:
            with db:
                execute(db,"UPDATE raw_alerts SET payload='{}'")
            self.assertEqual(export_records(db),[])
        self.assertEqual(self.label(incident).status_code,409)

    def test_malformed_evidence_even_with_matching_hash_is_not_labelable(self):
        self.prepare()
        _,incident,_=self.collect()
        with connection(self.url) as db:
            with db:
                execute(db,'UPDATE raw_alerts SET payload=?,sha256=?',('{}',hashlib.sha256(b'{}').hexdigest()))
        self.assertEqual(self.label(incident).status_code,409)

    def test_invalid_incident_time_is_reported_and_excluded_from_export(self):
        self.prepare()
        _,incident,_=self.collect()
        self.assertEqual(self.label(incident).status_code,201)
        with connection(self.url) as db:
            with db:
                execute(db,"UPDATE incidents SET timestamp='invalid'")
            skipped={}
            self.assertEqual(export_records(db,report=skipped),[])
            self.assertEqual(skipped['invalid_incident_timestamp'],1)

    def test_prepare_backup_preserves_original_and_refuses_overwrite(self):
        from ml.prepare_copy import prepare
        target=Path(self.tmp.name)/'fresh-copy.db'
        source=Path(self.url.removeprefix('sqlite:///'))
        before=hashlib.sha256(source.read_bytes()).hexdigest()
        result=prepare(source,target,migrate=True)
        self.assertEqual(result['source_sha256_before'],result['source_sha256_after'])
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),before)
        with self.assertRaises(ValueError):
            prepare(source,target)

    def test_training_status_does_not_claim_legacy_incidents_are_verified(self):
        self.ingest()
        self.login()
        response=self.client.get('/api/ai/training/status')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['incidents'],1)
        self.assertEqual(response.json['raw_alerts'],0)
        self.assertEqual(response.json['exportable_tp'],0)
        self.assertFalse(response.json['can_attempt_split'])

    def test_readonly_connection_cannot_modify_source(self):
        before=hashlib.sha256(Path(self.url.removeprefix('sqlite:///')).read_bytes()).hexdigest()
        with connection(self.url,readonly=True) as db:
            inventory(db)
            with self.assertRaises(sqlite3.OperationalError):
                execute(db,"UPDATE incidents SET status='false_positive'")
        after=hashlib.sha256(Path(self.url.removeprefix('sqlite:///')).read_bytes()).hexdigest()
        self.assertEqual(before,after)


class FeatureV2Tests(unittest.TestCase):
    def test_structured_and_bearer_log_redaction(self):
        from ml.evidence import redact
        structured=json.dumps({'password':'fixture-json-secret','headers':{'Authorization':'Bearer fixture-header-secret'}})
        value=redact(structured)
        self.assertNotIn('fixture-json-secret',value)
        self.assertNotIn('fixture-header-secret',value)
        self.assertNotIn('fixture-bearer-secret',redact('Authorization: Bearer fixture-bearer-secret'))

    def test_wazuh_context_offset_and_missing_values(self):
        value=context(alert())
        self.assertEqual(value['timestamp'],'2026-11-17T00:00:00+00:00')
        self.assertEqual(value['event_type'],'authentication_failed')
        self.assertIsNone(context({})['timestamp'])

    def test_v1_compatibility_and_v2_semantics(self):
        original=extract(alert())
        extended=extract(alert(),FEATURE_VERSION_V2)
        self.assertNotIn('agent_id',original)
        self.assertEqual(extended['agent_id'],'001')
        self.assertEqual(extended['destination_present'],1)
        self.assertEqual(extended['timestamp_present'],1)
        suricata=alert()
        suricata['data']={'src_ip':'192.0.2.33','dest_ip':'192.0.2.10','event_type':'alert'}
        self.assertEqual(extract({'_source':suricata},FEATURE_VERSION_V2)['source_present'],1)

    def test_inference_uses_approved_model_feature_version(self):
        class Pipeline:
            classes_=['false_positive','true_positive']
            def predict_proba(self,features):
                if features[0]['agent_id']!='001':
                    raise ValueError('Wrong feature contract')
                return [[.03,.97]]
        with patch('ai.engine.load_approved',return_value={'pipeline':Pipeline(),'confidence_calibrated':True}):
            result=analyze(alert(),{'id':'technical-contract-only','feature_version':FEATURE_VERSION_V2,
                                   'metadata':json.dumps({'confidence_calibrated':True})})
        self.assertEqual(result['feature_version'],FEATURE_VERSION_V2)
        self.assertEqual(result['verdict'],'suspected_true_positive')
        self.assertEqual(result['confidence'],.97)
        self.assertEqual(result['mode'],'shadow')

    @unittest.skipUnless(importlib.util.find_spec('sklearn') and importlib.util.find_spec('joblib'),
                         'ML dependencies absent; v2 technical-library training not executed')
    def test_v2_real_library_pipeline_technical_only(self):
        import test_ml
        from ml.train import train
        from ml.evaluate import evaluate
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            paths=[]
            for name,count,date in [('train',20,'2026-01-01T00:00:00+00:00'),('validation',6,'2026-02-01T00:00:00+00:00'),('test',6,'2026-03-01T00:00:00+00:00')]:
                values=test_ml.records('technical-'+name,count,date)
                for record in values:
                    sample=alert(record['incident_id'])
                    sample['timestamp']=date
                    record['features']=extract(sample,FEATURE_VERSION_V2)
                    record['feature_version']=FEATURE_VERSION_V2
                paths.append(test_ml.write(root/(name+'.jsonl'),values))
            metadata=train(paths[0],root/'models','technical-only-v2',paths[1])
            self.assertTrue(metadata['technical_only'])
            self.assertEqual(metadata['feature_version'],FEATURE_VERSION_V2)
            self.assertIn('f1_tp',evaluate(paths[2],root/'models','technical-only-v2'))
