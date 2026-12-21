"""Technical fixtures are segregated and never evidence of real SOC accuracy."""
import importlib.util
import json
import tempfile
import unittest
import hashlib
from pathlib import Path
from ai.features import FEATURE_VERSION,extract
from ml.common import load_dataset
from ml.split_dataset import split
import test_policy as policy_fixtures
from db import connection,execute,row
from ml.registry import rollback,approve


def records(prefix,count=20,date='2026-01-01T00:00:00+00:00'):
    return [{'incident_id':f'{prefix}-{label}-{i}','label_id':f'label-{prefix}-{label}-{i}',
             'event_group':f'{prefix}-{i}','timestamp':date,'label':label,
             'label_source':'human_verified','dataset_kind':'technical_fixture','feature_version':FEATURE_VERSION,
             'features':extract({'rule':{'id':'100011' if label=='true_positive' else '100020'}})}
            for label in ('true_positive','false_positive') for i in range(count)]


def write(path,values):
    path.write_text(''.join(json.dumps(v)+'\n' for v in values),encoding='utf-8')
    return path


class DatasetValidationTests(unittest.TestCase):
    def test_clean_schema_and_reject_bad_features(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'fixture.jsonl'
            data=records('fixture',1)
            write(p,data)
            self.assertEqual(len(load_dataset(p)[0]),2)
            for change in ({'hour':None},{'rule_level':float('nan')},{'source_global':True},{'severity':'unknown'}):
                invalid=[{**data[0],'features':{**data[0]['features'],**change}},data[1]]
                write(p,invalid)
                with self.assertRaises(ValueError):
                    load_dataset(p)

    def test_duplicate_incident_and_label_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'fixture.jsonl'
            data=records('fixture',1)
            for field in ('incident_id','label_id'):
                write(p,[data[0],{**data[1],field:data[0][field]}])
                with self.assertRaises(ValueError):
                    load_dataset(p)

    def test_three_way_split_preserves_groups_and_time(self):
        data=[]
        for day in range(1,11):
            data+=records(f'group-{day}',1,f'2026-01-{day:02d}T00:00:00+00:00')
        parts=split(data)
        self.assertEqual([len(part) for part in parts],[12,4,4])
        groups=[{r['event_group'] for r in part} for part in parts]
        self.assertFalse(groups[0]&groups[1] or groups[1]&groups[2] or groups[0]&groups[2])

    def test_overlapping_groups_refuse_split(self):
        data=[]
        for group in range(10):
            data+=records(str(group),1)
        with self.assertRaises(ValueError):
            split(data)

    def test_validation_overlap_rejected_before_training(self):
        from ml.train import train
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            trainfile=write(root/'train.jsonl',records('same'))
            validation=write(root/'validation.jsonl',records('same',5,'2026-02-01T00:00:00+00:00'))
            with self.assertRaises(ValueError):
                train(trainfile,root/'models','must-not-train',validation)
            self.assertFalse((root/'models').exists())

    @unittest.skipUnless(importlib.util.find_spec('sklearn') and importlib.util.find_spec('joblib'),
                         'ML dependencies unavailable; calibrated training not executed')
    def test_real_library_calibrated_pipeline_technical_fixture_only(self):
        from ml.train import train
        from ml.evaluate import evaluate
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            trainfile=write(root/'train.jsonl',records('technical-train'))
            validation=write(root/'validation.jsonl',records('technical-validation',6,'2026-02-01T00:00:00+00:00'))
            test=write(root/'test.jsonl',records('technical-test',6,'2026-03-01T00:00:00+00:00'))
            metadata=train(trainfile,root/'models','technical-only',validation)
            self.assertTrue(metadata['confidence_calibrated'])
            self.assertTrue(metadata['technical_only'])
            report=evaluate(test,root/'models','technical-only')
            for field in ('f1_tp','false_negative_rate','false_positive_rate','brier_score','expected_calibration_error'):
                self.assertIn(field,report)
            self.assertFalse(report['suppression_enabled'])


class RegistrySafetyTests(unittest.TestCase):
    setUp=policy_fixtures.PolicyIntegrationTests.setUp
    install=policy_fixtures.PolicyIntegrationTests.install

    def test_explicit_rollback_requires_previously_approved_model(self):
        self.install()
        root=Path(self.tmp.name)
        artifact=root/'retired.joblib'
        artifact.write_bytes(b'technical-registry-fixture-not-a-trained-model')
        checksum=hashlib.sha256(artifact.read_bytes()).hexdigest()
        with connection(self.url) as db:
            with db:
                execute(db,'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                        ('old','random_forest',FEATURE_VERSION,artifact.name,checksum,json.dumps({'evaluation':{'technical_fixture':True}}),
                         'retired','admin','2026-01-01','2026-01-01'))
            with self.assertRaises(ValueError):
                rollback(db,root,'old','member','test')
            rollback(db,root,'old','admin','Explicit registry unit test only')
        with connection(self.url) as db:
            self.assertEqual(row(db,"SELECT status FROM model_versions WHERE id='old'")['status'],'approved')

    def test_technical_fixture_cannot_be_approved_for_deployment(self):
        self.install()
        root=Path(self.tmp.name)
        artifact=root/'fixture.joblib'
        artifact.write_bytes(b'technical-only-not-trained')
        checksum=hashlib.sha256(artifact.read_bytes()).hexdigest()
        evaluation=root/'eval.json'
        evaluation.write_text(json.dumps({'model_id':'fixture','model_sha256':checksum,'dataset_sha256':'holdout','holdout_checked':True}))
        with connection(self.url) as db:
            with db:
                execute(db,'INSERT INTO model_versions VALUES (?,?,?,?,?,?,?,?,?,?)',
                        ('fixture','random_forest',FEATURE_VERSION,artifact.name,checksum,
                         json.dumps({'technical_only':True,'training_dataset_sha256':'train'}),'candidate',None,None,'2026-01-01'))
            with self.assertRaises(ValueError):
                approve(db,root,'fixture',evaluation,'admin','Must never deploy fixture')
