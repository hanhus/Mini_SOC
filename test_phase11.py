"""Read-only tests against existing local evidence; creates no alert/label fixtures."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from db import connection,row
from ml.phase11_readiness import inspect,write_review

SOURCE=Path(__file__).resolve().parent/'minisoc.db'


@unittest.skipUnless(SOURCE.is_file(),'Local source SQLite not present')
class ReadinessAuditTests(unittest.TestCase):
    def test_audit_is_readonly_and_counts_match_actual_database(self):
        before=hashlib.sha256(SOURCE.read_bytes()).hexdigest()
        with connection('sqlite:///'+str(SOURCE),readonly=True) as db:
            self.assertEqual(db.execute('PRAGMA query_only').fetchone()[0],1)
            report,records=inspect(db)
            self.assertEqual(report['incidents'],row(db,'SELECT COUNT(*) AS n FROM incidents')['n'])
        self.assertEqual(sum(report['scenarios'].values()),len(records))
        self.assertEqual(report['verified_tp']+report['verified_fp']+report['unverified'],len(records))
        self.assertEqual(before,hashlib.sha256(SOURCE.read_bytes()).hexdigest())

    def test_missing_raw_never_becomes_verified_or_fabricated_features(self):
        with connection('sqlite:///'+str(SOURCE),readonly=True) as db:
            _,records=inspect(db)
        for record in records:
            self.assertNotIn('features',record)
            if not record['raw_json_present']:
                self.assertEqual(record['review_status'],'UNVERIFIED')
                self.assertFalse(record['features_ready'])
                self.assertIsNone(record['raw_agent_id'])
                self.assertIsNone(record['verification_label_id'])

    def test_review_export_uses_fresh_files_and_preserves_source(self):
        before=hashlib.sha256(SOURCE.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            output=Path(folder)/'review'
            report=write_review(SOURCE,output)
            records=[json.loads(line) for line in (output/'incident-review.jsonl').read_text(encoding='utf-8').splitlines()]
            self.assertEqual(len(records),report['incidents'])
            self.assertFalse(report['training_performed'])
            with self.assertRaises(ValueError):
                write_review(SOURCE,output)
        self.assertEqual(before,hashlib.sha256(SOURCE.read_bytes()).hexdigest())
