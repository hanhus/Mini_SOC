"""Disposable database contracts only; never creates labels in production."""
import json
from pathlib import Path
import unittest
import test_policy as fixture
from db import connection,execute,row,rows
from migrations.all_ai import migrate_all
from migrations.incident_investigations import migrate
from ml.export_dataset import export_records


class InvestigationTests(unittest.TestCase):
    setUp=fixture.PolicyIntegrationTests.setUp
    ingest=fixture.PolicyIntegrationTests.ingest
    login=fixture.PolicyIntegrationTests.login

    def historical(self):
        incident=self.ingest()
        with connection(self.url) as db:
            before=rows(db,'SELECT * FROM incidents')
            migrate_all(db)
            migrate_all(db)
            self.assertEqual(before,rows(db,'SELECT * FROM incidents'))
            self.assertEqual([v['version'] for v in rows(db,'SELECT version FROM ai_schema_versions ORDER BY version')],[1,2,3,4,5])
        return incident

    def payload(self):
        return dict(event_group='unit-test-investigation',evidence_ref='UNIT-TEST-REFERENCE',
                    evidence_content='Technical fixture review only; password=fixture-secret',
                    label='true_positive',verified=True,reason='Analyst-reviewed technical contract only')

    def test_historical_label_persists_without_fabricated_raw_or_training_samples(self):
        incident=self.historical(); headers=self.login()
        response=self.client.post('/api/ai/investigations/'+incident,json=self.payload(),headers=headers)
        self.assertEqual(response.status_code,201)
        self.assertFalse(response.json['training_eligible'])
        self.assertEqual(self.client.post('/api/ai/investigations/'+incident,json=self.payload(),headers=headers).status_code,200)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM investigation_findings')['n'],1)
            for table in ('raw_alerts','ai_jobs','incident_labels','ai_assessments'):
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM '+table)['n'],0)
            self.assertEqual(export_records(db),[])
            migrate_all(db)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM investigation_findings')['n'],1)
        detail=self.client.get('/api/soc/incidents/'+incident).json
        self.assertEqual(detail['labels'][0]['label_scope'],'investigation_only')
        self.assertEqual(detail['labels'][0]['reviewer'],'admin')
        self.assertEqual(detail['assessment_history'],[])
        proof=self.client.get('/api/ai/investigations/'+incident).json['sessions'][0]['evidence'][0]
        self.assertTrue(proof['checksum_valid'])
        self.assertFalse(proof['external_checksum_verified'])
        self.assertNotIn('fixture-secret',proof['content'])
        labels=self.client.get('/api/ai/labels/'+incident).json['labels']
        self.assertEqual(len(labels),1)
        analysis=self.client.get('/api/soc/analysis').json
        self.assertEqual(analysis['incidents'][0]['human_label']['label'],'true_positive')

    def test_admin_csrf_explicit_verification_and_evidence_are_required(self):
        incident=self.historical(); url='/api/ai/investigations/'+incident
        self.assertEqual(self.client.get(url).status_code,401)
        # Existing global CSRF guard runs before authentication for mutations.
        self.assertEqual(self.client.post(url,json=self.payload()).status_code,403)
        headers=self.login()
        self.assertEqual(self.client.post(url,json=self.payload()).status_code,403)
        for change in ({'verified':False},{'evidence_content':''},{'external_sha256':'not-a-hash'},{'label':'TP'}):
            self.assertEqual(self.client.post(url,json={**self.payload(),**change},headers=headers).status_code,400)
        with self.client.session_transaction() as session:
            session['uid']='member'
        self.assertEqual(self.client.get(url).status_code,403)
        self.assertEqual(self.client.post(url,json=self.payload(),headers=headers).status_code,403)

    def test_notes_without_finding_and_append_only_label_revisions(self):
        incident=self.historical(); headers=self.login(); body=self.payload()
        note={k:v for k,v in body.items() if k not in ('label','verified','reason')}
        self.assertEqual(self.client.post('/api/ai/investigations/'+incident,json=note,headers=headers).status_code,201)
        self.assertEqual(self.client.get('/api/ai/labels/'+incident).json['labels'],[])
        for label in ('true_positive','uncertain','false_positive'):
            response=self.client.post('/api/ai/labels',json={**body,'review_scope':'investigation','incident_id':incident,'label':label},headers=headers)
            self.assertEqual(response.status_code,201)
        self.assertEqual(len(self.client.get('/api/ai/labels/'+incident).json['labels']),3)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT status FROM incidents')['status'],'active')
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n'],0)

    def test_failed_audit_rolls_back_whole_review(self):
        from ai.investigations import create_review
        incident=self.historical()
        with self.app.test_request_context():
            from flask import g
            g.user={'id':'admin','role':'admin'}
            with connection(self.url) as db:
                def broken(*args):
                    raise RuntimeError('unit-test audit failure')
                with self.assertRaises(RuntimeError):
                    create_review(db,incident,self.payload(),broken)
                self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM investigation_sessions')['n'],0)

    def test_migration_requires_prior_versions_and_missing_schema_is_safe(self):
        incident=self.ingest(); self.login()
        self.assertFalse(self.client.get('/api/soc/incidents/'+incident).json['investigations_schema_ready'])
        self.assertEqual(self.client.get('/api/ai/investigations/'+incident).status_code,503)
        with connection(self.url) as db:
            with self.assertRaises(ValueError):
                migrate(db)
