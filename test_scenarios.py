"""Synthetic transport fixtures ONLY, isolated SQLite and mocked external services."""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import test_policy as fixtures
from db import connection,row,rows
from scenarios import configured_rules,LEGACY_RULES
from ai.features import normalize
from ai_worker import run_once


class ScenarioTests(unittest.TestCase):
    login=fixtures.PolicyIntegrationTests.login
    install=fixtures.PolicyIntegrationTests.install

    def setUp(self):
        fixtures.PolicyIntegrationTests.setUp(self)
        self.config={'MINISOC_EXTENDED_SCENARIOS_ENABLED':'1',
            'MINISOC_READY_SCENARIOS':','.join('K'+str(n) for n in range(5,11)),
            'MINISOC_SCENARIO_RULE_IDS':json.dumps({'K'+str(n):[str(990000+n)] for n in range(5,11)})}
        self.env=patch.dict(os.environ,self.config)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.post=patch('app.requests.post').start()
        self.get=patch('app.requests.get').start()
        self.firewall=patch('app.subprocess.run').start()
        self.addCleanup(patch.stopall)

    def alert(self,n=5):
        return {'id':'synthetic-only-'+str(n),'rule':{'id':str(990000+n),'level':12},
            'agent':{'id':'fixture-agent','name':'test-only'},
            'data':{'src_ip':'192.0.2.9','dest_ip':'192.0.2.10','event_type':'fixture'},
            'timestamp':'2026-11-17T01:00:00+00:00','simulation':True}

    def send(self,alert):
        return self.client.post('/api/ingest',json=alert,headers={'X-Ingest-Key':'test-policy-ingest'})

    def test_flag_off_readiness_and_unknown_rules_are_rejected(self):
        for cfg in ({'MINISOC_EXTENDED_SCENARIOS_ENABLED':'0'}, {'MINISOC_READY_SCENARIOS':''},
                    {'MINISOC_SCENARIO_RULE_IDS':'{}'}, {'MINISOC_SCENARIO_RULE_IDS':'bad'}):
            with patch.dict(os.environ,cfg):
                self.assertIn(self.send(self.alert()).status_code,(400,503))
        self.assertEqual(self.send({**self.alert(),'rule':{'id':'not-confirmed'}}).status_code,400)
        self.assertEqual(self.send({**self.alert(),'scenario':'K1'}).status_code,400)
        self.assertEqual(self.client.post('/api/ingest',json=self.alert()).status_code,401)
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],0)

    def test_k5_k10_persist_evidence_without_ai_migration_and_deduplicate(self):
        self.login()
        for n in range(5,11):
            alert=self.alert(n)
            response=self.send(alert)
            self.assertEqual(response.status_code,201)
            self.assertEqual(response.json['action'],'Alert only')
            self.assertEqual(self.send(alert).json['status'],'duplicate')
            details=self.client.get('/api/soc/incidents/'+response.json['id']).json
            self.assertEqual(details['incident']['scenario'],'K'+str(n))
            self.assertEqual(details['evidence_context']['agent_id'],'fixture-agent')
            self.assertEqual(details['evidence_context']['destination_ip'],'192.0.2.10')
            self.assertEqual(self.client.get('/api/evidence/'+response.json['id']).json['payload'],json.dumps(alert,ensure_ascii=False,sort_keys=True))
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],6)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM incident_evidence')['n'],6)
        self.post.assert_not_called(); self.get.assert_not_called(); self.firewall.assert_not_called()

    def test_missing_and_malformed_optional_fields_do_not_crash(self):
        for n,extra in enumerate(({}, {'agent':[], 'data':'invalid'}, {'rule':{'id':'990005','level':'bad'},'source_ip':[]})):
            alert={'id':'optional-'+str(n),'rule':{'id':'990005'},**extra}
            self.assertEqual(self.send(alert).status_code,201)
        for body in ([1], 'not-an-alert', {'rule':[]}):
            self.assertEqual(self.send(body).status_code,400)

    def test_catalog_counts_filters_and_no_fabricated_predictions(self):
        self.assertEqual(self.client.get('/api/scenarios').status_code,401)
        self.login()
        catalog=self.client.get('/api/scenarios').json['scenarios']
        self.assertEqual(len(catalog),10)
        self.assertTrue(all(v['count']==0 for v in catalog))
        recent_timestamp = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.send({**self.alert(10), 'timestamp': recent_timestamp.isoformat()})
        result=self.client.get('/api/soc/analysis?scenario=K10&incident_status=active').json
        self.assertEqual(result['total'],1)
        self.assertFalse(result['incidents'][0]['ai']['prediction_available'])
        self.assertIsNone(result['incidents'][0]['ai']['confidence'])
        self.assertEqual(self.client.get('/api/soc/analysis?scenario=K1').json['total'],0)
        result=self.client.get('/api/incidents').json['incidents']
        self.assertEqual(result[0]['scenario'],'K10')
        self.assertEqual(self.client.get('/api/stats').json['total_alerts'],1)

    def test_extended_raw_jobs_worker_policy_and_ai_unavailable(self):
        self.install()
        for n in range(5,11):
            self.assertEqual(normalize(self.alert(n))['scenario'],'K'+str(n))
            self.assertEqual(self.send(self.alert(n)).status_code,201)
            self.assertEqual(self.send(self.alert(n)).json['status'],'duplicate')
        for _ in range(6):
            self.assertTrue(run_once(self.url))
        with connection(self.url) as db:
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM raw_alerts')['n'],6)
            self.assertEqual(row(db,'SELECT COUNT(*) AS n FROM ai_jobs')['n'],6)
            self.assertTrue(all(v['status']=='completed' for v in rows(db,'SELECT status FROM ai_jobs')))
            self.assertTrue(all(v['analysis_status']=='unavailable' for v in rows(db,'SELECT analysis_status FROM ai_assessments')))
            self.assertFalse(any(v['decision']=='dashboard_only' for v in rows(db,'SELECT decision FROM notification_policy_decisions')))
        self.post.assert_not_called(); self.firewall.assert_not_called()

    def test_config_cannot_override_legacy_or_share_rule_ids(self):
        self.assertEqual(configured_rules({}),LEGACY_RULES)
        for mapping in ({'K1':['990005']},{'K5':['100011']},{'K5':['990005'],'K6':['990005']}, {'K5':['abc']}):
            with self.assertRaises(ValueError):
                configured_rules({**self.config,'MINISOC_SCENARIO_RULE_IDS':json.dumps(mapping)})

    def test_bad_extended_configuration_keeps_legacy_ingest_and_features(self):
        with patch.dict(os.environ,{'MINISOC_SCENARIO_RULE_IDS':'invalid-json'}):
            for n,rule in enumerate(LEGACY_RULES):
                alert={'id':'legacy-'+str(n),'rule':{'id':rule}}
                self.assertEqual(self.send(alert).status_code,201)
                self.assertEqual(normalize(alert)['scenario'],LEGACY_RULES[rule])

    def test_extended_alert_uses_existing_telegram_once_without_ai_suppression(self):
        self.app.config.update(TELEGRAM_BOT_TOKEN='fixture-token',TELEGRAM_ALERT_CHAT_ID='fixture-chat')
        self.post.return_value.json.return_value={'ok':True,'result':{'message_id':1}}
        alert=self.alert()
        alert['severity']='low'
        self.assertEqual(self.send(alert).status_code,201)
        self.assertEqual(self.send(alert).json['status'],'duplicate')
        self.assertEqual(self.post.call_count,1)
        self.assertIn('Mini-SOC K5',self.post.call_args.kwargs['json']['text'])
        self.firewall.assert_not_called()

    def test_forwarder_allowlist_requires_all_three_gates(self):
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'wazuh'))
        from forward_alerts import forward_once
        alerts=Path(self.tmp.name)/'alerts.json'
        state=Path(self.tmp.name)/'offset.json'
        alerts.write_text(json.dumps(self.alert())+'\n',encoding='utf-8')
        self.assertEqual(forward_once(alerts,state,'http://test.invalid','test-key'),1)
        self.assertEqual(forward_once(alerts,state,'http://test.invalid','test-key'),0)
        self.assertEqual(self.post.call_count,1)
        with patch.dict(os.environ,{'MINISOC_EXTENDED_SCENARIOS_ENABLED':'0'}):
            self.assertEqual(forward_once(alerts,Path(self.tmp.name)/'off.json','http://test.invalid','test-key'),0)
