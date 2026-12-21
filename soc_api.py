"""Authenticated dashboard read models. No raw logs, credentials or artifact paths."""
import json
import time
from collections import Counter
from flask import g,jsonify,request
from db import ai_ready,row,rows,execute
from notifications.outbox import installed
from notifications.gmail import config_from_env
from ai.dashboard import csv_summary,approved_registry,present_assessment
from scenarios import CATALOG,configured_rules


def register_routes(app,db,authenticated,admin_only):
    @app.get('/api/admin/runtime-db')
    @admin_only
    def runtime_database():
        import os
        import sqlite3
        from pathlib import Path
        active=db()
        if isinstance(active,sqlite3.Connection):
            main=next(dict(v) for v in active.execute('PRAGMA database_list') if dict(v)['name']=='main')
            identity=dict(engine='sqlite',file=str(Path(main['file']).resolve()) if main['file'] else ':memory:')
        else:
            identity=dict(engine='postgresql',database=row(active,'SELECT current_database() AS name')['name'])
        from migrations.incident_investigations import ready as investigations_ready
        return jsonify(pid=os.getpid(),database=identity,incidents=row(active,'SELECT COUNT(*) AS n FROM incidents')['n'],
                       schema_versions=[v['version'] for v in rows(active,'SELECT version FROM ai_schema_versions ORDER BY version')] if ai_ready(active) else [],
                       investigations_schema_ready=investigations_ready(active),ai_mode='shadow',policy_mode='shadow')

    @app.get('/api/ready')
    def readiness_probe():
        try:
            row(db(),'SELECT id FROM incidents LIMIT 1')
            return jsonify(status='ready'),200
        except Exception:
            app.logger.warning('Readiness check failed; database unavailable')
            return jsonify(status='unavailable'),503

    @app.get('/api/scenarios')
    @authenticated
    def scenario_catalog():
        import os
        error=None
        try:
            routing=configured_rules({**os.environ,**{k:v for k,v in app.config.items() if k.startswith('MINISOC_')}})
        except (ValueError,TypeError):
            from scenarios import LEGACY_RULES
            routing=LEGACY_RULES
            error='Scenario configuration invalid; extended ingest disabled'
        counts={v['scenario']:v['count'] for v in rows(db(),'SELECT scenario,COUNT(*) AS count FROM incidents GROUP BY scenario')}
        return jsonify(scenarios=[dict(code=v['code'],vi=v['vi'],en=v['en'],
            enabled=v['code'] in routing.values(),rule_ids=[r for r,c in routing.items() if c==v['code']],
            count=counts.get(v['code'],0)) for v in CATALOG],mode='shadow',configuration_error=error)

    def page():
        return max(1,request.args.get('page',1,type=int)),min(100,max(1,request.args.get('per_page',25,type=int)))

    def notifications(incident=None):
        if not installed(db()):
            p,size=page()
            where=' WHERE id=?' if incident else ''
            params=(incident,) if incident else ()
            total=row(db(),'SELECT COUNT(*) AS n FROM incidents'+where,params)['n']
            legacy=rows(db(),'SELECT id,created_at,notified_at FROM incidents'+where+' ORDER BY created_at DESC,id LIMIT ? OFFSET ?',(*params,size,(p-1)*size))
            for item in legacy:
                observed=row(db(),"SELECT detail FROM audit_log WHERE subject=? AND action='telegram_alert_result' ORDER BY created_at DESC,id DESC LIMIT 1",(item['id'],))
                item['unconfirmed']=bool(observed and observed['detail']=='unconfirmed')
            return dict(notifications=[dict(id='legacy-telegram-'+item['id'],incident_id=item['id'],channel='telegram',
                event='incident_created',status='legacy_sent' if item['notified_at'] else 'legacy_unconfirmed' if item['unconfirmed'] else 'legacy_unknown',
                mode='legacy',proposed_decision='not_evaluated',attempts=None,max_attempts=None,
                attempt_history_available=False,derived_legacy=True,sent_at=item['notified_at'],
                created_at=item['created_at']) for item in legacy],total=total,page=p,
                total_pages=(total+size-1)//size,mode='shadow',source='legacy_incidents',schema_ready=False)
        clause=' WHERE incident_id=?' if incident else ''
        values=(incident,) if incident else ()
        p,size=page()
        missing="NOT EXISTS (SELECT 1 FROM notification_outbox o WHERE o.incident_id=i.id AND o.channel='telegram')"
        legacy_where=' WHERE '+missing+(' AND i.id=?' if incident else '')
        total=(row(db(),'SELECT COUNT(*) AS n FROM notification_outbox'+clause,values)['n']
               +row(db(),'SELECT COUNT(*) AS n FROM incidents i'+legacy_where,values)['n'])
        columns='id,incident_id,channel,event,status,mode,proposed_decision,attempts,max_attempts,available_at,created_at,updated_at,sent_at'
        if g.user['role']=='admin':
            columns+=',last_error'
        observed="(SELECT detail FROM audit_log a WHERE a.subject=i.id AND a.action='telegram_alert_result' ORDER BY a.created_at DESC,a.id DESC LIMIT 1)"
        legacy_columns=("'legacy-telegram-'||i.id,i.id,'telegram','incident_created',"
            +"CASE WHEN i.notified_at IS NOT NULL THEN 'legacy_sent' WHEN "+observed+"='unconfirmed' THEN 'legacy_unconfirmed' ELSE 'legacy_unknown' END,"
            +"'legacy','not_evaluated',NULL,NULL,NULL,i.created_at,i.created_at,i.notified_at")
        if g.user['role']=='admin':
            legacy_columns+=',NULL'
        combined=('SELECT '+columns+',0 AS derived_legacy FROM notification_outbox'+clause
                  +' UNION ALL SELECT '+legacy_columns+',1 AS derived_legacy FROM incidents i'+legacy_where)
        items=rows(db(),'SELECT * FROM ('+combined+') combined ORDER BY created_at DESC,id LIMIT ? OFFSET ?',(*values,*values,size,(p-1)*size))
        for item in items:
            item['derived_legacy']=bool(item['derived_legacy'])
            item['attempt_history_available']=not item['derived_legacy']
            if item['channel']=='telegram':
                delivery=row(db(),"""SELECT status,ml_state,sent_at,attempts,error_code
                    FROM telegram_ai_delivery WHERE incident_id=?""",(item['incident_id'],))
                if delivery:
                    item.update(status=delivery['status'],mode='ai_controlled',sent_at=delivery['sent_at'],
                                attempts=delivery['attempts'],max_attempts=3,
                                proposed_decision=delivery['ml_state'] or 'not_evaluated',
                                derived_legacy=False,attempt_history_available=False)
                    if g.user['role']=='admin':
                        item['last_error']=delivery['error_code']
                elif item['status']=='legacy_unknown':
                    observed = row(db(), """SELECT detail FROM audit_log
                        WHERE subject=? AND action='telegram_alert_result'
                        ORDER BY created_at DESC,id DESC LIMIT 1""", (item['incident_id'],))
                    if observed and observed['detail']=='unconfirmed':
                        item['status'] = 'legacy_unconfirmed'
        return dict(notifications=items,total=total,page=p,total_pages=(total+size-1)//size,mode='shadow')

    @app.get('/api/notifications/status')
    @authenticated
    def notification_status():
        from ai.rf_dashboard import baseline
        from notifications.policy import load_config
        from notifications.routing import reviewed_model
        from notifications.status import gmail_status, worker
        active = db()
        cfg = config_from_env()
        policy = load_config()
        ready = installed(active)
        smtp = gmail_status(active, cfg)
        ai = worker(active, 'ai')
        telegram_worker = worker(active, 'telegram_ai', max_age=15)
        configured = bool(app.config['TELEGRAM_BOT_TOKEN'] and app.config['TELEGRAM_ALERT_CHAT_ID'])
        staging = bool(configured and ready)
        telegram = dict(configured=configured, checks_ai_before_send=staging,
                        staged_scope='all' if staging else None,
                        worker_recent=bool(telegram_worker and telegram_worker['recent']))
        model = baseline()
        approved = approved_registry(active, app.config['AI_MODEL_ROOT'])
        reviewed = reviewed_model(active, app.config['AI_MODEL_ROOT']) if approved else None
        inference = dict(mode='shadow', experimental_version=model['version'] if model else None,
                         experimental_available=bool(model and model['available']),
                         experimental_running=bool(model and model['available'] and ai and ai['recent']
                                                   and ai['state']=='experimental_shadow'),
                         approved_model_available=bool(approved), active_model_eligible=bool(reviewed),
                         active_filtering_enabled=bool(policy.active and reviewed and ready),
                         active_operator_approved=policy.active_approved)
        return jsonify(schema_ready=ready, gmail_enabled=smtp['enabled'], gmail_mode=smtp['mode'],
                       real_send_authorized=cfg.allow_real_send,
                       telegram_mode='ai_controlled' if staging else 'legacy_direct',ai_mode='shadow',
                       gmail=smtp, telegram=telegram, ai=inference,
                       channels=rows(active,'SELECT channel,status,COUNT(*) AS count FROM notification_outbox GROUP BY channel,status') if ready else [])

    @app.get('/api/notifications/summary')
    @authenticated
    def notification_summary():
        from notifications.policy import load_config
        from notifications.routing import APPROVED_FP, EXPERIMENTAL_FP, reviewed_model
        from notifications.store import ready as policy_ready
        from notifications.status import experimental_fp_summary
        config = load_config()
        active_policy = config.active
        outbox = installed(db())
        gmail = rows(db(), """SELECT incident_id,status,mode FROM notification_outbox
            WHERE channel='gmail' AND event='incident_created'""") if outbox else []
        channels = [dict(channel='gmail', status=status, count=count)
                    for status, count in Counter(item['status'] for item in gmail).items()]
        legacy = rows(db(), """SELECT i.id,i.notified_at,d.status,
            (SELECT detail FROM audit_log a WHERE a.subject=i.id AND a.action='telegram_alert_result'
             ORDER BY a.created_at DESC,a.id DESC LIMIT 1) AS observed FROM incidents i
             LEFT JOIN telegram_ai_delivery d ON d.incident_id=i.id""")
        counts = Counter(v['status'] or ('legacy_sent' if v['notified_at'] else 'legacy_unconfirmed'
                         if v['observed']=='unconfirmed' else 'legacy_unknown') for v in legacy)
        channels.extend(dict(channel='telegram',status=status,count=count) for status,count in counts.items())
        latest = []
        if policy_ready(db()):
            latest = rows(db(), """SELECT p.incident_id,p.decision,p.payload FROM notification_policy_decisions p
                WHERE NOT EXISTS (SELECT 1 FROM notification_policy_decisions newer WHERE newer.incident_id=p.incident_id
                AND (newer.created_at>p.created_at OR (newer.created_at=p.created_at AND newer.id>p.id)))""")
        candidates = {item['incident_id'] for item in latest if item['decision']=='dashboard_only'
                      and set(json.loads(item['payload']).get('reason_codes', [])) & {APPROVED_FP, EXPERIMENTAL_FP}}
        proposals = [dict(decision=decision, count=count)
                     for decision,count in Counter(item['decision'] for item in latest).items()]
        projected = dict(incidents=len(candidates),
                         telegram=sum(v['id'] in candidates and bool(v['status'] or v['notified_at']
                                      or v['observed']=='unconfirmed') for v in legacy),
                         gmail=sum(item['incident_id'] in candidates and item['mode']=='smtp'
                                   and item['status']!='disabled' for item in gmail))
        return jsonify(mode='active' if active_policy else 'shadow',
                       live_filtering_enabled=bool(active_policy and outbox and reviewed_model(db(),app.config['AI_MODEL_ROOT'])),
                       channels=channels, proposals=proposals, projected_reduction=projected,
                       experimental_fp=experimental_fp_summary(db(), config),
                       actual_suppressed=counts['suppressed']+sum(item['status']=='suppressed' for item in gmail),
                       source='recorded_delivery_facts', schema_ready=outbox)

    @app.get('/api/notifications')
    @authenticated
    def notification_list():
        return jsonify(notifications())

    @app.get('/api/notifications/attempts/<outbox_id>')
    @admin_only
    def notification_attempts(outbox_id):
        if not installed(db()):
            return jsonify(error='Outbox migration 3 required'),503
        return jsonify(attempts=rows(db(),'SELECT attempt,status,error_code,created_at FROM notification_attempts WHERE outbox_id=? ORDER BY attempt',(outbox_id,)))

    @app.get('/api/notifications/<incident_id>')
    @authenticated
    def notification_incident(incident_id):
        return jsonify(notifications(incident_id))

    @app.get('/api/soc/readiness')
    @authenticated
    def soc_readiness():
        from ml.audit_data import inventory
        result=inventory(db())
        model=approved_registry(db(), app.config['AI_MODEL_ROOT'])
        result.update(csv_snapshot=csv_summary(app.config.get('AI_INCIDENT_CSV')),
                      live_scenarios=rows(db(),"SELECT scenario,COUNT(*) AS count FROM incidents GROUP BY scenario"),
                      ai_telegram_enabled=bool(installed(db()) and app.config['TELEGRAM_BOT_TOKEN']
                                               and app.config['TELEGRAM_ALERT_CHAT_ID']),
                      approved_model_available=bool(model),model_version=model['id'] if model else None,
                      model_state='approved' if model else 'ai_not_trained_or_ready')
        return jsonify(result)

    @app.get('/api/soc/overview')
    @authenticated
    def soc_overview():
        ready=ai_ready(db())
        counts=Counter()
        model=approved_registry(db(), app.config['AI_MODEL_ROOT'])
        if ready:
            for item in execute(db(),'''SELECT a.payload FROM ai_jobs j LEFT JOIN ai_assessments a
                ON a.job_id=j.id AND a.generation=j.generation'''):
                payload=dict(item)['payload']
                display=present_assessment(json.loads(payload) if payload else {'analysis_status':'pending'},model)
                counts[(display.get('verdict'),display['analysis_status'])]+=1
        assessments=[dict(verdict=key[0],analysis_status=key[1],count=count) for key,count in counts.items()]
        activity=[]
        if installed(db()):
            for item in rows(db(),'SELECT * FROM worker_heartbeats ORDER BY worker_name'):
                item['recent']=time.time()-item['last_seen']<120 and item['state']!='stopped'
                activity.append(item)
        queue = ({item['status']:item['count'] for item in rows(
            db(),'SELECT status,COUNT(*) AS count FROM ai_jobs GROUP BY status')} if ready else {})
        return jsonify(mode='shadow',total_incidents=row(db(),'SELECT COUNT(*) AS n FROM incidents')['n'],
                       severity=rows(db(),'SELECT severity,COUNT(*) AS count FROM incidents GROUP BY severity'),
                       assessments=assessments,workers=activity,schema_ready=ready,queue=queue,
                       model_version=model['id'] if model else None,
                       unassessed=row(db(),'''SELECT COUNT(*) AS n FROM incidents i WHERE NOT EXISTS
                           (SELECT 1 FROM ai_jobs j WHERE j.incident_id=i.id)''')['n'] if ready else None)

    @app.get('/api/soc/analysis')
    @authenticated
    def soc_analysis():
        ready=ai_ready(db())
        model=approved_registry(db(), app.config['AI_MODEL_ROOT'])
        from ml.export_dataset import export_records
        from ai.features import FEATURE_VERSION_V2
        verified_labels={item['incident_id']:item['label']
                         for item in export_records(db(),feature_version=FEATURE_VERSION_V2)} if ready else {}
        verification=request.args.get('verification')
        if verification not in (None,'','verified_tp','unverified'):
            return jsonify(error='Invalid verification filter'),400
        p,size=page()
        clauses,values=[],[]
        search=request.args.get('q','').strip()[:100]
        if search:
            clauses.append('(i.id LIKE ? OR i.source_ip LIKE ? OR i.rule_id LIKE ? OR i.title LIKE ?)')
            values.extend(['%'+search+'%']*4)
        for arg,column in [('severity','i.severity'),('scenario','i.scenario'),('incident_status','i.status')]:
            value=request.args.get(arg,'')
            if value:
                clauses.append(column+'=?')
                values.append(value)
        join=(' FROM incidents i LEFT JOIN ai_jobs j ON j.incident_id=i.id LEFT JOIN ai_assessments a ON a.job_id=j.id AND a.generation=j.generation' if ready else ' FROM incidents i')
        where=' WHERE '+' AND '.join(clauses) if clauses else ''
        fields='i.id,i.alert_id,i.title,i.rule_id,i.scenario,i.source_ip,i.timestamp,i.severity,i.status,i.notified_at'
        fields+=(',a.payload AS assessment_payload,a.created_at AS assessment_at,j.status AS job_status,j.generation'
                 if ready else ',NULL AS assessment_payload,NULL AS assessment_at,NULL AS job_status,NULL AS generation')
        cursor=execute(db(),'SELECT '+fields+join+where+' ORDER BY i.timestamp DESC,i.id',values)
        items=[]
        total=0
        for record in cursor:
            item=dict(record)
            item['verified_tp']=verified_labels.get(item['id'])=='true_positive'
            if ((verification=='verified_tp' and not item['verified_tp'])
                    or (verification=='unverified' and item['id'] in verified_labels)):
                continue
            payload=item.pop('assessment_payload')
            raw=json.loads(payload) if payload else None
            if raw is None and item['job_status']:
                raw={'analysis_status':'pending','verdict':None,'confidence':None,'model_version':None,'risk_score':None}
            item['ai']=present_assessment(raw,model,ready)
            item['ai']['created_at']=item.pop('assessment_at')
            for key in ('verdict','analysis_status'):
                requested=request.args.get(key)
                actual=item['ai'].get(key)
                if key=='verdict' and requested=='unclassified':
                    if actual in ('suspected_true_positive','suspected_false_positive'):
                        break
                elif requested and actual!=requested:
                    break
            else:
                if (p-1)*size<=total<p*size:
                    items.append(item)
                total+=1
        for item in items:
            item['telegram_delivery']=row(db(),'''SELECT status,ml_state,reason,error_code,sent_at,attempts
                FROM telegram_ai_delivery WHERE incident_id=?''',(item['id'],))
            notified_at=item.pop('notified_at')
            if not item['telegram_delivery']:
                if notified_at:
                    item['telegram_delivery']={'status':'sent','sent_at':notified_at}
                else:
                    observed=row(db(),"""SELECT detail FROM audit_log WHERE subject=?
                        AND action='telegram_alert_result' ORDER BY created_at DESC,id DESC LIMIT 1""",(item['id'],))
                    if observed and observed['detail']=='unconfirmed':
                        item['telegram_delivery']={'status':'failed','error_code':'delivery_unconfirmed'}
            item['human_label']=row(db(),'''SELECT l.label,l.created_at AS verified_at,u.username AS reviewer
                FROM incident_labels l JOIN users u ON u.id=l.verified_by WHERE incident_id=?
                ORDER BY l.created_at DESC,l.id DESC LIMIT 1''',(item['id'],)) if ready else None
            from ai.investigations import findings
            manual=findings(db(),item['id'])
            if manual and (not item['human_label'] or manual[0]['created_at']>item['human_label']['verified_at']):
                item['human_label']=dict(manual[0],verified_at=manual[0]['created_at'])
        return jsonify(incidents=items,total=total,page=p,total_pages=(total+size-1)//size,mode='shadow',
                       schema_ready=ready,approved_model_available=bool(model),model_state='approved' if model else 'ai_not_trained_or_ready')

    @app.get('/api/soc/incidents/<incident_id>')
    @authenticated
    def soc_incident(incident_id):
        incident=row(db(),'SELECT id,rule_id,scenario,severity,source_ip,timestamp,title,status FROM incidents WHERE id=?',(incident_id,))
        if not incident:
            return jsonify(error='Incident not found'),404
        history=[]
        labels=[]
        if ai_ready(db()):
            model=approved_registry(db(), app.config['AI_MODEL_ROOT'])
            history=[dict(present_assessment(json.loads(v['payload']),model),generation=v['generation'],created_at=v['created_at']) for v in rows(db(),'SELECT payload,generation,created_at FROM ai_assessments WHERE incident_id=? ORDER BY generation DESC',(incident_id,))]
            labels=rows(db(),'''SELECT l.id,l.label,l.reason,l.evidence,l.event_group,l.created_at,l.verified_by,u.username AS reviewer
                FROM incident_labels l JOIN users u ON u.id=l.verified_by
                WHERE incident_id=? ORDER BY l.created_at DESC,l.id DESC''',(incident_id,))
            from ml.evidence import ready as evidence_ready
            if evidence_ready(db()):
                for label in labels:
                    label['verification']=row(db(),'SELECT raw_sha256,verification_method,evidence_ref,confirmed_at FROM label_evidence WHERE label_id=?',(label['id'],))
        evidence=row(db(),'SELECT payload,sha256 FROM incident_evidence WHERE incident_id=?',(incident_id,))
        if not evidence and ai_ready(db()):
            evidence=row(db(),'SELECT payload,sha256 FROM raw_alerts WHERE incident_id=?',(incident_id,))
        context=None
        if evidence:
            from ai.wazuh_context import context as wazuh_context
            try:
                context=wazuh_context(json.loads(evidence['payload']))
                context['raw_sha256']=evidence['sha256']
            except (ValueError,TypeError):
                pass
        from ai.investigations import findings
        from migrations.incident_investigations import ready as investigations_ready
        labels.extend(findings(db(),incident_id))
        labels.sort(key=lambda v:(v['created_at'],v['id']),reverse=True)
        return jsonify(incident=incident,assessment_history=history,labels=labels,evidence_context=context,
                       investigations_schema_ready=investigations_ready(db()),mode='shadow')

    @app.get('/api/soc/models')
    @authenticated
    def soc_models():
        if not ai_ready(db()):
            return jsonify(models=[],mode='shadow',schema_ready=False,approved_model_available=False,model_state='ai_not_trained_or_ready')
        models=[]
        for model in rows(db(),'SELECT id,algorithm,feature_version,status,approved_at,metadata,created_at FROM model_versions ORDER BY created_at DESC'):
            try:
                metadata=json.loads(model.pop('metadata'))
            except (ValueError, TypeError):
                metadata={}
            if not isinstance(metadata, dict):
                metadata={}
            model['confidence_calibrated']=metadata.get('confidence_calibrated',False)
            model['training_count']=metadata.get('training_count')
            # Allowlist metrics, never return training IDs or local paths.
            evaluation=metadata.get('evaluation')
            if not isinstance(evaluation, dict) or evaluation.get('holdout_checked') is not True:
                evaluation={}
            keys=('precision_tp','recall_tp','f1_tp','false_negative_rate','false_positive_rate','pr_auc','brier_score','count','confusion_matrix','high_critical_tp_recall')
            model['evaluation']={key:evaluation[key] for key in keys if key in evaluation}
            models.append(model)
        available=bool(approved_registry(db(), app.config['AI_MODEL_ROOT']))
        return jsonify(models=models,mode='shadow',schema_ready=True,approved_model_available=available,
                       model_state='approved' if available else 'ai_not_trained_or_ready')
