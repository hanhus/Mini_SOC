"""Verify every migration and real incident detail on a new SQLite backup ONLY."""
import hashlib
import json
import os
from pathlib import Path
import uuid


def digest(records):
    return hashlib.sha256(json.dumps(records,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def main():
    from db import connection,rows,row
    from ml.prepare_copy import prepare
    from migrations.all_ai import migrate_all
    root=Path(__file__).resolve().parents[1]
    source=root/'backend/minisoc.db'
    target=root/'tmp'/('phase12-copy-'+uuid.uuid4().hex+'.db')
    target.parent.mkdir(parents=True,exist_ok=True)
    report=prepare(source,target,migrate=False)
    url='sqlite:///'+str(target)
    with connection(url,readonly=True) as db:
        original=rows(db,'SELECT * FROM incidents ORDER BY id')
    with connection(url) as db:
        migrate_all(db)
        migrate_all(db)
    os.environ.update(MINISOC_IGNORE_LOCAL_ENV='1',DATABASE_URL=url,FLASK_SECRET_KEY='copy-check-only',
        TELEGRAM_BOT_TOKEN='',TELEGRAM_ALERT_CHAT_ID='',ABUSEIPDB_API_KEY='',BLOCK_EXECUTOR='',
        GMAIL_ENABLED='0',GMAIL_ALLOW_REAL_SEND='0',AI_MODE='shadow',POLICY_MODE='shadow')
    # Test-only session with an existing admin on the copy; no user/password changes.
    from app import create_app
    app=create_app({'TESTING':True})
    client=app.test_client()
    with connection(url,readonly=True) as db:
        admin=row(db,"SELECT id FROM users WHERE role='admin' AND active=1 ORDER BY id LIMIT 1")
    checked=0
    if admin:
        with client.session_transaction() as session:
            session['uid']=admin['id']
        for incident in original:
            response=client.get('/api/soc/incidents/'+incident['id'])
            assert response.status_code==200 and response.json['investigations_schema_ready']
            assert all(response.json['incident'][key]==incident[key] for key in ('id','rule_id','scenario','severity','source_ip','timestamp'))
            assert client.get('/api/ai/labels/'+incident['id']).status_code==200
            assert client.get('/api/ai/investigations/'+incident['id']).status_code==200
            assert client.get('/api/ai/policy/history/'+incident['id']).status_code==200
            checked+=1
    with connection(url,readonly=True) as db:
        after=rows(db,'SELECT * FROM incidents ORDER BY id')
        report.update(incident_count_before=len(original),incident_count_after=len(after),
            incidents_identical=digest(original)==digest(after),details_checked=checked,
            schema_versions=[v['version'] for v in rows(db,'SELECT version FROM ai_schema_versions ORDER BY version')],
            new_data_counts={table:row(db,'SELECT COUNT(*) AS n FROM '+table)['n'] for table in
                ('raw_alerts','ai_jobs','ai_assessments','incident_labels','investigation_sessions','investigation_findings','notification_policy_decisions')},
            integrity_check=db.execute('PRAGMA integrity_check').fetchone()[0],
            foreign_key_violations=len(db.execute('PRAGMA foreign_key_check').fetchall()))
    report['source_sha256_final']=hashlib.sha256(source.read_bytes()).hexdigest()
    report['source_unchanged']=report['source_sha256_before']==report['source_sha256_final']
    report['migrated_copy_only']=True
    output=target.with_suffix('.report.json')
    output.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2))
    return int(not(report['source_unchanged'] and report['incidents_identical'] and checked==len(original)
                   and report['integrity_check']=='ok' and report['foreign_key_violations']==0))


if __name__=='__main__':
    raise SystemExit(main())
