"""Safe Machine 4 acceptance/demo: fresh backup, mock delivery, loopback only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import re
import urllib.request
import http.cookiejar
from datetime import datetime,timezone
from unittest.mock import patch


def prepare(serve=False):
    root=Path(__file__).resolve().parent.parent
    source=root/'backend/minisoc.db'
    before=hashlib.sha256(source.read_bytes()).hexdigest()
    (root/'tmp').mkdir(exist_ok=True)
    folder=Path(tempfile.mkdtemp(prefix='soc-demo-',dir=root/'tmp'))
    target=folder/'minisoc-demo.db'
    src=sqlite3.connect(source.resolve().as_uri()+'?mode=ro',uri=True)
    original_count=src.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]
    dst=sqlite3.connect(target)
    try:
        src.backup(dst)
    finally:
        src.close(); dst.close()
    url='sqlite:///'+str(target.resolve())
    os.environ.update(MINISOC_IGNORE_LOCAL_ENV='1',DATABASE_URL=url,FLASK_SECRET_KEY=secrets.token_urlsafe(48),
                      INGEST_API_KEY=secrets.token_urlsafe(32),TELEGRAM_BOT_TOKEN='',TELEGRAM_BOT_USERNAME='',
                      TELEGRAM_WEBHOOK_SECRET='',TELEGRAM_ALERT_CHAT_ID='',ABUSEIPDB_API_KEY='',BLOCK_EXECUTOR='',
                      MINISOC_TARGET_SSH='',MINISOC_SSH_KEY='',TARGET_AGENT_ID='',AI_MODE='shadow',POLICY_MODE='shadow',
                      POLICY_MIN_CONFIDENCE='.95',POLICY_MAX_RISK='35',GMAIL_ENABLED='1',GMAIL_SEND_MODE='mock',
                      GMAIL_ALLOW_REAL_SEND='0',GMAIL_SMTP_USER='',GMAIL_SMTP_PASSWORD='',GMAIL_TO='')
    from db import connection,row
    from migrations.ai_foundation import migrate as foundation
    from migrations.notification_policy import migrate as policy
    from migrations.notification_outbox import migrate as outbox
    for migration in (foundation,policy,outbox):
        with connection(url) as db:
            migration(db)
    from app import create_app
    from werkzeug.security import generate_password_hash
    app=create_app({'TESTING':not serve,'DATABASE_URL':url})
    dist=root/'dist'
    if (dist/'index.html').exists():
        from flask import send_from_directory
        @app.get('/')
        def frontend():
            return send_from_directory(dist,'index.html')
        @app.get('/assets/<path:name>')
        def frontend_asset(name):
            return send_from_directory(dist/'assets',name)
    username=os.getenv('DEMO_ADMIN_USERNAME') if serve else 'test_'+secrets.token_hex(4)
    password=os.getenv('DEMO_ADMIN_PASSWORD') if serve else secrets.token_urlsafe(32)
    if not username or not password or len(password)<12:
        raise ValueError('For --serve set DEMO_ADMIN_USERNAME and DEMO_ADMIN_PASSWORD (>=12 characters) in this process')
    uid=secrets.token_hex(12)
    with connection(url) as db:
        with db:
            db.execute('INSERT INTO users VALUES (?,?,?,?,?,?,?)',(uid,username,generate_password_hash(password),'admin',None,datetime.now(timezone.utc).isoformat(),1))
    client=app.test_client()
    identifiers=[]
    with patch('requests.sessions.Session.request',side_effect=AssertionError('External HTTP disabled')), \
         patch('app.subprocess.run',side_effect=AssertionError('Firewall disabled')), \
         patch('socket.socket.connect',side_effect=AssertionError('Network disabled')):
        login=client.post('/api/auth/login',json={'username':username,'password':password})
        assert login.status_code==200
        csrf={'X-CSRF-Token':login.json['csrf_token']}
        for scenario,rule,level in [('K1','100011',12),('K2','100020',10),('K3','100031',10),('K4','100041',12)]:
            alert={'id':'LOCAL-DEMO-'+secrets.token_hex(8),'rule':{'id':rule,'level':level,'description':'Synthetic local demo '+scenario},
                   'timestamp':datetime.now(timezone.utc).isoformat(),'agent':{'id':'demo-only','name':'local-fixture'},
                   'data':{'srcip':'192.0.2.123'},'simulation':True,'full_log':'Synthetic technical fixture; not training evidence'}
            if scenario=='K4':
                alert['syscheck']={'path':'/etc/passwd','event':'modified'}
            response=client.post('/api/ingest',json=alert,headers={'X-Ingest-Key':os.environ['INGEST_API_KEY']})
            assert response.status_code==201
            identifiers.append(response.json['id'])
            assert client.post('/api/ingest',json=alert,headers={'X-Ingest-Key':os.environ['INGEST_API_KEY']}).json['status']=='duplicate'
        assert client.post('/api/ai/labels',json={'verified':False},headers=csrf).status_code==400
    from ai_worker import run_once as ai_once
    from policy_worker import run_once as policy_once
    from notification_worker import run_once as notification_once
    # Real worker subprocess analysis, no model, no fake confidence.
    while ai_once(url):
        pass
    policy_once(url)
    while notification_once(url):
        pass
    from ml.export_dataset import export_records
    from ai.store import result_for
    with connection(url) as db:
        assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert len(export_records(db))==0  # No synthetic TP/FP labels.
        assessment_count=row(db,'SELECT COUNT(*) AS n FROM ai_assessments')['n']
        for incident in identifiers:
            result=result_for(db,incident)
            assert result['analysis_status']=='unavailable' and result['confidence'] is None
            assert 0<=result['risk_score']<=100
        assert row(db,"SELECT COUNT(*) AS n FROM notification_outbox WHERE channel='gmail' AND status='dry_run'")['n']==original_count+4
        assert not row(db,"SELECT id FROM notification_policy_decisions WHERE decision='dashboard_only'")
        assert not row(db,"SELECT id FROM notification_outbox WHERE channel='gmail' AND status='sent'")
        policy_count=row(db,'SELECT COUNT(*) AS n FROM notification_policy_decisions')['n']
    endpoints=['/api/ai/status','/api/ai/results','/api/ai/policy/status','/api/ai/policy/decisions',
               '/api/notifications/status','/api/notifications','/api/soc/overview','/api/soc/analysis','/api/soc/models',
               '/api/soc/incidents/'+identifiers[0],'/api/ai/policy/history/'+identifiers[0],'/api/incidents',
               '/api/stats','/api/whitelist','/api/audit']
    assert all(client.get(path).status_code==200 for path in endpoints)
    if (dist/'index.html').exists():
        assert client.get('/').status_code==200
    http_checks=0
    http_blocked=False
    if not serve:
        try:
            from werkzeug.serving import make_server
            server=make_server('127.0.0.1',0,app)
        except OSError:
            http_blocked=True
        else:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            base=f'http://127.0.0.1:{server.server_port}'
            opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.ProxyHandler({}))
            try:
                login_request=urllib.request.Request(base+'/api/auth/login',data=json.dumps({'username':username,'password':password}).encode(),headers={'Content-Type':'application/json'})
                with opener.open(login_request,timeout=5) as response:
                    assert json.load(response)['status']=='authenticated'
                    http_checks+=1
                for endpoint in ['/api/soc/overview','/api/soc/analysis','/api/notifications','/api/ai/policy/status']:
                    with opener.open(base+endpoint,timeout=5) as response:
                        assert response.status==200
                        http_checks+=1
                if (dist/'index.html').exists():
                    with opener.open(base+'/',timeout=5) as response:
                        html=response.read().decode()
                        http_checks+=1
                    for asset in re.findall(r'(?:src|href)="(/assets/[^\"]+)"',html):
                        with opener.open(base+asset,timeout=5) as response:
                            assert response.status==200
                            http_checks+=1
            finally:
                server.shutdown(); server.server_close(); thread.join(timeout=5)
    after=hashlib.sha256(source.read_bytes()).hexdigest()
    assert before==after
    report={'mode':'shadow','database_copy':str(target.relative_to(root)),'original_db_unchanged':before==after,
            'original_incidents':original_count,'copy_incidents':original_count+4,'synthetic_incidents':identifiers,
            'assessments':assessment_count,'policy_decisions':policy_count,'gmail_dry_run':original_count+4,
            'real_gmail_sent':0,'real_telegram_sent_by_demo':0,'api_checks':len(endpoints),
            'verified_training_labels':0,'frontend_bundle_present':(dist/'index.html').exists(),
            'loopback_http_checks':http_checks,'loopback_http_blocked':http_blocked,
            'ml_dependencies':{key:bool(importlib.util.find_spec(key)) for key in ('sklearn','joblib','numpy','scipy')}}
    (folder/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2),flush=True)
    return app,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--serve',action='store_true',help='Serve built frontend/API on localhost only; requires process-supplied demo credentials')
    a=p.parse_args()
    app,_=prepare(a.serve)
    if a.serve:
        from werkzeug.serving import make_server
        print('Isolated demo ready at http://localhost:5000 (no real notifications).',flush=True)
        server=make_server('127.0.0.1',5000,app)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


if __name__=='__main__':
    main()
