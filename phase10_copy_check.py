"""Safe local smoke check: backup actual DB read-only, migrate ONLY a fresh copy."""
import hashlib
import json
import os
from pathlib import Path
import uuid


def main():
    root=Path(__file__).resolve().parents[1]
    os.environ.update(MINISOC_IGNORE_LOCAL_ENV='1',AI_MODE='shadow',POLICY_MODE='shadow',
                      POLICY_VERIFIED_FP_DASHBOARD_ONLY='0',GMAIL_ENABLED='0',
                      GMAIL_SEND_MODE='dry_run',GMAIL_ALLOW_REAL_SEND='0',
                      MINISOC_EXTENDED_SCENARIOS_ENABLED='0')
    from ml.prepare_copy import prepare
    from db import connection,row,rows
    from ai_worker import run_once as ai_once
    from policy_worker import run_once as policy_once
    from notification_worker import run_once as notification_once
    from notifications.gmail import GmailConfig
    source=root/'backend/minisoc.db'
    target=root/'tmp'/('phase10-copy-'+uuid.uuid4().hex+'.db')
    target.parent.mkdir(parents=True,exist_ok=True)
    report=prepare(source,target,migrate=True)
    url='sqlite:///'+str(target)
    report['ai_processed_job']=ai_once(url)
    report['policy_examined']=policy_once(url)
    report['gmail_processed']=notification_once(url,GmailConfig(enabled=False))
    with connection(url,readonly=True) as db:
        report.update(incidents=row(db,'SELECT COUNT(*) AS n FROM incidents')['n'],
                      ai_jobs=row(db,'SELECT COUNT(*) AS n FROM ai_jobs')['n'],
                      channels=rows(db,'SELECT channel,status,COUNT(*) AS count FROM notification_outbox GROUP BY channel,status'))
    report['source_sha256_final']=hashlib.sha256(source.read_bytes()).hexdigest()
    report['source_unchanged']=report['source_sha256_before']==report['source_sha256_final']
    report['real_sending_enabled']=False
    print(json.dumps(report,indent=2))
    return int(not report['source_unchanged'])


if __name__=='__main__':
    raise SystemExit(main())
