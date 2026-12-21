"""Standalone Gmail sender. No Telegram sender, no Flask import, no .env reads."""
import argparse
import json
import os
import time
from db import connection
from ai.registry import DEFAULT_MODEL_ROOT
from notifications.gmail import config_from_env, configuration_status, deliver
from notifications.outbox import installed,scan,claim,finish,heartbeat


def run_once(url,config=None,sender=None):
    config=config or config_from_env()
    with connection(url) as db:
        if not installed(db):
            raise RuntimeError('Explicit outbox migration version 3 required')
        scan(db, config, os.getenv('MINISOC_AI_MODEL_ROOT') or DEFAULT_MODEL_ROOT)
        smtp = configuration_status(config)
        heartbeat(db, 'notification', f'gmail:{smtp["mode"]}:{smtp["readiness"]}')
        db.commit()
        item=claim(db)
        if not item:
            return False
        # Recheck current configuration at delivery time; never silently promote a dry-run event.
        if config.mode!=item['mode']:
            status,error='failed','delivery_mode_changed'
        else:
            try:
                status,error=(sender or deliver)(json.loads(item['payload']),config)
            except Exception:
                status,error='uncertain_delivery','unexpected_sender_error'
        finish(db,item,status,error)
        return True


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database-url',default=os.getenv('DATABASE_URL'))
    p.add_argument('--once',action='store_true')
    p.add_argument('--check-config', action='store_true', help='Report local readiness without opening the DB or sending')
    a=p.parse_args()
    if a.check_config:
        print(json.dumps(configuration_status(config_from_env())))
        return
    if not a.database_url:
        p.error('Explicit database URL required')
    try:
        while True:
            try:
                worked=run_once(a.database_url)
            except Exception:
                print('Notification worker error; check copy schema/config. No secret logged.',flush=True)
                if a.once:
                    raise SystemExit(1)
                worked=False
            if a.once:
                break
            if not worked:
                time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        with connection(a.database_url) as db:
            if installed(db):
                with db:
                    heartbeat(db,'notification','stopped')


if __name__=='__main__':
    main()
