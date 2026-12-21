"""Async shadow backfill/re-evaluation, including missing or pending assessments."""
import argparse
import os
import time
from db import connection, rows
from notifications.policy import load_config
from notifications.store import ready, record


def run_once(url):
    count = 0
    cursor = ''
    config = load_config()
    while True:
        with connection(url) as db:
            if not ready(db):
                raise RuntimeError('Explicit notification policy migration version 2 required')
            items = rows(db,'SELECT id FROM incidents WHERE id>? ORDER BY id LIMIT 100',(cursor,))
            db.commit()
        if not items:
            from notifications.outbox import heartbeat
            with connection(url) as db:
                heartbeat(db,'policy','last_run')
                db.commit()
            return count
        for item in items:
            # Independent short transactions bound lock duration.
            with connection(url) as db:
                with db:
                    record(db,item['id'],config)
            count += 1
        cursor = items[-1]['id']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database-url',default=os.getenv('DATABASE_URL'))
    parser.add_argument('--once',action='store_true')
    parser.add_argument('--poll',type=float,default=30)
    args = parser.parse_args()
    if not args.database_url or not 0 < args.poll <= 60:
        parser.error('Explicit database URL and valid poll interval required')
    try:
        while True:
            try:
                count = run_once(args.database_url)
                print(f'Shadow policy scan: {count} incidents examined; no notifications changed.',flush=True)
            except Exception:
                print('Shadow policy scan failed; check test/copy schema and database.',flush=True)
                if args.once:
                    raise SystemExit(1)
            if args.once:
                break
            time.sleep(args.poll)
    except KeyboardInterrupt:
        print('Shadow policy worker stopped.')


if __name__ == '__main__':
    main()
