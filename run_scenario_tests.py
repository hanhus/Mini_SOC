"""Focused K1–K10 regression runner, safe bootstrap DB and Windows spawn guard."""
import os
from pathlib import Path
import sys
import tempfile
import unittest


def main():
    with tempfile.TemporaryDirectory() as folder:
        os.environ.update(MINISOC_IGNORE_LOCAL_ENV='1',
            DATABASE_URL='sqlite:///'+str(Path(folder)/'bootstrap.db'),
            FLASK_SECRET_KEY='isolated-scenario-tests',INGEST_API_KEY='test-only',
            TELEGRAM_BOT_TOKEN='',TELEGRAM_ALERT_CHAT_ID='',ABUSEIPDB_API_KEY='',
            BLOCK_EXECUTOR='',GMAIL_ENABLED='0',GMAIL_ALLOW_REAL_SEND='0',
            AI_MODE='shadow',POLICY_MODE='shadow',MINISOC_EXTENDED_SCENARIOS_ENABLED='0')
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'wazuh'))
        suite=unittest.defaultTestLoader.loadTestsFromNames([
            'test_scenarios','test_app','test_dashboard','test_policy.PurePolicyTests','test_integration',
            'test_notifications.DeliveryTests.test_api_permissions_and_dashboard_reads',
            'test_notifications.DeliveryTests.test_outbox_cannot_send_telegram_or_suppress_otp',
            'test_notifications.GmailTransportTests'])
        result=unittest.TextTestRunner(verbosity=1).run(suite)
        return int(not result.wasSuccessful())


if __name__=='__main__':
    raise SystemExit(main())
