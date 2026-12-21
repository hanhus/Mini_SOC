"""Run local tests with a disposable bootstrap DB and no real configuration."""
import os
import sys
import tempfile
import unittest
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    sys.dont_write_bytecode = True
    with tempfile.TemporaryDirectory() as folder:
        os.environ.update(MINISOC_IGNORE_LOCAL_ENV='1',
                          DATABASE_URL='sqlite:///'+str(Path(folder)/'bootstrap.db'),
                          FLASK_SECRET_KEY='test-bootstrap-only', INGEST_API_KEY='test-only',
                          TELEGRAM_BOT_TOKEN='', TELEGRAM_ALERT_CHAT_ID='',
                          ABUSEIPDB_API_KEY='', BLOCK_EXECUTOR='', TARGET_AGENT_ID='',
                          POLICY_MODE='shadow',POLICY_MIN_CONFIDENCE='0.95',POLICY_MAX_RISK='35')
        os.environ.update(AI_MODE='shadow',GMAIL_ENABLED='0',GMAIL_SEND_MODE='dry_run',
                          MINISOC_LOG_DIR='',MINISOC_EXTENDED_SCENARIOS_ENABLED='0',
                          POLICY_VERIFIED_FP_DASHBOARD_ONLY='0',
                          GMAIL_ALLOW_REAL_SEND='0',GMAIL_SMTP_USER='',GMAIL_SMTP_PASSWORD='',GMAIL_TO='')
        sys.path.insert(0,str(root/'backend'))
        sys.path.insert(0,str(root/'wazuh'))
        suite = unittest.TestSuite()
        suite.addTests(unittest.defaultTestLoader.discover(str(root/'backend'), pattern='test_*.py'))
        suite.addTests(unittest.defaultTestLoader.discover(str(root/'wazuh'), pattern='test_integration.py', top_level_dir=str(root/'wazuh')))
        return not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


if __name__ == '__main__':
    sys.exit(main())
