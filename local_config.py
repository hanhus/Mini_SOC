"""Load the local, ignored Mini-SOC config created by configure_local.py."""
import json
import os
from pathlib import Path


ALLOWED = {
    "DATABASE_URL", "FLASK_SECRET_KEY", "INGEST_API_KEY", "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_BOT_USERNAME", "TELEGRAM_WEBHOOK_SECRET", "TELEGRAM_ALERT_CHAT_ID",
    "MINISOC_LOCAL_URL", "MINISOC_TELEGRAM_TRUST_ENV", "MINISOC_TELEGRAM_IPV4_ONLY",
    "ABUSEIPDB_API_KEY", "BLOCK_EXECUTOR", "FRONTEND_ORIGIN", "COOKIE_SECURE",
    "TARGET_AGENT_ID", "LAB_CIDR", "MINISOC_TARGET_SSH", "MINISOC_SSH_KEY",
    "MINISOC_TIMING_SOURCE_KEY", "MINISOC_K1_BLOCK_ENABLED",
    "MINISOC_AI_WORKSPACE_ROOT", "MINISOC_AI_MODEL_ROOT", "MINISOC_AI_EXPERIMENTAL_RF", "MINISOC_AI_TELEGRAM_ENABLED", "MINISOC_AI_TELEGRAM_WAIT_SECONDS",
    "AI_MODE", "POLICY_MODE", "POLICY_ACTIVE_APPROVED", "POLICY_AI_WAIT_SECONDS", "POLICY_MIN_CONFIDENCE", "POLICY_MAX_RISK",
    "POLICY_VERIFIED_FP_DASHBOARD_ONLY", "MINISOC_DASHBOARD_URL", "MINISOC_LOG_DIR",
    "MINISOC_LAB_EXPERIMENTAL_ACTIVE",
    "MINISOC_EXTENDED_SCENARIOS_ENABLED", "MINISOC_SCENARIO_RULE_IDS", "MINISOC_READY_SCENARIOS",
    "GMAIL_ENABLED", "GMAIL_SEND_MODE", "GMAIL_ALLOW_REAL_SEND", "GMAIL_SMTP_USER",
    "GMAIL_SMTP_PASSWORD", "GMAIL_TO", "GMAIL_SMTP_PORT", "GMAIL_TIMEOUT",
}


def load_local_config():
    if os.getenv("MINISOC_IGNORE_LOCAL_ENV") == "1":
        return
    path = Path(__file__).with_name(".env")
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name not in ALLOWED:
            continue
        value = value.strip()
        os.environ[name] = json.loads(value) if value.startswith('"') else value
