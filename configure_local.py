"""Create an ignored local config for Flask and the Telegram polling worker."""
import getpass
import json
import re
import secrets
from pathlib import Path


destination = Path(__file__).with_name(".env")
if destination.exists():
    raise SystemExit("backend/.env already exists. Edit that file to update bot settings.")

token = getpass.getpass("New Telegram bot token (input hidden): ").strip()
username = input("Bot username (without @): ").strip().lstrip("@")
if not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{20,}", token):
    raise SystemExit("Bot token format is invalid. No file was written.")
if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", username) or not username.lower().endswith("bot"):
    raise SystemExit("Bot username must end with bot. No file was written.")

values = {
    "DATABASE_URL": "sqlite:///minisoc.db",
    "FLASK_SECRET_KEY": secrets.token_urlsafe(48),
    "INGEST_API_KEY": secrets.token_urlsafe(48),
    "TELEGRAM_BOT_TOKEN": token,
    "TELEGRAM_BOT_USERNAME": username,
    "TELEGRAM_WEBHOOK_SECRET": secrets.token_urlsafe(32),
    "FRONTEND_ORIGIN": "http://localhost:5173",
    "COOKIE_SECURE": "0",
}
destination.write_text("".join(f"{key}={json.dumps(value)}\n" for key, value in values.items()), encoding="utf-8")
print("Created backend/.env. Flask and bot_poll.py will use the same bot settings automatically.")
