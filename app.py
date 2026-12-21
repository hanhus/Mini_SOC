"""Mini-SOC API and bounded response engine. Run `flask --app app run`."""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import wraps

import click
import requests
from flask import Flask, Response, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash
from local_config import load_local_config
import timing
from notifications import telegram_ai
from scenarios import LEGACY_RULES, configured_rules, severity_for_level

load_local_config()


def utcnow():
    return datetime.now(timezone.utc)


def stamp(value=None):
    return (value or utcnow()).isoformat()


def parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


TIMING_SCENARIOS = ("K1", "K2", "K3", "K4")
MANUAL_BLOCK_NO_EXPIRY = "9999-12-31T23:59:59+00:00"


SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
       password_hash TEXT NOT NULL, role TEXT NOT NULL, telegram_chat_id TEXT UNIQUE,
       created_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)""",
    """CREATE TABLE IF NOT EXISTS auth_challenges (id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
       kind TEXT NOT NULL, token_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
       approved_at TEXT, consumed_at TEXT, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS telegram_codes (challenge_id TEXT PRIMARY KEY,
       code_hash TEXT NOT NULL, chat_id TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, alert_id TEXT UNIQUE NOT NULL,
       scenario TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL,
       rule_id TEXT NOT NULL, severity TEXT NOT NULL, source_ip TEXT, target TEXT,
       timestamp TEXT NOT NULL, attack_start_at TEXT, status TEXT NOT NULL,
       action TEXT NOT NULL, mitre TEXT, abuse_score INTEGER, notified_at TEXT,
       responded_at TEXT, created_at TEXT NOT NULL)""",
    *timing.SCHEMA,
    *telegram_ai.SCHEMA,
    """CREATE TABLE IF NOT EXISTS evaluation_timing_runs (
       run_id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL, attack_start_at TEXT NOT NULL,
       start_source TEXT NOT NULL, evidence_ref TEXT NOT NULL,
       recorded_by TEXT NOT NULL, created_at TEXT NOT NULL,
       incident_id TEXT UNIQUE REFERENCES incidents(id), alert_sha256 TEXT,
       link_evidence_ref TEXT, linked_by TEXT, linked_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
       reason TEXT NOT NULL, blocked_at TEXT NOT NULL, expires_at TEXT NOT NULL,
       unblocked_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS whitelist (ip TEXT PRIMARY KEY, reason TEXT NOT NULL,
       created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS audit_log (id TEXT PRIMARY KEY, actor TEXT NOT NULL,
       action TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS metric_samples (id TEXT PRIMARY KEY, incident_id TEXT,
       kind TEXT NOT NULL, seconds REAL NOT NULL, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS telegram_ack_period (
       id INTEGER PRIMARY KEY CHECK (id=1), started_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS incident_evidence (incident_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL,
       payload TEXT NOT NULL, captured_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS evaluation_runs (id TEXT PRIMARY KEY, test_id TEXT NOT NULL,
       scenario TEXT NOT NULL, expected_alert INTEGER NOT NULL, observed_alert INTEGER NOT NULL,
       expected_block INTEGER NOT NULL, observed_block INTEGER NOT NULL,
       passed INTEGER NOT NULL, notes TEXT NOT NULL, created_at TEXT NOT NULL)""",
]

RULE_SCENARIOS = LEGACY_RULES
PROTECTED_IPS = frozenset(("192.168.1.20", "192.168.1.40", "192.168.1.1", "127.0.0.1"))


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("FLASK_SECRET_KEY", ""),
        DATABASE_URL=os.getenv("DATABASE_URL", "sqlite:///minisoc.db"),
        INGEST_API_KEY=os.getenv("INGEST_API_KEY", ""),
        TELEGRAM_BOT_TOKEN=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        TELEGRAM_BOT_USERNAME=os.getenv("TELEGRAM_BOT_USERNAME", ""),
        TELEGRAM_WEBHOOK_SECRET=os.getenv("TELEGRAM_WEBHOOK_SECRET", ""),
        TELEGRAM_ALERT_CHAT_ID=os.getenv("TELEGRAM_ALERT_CHAT_ID", ""),
        AI_TELEGRAM_ENABLED=os.getenv("MINISOC_AI_TELEGRAM_ENABLED") == "1",
        ABUSEIPDB_API_KEY=os.getenv("ABUSEIPDB_API_KEY", ""),
        TIMING_SOURCE_KEY=os.getenv("MINISOC_TIMING_SOURCE_KEY", ""),
        AI_MODEL_ROOT=os.getenv("MINISOC_AI_MODEL_ROOT") or os.path.join(os.path.dirname(__file__), "models"),
        K1_BLOCK_ENABLED=os.getenv("MINISOC_K1_BLOCK_ENABLED") == "1",
        BLOCK_EXECUTOR=os.getenv("BLOCK_EXECUTOR", ""),
        TARGET_AGENT_ID=os.getenv("TARGET_AGENT_ID", ""),
        LAB_CIDR=os.getenv("LAB_CIDR", "192.168.1.0/24"),
        FRONTEND_ORIGIN=os.getenv("FRONTEND_ORIGIN", "http://localhost:5173"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if config:
        app.config.update(config)
    if os.getenv('MINISOC_LOG_DIR') and not app.config.get('TESTING'):
        from ops.logging_setup import configure
        configure(app.logger,os.environ['MINISOC_LOG_DIR'])

    @app.errorhandler(sqlite3.OperationalError)
    def database_unavailable(_error):
        app.logger.warning('Database operation failed; request unavailable')
        return jsonify(error='Database temporarily unavailable'),503
    if not app.config["SECRET_KEY"] and not app.config.get("TESTING"):
        raise RuntimeError("Set FLASK_SECRET_KEY before starting the API")
    if app.config["DATABASE_URL"].startswith("postgres"):
        import psycopg
        from psycopg.rows import dict_row

        def connect():
            return psycopg.connect(app.config["DATABASE_URL"], row_factory=dict_row)
    else:
        path = app.config["DATABASE_URL"].removeprefix("sqlite:///")

        def connect():
            db = sqlite3.connect(path)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            return db

    def db():
        if "db" not in g:
            g.db = connect()
        return g.db

    def execute(sql, args=()):
        if app.config["DATABASE_URL"].startswith("postgres"):
            sql = sql.replace("?", "%s")
        return db().execute(sql, args)

    def one(sql, args=()):
        row = execute(sql, args).fetchone()
        return dict(row) if row else None

    def all_rows(sql, args=()):
        return [dict(row) for row in execute(sql, args).fetchall()]

    def audit(actor, action, subject, detail=""):
        execute("INSERT INTO audit_log VALUES (?,?,?,?,?,?)",
                (secrets.token_hex(12), actor, action, subject, detail, stamp()))

    def sample(kind, incident_id, seconds):
        if seconds is not None and seconds >= 0:
            execute("INSERT INTO metric_samples VALUES (?,?,?,?,?)",
                    (secrets.token_hex(12), incident_id, kind, round(seconds, 3), stamp()))

    def init_db():
        with closing(connect()) as connection:
            with connection:
                for statement in SCHEMA:
                    connection.execute(statement)
                columns = [item[0] for item in connection.execute("SELECT * FROM users LIMIT 0").description]
                if "active" not in columns:
                    connection.execute("ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
                incident_columns = [item[0] for item in connection.execute("SELECT * FROM incidents LIMIT 0").description]
                for name in ("dashboard_visible_at", "telegram_ack_at"):
                    if name not in incident_columns:
                        connection.execute(f"ALTER TABLE incidents ADD COLUMN {name} TEXT")
                for ip, reason in (("192.168.1.20", "SOC core"), ("192.168.1.40", "Admin dashboard"),
                                   ("192.168.1.1", "Lab gateway"), ("127.0.0.1", "Localhost")):
                    statement = "INSERT INTO whitelist (ip,reason,created_at) VALUES (?,?,?) ON CONFLICT(ip) DO NOTHING"
                    if app.config["DATABASE_URL"].startswith("postgres"):
                        statement = statement.replace("?", "%s")
                    connection.execute(statement, (ip, reason, stamp()))

    app.init_db = init_db
    app.db_connect = connect

    @app.teardown_appcontext
    def close_db(_error):
        connection = g.pop("db", None)
        if connection:
            connection.close()

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.headers.get("Origin") == app.config["FRONTEND_ORIGIN"]:
            response.headers["Access-Control-Allow-Origin"] = app.config["FRONTEND_ORIGIN"]
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-CSRF-Token"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
            response.headers["Vary"] = "Origin"
        return response

    @app.before_request
    def preflight_and_csrf():
        if request.method == "OPTIONS":
            return "", 204
        if request.method in ("POST", "PATCH", "DELETE") and request.endpoint not in (
                "ingest", "telegram_webhook", "timing_source"):
            origin = request.headers.get("Origin")
            if origin and origin != app.config["FRONTEND_ORIGIN"]:
                return jsonify(error="Invalid origin"), 403
            if request.endpoint not in ("login", "register", "verify") and not hmac.compare_digest(
                    request.headers.get("X-CSRF-Token", ""), session.get("csrf", "missing")):
                return jsonify(error="Invalid CSRF token"), 403

    def authenticated(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not session.get("uid"):
                return jsonify(error="Authentication required"), 401
            g.user = one("SELECT id,username,role,active FROM users WHERE id=?", (session["uid"],))
            if not g.user or not g.user["active"]:
                session.clear()
                return jsonify(error="Authentication required"), 401
            return fn(*args, **kwargs)
        return wrapped

    def admin_only(fn):
        @authenticated
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if g.user["role"] != "admin":
                return jsonify(error="Administrator required"), 403
            return fn(*args, **kwargs)
        return wrapped

    def telegram(method, data):
        token = app.config["TELEGRAM_BOT_TOKEN"]
        if not token:
            return None
        try:
            response = requests.post(f"https://api.telegram.org/bot{token}/{method}", json=data, timeout=5)
            response.raise_for_status()
            payload = response.json()
            return payload.get("result") if isinstance(payload, dict) and payload.get("ok") is True else None
        except (requests.RequestException, ValueError):
            app.logger.warning("Telegram request failed; delivery unconfirmed")
            return None

    def block(action, ip, *, manual=False):
        executor = app.config["BLOCK_EXECUTOR"]
        if not executor or (action == "add" and not manual and not app.config["K1_BLOCK_ENABLED"]):
            return False
        try:
            address = ipaddress.ip_address(ip)
            network = ipaddress.ip_network(app.config["LAB_CIDR"], strict=False)
            if address.version != 4 or address not in network or ip in PROTECTED_IPS:
                return False
        except ValueError:
            return False
        try:
            command = [executor, action, ip]
            if executor.lower().endswith(".py"):
                command.insert(0, sys.executable)
            subprocess.run(command, check=True, timeout=20, capture_output=True)
            return True
        except subprocess.CalledProcessError as error:
            if action == "add" and error.returncode == 3:
                return False
            app.logger.warning("Block executor failed")
            return False
        except (OSError, subprocess.SubprocessError):
            app.logger.exception("Block executor failed")
            return False

    def code_hash(challenge_id, code):
        return hmac.new(app.config["SECRET_KEY"].encode(), f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()

    def new_link_challenge(user_id, kind):
        token = secrets.token_urlsafe(24)
        challenge_id = secrets.token_urlsafe(24)
        execute("INSERT INTO auth_challenges (id,user_id,kind,token_hash,expires_at,approved_at,consumed_at,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (challenge_id, user_id, kind, hashlib.sha256(token.encode()).hexdigest(),
                 stamp(utcnow() + timedelta(minutes=10)), None, None, stamp()))
        return {"status": "link_required", "challenge_id": challenge_id,
                "url": f"https://t.me/{app.config['TELEGRAM_BOT_USERNAME']}?start={token}", "expires_in": 600}

    def send_otp(challenge_id, chat_id, purpose):
        code = f"{secrets.randbelow(1000000):06d}"
        sent = telegram("sendMessage", {"chat_id": chat_id,
                "text": f"Mini-SOC {purpose}: {code}\nEnter this code on the website. It expires with your request. Never share it."})
        if not sent:
            return False
        execute("DELETE FROM telegram_codes WHERE challenge_id=?", (challenge_id,))
        execute("INSERT INTO telegram_codes VALUES (?,?,?,?)", (challenge_id, code_hash(challenge_id, code), str(chat_id), 0))
        return True

    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.post("/api/auth/register")
    def register():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username) or len(password) < 12 or len(password) > 128:
            return jsonify(error="Username must be 3-32 letters, digits or underscores; password 12-128 characters"), 400
        if not app.config["TELEGRAM_BOT_TOKEN"] or not app.config["TELEGRAM_BOT_USERNAME"]:
            return jsonify(error="Telegram bot is not configured"), 503
        if one("SELECT id FROM users WHERE username=?", (username,)):
            return jsonify(error="Username already exists"), 409
        user_id = secrets.token_hex(12)
        execute("INSERT INTO users (id,username,password_hash,role,telegram_chat_id,created_at,active) VALUES (?,?,?,?,?,?,?)",
                (user_id, username, generate_password_hash(password), "member", None, stamp(), 0))
        result = new_link_challenge(user_id, "register")
        audit(user_id, "register_pending", username)
        db().commit()
        return jsonify(result), 201

    @app.post("/api/auth/login")
    def login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip().lower()
        password = str(data.get("password", ""))
        user = one("SELECT * FROM users WHERE username=?", (username,))
        if not user or not check_password_hash(user["password_hash"], password):
            time.sleep(0.15)
            return jsonify(error="Invalid credentials"), 401
        if user["role"] == "admin":
            session.clear()
            session.update(uid=user["id"], csrf=secrets.token_urlsafe(32), rf_demo_started_at=stamp())
            session.permanent = True
            audit(user["id"], "login", user["id"])
            db().commit()
            return jsonify(status="authenticated", user={"username": username, "role": "admin",
                                                          "telegram_linked": bool(user["telegram_chat_id"])}, csrf_token=session["csrf"])
        if not app.config["TELEGRAM_BOT_TOKEN"]:
            return jsonify(error="Telegram bot is not configured"), 503
        if not user["telegram_chat_id"]:
            if not app.config["TELEGRAM_BOT_USERNAME"]:
                return jsonify(error="Telegram bot username is not configured"), 503
            result = new_link_challenge(user["id"], "enroll")
            db().commit()
            return jsonify(result)
        recent = one("SELECT COUNT(*) AS n FROM auth_challenges WHERE user_id=? AND kind='login' AND created_at>=?",
                     (user["id"], stamp(utcnow() - timedelta(minutes=10))))["n"]
        if recent >= 5:
            return jsonify(error="Too many login codes; wait 10 minutes"), 429
        challenge_id = secrets.token_urlsafe(24)
        expires = stamp(utcnow() + timedelta(minutes=3))
        execute("INSERT INTO auth_challenges (id,user_id,kind,token_hash,expires_at,approved_at,consumed_at,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (challenge_id, user["id"], "login", "", expires, None, None, stamp()))
        if not send_otp(challenge_id, user["telegram_chat_id"], "login code"):
            db().rollback()
            return jsonify(error="Could not send Telegram code"), 503
        db().commit()
        return jsonify(status="code_required", challenge_id=challenge_id)

    @app.post("/api/auth/verify")
    def verify():
        data = request.get_json(silent=True) or {}
        challenge = one("SELECT * FROM auth_challenges WHERE id=?", (data.get("challenge_id", ""),))
        if not challenge or challenge["consumed_at"] or parse_time(challenge["expires_at"]) < utcnow():
            return jsonify(error="Challenge expired"), 401
        if challenge["kind"] == "relink" and session.get("uid") != challenge["user_id"]:
            return jsonify(error="Authentication required"), 401
        code = str(data.get("code", ""))
        if not re.fullmatch(r"[0-9]{6}", code):
            return jsonify(error="Enter the 6-digit Telegram code"), 400
        otp = one("SELECT * FROM telegram_codes WHERE challenge_id=?", (challenge["id"],))
        if not otp:
            return jsonify(error="Open the Telegram link and press Start to receive a code"), 409
        if otp["attempts"] >= 5:
            return jsonify(error="Too many attempts; start again"), 429
        if not hmac.compare_digest(otp["code_hash"], code_hash(challenge["id"], code)):
            execute("UPDATE telegram_codes SET attempts=attempts+1 WHERE challenge_id=?", (challenge["id"],))
            db().commit()
            return jsonify(error="Incorrect code"), 401
        user = one("SELECT id,username,role,active FROM users WHERE id=?", (challenge["user_id"],))
        if not user:
            return jsonify(error="Account not found"), 404
        if challenge["kind"] in ("register", "enroll", "relink"):
            existing = one("SELECT id FROM users WHERE telegram_chat_id=? AND id<>?", (otp["chat_id"], user["id"]))
            if existing:
                return jsonify(error="Telegram account is already linked to another user"), 409
            execute("UPDATE users SET telegram_chat_id=?, active=1 WHERE id=?", (otp["chat_id"], user["id"]))
        execute("UPDATE auth_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL", (stamp(), challenge["id"]))
        execute("DELETE FROM telegram_codes WHERE challenge_id=?", (challenge["id"],))
        if challenge["kind"] == "relink":
            audit(user["id"], "telegram_relink", user["id"])
            db().commit()
            return jsonify(status="linked", user={"username": user["username"], "role": user["role"], "telegram_linked": True})
        session.clear()
        session.update(uid=user["id"], csrf=secrets.token_urlsafe(32), rf_demo_started_at=stamp())
        session.permanent = True
        audit(user["id"], "register_verified" if challenge["kind"] == "register" else "login_2fa", user["id"])
        db().commit()
        return jsonify(status="authenticated", user={"username": user["username"], "role": user["role"],
                                                      "telegram_linked": True}, csrf_token=session["csrf"])

    @app.get("/api/auth/me")
    @authenticated
    def me():
        linked = one("SELECT telegram_chat_id FROM users WHERE id=?", (g.user["id"],))
        return jsonify(user={"username": g.user["username"], "role": g.user["role"],
                             "telegram_linked": bool(linked["telegram_chat_id"])}, csrf_token=session["csrf"])

    @app.post("/api/auth/logout")
    @authenticated
    def logout():
        audit(g.user["id"], "logout", g.user["id"])
        db().commit()
        session.clear()
        return jsonify(status="ok")

    @app.post("/api/auth/link")
    @authenticated
    def link_start():
        data = request.get_json(silent=True) or {}
        user = one("SELECT password_hash,telegram_chat_id FROM users WHERE id=?", (g.user["id"],))
        if not check_password_hash(user["password_hash"], str(data.get("password", ""))):
            return jsonify(error="Invalid password"), 401
        if not app.config["TELEGRAM_BOT_TOKEN"] or not app.config["TELEGRAM_BOT_USERNAME"]:
            return jsonify(error="Bot username is not configured"), 503
        result = new_link_challenge(g.user["id"], "relink")
        audit(g.user["id"], "telegram_link_requested", g.user["id"])
        db().commit()
        return jsonify(result)

    @app.post("/api/users")
    @admin_only
    def create_member():
        username = "member_" + secrets.token_hex(4)
        password = secrets.token_urlsafe(24)
        execute("INSERT INTO users (id,username,password_hash,role,telegram_chat_id,created_at,active) VALUES (?,?,?,?,?,?,?)",
                (secrets.token_hex(12), username, generate_password_hash(password), "member", None, stamp(), 0))
        audit(g.user["id"], "create_member", username)
        db().commit()
        return jsonify(username=username, password=password, role="member"), 201

    @app.post("/api/telegram/webhook", endpoint="telegram_webhook")
    def telegram_webhook():
        secret = app.config["TELEGRAM_WEBHOOK_SECRET"]
        if not secret or not hmac.compare_digest(request.headers.get("X-Telegram-Bot-Api-Secret-Token", ""), secret):
            return jsonify(error="Forbidden"), 403
        update = request.get_json(silent=True) or {}
        message = update.get("message") or {}
        if str(message.get("text", "")).split(" ", 1)[0].split("@", 1)[0] == "/chatid":
            chat = (message.get("chat") or {}).get("id")
            if chat:
                telegram("sendMessage", {"chat_id": chat, "text": f"Mini-SOC chat ID: {chat}"})
            return jsonify(ok=True)
        if str(message.get("text", "")).startswith("/start"):
            chat = (message.get("chat") or {}).get("id")
            if not chat:
                return jsonify(ok=True)
            pieces = message["text"].split(" ", 1)
            token = pieces[1].strip() if len(pieces) == 2 else ""
            challenge = one("SELECT * FROM auth_challenges WHERE token_hash=? AND kind IN ('register','enroll','relink')",
                            (hashlib.sha256(token.encode()).hexdigest(),)) if token else None
            if not challenge or challenge["consumed_at"] or parse_time(challenge["expires_at"]) <= utcnow():
                telegram("sendMessage", {"chat_id": chat, "text": "Open the Telegram link shown on the Mini-SOC website to receive a verification code. The link may have expired."})
            elif send_otp(challenge["id"], chat, "verification code"):
                db().commit()
            else:
                db().rollback()
        callback = update.get("callback_query") or {}
        callback_data = str(callback.get("data", ""))
        if callback_data.startswith("incident_ack:"):
            incident_id = callback_data.split(":", 1)[1]
            chat = ((callback.get("message") or {}).get("chat") or {}).get("id")
            authorized = bool(app.config["TELEGRAM_ALERT_CHAT_ID"] and str(chat) == app.config["TELEGRAM_ALERT_CHAT_ID"])
            row = one("SELECT timestamp,telegram_ack_at FROM incidents WHERE id=?", (incident_id,)) if authorized else None
            reply = "Unauthorized or unknown incident"
            if row and row["telegram_ack_at"]:
                reply = "Already acknowledged; no new confirmation"
            if row and not row["telegram_ack_at"]:
                acknowledged = utcnow()
                updated = execute("UPDATE incidents SET telegram_ack_at=? WHERE id=? AND telegram_ack_at IS NULL",
                                  (stamp(acknowledged), incident_id))
                if updated.rowcount:
                    timestamp = parse_time(row["timestamp"])
                    sample("telegram", incident_id, (acknowledged - timestamp).total_seconds() if timestamp else None)
                db().commit()
                if updated.rowcount:
                    reply = "Acknowledged"
                else:
                    current = one("SELECT telegram_ack_at FROM incidents WHERE id=?", (incident_id,))
                    reply = ("Already acknowledged; no new confirmation" if current and current["telegram_ack_at"]
                             else "Acknowledgement not recorded; please try again")
            if callback.get("id"):
                telegram("answerCallbackQuery", {"callback_query_id": callback["id"], "text": reply})
        return jsonify(ok=True)

    @app.get("/api/incidents")
    @authenticated
    def incidents():
        page = max(1, request.args.get("page", 1, type=int))
        size = min(100, max(1, request.args.get("per_page", 100, type=int)))
        clauses, values = [], []
        severity = request.args.get("severity", "")
        status = request.args.get("status", "")
        search = request.args.get("q", "").strip()[:100]
        if severity:
            if severity not in ("critical", "high", "medium", "low"):
                return jsonify(error="Invalid severity"), 400
            clauses.append("severity=?"); values.append(severity)
        if status:
            if status not in ("active", "investigating", "resolved", "false_positive"):
                return jsonify(error="Invalid status"), 400
            clauses.append("status=?"); values.append(status)
        if search:
            clauses.append("(id LIKE ? OR title LIKE ? OR source_ip LIKE ? OR rule_id LIKE ?)")
            values.extend([f"%{search}%"] * 4)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = one("SELECT COUNT(*) AS n FROM incidents" + where, values)["n"]
        items = all_rows("SELECT * FROM incidents" + where + " ORDER BY timestamp DESC LIMIT ? OFFSET ?", (*values, size, (page - 1) * size))
        return jsonify(incidents=items, total=total, total_pages=(total + size - 1) // size)

    @app.get("/api/blocked_ips")
    @authenticated
    def blocked_ips():
        return jsonify(blocked_ips=all_rows("SELECT * FROM blocked_ips WHERE unblocked_at IS NULL AND expires_at>? ORDER BY blocked_at DESC", (stamp(),)))

    @app.get("/api/stats")
    @authenticated
    def stats():
        row = one("SELECT COUNT(*) AS total_alerts, COUNT(DISTINCT source_ip) AS unique_sources, SUM(CASE WHEN status IN ('active','investigating') THEN 1 ELSE 0 END) AS active_incidents FROM incidents WHERE timestamp>=?", (stamp(utcnow() - timedelta(hours=24)),))
        row["active_incidents"] = row["active_incidents"] or 0
        row["blocked_ips"] = one("SELECT COUNT(*) AS n FROM blocked_ips WHERE unblocked_at IS NULL AND expires_at>?", (stamp(),))["n"]
        row["risk_score"] = None if not row["total_alerts"] else min(100, 20 * one("SELECT COUNT(*) AS n FROM incidents WHERE severity='critical' AND status IN ('active','investigating')")["n"] + 5 * row["active_incidents"])
        return jsonify(row)

    @app.get("/api/timeline")
    @authenticated
    def timeline():
        since = utcnow() - timedelta(hours=24)
        rows = all_rows("SELECT timestamp FROM incidents WHERE timestamp>=?", (stamp(since),))
        counts = [0] * 24
        for row in rows:
            dt = parse_time(row["timestamp"])
            if dt and dt >= since:
                counts[min(23, int((dt - since).total_seconds() // 3600))] += 1
        return jsonify(timeline=[{"hour": (since + timedelta(hours=i)).strftime("%H:%M"), "alerts": n} for i, n in enumerate(counts)])

    @app.get("/api/top_attackers")
    @authenticated
    def top_attackers():
        return jsonify(top_attackers=all_rows("SELECT source_ip AS ip, COUNT(*) AS count FROM incidents WHERE source_ip IS NOT NULL AND timestamp>=? GROUP BY source_ip ORDER BY count DESC LIMIT 4", (stamp(utcnow() - timedelta(days=7)),)))

    @app.get("/api/metrics")
    @authenticated
    def metrics():
        result = {}
        for kind, key in (("ttd", "ttd"), ("ttr", "ttr"), ("telegram", "telegram_delay"), ("dashboard", "dashboard_delay")):
            row = one("SELECT AVG(seconds) AS average, MIN(seconds) AS minimum, MAX(seconds) AS maximum, COUNT(*) AS count FROM metric_samples WHERE kind=?", (kind,))
            result[key] = round(row["average"], 2) if row["average"] is not None else None
            result[key + "_count"] = row["count"]
            result[key + "_min"] = round(row["minimum"], 2) if row["minimum"] is not None else None
            result[key + "_max"] = round(row["maximum"], 2) if row["maximum"] is not None else None
        # Preserve telegram_delay for existing clients. It measures acknowledgement, not sending.
        for suffix in ("", "_count", "_min", "_max"):
            result["telegram_ack_delay" + suffix] = result["telegram_delay" + suffix]
        period = one("SELECT started_at FROM telegram_ack_period WHERE id=1")
        started_at = period["started_at"] if period else None
        result["telegram_ack_period_started_at"] = started_at
        result["telegram_ack_count"] = one(
            "SELECT COUNT(*) AS n FROM incidents WHERE telegram_ack_at>?", (started_at,)
        )["n"] if started_at else 0
        sent_delays = []
        for incident in all_rows(
                "SELECT created_at,notified_at FROM incidents "
                "WHERE scenario IN ('K1','K2','K3','K4') AND notified_at IS NOT NULL"):
            created = parse_time(incident["created_at"])
            notified = parse_time(incident["notified_at"])
            if created and notified and notified >= created:
                sent_delays.append((notified - created).total_seconds())
        result["telegram_send_delay"] = round(sum(sent_delays) / len(sent_delays), 2) if sent_delays else None
        result["telegram_send_delay_count"] = len(sent_delays)
        summaries = {name: {"values": [], "reasons": {}} for name in ("ttd", "notification", "block")}
        for alert, measurements, _ in automatic_measurements():
            for name, (value, reason) in measurements.items():
                if name == "block" and alert["scenario"] != "K1":
                    continue
                summary = summaries[name]
                if value is not None:
                    summary["values"].append(value)
                else:
                    summary["reasons"][reason] = summary["reasons"].get(reason, 0) + 1
        result["automatic_timing"] = {}
        for name, summary in summaries.items():
            values = summary["values"]
            result["automatic_timing"][name] = {
                "seconds": round(sum(values) / len(values), 3) if values else None,
                "count": len(values), "reasons": summary["reasons"],
            }
        fp = one("SELECT COUNT(*) AS total, SUM(CASE WHEN passed=0 THEN 1 ELSE 0 END) AS failed FROM evaluation_runs WHERE test_id LIKE 'FP-%'")
        result["false_positive_rate"] = round((fp["failed"] or 0) * 100 / fp["total"], 2) if fp["total"] else None
        result["false_positive_tests"] = fp["total"]
        result["coverage"] = one("SELECT COUNT(DISTINCT scenario) AS n FROM incidents")["n"]
        return jsonify(result)

    @app.get("/api/metrics/rf-demo")
    @authenticated
    def rf_demo():
        from ai.rf_dashboard import demo_evaluation
        if "rf_demo_started_at" not in session:
            session["rf_demo_started_at"] = stamp()
        return jsonify(demo_evaluation(db(), session["rf_demo_started_at"]))

    @app.post("/api/metrics/telegram-ack/reset")
    @admin_only
    def reset_telegram_ack():
        started_at = stamp()
        execute("INSERT INTO telegram_ack_period (id,started_at) VALUES (1,?) "
                "ON CONFLICT(id) DO UPDATE SET started_at=excluded.started_at "
                "WHERE telegram_ack_period.started_at<excluded.started_at", (started_at,))
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/evaluations/timing-runs")
    @admin_only
    def timing_runs():
        return jsonify(runs=all_rows(
            "SELECT run_id,scenario_id,attack_start_at FROM evaluation_timing_runs "
            "WHERE incident_id IS NULL ORDER BY created_at DESC LIMIT 30"))

    def timing_evidence(incident_id):
        from db import ai_ready

        evidence = one("SELECT payload,sha256 FROM raw_alerts WHERE incident_id=?", (incident_id,)) if ai_ready(db()) else None
        return evidence or one("SELECT payload,sha256 FROM incident_evidence WHERE incident_id=?", (incident_id,))

    @app.get("/api/evaluations/timing-runs/<run_id>/incidents")
    @admin_only
    def timing_run_incidents(run_id):
        from ai.wazuh_context import context

        run = one("SELECT * FROM evaluation_timing_runs WHERE run_id=?", (run_id,))
        if not run:
            return jsonify(error="Timing run not found"), 404
        if run["incident_id"]:
            return jsonify(error="Timing run is already linked"), 409
        candidates = all_rows(
            "SELECT id,alert_id,rule_id,timestamp,created_at FROM incidents "
            "WHERE scenario=? AND attack_start_at IS NULL AND created_at>? "
            "AND timestamp>=? ORDER BY timestamp DESC LIMIT 50",
            (run["scenario_id"], run["created_at"], run["attack_start_at"]),
        )
        matches = []
        for incident in candidates:
            if RULE_SCENARIOS.get(incident["rule_id"]) != run["scenario_id"]:
                continue
            evidence = timing_evidence(incident["id"])
            verified = timing.stored_alert(incident, evidence) if evidence else None
            if not verified or parse_time(verified["detected_at"]) != parse_time(incident["timestamp"]):
                continue
            if context(json.loads(evidence["payload"]))["simulation"]:
                continue
            matches.append(dict(id=incident["id"], alert_id=incident["alert_id"],
                                timestamp=incident["timestamp"], alert_sha256=evidence["sha256"]))
        return jsonify(incidents=matches)

    @app.post("/api/evaluations/timing-runs")
    @admin_only
    def timing_run_add():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Timing run must be an object"), 400
        run_id = data.get("run_id")
        scenario = data.get("scenario_id")
        source = data.get("start_source")
        evidence = data.get("evidence_ref")
        start = data.get("attack_start_at")
        if (not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", run_id)
                or scenario not in TIMING_SCENARIOS or source not in ("operator_observed", "correlated_log")
                or not isinstance(evidence, str) or not evidence.strip() or len(evidence) > 1000):
            return jsonify(error="Valid run ID, K1–K4 scenario, start source and evidence reference required"), 400
        try:
            started = datetime.fromisoformat(start.replace("Z", "+00:00")) if isinstance(start, str) else None
        except ValueError:
            started = None
        now = utcnow()
        if not started or started.utcoffset() != timedelta(0) or started > now:
            return jsonify(error="Attack start must be a UTC timestamp at or before registration"), 400
        saved = execute(
            "INSERT INTO evaluation_timing_runs "
            "(run_id,scenario_id,attack_start_at,start_source,evidence_ref,recorded_by,created_at) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(run_id) DO NOTHING",
            (run_id, scenario, stamp(started), source, evidence.strip(), g.user["id"], stamp(now)),
        )
        if not saved.rowcount:
            return jsonify(error="Timing run ID already exists"), 409
        audit(g.user["id"], "timing_run_recorded", run_id, scenario)
        db().commit()
        return jsonify(run_id=run_id, scenario_id=scenario, attack_start_at=stamp(started)), 201

    @app.post("/api/evaluations/timing-runs/<run_id>/link")
    @admin_only
    def timing_run_link(run_id):
        from ai.wazuh_context import context
        from ml.evidence import valid_raw

        data = request.get_json(silent=True)
        fields = ("incident_id", "alert_id", "alert_sha256", "link_evidence_ref")
        if (not isinstance(data, dict) or data.get("verified") is not True
                or any(not isinstance(data.get(field), str) or not data[field].strip()
                       or len(data[field]) > (1000 if field == "link_evidence_ref" else 200) for field in fields)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", data["alert_sha256"])):
            return jsonify(error="Verified incident ID, Wazuh alert ID, SHA-256 and link evidence required"), 400
        run = one("SELECT * FROM evaluation_timing_runs WHERE run_id=?", (run_id,))
        incident = one(
            "SELECT id,alert_id,scenario,rule_id,timestamp,created_at,attack_start_at "
            "FROM incidents WHERE id=?", (data["incident_id"],),
        )
        if not run or not incident:
            return jsonify(error="Timing run or incident not found"), 404
        if run["incident_id"] or incident["attack_start_at"]:
            return jsonify(error="Run or incident already has a timing link"), 409
        if (incident["scenario"] != run["scenario_id"] or incident["alert_id"] != data["alert_id"]
                or RULE_SCENARIOS.get(incident["rule_id"]) != run["scenario_id"]):
            return jsonify(error="Incident does not match the run scenario or Wazuh alert ID"), 409
        raw = timing_evidence(incident["id"])
        if not raw or not valid_raw(raw) or raw["sha256"] != data["alert_sha256"].lower():
            return jsonify(error="Matching Wazuh evidence with valid SHA-256 required"), 409
        try:
            meta = context(json.loads(raw["payload"]))
        except (ValueError, TypeError):
            return jsonify(error="Invalid Wazuh evidence"), 409
        detected = parse_time(meta["timestamp"])
        started, registered = parse_time(run["attack_start_at"]), parse_time(run["created_at"])
        created = parse_time(incident["created_at"])
        if (meta["simulation"] or meta["alert_id"] != incident["alert_id"] or meta["rule_id"] != incident["rule_id"]
                or not detected or detected != parse_time(incident["timestamp"])):
            return jsonify(error="Wazuh evidence does not confirm the incident and detection time"), 409
        if not started or not registered or not created or not started <= detected <= created or not registered < created:
            return jsonify(error="Invalid timing order or incident predates run registration"), 409
        # The conditional writes and timing sample commit together, including under concurrent requests.
        changed = execute(
            "UPDATE incidents SET attack_start_at=? WHERE id=? AND attack_start_at IS NULL",
            (run["attack_start_at"], incident["id"]),
        )
        linked = changed.rowcount and execute(
            "UPDATE evaluation_timing_runs SET incident_id=?,alert_sha256=?,link_evidence_ref=?,linked_by=?,linked_at=? "
            "WHERE run_id=? AND incident_id IS NULL",
            (incident["id"], raw["sha256"], data["link_evidence_ref"].strip(), g.user["id"], stamp(), run_id),
        ).rowcount
        if not linked:
            db().rollback()
            return jsonify(error="Run or incident already has a timing link"), 409
        seconds = (detected - started).total_seconds()
        sample("ttd", incident["id"], seconds)
        audit(g.user["id"], "timing_run_linked", run_id, incident["id"])
        db().commit()
        return jsonify(run_id=run_id, incident_id=incident["id"], ttd=round(seconds, 3)), 201

    @app.post("/api/metrics/dashboard-visible")
    @authenticated
    def dashboard_visible():
        data = request.get_json(silent=True) or {}
        ids = data.get("incident_ids") or []
        if not isinstance(ids, list) or len(ids) > 100:
            return jsonify(error="Invalid incident IDs"), 400
        now = utcnow()
        recorded = 0
        for incident_id in ids:
            if not isinstance(incident_id, str):
                continue
            row = one("SELECT timestamp,dashboard_visible_at FROM incidents WHERE id=?", (incident_id,))
            timestamp = parse_time(row["timestamp"]) if row else None
            if not row or row["dashboard_visible_at"] or not timestamp:
                continue
            delay = (now - timestamp).total_seconds()
            if 0 <= delay <= 60:
                changed = execute("UPDATE incidents SET dashboard_visible_at=? WHERE id=? AND dashboard_visible_at IS NULL", (stamp(now), incident_id))
                if changed.rowcount:
                    sample("dashboard", incident_id, delay)
                    recorded += 1
        db().commit()
        return jsonify(recorded=recorded)

    @app.get("/api/evaluations")
    @authenticated
    def evaluation_list():
        return jsonify(runs=all_rows("SELECT * FROM evaluation_runs ORDER BY created_at DESC LIMIT 500"))

    @app.post("/api/evaluations")
    @authenticated
    def evaluation_add():
        data = request.get_json(silent=True) or {}
        definitions = {"TC-A1": ("K1", 1, 1), "TC-A2": ("K2", 1, 0),
                       "TC-A3": ("K3", 1, 0), "TC-A4": ("K4", 1, 0),
                       "FP-01": ("K1", 0, 0), "FP-02": ("K2", None, 0), "FP-03": ("K3", 0, 0)}
        test_id = str(data.get("test_id", ""))
        if test_id not in definitions or type(data.get("observed_alert")) is not bool or type(data.get("observed_block")) is not bool:
            return jsonify(error="Invalid evaluation result"), 400
        scenario, expected_alert, expected_block = definitions[test_id]
        observed_alert, observed_block = data["observed_alert"], data["observed_block"]
        passed = (expected_alert is None or observed_alert == bool(expected_alert)) and observed_block == bool(expected_block)
        row_id = secrets.token_hex(12)
        execute("INSERT INTO evaluation_runs VALUES (?,?,?,?,?,?,?,?,?,?)", (row_id, test_id, scenario,
                expected_alert if expected_alert is not None else -1, int(observed_alert), expected_block,
                int(observed_block), int(passed), str(data.get("notes", ""))[:1000], stamp()))
        audit(g.user["id"], "evaluation_recorded", row_id, test_id)
        db().commit()
        return jsonify(id=row_id, passed=passed), 201

    @app.get("/api/evaluations.csv")
    @authenticated
    def evaluation_csv():
        import csv
        import io
        output = io.StringIO()
        columns = ("id", "test_id", "scenario", "expected_alert", "observed_alert", "expected_block", "observed_block", "passed", "notes", "created_at")
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows(all_rows("SELECT * FROM evaluation_runs ORDER BY created_at"))
        return Response("\ufeff" + output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=mini-soc-evaluations.csv"})

    @app.get("/api/evidence/<incident_id>")
    @authenticated
    def evidence(incident_id):
        from db import ai_ready
        from ml.evidence import valid_raw

        evidence = one("SELECT * FROM incident_evidence WHERE incident_id=?", (incident_id,))
        if evidence is None and ai_ready(db()):
            evidence = one(
                "SELECT incident_id, sha256, payload, received_at AS captured_at "
                "FROM raw_alerts WHERE incident_id=?", (incident_id,)
            )
        if evidence is None:
            return jsonify(error="Evidence not found"), 404
        if not valid_raw(evidence):
            return jsonify(error="Original evidence checksum mismatch"), 409
        return jsonify(evidence)

    @app.post("/api/mark_fp/<incident_id>")
    @authenticated
    def mark_fp(incident_id):
        row = one("SELECT id FROM incidents WHERE id=?", (incident_id,))
        if not row:
            return jsonify(error="Incident not found"), 404
        execute("UPDATE incidents SET status='false_positive' WHERE id=?", (incident_id,))
        audit(g.user["id"], "mark_fp", incident_id)
        db().commit()
        return jsonify(status="false_positive")

    @app.post("/api/block/<incident_id>")
    @admin_only
    def block_incident(incident_id):
        incident = one("SELECT source_ip FROM incidents WHERE id=?", (incident_id,))
        if not incident:
            return jsonify(error="Incident not found"), 404
        try:
            address = ipaddress.IPv4Address(incident["source_ip"] or "")
            network = ipaddress.ip_network(app.config["LAB_CIDR"], strict=False)
        except ValueError:
            return jsonify(error="Incident has no valid lab IPv4 address"), 400
        ip = str(address)
        if (address not in network or ip in PROTECTED_IPS or ip == "192.168.1.10"
                or address in (network.network_address, network.broadcast_address)):
            return jsonify(error="Protected IP or outside the lab network"), 400
        if app.config["DATABASE_URL"].startswith("postgres"):
            execute("SELECT pg_advisory_xact_lock(hashtext(?))", ("minisoc:block:" + ip,))
        else:
            execute("BEGIN IMMEDIATE")
        if one("SELECT ip FROM whitelist WHERE ip=?", (ip,)):
            return jsonify(error="IP is on the whitelist"), 409
        existing = one("SELECT * FROM blocked_ips WHERE ip=? AND unblocked_at IS NULL", (ip,))
        if existing:
            if existing["expires_at"] > stamp():
                return jsonify(blocked=existing)
            return jsonify(error="Expired firewall entry must be removed first"), 409

        blocked_at = stamp()
        reason = "Manual admin block"
        execute("""INSERT INTO blocked_ips VALUES (?,?,?,?,?,NULL)
            ON CONFLICT(ip) DO UPDATE SET incident_id=excluded.incident_id,
            reason=excluded.reason, blocked_at=excluded.blocked_at,
            expires_at=excluded.expires_at, unblocked_at=NULL""",
            (ip, incident_id, reason, blocked_at, MANUAL_BLOCK_NO_EXPIRY))
        audit(g.user["id"], "block", ip, incident_id)
        if not block("add", ip, manual=True):
            db().rollback()
            return jsonify(error="Firewall block failed; check BLOCK_EXECUTOR and target access"), 503
        try:
            db().commit()
        except Exception:
            db().rollback()
            if not block("delete", ip):
                app.logger.error("Could not remove firewall rule after failed manual block commit")
            raise
        return jsonify(blocked=dict(ip=ip, incident_id=incident_id, reason=reason,
            blocked_at=blocked_at, expires_at=MANUAL_BLOCK_NO_EXPIRY)), 201

    @app.post("/api/unblock/<ip>")
    @admin_only
    def unblock(ip):
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return jsonify(error="Invalid IP"), 400
        row = one("SELECT * FROM blocked_ips WHERE ip=? AND unblocked_at IS NULL", (ip,))
        if not row:
            return jsonify(error="Block not found"), 404
        if not block("delete", ip):
            return jsonify(error="Block executor unavailable"), 503
        execute("UPDATE blocked_ips SET unblocked_at=? WHERE ip=?", (stamp(), ip))
        audit(g.user["id"], "unblock", ip)
        db().commit()
        return jsonify(status="unblocked")

    @app.get("/api/whitelist")
    @authenticated
    def whitelist():
        return jsonify(whitelist=all_rows("SELECT * FROM whitelist ORDER BY ip"))

    @app.post("/api/whitelist")
    @admin_only
    def whitelist_add():
        data = request.get_json(silent=True) or {}
        try:
            ip = str(ipaddress.ip_address(data.get("ip", "")))
        except ValueError:
            return jsonify(error="Invalid IP"), 400
        if one("SELECT ip FROM blocked_ips WHERE ip=? AND unblocked_at IS NULL", (ip,)):
            return jsonify(error="Unblock this IP before adding it to the whitelist"), 409
        try:
            execute("INSERT INTO whitelist VALUES (?,?,?)", (ip, str(data.get("reason", ""))[:200], stamp()))
            audit(g.user["id"], "whitelist_add", ip)
            db().commit()
        except Exception:
            db().rollback()
            return jsonify(error="IP already whitelisted"), 409
        return jsonify(ip=ip), 201

    @app.delete("/api/whitelist/<ip>")
    @admin_only
    def whitelist_remove(ip):
        if ip in PROTECTED_IPS:
            return jsonify(error="Protected lab IP cannot be removed"), 403
        execute("DELETE FROM whitelist WHERE ip=?", (ip,))
        audit(g.user["id"], "whitelist_remove", ip)
        db().commit()
        return jsonify(status="removed")

    @app.get("/api/audit")
    @admin_only
    def audit_list():
        return jsonify(actions=all_rows("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 100"))

    @app.post("/api/timing/source")
    def timing_source():
        key = app.config["TIMING_SOURCE_KEY"]
        if not key or not hmac.compare_digest(request.headers.get("X-Timing-Key", ""), key):
            return jsonify(error="Unauthorized"), 401
        limit = 1024 * 1024
        if request.content_length is None or request.content_length > limit:
            return jsonify(error="Invalid source evidence size"), 413
        try:
            record = timing.source_record(request.get_json(silent=True))
        except (ValueError, UnicodeError):
            return jsonify(error="Invalid source evidence"), 400
        inserted = execute("INSERT INTO timing_source VALUES (?,?,?,?,?,?,?) ON CONFLICT(sha256) DO NOTHING", record)
        db().commit()
        return jsonify(status="accepted" if inserted.rowcount else "duplicate"), 200

    def automatic_measurements():
        from db import ai_ready

        alerts = all_rows(
            "SELECT a.incident_id,a.alert_id,a.rule_id,a.agent_id,a.alert_sha256,"
            "a.trigger_sha256,a.detected_at,i.scenario,i.notified_at,i.responded_at FROM timing_alerts a "
            "JOIN incidents i ON i.id=a.incident_id")
        # Read historical evidence in place. The incident timestamp may have
        # fallen back to ingest time, so only the original JSON can supply it.
        legacy = all_rows(
            "SELECT i.id AS incident_id,i.alert_id,i.rule_id,i.scenario,i.notified_at "
            "FROM incidents i LEFT JOIN timing_alerts a ON a.incident_id=i.id "
            "WHERE a.incident_id IS NULL AND i.scenario IN ('K1','K2','K3','K4')")
        evidence_sources = {}
        if legacy:
            tables = ("raw_alerts", "incident_evidence") if ai_ready(db()) else ("incident_evidence",)
            for table in tables:
                for evidence in all_rows(
                        f"SELECT e.incident_id,e.payload,e.sha256 FROM {table} e "
                        "LEFT JOIN timing_alerts a ON a.incident_id=e.incident_id WHERE a.incident_id IS NULL"):
                    evidence_sources.setdefault(evidence["incident_id"], []).append(evidence)
        for incident in legacy:
            verified = [record for evidence in evidence_sources.get(incident["incident_id"], ())
                        if (record := timing.stored_alert(incident, evidence))]
            usable = verified[0] if verified and all(record == verified[0] for record in verified) else {}
            alerts.append({**incident, "responded_at": None, "detected_at": None,
                           "detection_reason": None if usable else "missing_verified_alert",
                           "agent_id": "", "alert_sha256": None, "trigger_sha256": "", **usable})
        candidates = {}
        matches = {}
        for row in all_rows("SELECT rule_id,agent_id,trigger_sha256,started_at,trigger_at,sha256 FROM timing_source"):
            key = (row["rule_id"], row["agent_id"], row["trigger_sha256"])
            candidates.setdefault(key, []).append(row)
        for row in alerts:
            key = (row["rule_id"], row["agent_id"], row["trigger_sha256"])
            matches.setdefault(key, []).append(row["detected_at"])
        for row in alerts:
            key = (row["rule_id"], row["agent_id"], row["trigger_sha256"])
            sources = [source for source in (candidates.get(key, ()) if key[1] and key[2] else ())
                       if timing.matches_trigger(row["detected_at"], source["trigger_at"])]
            ambiguous = any(sum(timing.matches_trigger(detection, source["trigger_at"])
                                for detection in matches[key]) > 1 for source in sources)
            values = timing.measurements(row, sources, 2 if ambiguous else 1)
            evidence_hash = sources[0]["sha256"] if values["ttd"][0] is not None else None
            yield row, values, evidence_hash

    @app.get("/api/timing/incidents/<incident_id>")
    @authenticated
    def incident_timing(incident_id):
        for row, measurements, source_hash in automatic_measurements():
            if row["incident_id"] == incident_id:
                if row["scenario"] != "K1":
                    measurements["block"] = (None, "not_applicable")
                return jsonify(alert_id=row["alert_id"], alert_sha256=row["alert_sha256"],
                               rule_id=row["rule_id"], agent_id=row["agent_id"], source_sha256=source_hash,
                               measurements={key: {"seconds": value, "reason": reason}
                                             for key, (value, reason) in measurements.items()})
        return jsonify(error="No automatic timing record"), 404

    @app.post("/api/ingest", endpoint="ingest")
    def ingest():
        key = app.config["INGEST_API_KEY"]
        if not key or not hmac.compare_digest(request.headers.get("X-Ingest-Key", ""), key):
            return jsonify(error="Unauthorized"), 401
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify(error="Alert must be an object"), 400
        rule = data.get("rule") if isinstance(data.get("rule"), dict) else {}
        agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
        rule_id = str(rule.get("id", data.get("rule_id", "")))
        scenario = RULE_SCENARIOS.get(rule_id)
        if scenario is None:
            try:
                routing = configured_rules({**os.environ, **{k: v for k, v in app.config.items() if k.startswith("MINISOC_")}})
            except (ValueError, TypeError):
                return jsonify(error="Scenario configuration invalid"), 503
            scenario = routing.get(rule_id)
        if not scenario or (data.get("scenario") and data["scenario"] != scenario):
            return jsonify(error="Unsupported or mismatched rule ID/scenario"), 400
        alert_id = str(data.get("id") or data.get("alert_id") or "")
        if not alert_id or len(alert_id) > 200:
            return jsonify(error="Alert ID required"), 400
        if one("SELECT id FROM incidents WHERE alert_id=?", (alert_id,)):
            return jsonify(status="duplicate"), 200
        from ai.wazuh_context import context
        meta = context(data)
        raw_ip = (data.get("source_ip") or (data.get("data") if isinstance(data.get("data"), dict) else {}).get("srcip")) if scenario in RULE_SCENARIOS.values() else meta["source_ip"]
        try:
            source_ip = str(ipaddress.ip_address(raw_ip)) if raw_ip else None
        except (ValueError, TypeError):
            source_ip = None
        occurred = parse_time(data.get("timestamp") or data.get("alert_timestamp")) or utcnow()
        started = None if scenario in TIMING_SCENARIOS else parse_time(data.get("attack_start_at"))
        severity = data.get("severity") or (severity_for_level(rule.get("level")) if scenario not in RULE_SCENARIOS.values() else "critical" if scenario in ("K1", "K4") else "high" if scenario == "K3" else "medium")
        if severity not in ("critical", "high", "medium", "low"):
            severity = "medium"
        incident_id = "INC-" + secrets.token_hex(5).upper()
        action = "Alert only"
        responded = None
        abuse_score = None
        if scenario in RULE_SCENARIOS.values() and source_ip and app.config["ABUSEIPDB_API_KEY"] and ipaddress.ip_address(source_ip).is_global:
            try:
                response = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": source_ip, "maxAgeInDays": 90}, headers={"Key": app.config["ABUSEIPDB_API_KEY"], "Accept": "application/json"}, timeout=4)
                response.raise_for_status()
                abuse_score = response.json().get("data", {}).get("abuseConfidenceScore")
            except (requests.RequestException, ValueError):
                app.logger.exception("AbuseIPDB lookup failed")
        created_at = stamp()
        inserted = execute("INSERT INTO incidents (id,alert_id,scenario,title,description,rule_id,severity,source_ip,target,timestamp,attack_start_at,status,action,mitre,abuse_score,notified_at,responded_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(alert_id) DO NOTHING",
                (incident_id, alert_id, scenario, str(data.get("title") or rule.get("description") or scenario)[:200],
                 str(data.get("description") or data.get("full_log") or "")[:4000], rule_id, severity,
                 source_ip, str(data.get("target") or agent.get("name") or "")[:200], stamp(occurred),
                 stamp(started) if started else None, "active", action, str(data.get("mitre") or "")[:100],
                 abuse_score, None, stamp(responded) if responded else None, created_at))
        if not inserted.rowcount:
            db().rollback()
            return jsonify(status="duplicate"), 200
        if scenario == "K1" and source_ip:
            if app.config["DATABASE_URL"].startswith("postgres"):
                execute("SELECT pg_advisory_xact_lock(hashtext(?))", ("minisoc:block:" + source_ip,))
            trusted = one("SELECT ip FROM whitelist WHERE ip=?", (source_ip,))
            existing = one("SELECT ip FROM blocked_ips WHERE ip=? AND unblocked_at IS NULL AND expires_at>?", (source_ip, stamp()))
            if app.config["TARGET_AGENT_ID"] and str(agent.get("id", "")) != app.config["TARGET_AGENT_ID"]:
                action = "Unexpected agent; alert only"
            elif trusted:
                action = "Whitelisted; no block"
            elif existing:
                action = "Already blocked"
            elif not app.config["K1_BLOCK_ENABLED"] or not app.config["TARGET_AGENT_ID"]:
                action = "Automatic block disabled; alert only"
            elif block("add", source_ip):
                responded = utcnow()
                action = "IP blocked for 24 hours"
                execute("INSERT INTO blocked_ips VALUES (?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET incident_id=excluded.incident_id, reason=excluded.reason, blocked_at=excluded.blocked_at, expires_at=excluded.expires_at, unblocked_at=NULL", (source_ip, incident_id, "SSH brute-force", stamp(responded), stamp(responded + timedelta(hours=24)), None))
            else:
                action = "Block executor unavailable; alert only"
        elif scenario == "K4":
            action = "Wazuh FIM evidence stored; target snapshot requires Active Response"
        if action != "Alert only":
            execute("UPDATE incidents SET action=?,responded_at=? WHERE id=?",
                    (action, stamp(responded) if responded else None, incident_id))
        if scenario in TIMING_SCENARIOS:
            execute("SAVEPOINT timing_ingest")
            try:
                detected = timing.instant(data.get("timestamp"))
                payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
                execute("INSERT INTO timing_alerts VALUES (?,?,?,?,?,?,?,?)",
                        (incident_id, alert_id, rule_id, str(agent.get("id") or ""),
                         timing.digest(payload), timing.trigger_hash(data.get("full_log")),
                         detected.isoformat() if detected else None, payload))
                execute("RELEASE SAVEPOINT timing_ingest")
            except Exception:
                execute("ROLLBACK TO SAVEPOINT timing_ingest")
                execute("RELEASE SAVEPOINT timing_ingest")
                app.logger.warning("Timing evidence capture unavailable")
        if scenario == "K4" or scenario not in RULE_SCENARIOS.values():
            payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
            execute("INSERT INTO incident_evidence VALUES (?,?,?,?)",
                    (incident_id, hashlib.sha256(payload.encode()).hexdigest(), payload, stamp()))
        sample("ttd", incident_id, (occurred - started).total_seconds() if started else None)
        response_anchor = timing.instant(data.get("timestamp")) if scenario in TIMING_SCENARIOS else occurred
        sample("ttr", incident_id, (responded - response_anchor).total_seconds() if responded and response_anchor else None)
        message = f"Mini-SOC {scenario} | {severity}\n{source_ip or 'unknown IP'} → {agent.get('name', 'target')}\n{action}\nIncident {incident_id}"
        from notifications.links import incident_link
        message += f"\nRule {rule_id}\nTime {stamp(occurred)}"
        link=incident_link(incident_id)
        if link:
            message += '\n'+link
        # Capture AI work before staging delivery. Inference runs after commit.
        from db import ai_ready
        from ai.store import enqueue
        execute("SAVEPOINT ai_shadow")
        try:
            if ai_ready(db()):
                enqueue(db(), incident_id, data)
            execute("RELEASE SAVEPOINT ai_shadow")
        except Exception:
            execute("ROLLBACK TO SAVEPOINT ai_shadow")
            execute("RELEASE SAVEPOINT ai_shadow")
            app.logger.warning("AI shadow capture unavailable; legacy incident preserved")
        managed = False
        if app.config["TELEGRAM_BOT_TOKEN"] and app.config["TELEGRAM_ALERT_CHAT_ID"]:
            execute("SAVEPOINT telegram_route")
            try:
                from notifications.outbox import installed
                if installed(db()):
                    telegram_ai.enqueue(db(), incident_id, message, created_at)
                    managed = True
                execute("RELEASE SAVEPOINT telegram_route")
            except Exception:
                managed = False
                execute("ROLLBACK TO SAVEPOINT telegram_route")
                execute("RELEASE SAVEPOINT telegram_route")
                app.logger.warning("AI Telegram queue unavailable; continuing with immediate alert")
        sent = telegram("sendMessage", {"chat_id": app.config["TELEGRAM_ALERT_CHAT_ID"], "text": message,
                  "reply_markup": telegram_ai.keyboard(incident_id)}) if not managed and app.config["TELEGRAM_ALERT_CHAT_ID"] else None
        confirmed = isinstance(sent, dict) and type(sent.get("message_id")) is int
        if confirmed:
            notified = utcnow()
            execute("UPDATE incidents SET notified_at=? WHERE id=?", (stamp(notified), incident_id))
        if not managed and app.config['TELEGRAM_BOT_TOKEN'] and app.config['TELEGRAM_ALERT_CHAT_ID']:
            audit('notification','telegram_alert_result',incident_id,'sent' if confirmed else 'unconfirmed')
        audit("wazuh", "ingest", incident_id, action)
        db().commit()
        return jsonify(id=incident_id, action=action), 201

    @app.cli.command("init-db")
    def init_db_command():
        init_db()
        click.echo("Database initialized")

    @app.cli.command("create-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(["admin", "member"]), required=True)
    @click.password_option()
    def create_user(username, role, password):
        if len(password) < 12:
            raise click.ClickException("Password must be at least 12 characters")
        execute("INSERT INTO users (id,username,password_hash,role,telegram_chat_id,created_at,active) VALUES (?,?,?,?,?,?,?)", (secrets.token_hex(12), username.lower(), generate_password_hash(password), role, None, stamp(), 1 if role == "admin" else 0))
        db().commit()
        click.echo(f"Created {role} {username}")

    @app.cli.command("expire-blocks")
    def expire_blocks():
        for row in all_rows("SELECT ip FROM blocked_ips WHERE unblocked_at IS NULL AND expires_at<=?", (stamp(),)):
            if block("delete", row["ip"]):
                execute("UPDATE blocked_ips SET unblocked_at=? WHERE ip=?", (stamp(), row["ip"]))
                audit("scheduler", "block_expired", row["ip"])
        db().commit()
        click.echo("Expired blocks processed")

    @app.cli.command("trust-ip")
    @click.argument("ip")
    @click.option("--reason", default="Lab trusted host")
    def trust_ip(ip, reason):
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as error:
            raise click.ClickException("Invalid IP address") from error
        if one("SELECT ip FROM blocked_ips WHERE ip=? AND unblocked_at IS NULL", (ip,)):
            raise click.ClickException("Unblock this IP before trusting it")
        if one("SELECT ip FROM whitelist WHERE ip=?", (ip,)):
            click.echo(f"Already trusted: {ip}")
            return
        execute("INSERT INTO whitelist VALUES (?,?,?)", (ip, reason[:200], stamp()))
        audit("cli", "whitelist_add", ip)
        db().commit()
        click.echo(f"Trusted {ip}")

    from ai.api import register_routes
    register_routes(app, db, authenticated, admin_only, audit)
    from notifications.api import register_routes as register_policy_routes
    register_policy_routes(app, db, authenticated, admin_only)
    from soc_api import register_routes as register_soc_routes
    register_soc_routes(app, db, authenticated, admin_only)

    init_db()
    return app


app = create_app()
