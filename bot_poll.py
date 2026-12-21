"""Deliver Telegram polling updates to the existing Mini-SOC webhook."""
import argparse
import os
import socket
import time
from urllib.parse import urlsplit

import requests
from urllib3.util import connection

from local_config import load_local_config


class PollError(Exception):
    def __init__(self, stage, reason, *, fatal=False, retry_after=0):
        self.stage = stage
        self.reason = reason
        self.fatal = fatal
        self.retry_after = retry_after


def transport_reason(error):
    for kind, reason in (
        (requests.exceptions.ProxyError, "proxy connection failed"),
        (requests.exceptions.SSLError, "TLS verification or handshake failed"),
        (requests.exceptions.ConnectTimeout, "connect timeout"),
        (requests.exceptions.ReadTimeout, "read timeout"),
        (requests.exceptions.Timeout, "request timeout"),
    ):
        if isinstance(error, kind):
            return reason
    pending, seen = [error], set()
    while pending:
        item = pending.pop()
        if not isinstance(item, BaseException) or id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, PermissionError):
            return "socket access denied by OS or execution policy"
        if isinstance(item, socket.gaierror):
            return "DNS resolution failed"
        pending.extend((item.__cause__, item.__context__, getattr(item, "reason", None), *item.args))
    return "connection failed"


class Poller:
    def __init__(self, remote, local, token, secret, local_url):
        self.remote = remote
        self.local = local
        self.api = "https://api.telegram.org/bot" + token
        self.secret = secret
        self.local_url = local_url.rstrip("/") + "/api/telegram/webhook"
        self.offset = 0

    def telegram(self, stage, params=None):
        try:
            response = self.remote.get(
                self.api + "/" + stage, params=params,
                timeout=(5, 40 if stage == "getUpdates" else 10), allow_redirects=False,
            )
        except requests.RequestException as error:
            raise PollError(stage, transport_reason(error)) from None
        try:
            body = response.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}
        status = response.status_code
        if status == 200 and body.get("ok") is True:
            return body.get("result")
        code = body.get("error_code") if status == 200 else status
        if type(code) is not int or not 100 <= code <= 599:
            raise PollError(stage, "invalid Telegram response")
        if code in (401, 403, 404):
            raise PollError(stage, f"HTTP {code}; check bot token and access", fatal=True)
        if code == 409:
            description = body.get("description")
            reason = ("active webhook conflicts with polling"
                      if isinstance(description, str) and "webhook" in description.lower()
                      else "polling conflict; check for another poller using this bot")
            raise PollError(stage, f"HTTP 409; {reason}", fatal=True)
        parameters = body.get("parameters")
        delay = parameters.get("retry_after") if isinstance(parameters, dict) else None
        raise PollError(stage, f"HTTP {code}", fatal=300 <= code < 500 and code not in (408, 429),
                        retry_after=delay if type(delay) is int and delay > 0 else 0)

    def check_webhook(self):
        info = self.telegram("getWebhookInfo")
        if not isinstance(info, dict) or not isinstance(info.get("url"), str):
            raise PollError("getWebhookInfo", "invalid Telegram response")
        if info["url"]:
            raise PollError("getWebhookInfo", "active webhook; polling stopped without changing it", fatal=True)

    def deliver(self, update):
        try:
            response = self.local.post(
                self.local_url, json=update, timeout=(5, 15), allow_redirects=False,
                headers={"X-Telegram-Bot-Api-Secret-Token": self.secret},
            )
        except requests.RequestException as error:
            raise PollError("Backend callback", transport_reason(error)) from None
        status = response.status_code
        if status != 200:
            hint = "; check the callback secret" if status in (401, 403) else ""
            raise PollError("Backend callback", f"HTTP {status}{hint}",
                            fatal=300 <= status < 500 and status not in (408, 429))
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("ok") is not True:
            raise PollError("Backend callback", "Backend did not confirm delivery", fatal=True)

    def poll_once(self):
        updates = self.telegram("getUpdates", {
            "timeout": 25, "offset": self.offset, "allowed_updates": '["message","callback_query"]',
        })
        if not isinstance(updates, list):
            raise PollError("getUpdates", "invalid update list")
        for update in updates:
            if not isinstance(update, dict) or type(update.get("update_id")) is not int:
                raise PollError("getUpdates", "invalid update ID")
            if update["update_id"] < self.offset:
                continue
            self.deliver(update)
            self.offset = update["update_id"] + 1


def run(poller, check_only=False, sleep=time.sleep):
    delay = 2
    checked = False
    while True:
        try:
            if not checked:
                poller.check_webhook()
                checked = True
                print("Telegram webhook check passed.", flush=True)
                if check_only:
                    return 0
            poller.poll_once()
            delay = 2
        except PollError as error:
            prefix = f"{error.stage}: {error.reason}."
            if error.fatal or check_only:
                print(prefix, flush=True)
                return 78 if error.fatal else 1
            wait = max(delay, error.retry_after)
            print(f"{prefix} Retrying in {wait} seconds.", flush=True)
            sleep(wait)
            delay = min(2 * delay, 60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check webhook status without consuming updates")
    args = parser.parse_args()
    load_local_config()
    token = os.getenv("TELEGRAM_BOT_TOKEN", "")
    secret = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
    local_url = os.getenv("MINISOC_LOCAL_URL", "http://127.0.0.1:5000")
    try:
        url = urlsplit(local_url)
        valid_url = url.scheme in ("http", "https") and url.hostname and not (
            url.username or url.password or url.query or url.fragment
        )
    except ValueError:
        valid_url = False
    if not token or not secret or not valid_url:
        print("Polling configuration incomplete; check token, callback secret and Backend URL.", flush=True)
        return 78
    with requests.Session() as remote, requests.Session() as local:
        remote.trust_env = os.getenv("MINISOC_TELEGRAM_TRUST_ENV", "1") != "0"
        local.trust_env = False
        if os.getenv("MINISOC_TELEGRAM_IPV4_ONLY") != "1":
            return run(Poller(remote, local, token, secret, local_url), args.check)
        family = connection.allowed_gai_family
        try:
            connection.allowed_gai_family = lambda: socket.AF_INET
            return run(Poller(remote, local, token, secret, local_url), args.check)
        finally:
            connection.allowed_gai_family = family


if __name__ == "__main__":
    raise SystemExit(main())
