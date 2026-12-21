"""Strict timing evidence shared by ingestion and the evidence receiver."""
import hashlib
import json
from datetime import datetime, timezone


RULES = {"100011": "ssh", "100020": "network", "100031": "http", "100041": "file"}
SCHEMA = [
    """CREATE TABLE IF NOT EXISTS timing_alerts (
       incident_id TEXT PRIMARY KEY REFERENCES incidents(id), alert_id TEXT NOT NULL UNIQUE,
       rule_id TEXT NOT NULL, agent_id TEXT NOT NULL, alert_sha256 TEXT NOT NULL,
       trigger_sha256 TEXT NOT NULL, detected_at TEXT, alert_payload TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS timing_alert_trigger
       ON timing_alerts(rule_id, agent_id, trigger_sha256)""",
    """CREATE TABLE IF NOT EXISTS timing_source (
       sha256 TEXT PRIMARY KEY, rule_id TEXT NOT NULL, agent_id TEXT NOT NULL,
       trigger_sha256 TEXT NOT NULL, started_at TEXT NOT NULL, trigger_at TEXT NOT NULL,
       payload TEXT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS timing_source_trigger
       ON timing_source(rule_id, agent_id, trigger_sha256)""",
]


def instant(value):
    if not isinstance(value, str) or "T" not in value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc) if parsed.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def trigger_hash(value):
    return digest(value.rstrip("\r\n")) if isinstance(value, str) and value else ""


def elapsed(start, end):
    start, end = instant(start), instant(end)
    return (end - start).total_seconds() if start and end and end >= start else None


def stored_alert(incident, evidence):
    """Recover detection provenance from an existing, intact Wazuh payload."""
    payload = evidence["payload"]
    if not isinstance(payload, str) or digest(payload) != evidence["sha256"]:
        return None
    try:
        raw = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(raw, dict):
        return None
    rule, agent = raw.get("rule"), raw.get("agent")
    if (str(raw.get("id") or "") != incident["alert_id"]
            or not isinstance(rule, dict) or str(rule.get("id")) != incident["rule_id"]):
        return None
    detected = instant(raw.get("timestamp"))
    if not detected:
        return None
    return {
        "detected_at": detected.isoformat(),
        "agent_id": str(agent.get("id") or "") if isinstance(agent, dict) else "",
        "alert_sha256": evidence["sha256"],
        "trigger_sha256": trigger_hash(raw.get("full_log")),
    }


def source_record(data):
    """Accept an authoritative, ordered prefix from its observed start through the trigger."""
    if not isinstance(data, dict) or set(data) != {"rule_id", "agent_id", "episode_id", "source", "events"}:
        raise ValueError("Invalid source evidence")
    rule, agent, episode = (data[k] for k in ("rule_id", "agent_id", "episode_id"))
    if (not isinstance(rule, str) or rule not in RULES or data["source"] != RULES[rule]
            or not all(isinstance(v, str) and 0 < len(v) <= 160 for v in (agent, episode))):
        raise ValueError("Invalid source identity")
    events = data["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= 2048:
        raise ValueError("Invalid source event sequence")
    normalized = []
    previous = None
    for sequence, event in enumerate(events):
        if (not isinstance(event, dict) or set(event) != {"sequence", "at", "log"}
                or type(event["sequence"]) is not int or event["sequence"] != sequence
                or not isinstance(event["log"], str) or not event["log"].strip()
                or len(event["log"]) > 8192):
            raise ValueError("Incomplete source event sequence")
        at = instant(event["at"])
        if at is None or (previous and at < previous):
            raise ValueError("Invalid source timestamp")
        normalized.append({"sequence": sequence, "at": at.isoformat(), "log": event["log"].rstrip("\r\n")})
        previous = at
    payload = canonical({**data, "events": normalized})
    return (digest(payload), rule, agent, trigger_hash(normalized[-1]["log"]),
            normalized[0]["at"], normalized[-1]["at"], payload)


def measurements(alert, candidates, matching_alerts):
    detected = instant(alert["detected_at"])
    detection_reason = alert.get("detection_reason") or "invalid_detection_timestamp"
    if not detected:
        ttd = (None, detection_reason)
    elif matching_alerts > 1 or len(candidates) > 1:
        ttd = (None, "ambiguous_source")
    elif not candidates:
        ttd = (None, "missing_source")
    else:
        ttd = (elapsed(candidates[0]["started_at"], alert["detected_at"]), None)
    notification = elapsed(alert["detected_at"], alert["notified_at"])
    block = elapsed(alert["detected_at"], alert["responded_at"])
    return {
        "ttd": ttd,
        "notification": (notification, None if notification is not None else
                         detection_reason if not detected else
                         "invalid_response_timestamp" if alert["notified_at"] else "telegram_unconfirmed"),
        "block": (block, None if block is not None else
                  "invalid_detection_timestamp" if not detected else
                  "invalid_response_timestamp" if alert["responded_at"] else "block_unconfirmed"),
    }


def matches_trigger(detection, trigger):
    seconds = elapsed(trigger, detection)
    return seconds is not None and seconds <= 5
