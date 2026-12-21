
import sqlite3
import json
import csv
import sys
import hashlib
from pathlib import Path
from ml.evidence import redact

folder = Path(sys.argv[1])
conn = sqlite3.connect(folder / "training.db")
conn.row_factory = sqlite3.Row

with open(folder / "label-review.csv", encoding="utf-8-sig", newline="") as f:
    labels = list(csv.DictReader(f))

results = []

for item in labels:
    raw = conn.execute(
        "SELECT * FROM raw_alerts WHERE incident_id=?",
        (item["id"],)
    ).fetchone()

    if raw is None:
        continue

    alert = json.loads(raw["payload"])
    valid = hashlib.sha256(
        raw["payload"].encode()
    ).hexdigest() == raw["sha256"]

    results.append({
        "id": item["id"],
        "scenario": item["scenario"],
        "timestamp": item["timestamp"],
        "label": item["label"],
        "reason": item["reason"],
        "event_group": item["event_group"],
        "checksum_valid": valid,
        "rule_description": redact(alert.get("rule", {}).get("description", "")),
        "log_excerpt": redact(alert.get("full_log", "")),
        "evidence": "",
        "verified": ""
    })

if not results:
    raise SystemExit("Khong tim thay du lieu.")

with open(folder / "evidence-review.csv", "x",
          encoding="utf-8-sig", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=results[0].keys())
    writer.writeheader()
    writer.writerows(results)

print("Tong nhan:", len(labels))
print("Co raw alert:", len(results))
print("Checksum hop le:", sum(r["checksum_valid"] for r in results))
print("Da tao evidence-review.csv")

conn.close()
