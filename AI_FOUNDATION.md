# AI Detection Foundation — shadow only

Giai đoạn 2 bổ sung [Notification Policy Engine](NOTIFICATION_POLICY.md): migration
riêng, lịch sử quyết định và API chỉ đọc. Tất cả vẫn shadow; Telegram/OTP không đổi.

AI never sends Telegram/email, changes incident status, or decides IP blocks.
Legacy APIs and OTP are unchanged. No AI schema is installed automatically.
An unmigrated database continues accepting legacy incidents; AI status reports
`schema_ready=false`. AI job capture failures roll back to a savepoint and log
a generic warning without rolling back the legacy incident.

## Safe local setup on Windows

From the repository root, run the isolated suite:

```powershell
.\.venv\Scripts\python.exe -B backend\run_tests.py
```

Never migrate the live database before testing a copy. The implementation session
only migrates temporary test databases; it does not create or migrate a live copy.
To prepare YOUR review copy later, use SQLite's consistent backup API (not a file
copy of an active WAL database). This example does not import Flask or read .env:

```powershell
New-Item -ItemType Directory -Force .\tmp | Out-Null
@'
import sqlite3
from pathlib import Path
source = Path('backend/minisoc.db').resolve()
target = Path('tmp/minisoc-ai-review.db').resolve()
if target.exists():
    raise SystemExit('Review copy already exists; choose a fresh filename')
src = sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)
dst = sqlite3.connect(target)
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
print('Review copy created; restrict access because it contains account/log data.')
'@ | .\.venv\Scripts\python.exe -B -

cd backend
$env:DATABASE_URL = 'sqlite:///../tmp/minisoc-ai-review.db'
..\.venv\Scripts\python.exe -B -m migrations.ai_foundation --apply
..\.venv\Scripts\python.exe -B ai_worker.py --once
..\.venv\Scripts\python.exe -B ai_worker.py
```

`Ctrl+C` stops the worker. A stopped worker's lease is reclaimed by another run
after expiry. The default inference timeout is 20 seconds and lease is timeout+15
seconds. Each analysis runs in a spawned subprocess with a hard timeout, including
on Windows. Polling defaults to two seconds; failures retry at 2/4 seconds, with
three total attempts. `unavailable` is a successful assessment, not an endless retry.
Reanalysis must be explicitly requested after a model becomes available.

Important: the legacy module `app.py` initializes its default Flask app at import.
For strict test/copy isolation, set `MINISOC_IGNORE_LOCAL_ENV=1`, set a fresh test
`FLASK_SECRET_KEY`, and set DATABASE_URL to the review copy BEFORE importing app.
Provide test-only bot configuration if testing member OTP. Do not point a local
copy test at the production Telegram bot/chat. The automated test runner handles
all isolation and mocking itself. In a second terminal from the repository root:

```powershell
cd backend
$env:MINISOC_IGNORE_LOCAL_ENV = '1'
$env:DATABASE_URL = 'sqlite:///../tmp/minisoc-ai-review.db'
$env:FLASK_SECRET_KEY = [guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()
$env:TELEGRAM_BOT_TOKEN = ''
$env:TELEGRAM_ALERT_CHAT_ID = ''
$env:ABUSEIPDB_API_KEY = ''
$env:BLOCK_EXECUTOR = ''
..\.venv\Scripts\python.exe -B -m flask --app app run
```

The test/copy API uses the existing default address/port; stop another local API
before using it. This does not change network topology or connection settings in
the repository. No historical raw JSON is invented: incidents predating capture
have no AI job. New copied/test alerts create jobs after explicit migration.

## APIs

All six endpoints use the existing session authentication. POSTs also require
the existing CSRF token. Only admins may request reanalysis or verify labels.
Authenticated members can read AI status/results/model summaries.

| Endpoint | Behavior |
| --- | --- |
| GET /api/ai/status | Shadow mode, schema readiness, approved model and queue counts |
| GET /api/ai/results?page=1&per_page=50 | Paginated current results, including pending jobs |
| GET /api/ai/results/INC-… | Current generation result; 404 if no captured raw alert |
| POST /api/ai/analyze/INC-… | Queue/requeue; pending/processing requests are idempotent |
| POST /api/ai/labels | Append a human-reviewed label with reason/evidence/event group |
| GET /api/ai/models | Registry summaries without artifact paths or training metadata |

The response without an approved model includes `analysis_status=unavailable`,
`verdict=uncertain`, `confidence=null`, `ml_score=null`, `risk_source=rule_based`.
HTTP 503 from AI data APIs means the explicit AI migration is absent; old APIs
remain usable. `GET /api/ai/status` remains readable to authenticated users then.

Example PowerShell, using an admin account on an isolated copy:

```powershell
$base = 'http://localhost:5000'
$credential = Get-Credential -Message 'Admin on the test/copy database'
$login = Invoke-RestMethod "$base/api/auth/login" -Method Post -SessionVariable socSession -ContentType 'application/json' -Body (@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password} | ConvertTo-Json)
$headers = @{'X-CSRF-Token'=$login.csrf_token}
Invoke-RestMethod "$base/api/ai/status" -WebSession $socSession
Invoke-RestMethod "$base/api/ai/results" -WebSession $socSession
# Replace with an actual captured incident ID; do not send the literal placeholder.
$incidentId = 'INC-REPLACE'
Invoke-RestMethod "$base/api/ai/results/$incidentId" -WebSession $socSession
Invoke-RestMethod "$base/api/ai/analyze/$incidentId" -Method Post -WebSession $socSession -Headers $headers
```

Human label payload (only after investigation; never copy blindly to invent labels):

```json
{"incident_id":"INC-REPLACE","label":"true_positive","verified":true,"reason":"Investigation conclusion","evidence":"Reference to retained evidence","event_group":"one-investigation-or-attack-session"}
```

Allowed labels: `true_positive`, `false_positive`, `uncertain`. Latest label wins
for export; a later `uncertain` removes an incident from future training exports.
Labels are append-only and audited. This does not change `incidents.status`.
`active`, whitelist, an AI assessment or successful blocking never create a label.

## Features and risk

`wazuh-v1` uses rule/scenario/severity, bounded Wazuh level/firedtimes, IP presence
and global/private classification (not the address), destination port, presence
of an agent ID, UTC hour and FIM path/event indicators. Missing values have explicit
defaults. It uses no post-response data or future incident status. It does not
invent request counts or port diversity from aggregate alert counts.

`severity-floor-v1`: max(severity floor, round(rule.level/16*100)) plus five for
`/etc/passwd`, clamped to [0,100]. Floors: low=20, medium=45, high=70, critical=90.
Risk levels: low<35, medium<65, high<85, otherwise critical. This is transparent
rule-based prioritization, not attack probability and not a model confidence.

An approved Random Forest may produce `ml_score=P(TP)` and a shadow verdict at
>=0.8 / <=0.2. These are prototype reporting thresholds, not suppression gates.
Confidence remains null for an uncalibrated model. Phase 4 adds optional held-out
sigmoid calibration; only an approved calibrated artifact may report confidence.
See [OPERATIONS_M4.md](OPERATIONS_M4.md). The rule
risk score is not replaced by model probabilities. Load/inference errors produce
`error`, `uncertain`, null confidence, and queue retries.

Isolation Forest is a future adapter: it must consume the same versioned feature
contract and report a separate anomaly score; its outlier score must not masquerade
as TP confidence. The registry deliberately rejects algorithms not implemented
and reviewed yet. No Isolation Forest model/training is included in phase 1.

## Offline Random Forest pipeline (requires reviewed real data)

```powershell
# From backend, with DATABASE_URL explicitly pointing to a migrated test/copy.
..\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
..\.venv\Scripts\python.exe -B -m ml.export_dataset --before '2026-12-01T00:00:00+00:00' --output ../tmp/train.jsonl
..\.venv\Scripts\python.exe -B -m ml.export_dataset --after '2026-12-01T00:00:00+00:00' --output ../tmp/holdout.jsonl
..\.venv\Scripts\python.exe -B -m ml.train --dataset ../tmp/train.jsonl --model-id rf-v1 --model-root ../tmp/models
..\.venv\Scripts\python.exe -B -m ml.evaluate --dataset ../tmp/holdout.jsonl --model-id rf-v1 --model-root ../tmp/models --output ../tmp/evaluation.json
..\.venv\Scripts\python.exe -B -m ml.registry register --model-id rf-v1 --model-root ../tmp/models
# Only AFTER a human reviews the report; use an actual active admin user ID:
..\.venv\Scripts\python.exe -B -m ml.registry approve --model-id rf-v1 --model-root ../tmp/models --evaluation ../tmp/evaluation.json --reviewer ADMIN_USER_ID --decision 'Reviewed for shadow analysis only'
..\.venv\Scripts\python.exe -B ai_worker.py --model-root ../tmp/models
```

Minimum 20 reviewed examples/class for training and five/class for evaluation are
technical guards, NOT evidence that the sample size is statistically sufficient.
Evaluation refuses overlapping event groups/incidents, the same dataset and any
holdout sample at/before the latest training timestamp. A group crossing the split
must be assigned wholly to one side; do not rename groups to evade the guard.
Use a new untouched holdout for final evaluation after tuning.

Reports include TP precision/recall, PR-AUC, confusion matrix, per-scenario recall,
High/Critical TP recall and TP rate below the prototype FP threshold. No automatic
approval, calibration, performance claim or notification filtering occurs.

Model artifacts and manifests are immutable by model ID. Registration creates a
candidate; approval explicitly records an existing admin reviewer, evaluation,
decision and audit event and retires the previous approved model. Worker loading
requires approval, provenance, matching feature/runtime version, trusted directory
and SHA-256. Joblib artifacts can execute code: only the trusted local operator may
write model files or run registry commands. There is no artifact-upload API. Lock
dependencies to the exact training runtime when deploying a reviewed model.

## Storage and recovery limitations

- Additive migration version 1 supports SQLite and PostgreSQL with portable SQL.
  SQLite claim uses BEGIN IMMEDIATE; PostgreSQL uses FOR UPDATE SKIP LOCKED.
- One job per incident, monotonically increasing generations, historical assessment
  per generation. Lease token and expiry fence stale workers. No notification sends.
- AI uses a separate DB module; it does not import Flask, initialize legacy tables
  or load secret files. DATABASE_URL must be explicitly supplied by the operator.
- No automatic backfill from truncated descriptions and no automatic live migration.
- Savepoint failure logging preserves legacy incidents but can leave missing AI jobs;
  review warnings rather than assuming every legacy incident has raw capture.
- Raw payloads may contain sensitive logs: restrict DB access, backups and retention.
  APIs expose structured features, not raw payloads. Export omits raw log/IP/user data.
- PostgreSQL needs integration validation on a disposable local/test instance; this
  implementation session does not connect to any other machine.
- AI job status is queue state, not a worker heartbeat. Ingest's preexisting synchronous
  Telegram/AbuseIPDB/firewall behavior and timeout limitations are unchanged.
- Gmail, notification suppression, frontend AI display and cross-machine deployment
  are intentionally outside phase 1.
