# Giai đoạn 10 — AI SOC và Telegram/Gmail

## Kiến trúc và ranh giới

Wazuh → forwarder allowlist → ingest có `X-Ingest-Key` → incident/bằng chứng/AI job
→ AI Worker riêng → assessment → policy đề xuất → Dashboard.
Notification Worker quét incident, tạo outbox Gmail và ghi nhận Telegram từ luồng gửi cũ.
Policy Worker bổ sung quyết định cho incident chưa có assessment; AI lỗi không giữ lại cảnh báo.

`AI_MODE=shadow`, `POLICY_MODE=shadow`: không suppress Telegram/Gmail thật,
không đổi status incident theo dự đoán, không tự chặn IP. K1 giữ executor cũ.
OTP và bot Telegram dùng nguyên luồng hiện có, không có bot thứ hai.
Gmail và Telegram có trạng thái riêng và khóa chống trùng incident/channel/event.

### AI và model

Random Forest đã có pipeline train/validation/test, calibration, evaluation và registry.
Loader kiểm tra approval, người/thời điểm phê duyệt, thuật toán, feature version,
metadata/manifest, provenance/evaluation, runtime scikit-learn, checksum và đường dẫn artifact.
Artifact `technical_only` bị từ chối. Không deserialize model ngoài thư mục tin cậy.

Assessment bổ sung `inference_status`: `AI_READY`, `AI_UNAVAILABLE`, `AI_ERROR`.
Giữ các field `analysis_status`, `verdict`, `ml_score` cũ để tương thích API.
Model thiếu/hỏng/không tương thích: không có xác suất/confidence, policy ưu tiên gửi.
Hai xác suất TP/FP phải hữu hạn, đúng lớp, tổng bằng 1. Confidence chỉ có khi
cả artifact và metadata xác nhận calibration; xác suất thô không tự đổi thành confidence.
Nhãn con người lưu riêng trong `incident_labels` và bằng chứng `label_evidence`.

### Policy

Giữ `decision` cũ, thêm `action`:

| decision | action | Ý nghĩa |
|---|---|---|
| notify | NOTIFY | Đề xuất gửi |
| dashboard_only | DASHBOARD_ONLY | Đề xuất chỉ Dashboard |
| fallback_notify | REVIEW_REQUIRED | Cần xem xét; giữ gửi an toàn |

Severity High/Critical, rule bảo vệ K1/K4, rule level ≥10 hoặc risk ≥65 luôn ưu tiên gửi,
kể cả nhãn FP. TP/FP mô tả tính đúng của cảnh báo; severity mô tả mức độ nguy hiểm.
AI FP chỉ đề xuất Dashboard khi model approved, confidence calibrated đạt ngưỡng và risk thấp.

Tùy chọn quản trị `POLICY_VERIFIED_FP_DASHBOARD_ONLY=1` cho phép **đề xuất** giảm thông báo
cho FP do admin đang hoạt động xác minh, có bằng chứng gắn checksum raw alert, context hợp lệ,
severity Low/Medium và không rơi vào nhóm bắt buộc gửi. Mặc định `0`.
Không dùng status `false_positive` cũ hoặc kết quả AI làm nhãn xác minh.
Đổi nhãn/bằng chứng làm thay fingerprint, tạo lịch sử; quét lại cùng đầu vào không tạo trùng.

### Gửi thông báo và lịch sử

Telegram cảnh báo vẫn gửi trực tiếp một lần như trước, không qua sender Gmail.
Thêm rule/time và link chi tiết nếu cấu hình public Dashboard URL.
Audit ghi `sent` hoặc `unconfirmed`; API/outbox hiển thị `legacy_unconfirmed` khi chưa được
Telegram xác nhận. Timeout không chứng minh thất bại và không tự retry Telegram để tránh trùng.
Không thay đổi OTP, callback hoặc cơ chế chặn K1.

Gmail SMTP hỗ trợ STARTTLS 587/SSL 465, timeout, retry/backoff giới hạn và outbox lease.
Lỗi trước gửi có thể retry; timeout trong DATA hoặc sender chết chuyển `uncertain_delivery`,
không tự gửi lại vì có thể đã được SMTP chấp nhận. Message-ID ổn định không phải bảo đảm exactly-once.
`sent` nghĩa SMTP chấp nhận, không chứng minh thư vào inbox.
Nội dung chỉ có trường cho phép, không chứa raw log, mật khẩu hoặc token.
Không tự nâng bản ghi disabled/dry-run lịch sử thành gửi thật sau khi đổi cấu hình.

`GET /api/notifications/summary` yêu cầu đăng nhập, trả số liệu đã ghi nhận và số đề xuất policy.
Gộp dữ liệu Telegram cũ chưa có outbox để tránh báo thiếu số lượng.
Dashboard có tổng AI đã phân tích, TP/FP/uncertain, trạng thái worker/shadow,
tổng hợp trạng thái hai kênh, lý do policy trong chi tiết và bằng chứng Wazuh.
`?incident=INC-...` mở chi tiết sau khi đăng nhập và tải dữ liệu thật.

## File thay đổi

- `ai/registry.py`, `ai/engine.py`, `ai/features.py`, `ai/dashboard.py`, `ai/api.py`.
- `notifications/policy.py`, `notifications/store.py`, `notifications/outbox.py`, `notifications/links.py`.
- `app.py` (chỉ thông điệp cảnh báo/audit), `soc_api.py` (summary và trạng thái ghi nhận).
- `src/App.tsx`, `src/AiWorkspace.tsx`, `src/ai-i18n.ts`.
- `test_phase10.py`, `phase10_copy_check.py`, tài liệu này và README.

Không migration production. Không đổi Wazuh rules, Telegram bot poll/OTP hoặc frontend shell.

## Biến môi trường

| Biến | Mặc định / mục đích |
|---|---|
| DATABASE_URL | Worker yêu cầu chỉ rõ DB; thử nghiệm dùng bản sao |
| AI_MODE / POLICY_MODE | shadow; active chưa được hỗ trợ gửi/lọc thật |
| POLICY_MIN_CONFIDENCE | 0.95, chỉ confidence đã hiệu chỉnh |
| POLICY_MAX_RISK | 35, risk phải nhỏ hơn ngưỡng |
| POLICY_VERIFIED_FP_DASHBOARD_ONLY | 0, chỉ bật đề xuất FP người xác minh |
| MINISOC_DASHBOARD_URL | Trống; URL http(s) không credentials/query/fragment |
| GMAIL_ENABLED | 0 |
| GMAIL_SEND_MODE | dry_run; lựa chọn dry_run/mock/smtp |
| GMAIL_ALLOW_REAL_SEND | 0, khóa cho phép gửi thật riêng |
| GMAIL_SMTP_USER / GMAIL_SMTP_PASSWORD | Tài khoản và Gmail App Password, chỉ môi trường |
| GMAIL_TO | Người nhận được phê duyệt |
| GMAIL_SMTP_PORT / GMAIL_TIMEOUT | 587 / 10 giây |
| TELEGRAM_BOT_TOKEN / TELEGRAM_ALERT_CHAT_ID | Giữ cấu hình cũ, không sửa/in secret |
| TELEGRAM_WEBHOOK_SECRET | Giữ cấu hình bot/OTP cũ |
| MINISOC_EXTENDED_SCENARIOS_ENABLED | 0 |
| MINISOC_SCENARIO_RULE_IDS / MINISOC_READY_SCENARIOS | Xem K5_K10_READINESS.md |

SMTP host cố định `smtp.gmail.com`, chứng chỉ TLS được kiểm tra. Không đưa App Password
vào command history/file source. Quản trị viên cấp secret qua môi trường tiến trình.
Trong kiểm thử tự động dùng mock; chưa gửi Gmail production ở đợt này.

## Chạy thử an toàn trên Windows PowerShell

Từ thư mục gốc DoAnTest:

```powershell
.\.venv\Scripts\python.exe -B backend/run_tests.py
npm.cmd run build
.\.venv\Scripts\python.exe -B backend/phase10_copy_check.py
```

Script cuối dùng SQLite Backup API với source read-only, tạo tên DB mới dưới `tmp`, migration
1–4 chỉ bản sao, chạy AI/Policy/Notification một lượt với Gmail tắt và không chạy bot/ingest.
Không overwrite bản sao cũ. Nếu chỉ có 14 incident lịch sử thiếu raw alert, AI jobs có thể bằng 0;
đó không phải 14 lần suy luận thành công. Script kiểm tra hash source trước/sau.

Để chạy worker thủ công, dùng đường dẫn bản sao script vừa in:

```powershell
$env:MINISOC_IGNORE_LOCAL_ENV = '1'
$env:AI_MODE = 'shadow'
$env:POLICY_MODE = 'shadow'
$env:GMAIL_ENABLED = '0'
$env:GMAIL_SEND_MODE = 'dry_run'
$env:GMAIL_ALLOW_REAL_SEND = '0'
$env:DATABASE_URL = 'sqlite:///C:/duong-dan-ban-sao-vua-tao.db'
Set-Location backend
..\.venv\Scripts\python.exe -B ai_worker.py --once --model-root models
..\.venv\Scripts\python.exe -B policy_worker.py --once
..\.venv\Scripts\python.exe -B notification_worker.py --once
```

Thay placeholder bằng đường dẫn bản sao thật, không dùng `backend/minisoc.db`.
Bỏ `--once` để chạy nền trong các terminal riêng. Worker không tự đọc `.env`.
Chạy Backend/Frontend theo `DASHBOARD_AI.md`, chỉ trỏ Backend tới bản sao khi demo cô lập.

### Telegram bot hiện có

Lệnh vận hành khi đã được phép kết nối Telegram, **không nằm trong demo cô lập**:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -B bot_poll.py
```

Không chạy thêm bot poll thứ hai. Lệnh này thực sự kết nối Telegram; đợt kiểm thử không chạy nó.

## Điều kiện triển khai production

1. Máy 1–3 xác nhận nguồn log/rule K5–K10 và ba cờ sẵn sàng theo tài liệu giai đoạn trước.
2. Backup, thử migration/backfill trên bản sao và được phê duyệt trước migration DB thật.
3. Thu thập nhãn thật có bằng chứng; export/split/train/evaluate với các module `ml` hiện có.
4. Nghiệm thu precision/recall/F1/FNR/FPR/calibration trên holdout độc lập, gồm K5–K10;
   duyệt artifact và runtime, đăng ký/phê duyệt bằng `ml.registry` với admin thực tế.
5. Giữ shadow để đối chiếu thực nghiệm. `POLICY_MODE=active` hiện **vẫn bị ép shadow**;
   chưa có đường bật lọc production trong phiên bản này. Cần rollout riêng được phê duyệt,
   kiểm tra điều kiện model, quyền admin, fallback, audit và rollback trước khi mở lọc thật.
6. Gmail thật chỉ sau khi được phép: cấp App Password và người nhận, kiểm tra TLS bằng mock
   trước; sau đó quản trị viên bật ba khóa `GMAIL_ENABLED=1`, `GMAIL_SEND_MODE=smtp`,
   `GMAIL_ALLOW_REAL_SEND=1`. Không chạy lệnh này trong test. Shadow vẫn không suppress thư.

## Giới hạn cần ghi nhận

Kết quả kiểm chứng phiên này: toàn suite 144/144 PASS, sau bổ sung một test bảo vệ
calibration đã chạy lại nhóm Phase 10 đạt 9/9 PASS; không có test fail/skip trong các lượt đó.
TypeScript/Vite build PASS. Bản sao thực tế giữ 14 incident, Policy Worker xét 14 bản ghi,
0 AI job lịch sử, Gmail disabled 14 bản ghi; Telegram 10 legacy_sent/4 legacy_unknown là
thông tin lịch sử đã sao chép, không phải thông báo mới gửi. Hash source DB giữ nguyên.

Chưa có model production được nghiệm thu; không tuyên bố accuracy thực tế từ fixtures.
Kết quả SMTP/Telegram mock không chứng minh kết nối thật hoặc inbox delivery.
Chưa kiểm chứng PostgreSQL/live Wazuh K5–K10 hoặc giao diện bằng trình duyệt ở đợt này.
Telegram legacy chưa có retry bền vững; migration sang sender outbox cần rollout riêng
để giữ OTP, tránh hai đường gửi trùng và xử lý delivery không xác định.
