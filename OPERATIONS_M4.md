# Mini SOC AI — vận hành và kiểm thử trên Máy 4

## Kiến trúc sau Giai đoạn 3–6

```text
Wazuh JSON → /api/ingest → incident + raw alert + AI job
                   ├─ Telegram cảnh báo hiện tại (giữ nguyên)
                   └─ K1 executor hiện tại (giữ nguyên)
AI Worker → Assessment → Notification Policy (shadow proposal + history)
Policy Worker → bổ sung/re-evaluate proposal thiếu hoặc đã thay đổi context
Notification Worker → Gmail outbox → disabled / dry-run / SMTP (phải bật riêng)
React/Vite → session APIs → SOC overview, AI analysis, details, notifications, models
Telegram OTP → đường xác thực riêng; không qua policy/outbox
```

Mặc định AI luôn shadow, policy không suppress. Outbox chỉ quan sát trạng thái
Telegram từ `incidents.notified_at`, KHÔNG gửi Telegram. `legacy_unknown` nghĩa là
chưa có xác nhận gửi trong Database, không đồng nghĩa lỗi. Gmail `sent` chỉ là
SMTP chấp nhận; không chứng minh thư đã vào inbox.

## Chạy demo an toàn ngay trên Máy 4

Từ thư mục gốc trong PowerShell:

```powershell
npm.cmd run build
.\.venv\Scripts\python.exe -B backend\run_tests.py
.\.venv\Scripts\python.exe -B backend\demo_m4.py
```

`demo_m4.py` dùng SQLite Backup API với nguồn chỉ đọc để tạo Database mới trong
`tmp/soc-demo-*/`. Không ghi đè bản sao cũ. Chỉ migration version 1–3 trên bản sao,
thêm bốn incident giả lập K1–K4, xử lý AI/policy, Gmail mock và kiểm tra API. Không
tạo nhãn TP/FP. Có test HTTP thật chỉ trên loopback với port tạm, gồm login, API
và bundle frontend; server tự đóng sau test. Kết quả lưu ở `tmp/soc-demo-*/report.json`.
Tài khoản kiểm thử được sinh ngẫu nhiên trong bộ nhớ, không in mật khẩu.

Để mở giao diện demo (chỉ loopback, không dùng credentials production):

```powershell
$demoCredential = Get-Credential -Message 'Chọn tài khoản admin chỉ dành cho Database demo; mật khẩu ít nhất 12 ký tự'
$env:DEMO_ADMIN_USERNAME = $demoCredential.UserName
$env:DEMO_ADMIN_PASSWORD = $demoCredential.GetNetworkCredential().Password
.\.venv\Scripts\python.exe -B backend\demo_m4.py --serve
```

Mở `http://localhost:5000`, đăng nhập bằng tài khoản demo vừa chọn. Nếu port đã
được ứng dụng khác sử dụng, dừng phiên test trước; script không thay đổi service
hoặc cấu hình mạng hệ thống. Ctrl+C dừng server. Sau khi kết thúc, có thể xóa biến
process khỏi terminal bằng `$env:DEMO_ADMIN_PASSWORD = $null` (không xóa dữ liệu).

Các incident `Synthetic local demo K1–K4` chỉ dùng kiểm tra kỹ thuật. Bản sao còn
giữ 14 incident nguồn; không lấy dữ liệu demo làm bằng chứng hiệu quả ML.

## Chạy từng thành phần trên bản sao

Trỏ **rõ ràng** tới đường dẫn bản sao được in trong report; ví dụ thay phần tên
thư mục bên dưới bằng tên thật. Không dùng `backend/minisoc.db`:

```powershell
cd backend
$env:MINISOC_IGNORE_LOCAL_ENV = '1'
$env:DATABASE_URL = 'sqlite:///../tmp/soc-demo-REPLACE/minisoc-demo.db'
$env:AI_MODE = 'shadow'
$env:POLICY_MODE = 'shadow'
$env:TELEGRAM_BOT_TOKEN = ''
$env:TELEGRAM_ALERT_CHAT_ID = ''
$env:ABUSEIPDB_API_KEY = ''
$env:BLOCK_EXECUTOR = ''
$env:GMAIL_ENABLED = '1'
$env:GMAIL_SEND_MODE = 'mock'
$env:GMAIL_ALLOW_REAL_SEND = '0'

# Chỉ khi tạo bản sao mới chưa được migration; demo_m4 đã làm sẵn:
..\.venv\Scripts\python.exe -B -m migrations.ai_foundation --apply
..\.venv\Scripts\python.exe -B -m migrations.notification_policy --apply
..\.venv\Scripts\python.exe -B -m migrations.notification_outbox --apply

# Mỗi worker chạy ở terminal riêng, cùng DATABASE_URL/cấu hình process:
..\.venv\Scripts\python.exe -B ai_worker.py
..\.venv\Scripts\python.exe -B policy_worker.py
..\.venv\Scripts\python.exe -B notification_worker.py
```

Mỗi worker hỗ trợ `--once`; AI/notification mỗi lượt xử lý tối đa một job/event.
Worker không đọc `.env`, không import Flask. Backend Flask hiện vẫn có side effect
khởi tạo app khi import, vì vậy phải đặt DATABASE_URL/IGNORE_LOCAL_ENV **trước**
khi chạy. Với API test cần thêm FLASK_SECRET_KEY ngẫu nhiên cho process:

```powershell
$env:FLASK_SECRET_KEY = [guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()
..\.venv\Scripts\python.exe -B -m flask --app app run
```

Frontend development từ thư mục gốc: `npm.cmd run dev -- --host 127.0.0.1`.
VITE_DATA_MODE mặc định api; đặt rõ `mock` mới dùng UI minh họa cũ. AI panels không
tạo số liệu demo. VITE_API_BASE_URL trỏ tới API local đang chạy; không đưa secret
vào biến VITE_. `configLoader runner` tránh lỗi quyền truy cập khi esbuild bundle
file config trong môi trường Windows bị giới hạn. Không thêm thư viện UI mới.

## Gmail qua biến môi trường

| Biến | Mặc định / ý nghĩa |
| --- | --- |
| GMAIL_ENABLED | `0`: không gửi; `1`: queue sự kiện Gmail mới |
| GMAIL_SEND_MODE | `dry_run`; lựa chọn `dry_run`, `mock`, `smtp` |
| GMAIL_ALLOW_REAL_SEND | `0`; SMTP thật cần ủy quyền riêng và giá trị `1` |
| GMAIL_SMTP_USER | Tài khoản gửi từ environment, không lưu DB |
| GMAIL_SMTP_PASSWORD | App password từ environment, không log/trả API |
| GMAIL_TO | Địa chỉ người nhận từ environment |
| GMAIL_SMTP_PORT | 587 STARTTLS hoặc 465 TLS ngay từ đầu |
| GMAIL_TIMEOUT | 10 giây, cho phép (0,30] mỗi thao tác socket |

Host được giới hạn `smtp.gmail.com`, certificate verification luôn bật. Trong
phiên triển khai chỉ dùng mock/dry-run, không cấu hình credentials thật và không
bật quyền gửi thật. Không hỗ trợ vô hiệu hóa TLS.

Outbox có khóa duy nhất incident/channel/event, lease token và giới hạn ba lần
thử. Lỗi kết nối trước khi gửi hoặc SMTP từ chối tạm thời sẽ backoff 2/4 giây rồi
dừng khi hết lượt. Auth/5xx lỗi vĩnh viễn không retry. Timeout khi gửi DATA hoặc
sender chết khi đang xử lý được ghi `uncertain_delivery`, không tự thử lại vì có
thể đã gửi. Message-ID ổn định hỗ trợ đối soát, không phải bảo đảm exactly-once
SMTP. Đối soát các event ambiguous cần người vận hành.

Event đã disabled/dry-run không tự được chuyển thành gửi thật khi đổi config.
`proposed_decision` trong event là snapshot lúc queue; xem policy API để biết đề
xuất hiện hành sau khi Assessment/model/config thay đổi.
Muốn replay lịch sử cần thiết kế/phê duyệt riêng. Khi bật cho một Database chưa
được scan, worker sẽ tạo event cho mọi incident; cần xem trước bằng dry-run.
Trong shadow, proposal `dashboard_only` vẫn KHÔNG suppress Gmail hay Telegram.

API mới yêu cầu session:

- `/api/notifications/status`, `/api/notifications`, `/api/notifications/<incident_id>`.
- `/api/notifications/attempts/<outbox_id>`: chỉ admin; lỗi được lưu bằng code,
  không dùng exception text SMTP chứa thông tin nhạy cảm.
- `/api/soc/overview`, `/api/soc/analysis`, `/api/soc/incidents/<incident_id>`, `/api/soc/models`.

Analyst feedback dùng API nhãn đã có, chỉ admin + CSRF + xác nhận kiểm tra bằng
chứng. Không tự đổi trạng thái incident hoặc đưa đánh dấu FP cũ thành ground truth.

## ML pipeline và nghiệm thu

Dependency ML chỉ cài trong `.venv`:

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-ml.txt
```

Không cài được thì giữ unavailable. Pipeline vẫn kiểm tra schema, nhãn, duplicate
incident/label ID, finite numeric ranges và timezone; không tự điền nhãn hay tạo
TP/FP production. Export lấy nhãn người phân tích mới nhất; uncertain loại khỏi
dataset. Feature missing được chuẩn hóa có phiên bản trước export; record sai
schema bị từ chối ở train/evaluate thay vì âm thầm sửa thành dữ liệu hợp lệ.

Từ thư mục backend với DATABASE_URL là bản sao chứa nhãn **thật đã xác minh**:

```powershell
..\.venv\Scripts\python.exe -B -m ml.export_dataset --output ../tmp/verified.jsonl
..\.venv\Scripts\python.exe -B -m ml.split_dataset --dataset ../tmp/verified.jsonl --train ../tmp/train.jsonl --validation ../tmp/validation.jsonl --test ../tmp/test.jsonl
..\.venv\Scripts\python.exe -B -m ml.train --dataset ../tmp/train.jsonl --validation ../tmp/validation.jsonl --model-id rf-v1 --model-root ../tmp/models
..\.venv\Scripts\python.exe -B -m ml.evaluate --dataset ../tmp/test.jsonl --model-id rf-v1 --model-root ../tmp/models --output ../tmp/evaluation.json
..\.venv\Scripts\python.exe -B -m ml.registry register --model-id rf-v1 --model-root ../tmp/models
```

Split theo toàn nhóm sự kiện và thời gian, tỷ lệ nhóm 60/20/20; từ chối khoảng
thời gian chồng lấn hoặc thiếu một lớp. Random Forest fit trên train, sigmoid
calibration fit riêng trên validation, test chưa dùng được kiểm tra cuối cùng.
Không dùng test để chọn ngưỡng. Technical minimum: train 20/lớp, validation/test
5/lớp; không phải tuyên bố đủ mẫu để production. Calibration model và checksum
lưu cùng artifact. Confidence chỉ có khi bundle + metadata được duyệt cùng xác
nhận calibrated; uncertain vẫn confidence null.

Evaluation có precision/recall/F1 TP, FNR/FPR, PR-AUC, confusion matrix, Brier score,
calibration bins/ECE và recall High/Critical. Model vẫn candidate sau train và
evaluate. Approval/rollback là CLI local với admin reviewer + lý do + audit,
không có nút tự bật trên Dashboard. Rollback chỉ tới model từng được duyệt, còn
checksum/evaluation hợp lệ. Artifact/dataset kỹ thuật có `technical_only` không
được phê duyệt deployment. Không joblib-load artifact không đáng tin cậy.

Isolation Forest chưa triển khai; có thể bổ sung adapter điểm bất thường riêng,
không thay thế ground truth hoặc calibrated confidence.

## Kiểm thử và giới hạn

`backend/run_tests.py` cô lập Database, tắt đọc .env và tắt gửi thật. Tests SMTP
dùng mock; bài train/calibration thư viện thật chỉ chạy nếu dependency tồn tại.
Nếu thiếu dependency, test được ghi skipped, không báo là đã train thành công.
HTTP demo dùng localhost; không có kết nối máy thành viên.

Worker activity dùng heartbeat/last-run; UI nói “có hoạt động gần đây”, không coi
heartbeat mới là bằng chứng chắc chắn process vẫn sống. Pending job, worker quá
hạn hoặc chưa có model không chặn đường Telegram cũ; Gmail có fallback không
chờ AI. SMTP exactly-once/inbox delivery không thể suy ra từ timeout/acceptance.
PostgreSQL cần integration test riêng. Browser automation có thể không khả dụng;
build/HTTP test không thay thế kiểm tra trực quan desktop/mobile bằng trình duyệt.

Trước khi nối bốn máy: kiểm tra Wazuh-logtest K1–K4, raw JSON/agent ID thật, đồng
bộ giờ, PostgreSQL test, TLS/reverse proxy, secret environment và quyền firewall
hiện tại. Chỉ chuyển Database hoặc bật gửi thật khi được phê duyệt. Không sửa
rules/IP/port/service thật để demo local. Chưa được bật active filtering.
