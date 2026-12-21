# Giai đoạn 2 — Notification Policy Engine (chỉ shadow)

Phần mở rộng Giai đoạn 3–6 được mô tả tại [OPERATIONS_M4.md](OPERATIONS_M4.md).
Gmail có outbox riêng; Telegram và OTP vẫn giữ đường gửi cũ.

Policy là module độc lập tại `notifications/`, không có hàm gửi tin và không tham
gia luồng OTP. Telegram trong `ingest()`, `telegram()`, `send_otp()` và webhook không
thay đổi. Không triển khai Gmail hoặc Frontend trong giai đoạn này.

## Quyết định đề xuất

| Quyết định | Ý nghĩa |
| --- | --- |
| `notify` | Cần thông báo: mức nghiêm trọng được bảo vệ hoặc suspected TP |
| `dashboard_only` | Chỉ đề xuất giữ trên Dashboard khi tất cả điều kiện an toàn đạt |
| `fallback_notify` | Thiếu bằng chứng/AI/config không hợp lệ: giữ chính sách gửi cũ |

Mọi bản ghi có `mode=shadow`, `proposal_only=true`,
`effective_action=legacy_unchanged`, `live_filtering_enabled=false`.
`dashboard_only` KHÔNG chứng minh tin đã bị chặn. Telegram vẫn gửi ngay như trước,
trước khi AI/policy xử lý. Khi thiếu chat/token, hành vi không gửi theo cấu hình
cũ cũng được giữ nguyên; `notify` không tự bật một kênh chưa cấu hình.

Các điều kiện bảo vệ không thể bị model hạ thấp:

- Severity gốc trên incident hoặc raw alert là High/Critical.
- K1/K4 hoặc rule `100011`/`100041`.
- Wazuh rule level >=10, hoặc Risk Score >=65.

Các trường hợp trên đề xuất `notify`, kể cả khi AI unavailable hoặc báo FP.
Các trường hợp còn lại thiếu Assessment, pending, unavailable, error, uncertain
hoặc verdict lạ trả `fallback_notify`. Suspected TP đã completed luôn `notify`.

Để đề xuất `dashboard_only`, phải đồng thời có:

1. Context gốc hợp lệ, không thuộc nhóm được bảo vệ; raw rule level không bị thiếu.
2. Assessment completed, verdict `suspected_false_positive`, `ml_available=true`.
3. Model tương ứng đang `approved`, có người/thời điểm phê duyệt và cùng feature version.
4. Metadata có evaluation, provenance dataset và `confidence_calibrated=true`.
5. `confidence_source=calibrated_model`, confidence hữu hạn trong [0,1], không phải bool/string,
   và >= ngưỡng cấu hình.
6. Risk Score hữu hạn trong [0,100] và nhỏ hơn ngưỡng rủi ro.

Engine chưa có model/calibration được duyệt vẫn giữ confidence null; không tự chuyển `ml_score` thành
confidence. Vì vậy hệ thống hiện chưa đủ điều kiện đề xuất suppression bằng kết
quả ML thực tế. Fixture confidence trong unit test chỉ kiểm tra hợp đồng policy,
không phải model được huấn luyện/hiệu chỉnh thực tế.

Rule K2/K3 mặc định có level 10 nên cũng được bảo vệ, dù incident K2 có severity
medium. Không sửa rule để tạo điều kiện suppression. Chỉ dữ liệu thật được điều
tra và chính sách được duyệt mới có thể là cơ sở thay đổi các bảo vệ sau này.

## Cấu hình process (không sửa .env)

| Biến | Mặc định | Giới hạn |
| --- | --- | --- |
| `POLICY_MODE` | `shadow` | `active` chỉ là yêu cầu dự kiến; hiệu lực vẫn shadow |
| `POLICY_MIN_CONFIDENCE` | `0.95` | 0.5–1, hữu hạn |
| `POLICY_MAX_RISK` | `35` | 1–35, so sánh nhỏ hơn tuyệt đối |

Cấu hình lỗi dẫn tới `fallback_notify`; không âm thầm dùng ngưỡng lỗi để bỏ qua
cảnh báo. Không có API bật lọc. Biến `POLICY_MODE=active` không thể thay đổi Telegram.
Cấu hình được đọc từ environment của worker/API, không tự đọc file secret. Cần
cùng cấu hình giữa worker và API để xem proposal hiện hành.

## Migration và chạy trên Database bản sao của Máy 4

Chỉ chạy trên bản sao đã có AI migration version 1. Ví dụ từ thư mục backend:

```powershell
$env:DATABASE_URL = 'sqlite:///../tmp/minisoc-ai-review.db'
$env:POLICY_MODE = 'shadow'
$env:POLICY_MIN_CONFIDENCE = '0.95'
$env:POLICY_MAX_RISK = '35'
..\.venv\Scripts\python.exe -B -m migrations.notification_policy --apply

# Backfill đề xuất cho incident/Assessment cũ hoặc thiếu Assessment:
..\.venv\Scripts\python.exe -B policy_worker.py --once

# Worker AI ghi proposal sau khi lưu Assessment mới (bao gồm error/recovery):
..\.venv\Scripts\python.exe -B ai_worker.py --once

# Theo dõi thay đổi model/config và các incident chưa có Assessment:
..\.venv\Scripts\python.exe -B policy_worker.py
```

Không auto migration lúc Flask/worker khởi động. Nếu chỉ có schema version 1,
AI worker vẫn hoàn thành Assessment; bước policy được bỏ qua. API cũ vẫn chạy
khi chưa có migration nào. Migration version 2 chỉ thêm bảng/index và marker,
không sửa/xóa dữ liệu cũ. SQLite/PostgreSQL dùng cùng schema bổ sung; PostgreSQL
cần nghiệm thu trên instance test riêng trước khi triển khai thực tế.

`policy_worker` quét theo trang 100 incident, transaction ngắn cho mỗi incident.
Nó không gửi mạng, không chạy suy luận, không tạo nhãn và không đổi trạng thái sự cố.
Lỗi lưu policy trong AI worker được cô lập bằng savepoint; Assessment không bị mất.
Quét lại sẽ bổ sung proposal còn thiếu.

## Lịch sử và chống trùng

`notification_policy_decisions` lưu snapshot đầu vào, kết quả, reason codes,
config, version và SHA-256. Khóa duy nhất gồm incident, generation, fingerprint
đầu vào và fingerprint cấu hình policy. Quét lại cùng đầu vào không thêm dòng.
Assessment pending→completed, retry thay đổi kết quả, generation mới, model bị
retire hoặc đổi ngưỡng tạo lịch sử có chủ đích, không ghi đè đề xuất cũ.

API current so khớp cả generation, Assessment, approval state và cấu hình. Nếu
chưa có bản ghi khớp, trả `pending_policy` với proposal null; không trình bày đề
xuất cũ như quyết định hiện hành. API GET không tự tạo hoặc cập nhật quyết định.

Snapshot lưu trong Database có thể chứa metadata model; chỉ API tóm tắt được trả
cho trình duyệt, không xuất snapshot, đường dẫn artifact hoặc payload Wazuh gốc.

## API chỉ đọc, yêu cầu session đăng nhập

- `GET /api/ai/policy/status`: schema/config, effective mode và thống kê lịch sử.
- `GET /api/ai/policy/decisions?page=1&per_page=50`: danh sách lịch sử đề xuất.
- `GET /api/ai/policy/decisions/<incident_id>`: proposal đúng context hiện tại.
- `GET /api/ai/policy/history/<incident_id>`: lịch sử phân trang của một incident.

Authenticated member/admin đều có thể đọc như API sự cố cũ. Thiếu migration thì
status báo schema_ready=false; API dữ liệu trả 503. Không có endpoint thay đổi
cấu hình, gửi tin hoặc bật suppression. CSRF/OTP/session hiện tại không thay đổi.

## Trước khi bật lọc thật (chưa triển khai)

Phải có phê duyệt riêng, model/hiệu chỉnh confidence được nghiệm thu trên nhãn
thật, báo cáo TP bị suppress và kiểm chứng recall High/Critical. Sau đó mới thiết
kế luồng gửi incident qua outbox bền vững, khóa chống gửi trùng, retry, deadline
và watchdog fallback khi AI/policy worker chết. Không chờ AI trong request ingest;
OTP vẫn đi đường trực tiếp riêng. Cần feature flag có kiểm soát và rollback về
chính sách cũ, test worker dừng/mạng lỗi và nghiệm thu PostgreSQL nếu sử dụng.

Giai đoạn này không chuyển Telegram sang outbox và không triển khai active sender.

## Kiểm thử cô lập

```powershell
# Từ thư mục gốc:
.\.venv\Scripts\python.exe -B backend\run_tests.py
```

Các test dùng DB tạm, mock Telegram/firewall; không dùng nhãn giả để train model.
