# Giai đoạn 7 — dữ liệu Wazuh thật và huấn luyện TP/FP

## Trạng thái đã kiểm tra trên Máy 4

Database SQLite cục bộ có 14 incident (K1: 10, K2: 3, K3: 1), chưa có JSON gốc
trong `raw_alerts`, chưa có nhãn TP/FP và chưa có model registry trên DB gốc.
Không thể coi 14 incident là 14 cảnh báo lab thật đã xác minh: mô tả đã chuẩn hóa
không thay thế JSON Wazuh và bằng chứng điều tra. API local health trả 200; chưa
dùng credentials hoặc kết nối Wazuh Manager/Indexer từ phiên triển khai này.

Không tìm thấy file Wazuh thật trong workspace, ngoài artifact kiểm thử tách biệt
trong tmp. Không nhập lại dữ liệu demo vào tập huấn luyện. Môi trường .venv dùng
Python 3.14.7; pip báo `No matching distribution found` cho scikit-learn từ nguồn
hiện có, cả khi thử PyPI với cấu hình pip isolated. sklearn/numpy/scipy/joblib
vẫn thiếu. Không suy luận rằng nguyên nhân chắc chắn do phiên bản Python.

## Bảo toàn dữ liệu và Telegram

Không đọc/sửa `backend/.env`, không đổi token/username/chat ID, không restart bot
polling và không gửi Telegram/Gmail thật trong kiểm thử. Không sửa ingest hoặc
chặn K1. Tất cả migration/ghi dữ liệu phiên này chỉ trên DB tạm hoặc bản sao.
Nguồn SQLite được mở mode=ro, query_only; không xóa/ghi đè incident gốc.

Mọi công cụ ML độc lập không import Flask hoặc tự load .env. Phải chỉ rõ DB đích.
`ml.prepare_copy` từ chối ghi đè hoặc dùng chính nguồn làm đích. Schema version 4
chỉ thêm `wazuh_sources`, `alert_provenance`, `label_evidence`; không tự migration
khi Backend khởi động. Model và policy tiếp tục shadow, không tự chặn IP theo AI.

## Thu thập dữ liệu từ lab thật

Đường online hiện có không thay đổi:

`Wazuh alerts.json → wazuh/forward_alerts.py → POST /api/ingest + X-Ingest-Key`.

Forwarder/ingest chỉ nhận bốn rule K1–K4 như trước. Raw capture cần AI schema đã
được cài đặt trên DB mà Backend đang dùng. Chưa có schema thì vẫn lưu incident
và gửi Telegram theo luồng cũ, nhưng không tự sinh lại raw JSON lịch sử.

Đường offline mới nhận bản sao `alerts.json`, JSONL/NDJSON, JSON array, tài liệu
Indexer với `_source`, và gzip. Chỉ đọc file local do người vận hành cung cấp.
Không tự truy cập máy 1/2/3, không chạy bài tấn công. Có thể nhập rule Wazuh khác
K1–K4 offline để điều tra; điều này không mở rộng rule ingest online.

Mỗi bài thử đã được cho phép cần lưu mã bài thử, thời gian bắt đầu/kết thúc UTC,
nguồn/đích, thao tác đã thực hiện, log máy đích và kết quả quan sát. Đối chiếu với
alert ID/rule/agent/time trong JSON Wazuh. Nguồn bằng chứng nên có đường dẫn hồ sơ
hoặc mã ca điều tra bền vững. Không đưa mật khẩu/token vào tham chiếu bằng chứng.

Máy 3 không tự động là TP; mức thấp không tự động là FP. Chỉ admin kết luận TP
khi hoạt động nguy hiểm được đối chiếu bằng chứng, FP khi đã xác minh là hoạt
động không nguy hiểm. Chưa đủ bằng chứng chọn uncertain, không ép thành FP.

## PowerShell từng bước

### 1. Kiểm kê DB thật ở chế độ chỉ đọc

Mở cửa sổ PowerShell riêng, từ thư mục dự án. Các tên file output bên dưới phải
chưa tồn tại; dùng thư mục mới cho mỗi lần chạy để tránh ghi đè báo cáo cũ.

```powershell
cd C:\Users\HP\Downloads\DoAnTest
New-Item -ItemType Directory -Force tmp\wazuh-training-review | Out-Null
cd backend
..\.venv\Scripts\python.exe -B -m ml.audit_data --database-url sqlite:///minisoc.db --output ../tmp/wazuh-training-review/source-audit.json --catalog ../tmp/wazuh-training-review/incident-lookup.jsonl
```

Catalog là chỉ mục incident/alert ID để tìm JSON gốc bên Wazuh, **không phải tập
train**. Không dựng JSON Wazuh giả từ phần mô tả cũ. Giữ nguyên 14 incident nếu
không tìm lại được raw; bắt đầu thu cảnh báo mới có bằng chứng đầy đủ.

### 2. Tạo bản sao bằng SQLite Backup API và migration bản sao

```powershell
..\.venv\Scripts\python.exe -B -m ml.prepare_copy --source-db minisoc.db --output-db ../tmp/wazuh-training-review/training-copy.db --migrate
$env:DATABASE_URL = 'sqlite:///../tmp/wazuh-training-review/training-copy.db'
..\.venv\Scripts\python.exe -B -m ml.audit_data --output ../tmp/wazuh-training-review/copy-audit.json
```

Không trỏ các lệnh ghi phía dưới về `backend/minisoc.db`. Công cụ copy đã áp dụng
migration 1–4 trên bản sao. Nếu dùng một bản sao khác đã có migration 1–3, có thể
chạy riêng `python -B -m migrations.wazuh_training --apply` sau khi kiểm tra đích.

### 3. Nhập file Wazuh thật đã được chép sang Máy 4

```powershell
$wazuhFile = Read-Host 'Đường dẫn local đến file Wazuh thật, không phải file .env hoặc demo'
$sourceName = Read-Host 'Tên nguồn Wazuh Manager/lần xuất'
$evidenceRef = Read-Host 'Mã hồ sơ hoặc đường dẫn tham chiếu nguồn bằng chứng'
..\.venv\Scripts\python.exe -B -m ml.import_wazuh --input "$wazuhFile" --source-name "$sourceName" --evidence-ref "$evidenceRef" --report ../tmp/wazuh-training-review/import-report.json --apply
```

Importer không gọi `/api/ingest`, Telegram, SMTP, AbuseIPDB hoặc firewall. Nó chỉ
lưu bằng chứng/job trên DB đích. File có SHA-256 và từng raw alert có checksum.
Nhập lại không tạo incident/job trùng. Cùng alert ID nhưng payload khác bị từ
chối, không ghi đè. Với incident lịch sử thiếu raw, chỉ bổ sung raw nếu alert ID,
rule, timestamp và IP nguồn đã có khớp; không sửa trường incident cũ.

Rule ID/level/timestamp/id là bắt buộc; timestamp cần timezone. IP tùy chọn sai
được chuyển null kèm issue, không tự đoán IP. Dòng JSON lỗi được đếm, không log
nội dung raw. Nếu file nguồn thay đổi trong khi nhập, toàn bộ transaction file
được rollback. Cờ simulation=true bị loại. Không nên nhập file đang được ghi;
hãy lấy bản xuất/snapshot ổn định từ nguồn.

### 4. Xem bằng chứng và xác nhận nhãn trên giao diện hiện có

Không dừng Backend/Telegram đang chạy để thử bản sao. Để xem bản sao, trong cửa
sổ PowerShell test riêng từ backend, dùng port loopback tạm riêng:

```powershell
$env:MINISOC_IGNORE_LOCAL_ENV = '1'
$env:AI_MODE = 'shadow'
$env:POLICY_MODE = 'shadow'
$env:FLASK_SECRET_KEY = [guid]::NewGuid().ToString() + [guid]::NewGuid().ToString()
$env:TELEGRAM_BOT_TOKEN = ''
$env:TELEGRAM_ALERT_CHAT_ID = ''
$env:BLOCK_EXECUTOR = ''
$env:ABUSEIPDB_API_KEY = ''
$env:GMAIL_ENABLED = '0'
$env:GMAIL_ALLOW_REAL_SEND = '0'
$env:FRONTEND_ORIGIN = 'http://localhost:5174'
..\.venv\Scripts\python.exe -B -m flask --app app run --host 127.0.0.1 --port 5051
```

Đây chỉ là environment của cửa sổ test, không sửa .env hoặc cấu hình dịch vụ thật.
DATABASE_URL phải còn trỏ đúng bản sao từ bước 2. Trong terminal frontend riêng:

```powershell
cd C:\Users\HP\Downloads\DoAnTest
$env:VITE_DATA_MODE = 'api'
$env:VITE_API_BASE_URL = 'http://localhost:5051'
npm.cmd run dev -- --host 127.0.0.1 --port 5174 --strictPort
```

Đăng nhập admin của bản sao tại localhost:5174. Trang Phân tích AI có cột riêng
cho **dự đoán AI** và **nhãn người xác minh**. Mở chi tiết để xem agent, nguồn/đích,
loại sự kiện, checksum, nguồn file và trích log đã che bí mật thường gặp. Hash
chỉ kiểm tra toàn vẹn, không chứng minh TP. Người vận hành vẫn phải đối chiếu log
gốc có kiểm soát quyền nếu cần; redaction không bảo đảm phát hiện mọi loại bí mật.

Chọn TP/FP/uncertain, nhập lý do, tham chiếu bằng chứng, nhóm sự kiện và cách xác
minh, rồi xác nhận đã xem bằng chứng. Nhãn lưu người gán/thời điểm/checksum/raw
và lịch sử append-only. Backend kiểm tra admin + CSRF, không tin role từ frontend.
Nhãn không thay đổi status incident, Telegram hoặc quyết định chặn IP.

API bổ sung: `GET /api/ai/training/status` (đăng nhập),
`GET /api/ai/evidence/<incident_id>` (chỉ admin). API nhãn giữ URL cũ và thêm
`verification_method`: manual_investigation, lab_attack_test hoặc benign_activity_review.
Trên schema 4, thiếu phương pháp hoặc bằng chứng hỏng sẽ bị từ chối.

### 5. Xuất dataset đủ điều kiện

```powershell
..\.venv\Scripts\python.exe -B -m ml.export_dataset --output ../tmp/wazuh-training-review/verified-v2.jsonl --feature-version wazuh-v2 --include-context --report ../tmp/wazuh-training-review/export-report.json
```

Chỉ dùng nhãn TP/FP mới nhất được xác minh, checksum hợp lệ và liên kết đúng bằng
chứng. uncertain, simulation, raw lỗi hoặc nhãn trước migration 4 chưa được xác
minh lại bị loại. Báo cáo ghi số mẫu bị bỏ qua. Không tạo nhãn từ active, whitelist,
máy nguồn hoặc kết luận AI. Empty dataset vẫn xuất được để thể hiện thiếu dữ liệu;
train sẽ từ chối, không tạo artifact model.

`wazuh-v2` bổ sung event type, agent ID, cờ nguồn/đích, sự hiện diện level/timestamp.
IP nguồn/đích và timestamp đầy đủ nằm trong context khi bật --include-context;
không đưa literal IP vào vector ML để hạn chế mô hình học thuộc IP của lab.
Dataset có thể chứa địa chỉ nội bộ: hạn chế quyền đọc và chia sẻ. Giữ nguyên
`wazuh-v1` cho model cũ; một dataset không được trộn feature version.

### 6. Train/evaluate khi đủ nhãn thật và dependency

```powershell
..\.venv\Scripts\python.exe -m pip install -r requirements-ml.txt
..\.venv\Scripts\python.exe -B -m ml.split_dataset --dataset ../tmp/wazuh-training-review/verified-v2.jsonl --train ../tmp/wazuh-training-review/train.jsonl --validation ../tmp/wazuh-training-review/validation.jsonl --test ../tmp/wazuh-training-review/test.jsonl
..\.venv\Scripts\python.exe -B -m ml.train --dataset ../tmp/wazuh-training-review/train.jsonl --validation ../tmp/wazuh-training-review/validation.jsonl --model-root ../tmp/wazuh-training-review/models --model-id wazuh-rf-v1
..\.venv\Scripts\python.exe -B -m ml.evaluate --dataset ../tmp/wazuh-training-review/test.jsonl --model-root ../tmp/wazuh-training-review/models --model-id wazuh-rf-v1 --output ../tmp/wazuh-training-review/evaluation.json
..\.venv\Scripts\python.exe -B -m ml.registry register --model-root ../tmp/wazuh-training-review/models --model-id wazuh-rf-v1
```

Các group của cùng phiên tấn công/bảo trì phải ở cùng tập. Chia theo thời gian,
không random từng alert; validation/calibration và test không trùng incident/group
với train hoặc nhau. Tối thiểu kỹ thuật: train 20 TP + 20 FP, validation 5 mỗi lớp,
test 5 mỗi lớp, ít nhất 5 group độc lập và các khoảng thời gian không chồng lấn.
Tổng 30 mỗi lớp chưa tự đảm bảo chia được theo group hoặc đủ mạnh về thống kê.

Kết quả gồm Precision/Recall/F1, confusion matrix, FPR/FNR và chỉ số calibration.
Lưu candidate, dataset hash, feature version, phiên bản thư viện, checksum và
evaluation. Không tự approve/activate. Chưa có model được duyệt thì worker vẫn
unavailable/confidence=null và rule-based risk; không ảnh hưởng Telegram.

Nếu pip vẫn không cài được, không đổi Python hệ thống. Có thể chuẩn bị wheelhouse
từ nguồn chính thức phù hợp Python/Windows/kiến trúc rồi cài vào .venv ở lần sau.
Không dùng artifact tổng hợp như model production. Test tổng hợp chỉ ở DB/thư mục
tạm, có đánh dấu technical_only và không phải báo cáo hiệu quả thực tế.

## Kiểm thử

```powershell
cd C:\Users\HP\Downloads\DoAnTest
.\.venv\Scripts\python.exe -B backend\run_tests.py
npm.cmd run build
```

Test mới kiểm tra nhập định dạng Wazuh/Indexer, timezone, thiếu IP, lỗi JSON,
trùng/conflict, rollback file thay đổi, source read-only, checksum, nhãn admin,
redaction, xuất v2, một lớp/uncertain, suy luận đúng feature contract và tương
thích v1. Test train/calibration thư viện thật được skip nếu dependency chưa có.

Tài liệu cấu trúc nguồn Wazuh: https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
