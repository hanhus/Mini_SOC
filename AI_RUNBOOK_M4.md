# Vận hành AI/ML trên Máy 4

Chạy PowerShell từ thư mục repo. Giữ AI ở chế độ quan sát. Các lệnh bên
dưới dùng một bản sao SQLite và thư mục mô hình riêng. Chỉ chạy các bước
huấn luyện và phê duyệt sau khi được phép.

```powershell
.\start_m4.ps1
$run = Join-Path $PWD ("tmp\ai-review-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $run | Out-Null
$source = (Resolve-Path .\backend\minisoc.db).Path
$copy = Join-Path $run 'review.db'
$copyUrl = 'sqlite:///' + $copy
$models = Join-Path $run 'models'
Push-Location .\backend
$py = '..\.venv\Scripts\python.exe'
& $py -B -m ml.prepare_copy --source-db $source --output-db $copy --migrate
& $py -B -m ml.audit_data --database-url $copyUrl --output (Join-Path $run 'readiness.json')
```

Đối chiếu Alert ID, Rule ID, thời gian UTC, nguồn và SHA-256 của JSON.
Nếu tìm lại được JSON thật, thử `ml.import_wazuh` trên bản sao:

```powershell
& $py -B -m ml.import_wazuh --database-url $copyUrl --input $wazuhExport --source-name 'wazuh-manager' --evidence-ref $evidenceRef --report (Join-Path $run 'import-preview.json')
```

`$wazuhExport` là tệp thật được xuất từ Wazuh và `$evidenceRef` là tham
chiếu nguồn đã xác minh. Lệnh trên xem trước. Muốn ghi vào bản sao, chạy
lại với đường dẫn báo cáo mới và `--apply`. Trên Dashboard của môi trường
điều tra, chọn incident, đối chiếu JSON và bằng chứng độc lập, lưu nhãn,
phương pháp xác minh và nhóm sự kiện. Chỉ dùng FP khi có bằng chứng hoạt
động lành tính. CSV và log đã rút gọn chỉ phục vụ dò tìm.

```powershell
$dataset = Join-Path $run 'verified.jsonl'
$train = Join-Path $run 'train.jsonl'
$valid = Join-Path $run 'validation.jsonl'
$test = Join-Path $run 'test.jsonl'
& $py -B -m ml.export_dataset --database-url $copyUrl --feature-version wazuh-v2 --output $dataset --report (Join-Path $run 'export-report.json')
& $py -B -m ml.split_dataset --dataset $dataset --train $train --validation $valid --test $test
```

Dừng nếu không đủ 20/5/5 mẫu mỗi lớp theo từng tập hoặc các nhóm/thời gian
chồng lấn. Dành test cho nghiệm thu. Chọn tham số trước khi mở test.

```powershell
# Sau khi được phê duyệt huấn luyện và đủ dữ liệu
$id = 'k1-k4-rf-v1'
$evaluation = Join-Path $run 'evaluation.json'
& $py -B -m ml.train --dataset $train --validation $valid --model-root $models --model-id $id
& $py -B -m ml.evaluate --dataset $test --model-root $models --model-id $id --output $evaluation
& $py -B -m ml.registry register --database-url $copyUrl --model-root $models --model-id $id

# Sau khi admin đã rà soát artifact và báo cáo holdout
& $py -B -m ml.registry approve --database-url $copyUrl --model-root $models --model-id $id --evaluation $evaluation --reviewer $adminId --decision $decision
& $py -B ai_worker.py --database-url $copyUrl --model-root $models --once
Pop-Location
```

`$adminId` là ID quản trị viên đang hoạt động trong registry và
`$decision` ghi quyết định nghiệm thu. Khi triển khai được phê duyệt, cấu
hình `MINISOC_AI_MODEL_ROOT` thành đường dẫn tuyệt đối dùng chung cho
Backend và worker. Đối chiếu `/api/soc/readiness`, `/api/soc/overview` và
`/api/soc/models` bằng phiên đã đăng nhập. Kiểm tra heartbeat, số job và
kết quả theo đúng version. Dự đoán bị ẩn khi artifact sai hash hoặc phiên
bản scikit-learn khác. Với lỗi worker, kiểm tra SQLite đích, quyền đọc
artifact và `ai_jobs.last_error`. Lease hết hạn có thể được worker tiếp
theo nhận lại. Không khởi chạy nhiều bản worker khi chẩn đoán.

Rollback sau khi được duyệt, chạy từ `backend` với URL và thư mục của
môi trường cần rollback:

```powershell
..\.venv\Scripts\python.exe -B -m ml.registry rollback --database-url $targetUrl --model-root $targetModels --model-id $previousId --reviewer $adminId --decision $decision
```

Registry chỉ rollback về mô hình đã từng được phê duyệt, còn artifact và
báo cáo. Giữ artifact cũ khi triển khai để có thể hoàn tác.

## Telegram do AI điều phối

Mặc định Backend gửi Telegram theo luồng hiện hành. API nhận cảnh báo mới
K1–K4 chỉ đưa vào hàng đợi Telegram khi đã bật MINISOC_AI_TELEGRAM_ENABLED
và worker gửi có heartbeat trong 15 giây gần nhất. Nếu chưa có worker hoặc
không ghi được hàng đợi, Backend gửi ngay theo luồng hiện hành.

Sender dùng kết quả của đúng mô hình được phê duyệt. ML_TP được gửi,
ML_FP được lưu với trạng thái suppressed. ML_UNCERTAIN, ML_UNAVAILABLE
và ML_ERROR đều gửi theo chính sách dự phòng. MINISOC_AI_TELEGRAM_WAIT_SECONDS
quy định thời gian chờ AI, mặc định 30 giây và giới hạn 0–60 giây. Khi
không có mô hình đã phê duyệt, sender không chờ hết thời gian này.

Tạo backup và diễn tập trên bản sao. Backend tự tạo bảng mới
telegram_ai_delivery và index bằng init DB khi khởi động bản mới.
Bảng dùng khóa chính incident ID. Lượt triển khai chỉ áp dụng cho incident
mới và giữ nguyên lịch sử. Chỉ bật cờ sau nghiệm thu mô hình và phê duyệt.
Kiểm tra tiến trình hiện tại bằng start_m4.ps1 trước khi thay phiên bản.

Lệnh từ thư mục gốc, chạy ở các cửa sổ riêng sau khi cổng tương ứng trống:

```powershell
# Backend – giữ đường bind Máy 2 đang được phép dùng
Set-Location .\backend
..\.venv\Scripts\python.exe -B -m flask --app app run --host 0.0.0.0 --port 5000 --no-reload
```

```powershell
# Frontend – từ thư mục gốc
npm.cmd run dev -- --strictPort
```

```powershell
# Sau khi được phép bật cờ, cấu hình cùng SQLite và model root, chạy từ backend
..\.venv\Scripts\python.exe -B -m ops.run_component ai
# Trong cửa sổ khác, cũng từ backend
..\.venv\Scripts\python.exe -B -m notifications.telegram_ai
```

Đối chiếu API phân tích và trung tâm thông báo, trạng thái heartbeat,
số job chờ, trạng thái Telegram và ACK. Sender chỉ tự thử lại khi hết
thời gian kết nối hoặc Telegram trả 429 rõ ràng, tối đa ba lần. Khi
phản hồi không rõ hoặc sender chết giữa lúc gửi, bản ghi chuyển thành
failed với delivery_unconfirmed. Kiểm tra kênh Telegram trước khi quyết
định xử lý thủ công. Telegram không có khóa chống gửi trùng cho sendMessage,
nên sender không tự gửi lại trong tình huống này.

Khi hoàn tác, tắt cờ cho Backend trong đợt triển khai được phép và giữ
sender đã chạy cho đến khi hàng đợi cũ hết trạng thái pending/sending.
Các incident mới trở về gửi trực tiếp. Giữ bảng và lịch sử để đối chiếu.
