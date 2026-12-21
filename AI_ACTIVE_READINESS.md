# Quy trình xét duyệt Active Mode cho Mini SOC

Random Forest `experimental_unverified` hiện dùng trong Shadow Mode. Báo cáo hiện tại có
`holdout_count=0`. Các nhãn dự kiến và các dự đoán trên tập huấn luyện chỉ dùng để kiểm tra
pipeline. Việc xét duyệt áp dụng cho một model mới có nguồn gốc và đánh giá riêng.

## Dữ liệu và chia tập

1. Làm việc trên bản sao SQLite đã được phép sử dụng. Xuất các nhãn TP/FP đã xác minh
   với bằng chứng gắn vào Raw Alert. Giữ ID, thời gian và `event_group` gốc. Ghi nhận số
   mẫu, nhóm và phân bố nhãn theo kịch bản. Kiểm tra dữ liệu có đủ ví dụ TP/FP đại diện
   cho các kịch bản và mức độ nghiêm trọng sẽ dùng khi vận hành. Ghi lại phiên bản
   trích xuất và cấu hình ánh xạ quy tắc/kịch bản dùng để xuất đặc trưng. Dùng cùng
   cấu hình khi suy luận và đối chiếu trên cùng Raw Alert trước khi xét duyệt.
2. Tách theo thời gian và nguyên nhóm sự kiện thành train, validation để hiệu chuẩn
   và test độc lập. Script hiện yêu cầu ít nhất 5 nhóm, không chồng lấn thời gian ở
   biên chia, với tối thiểu 20/5/5 mẫu mỗi lớp trong từng tập tương ứng. Nếu tách
   thất bại, giữ Shadow Mode và chờ dữ liệu phù hợp.
3. Thống nhất tiêu chí nghiệm thu trước khi xem tập test. Theo dõi recall TP, recall
   cảnh báo nghiêm trọng, false-negative rate, số TP sẽ lọt qua ngưỡng loại FP và
   hiệu chuẩn xác suất. Tập test dùng một lần cho quyết định xét duyệt. Nếu cần sửa
   mô hình hoặc ngưỡng sau khi đã xem test, dùng một tập test độc lập khác.

Ví dụ lệnh PowerShell từ `backend`. Thay đường dẫn và ID theo môi trường rà soát.

```powershell
..\.venv\Scripts\python.exe -B -m ml.export_dataset --database-url sqlite:///review-copy.db --load-local-routing --feature-version wazuh-v2 --output verified.jsonl --report export-report.json
..\.venv\Scripts\python.exe -B -m ml.split_dataset --dataset verified.jsonl --train train.jsonl --validation validation.jsonl --test test.jsonl
..\.venv\Scripts\python.exe -B -m ml.train --dataset train.jsonl --validation validation.jsonl --model-root models --model-id REVIEWED_RF_ID
..\.venv\Scripts\python.exe -B -m ml.evaluate --dataset test.jsonl --model-root models --model-id REVIEWED_RF_ID --output evaluation.json --policy-min-confidence 0.95
```

Kiểm tra báo cáo của đúng SHA-256 model. Đối chiếu confusion matrix, precision/recall/F1,
Brier score, sai số hiệu chuẩn, recall theo kịch bản và các TP nằm trong vùng FP. Báo cáo
độc lập ghi số TP nằm trong vùng xác suất có thể xét lọc theo ngưỡng đã rà soát.
Cổng gửi giữ fallback nếu cấu hình hạ ngưỡng độ tin cậy dưới giá trị của báo cáo. Đánh giá
cơ chế gửi trên bản sao SQLite bằng bộ gửi giả lập, gồm thời gian chờ, fallback và chống
gửi trùng.

## Phê duyệt và đưa vào vận hành

1. Khi đạt tiêu chí, quản trị viên có quyền đăng ký candidate và phê duyệt đúng model
   cùng báo cáo holdout. Lưu quyết định và người duyệt trong audit log. Registry kiểm tra
   hash model và tập holdout. Cổng Active kiểm tra thêm model đã hiệu chuẩn và kết quả
   đánh giá gắn với đúng artifact. Các lệnh dưới đây chỉ dành cho lượt xét duyệt được
   cho phép trên Database đã chọn.

   ```powershell
   ..\.venv\Scripts\python.exe -B -m ml.registry register --database-url $databaseUrl --model-root models --model-id REVIEWED_RF_ID
   ..\.venv\Scripts\python.exe -B -m ml.registry approve --database-url $databaseUrl --model-root models --model-id REVIEWED_RF_ID --evaluation evaluation.json --reviewer $reviewerId --decision $reviewDecision
   ```

2. Chạy candidate đã phê duyệt trong Shadow Mode trước và kiểm tra heartbeat, quyết định
   dự kiến, FP đủ điều kiện theo kênh và TP đáng lẽ phải gửi. Với schema outbox đã cài và
   cấu hình Telegram đầy đủ, alert mới được xếp hàng ngay cả khi worker gửi đang dừng.
   Gmail SMTP và Telegram chờ cùng quyết định AI đến hạn `POLICY_AI_WAIT_SECONDS` (mặc
   định 30 giây). Khởi động worker gửi trong các cửa sổ riêng từ `backend`. Worker
   `telegram` dưới đây xử lý thông báo Incident. `bot_poll.py` vẫn phụ trách callback.

   ```powershell
   ..\.venv\Scripts\python.exe -B -m ops.run_component notification --check-config
   ..\.venv\Scripts\python.exe -B -m ops.run_component notification
   ..\.venv\Scripts\python.exe -B -m ops.run_component telegram
   ```

   `--check-config` chỉ đọc cấu hình cục bộ. Sau khi khởi động lại, đối chiếu
   `GET /api/notifications/status` → `gmail.worker` trong phiên đã đăng nhập. Heartbeat
   xác nhận cấu hình worker đã nạp. Chỉ bản ghi được enqueue từ ingest mới đi vào hàng
   đợi Telegram. Các bản ghi Gmail lịch sử giữ nguyên trạng thái và chế độ đã lưu.
3. Sau khi có phê duyệt vận hành riêng, áp dụng cùng cấu hình cho Backend và các worker.
   Giữ `AI_MODE=shadow` cho suy luận. `POLICY_MODE=active` và
   `POLICY_ACTIVE_APPROVED=1` là hai điều kiện để xét lọc thật. Gmail vẫn cần thiết lập
   SMTP và quyền gửi riêng. Chỉ FP đủ các ngưỡng hiện hành mới bị chặn. Cảnh báo được bảo vệ,
   lỗi AI, thiếu dữ liệu và hết hạn chờ đi theo chính sách gốc.
4. Để quay về Shadow, đặt `POLICY_MODE=shadow` và `POLICY_ACTIVE_APPROVED=0`, rồi khởi
   động lại Backend và worker. Giữ nguyên outbox và lịch sử. Các sự kiện Gmail đã tắt và
   Telegram chưa xác nhận vẫn là các bản ghi lịch sử. Nếu cần kiểm tra SMTP thật, xin
   phê duyệt gửi riêng trước khi thực hiện.



## Khôi phục phiên bản đã duyệt

Sau khi chuyển về Shadow Mode, chỉ dùng rollback nếu registry có phiên bản đã phê duyệt
trước đây và artifact vẫn khớp checksum. Từ thư mục backend:

```powershell
..\.venv\Scripts\python.exe -B -m ml.registry rollback --database-url $databaseUrl --model-root models --model-id PREVIOUS_REVIEWED_RF_ID --reviewer $reviewerId --decision $rollbackDecision
```

Khởi động lại worker và kiểm tra model ID cùng heartbeat. Registry hiện tại chưa có
phiên bản chính thức để rollback. Mô hình thử nghiệm hiện có vẫn được lưu để chạy Shadow.
