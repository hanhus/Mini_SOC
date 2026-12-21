# Giai đoạn 8 — AI Dashboard nối Backend thật

Ba mục Phân tích AI, Thông báo, Mô hình AI tiếp tục dùng session API hiện có.
Không nạp dữ liệu mock vào các mục này. Không migration DB, chạy suy luận trong
GET, gửi thông báo hoặc thay đổi incident khi đọc Dashboard.

- `/api/soc/readiness` bổ sung thống kê từ `tmp/k1-k4-incidents.csv` và kiểm kê DB
  hiện hành. CSV được đọc mỗi lần yêu cầu; không hardcode số lượng. Bản hiện có:
  14 hàng hợp lệ, K1=10, K2=3, K3=1, K4=0. Snapshot CSV và dữ liệu trực tiếp hiển
  thị riêng, không cộng dồn hoặc dùng CSV thay thế incident của Backend.
- CSV chỉ cung cấp độ bao phủ cảnh báo, không cung cấp ground truth TP/FP hoặc
  hiệu quả mô hình. Trạng thái active/false_positive trong CSV không tạo nhãn ML.
- `/api/soc/analysis` vẫn liệt kê incident khi DB chưa có bảng AI. Kết quả lúc này
  là unavailable/not_scheduled, không tự gán uncertain/TP/FP như một dự đoán ML.
- Presentation kiểm tra model đang approved, người/thời điểm phê duyệt, metadata
  training/evaluation, checksum registry và feature version khớp Assessment.
  Candidate/retired/model khác không được dùng để hiển thị dự đoán hiện tại.
- Chỉ Assessment completed + ml_available và probability hợp lệ mới có
  `prediction_available=true`, `probabilities.true_positive/false_positive`.
  Xác suất TP không đồng nghĩa calibrated confidence. Confidence chỉ được hiện
  khi model và Assessment xác nhận đã calibration; không thay null bằng 0/100%.
- Kiểm tra Dashboard không joblib-load model, không đọc artifact hoặc suy luận
  đồng bộ. Worker vẫn chịu trách nhiệm nạp artifact và xác thực checksum thực tế.
- Lịch sử Assessment vẫn được giữ trong DB; kết quả từ model ngừng duyệt được
  đánh dấu chưa khả dụng trong view. Lọc và thống kê dùng cùng trạng thái hiển thị.
- Thông báo đọc outbox nếu có. Nếu chưa có schema outbox, UI đọc notified_at trên
  incident làm trạng thái Telegram legacy, không tự tạo event hoặc gửi lại tin.
  attempts=null là chưa có nhật ký, không phải đã thử 0 lần; policy not_evaluated
  là chưa ghi nhận quyết định, không phải đề xuất suppress.

## Chạy

Khởi động Backend/Frontend như hiện tại; cần Backend nạp mã mới để có endpoint
readiness. Không đổi `.env`/token/chat ID, không chạy migration trên DB thật.

```powershell
# Terminal Backend, từ thư mục dự án:
cd backend
..\.venv\Scripts\python.exe -B -m flask --app app run

# Terminal frontend riêng, từ thư mục dự án:
npm.cmd run dev
```

Nếu Backend đã chạy, khởi động lại theo quy trình đang dùng; không bật bản thứ
hai trên cùng port hoặc dừng bot Telegram. Mở Dashboard, đăng nhập, chọn ba mục
AI. Khi chưa có model hợp lệ phải thấy “AI chưa được huấn luyện / chưa sẵn sàng”.

Build: `npm.cmd run build`. Test tập trung trong DB tạm: `test_dashboard` và test
API Dashboard của `test_notifications`; không cần chạy lại toàn bộ bộ test ML.

Để huấn luyện thật: thu JSON gốc từ Wazuh khi Máy 2 chạy, xác minh TP và FP kèm
bằng chứng, bổ sung mẫu K4, đủ nhóm sự kiện/thời gian để chia tập, train/evaluate
và phê duyệt model. Xem [WAZUH_TRAINING.md](WAZUH_TRAINING.md).
