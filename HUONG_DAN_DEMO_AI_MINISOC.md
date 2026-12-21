# Khởi động Mini SOC và trình diễn Random Forest trong Shadow Mode

Kịch bản dùng Raw Alert đã lưu của Mini SOC, mô hình Random Forest hiện hành và bản sao
SQLite. Trình diễn được luồng phát hiện, phân loại, xem xét quyết định gửi và kiểm tra
hai kênh bằng bộ gửi giả lập.

## Trạng thái phục vụ báo cáo

| Chỉ mục | Kết quả hiện tại |
|---|---|
| Incident và Raw Alert trong bộ thực nghiệm | 110 cặp, đối chiếu theo incident ID và SHA-256 |
| Mô hình | `rf-practice-110-v1`, Random Forest 200 cây, fit lại trên toàn bộ 110 mẫu |
| Nhãn theo lời khai người thực hành | K1–K4: 67 TP. K5–K7: 43 FP |
| Kiểm định chéo theo 22 cửa sổ UTC | Accuracy 88,18%, Precision TP 95,00%, Recall TP 85,07%, F1 TP 89,76% |
| Confusion Matrix theo thứ tự FP, TP | Hàng thực tế, cột dự đoán: `[[40, 3], [10, 57]]` |
| Kiểm tra khi giữ lại lần lượt một kịch bản | Accuracy 53,64%, F1 TP 59,84% |
| Suy luận mô hình đã fit trên toàn bộ bộ thực nghiệm | 57 dự đoán TP, 53 dự đoán FP. Cả 53 FP bị chặn lọc bởi quy tắc bảo vệ |
| Dữ liệu xác minh đủ điều kiện xuất | 1 TP, 0 FP và 1 nhóm độc lập |
| Ngưỡng dữ liệu tối thiểu | 20 TP và 20 FP để train, 5 TP và 5 FP để hiệu chuẩn, 5 TP và 5 FP để test, ít nhất 5 nhóm |
| Phần còn thiếu tối thiểu | 29 TP, 30 FP và 4 nhóm bổ sung. Mỗi tập còn phải đủ hai lớp và độc lập theo thời gian và nhóm |

Mỗi dự đoán dùng để tính chỉ số được tạo bởi một mô hình huấn luyện trên các cửa sổ khác.
Cửa sổ UTC có thể chứa các alert từ cùng phiên với cửa sổ khác. Kiểm định cũng có thể
huấn luyện trên dữ liệu đến sau fold đang đánh giá. ID rule, mã kịch bản và một số biến nhận diện
đã được bỏ khỏi đặc trưng. Mức rule và các thuộc tính log vẫn có thể đại diện cho kịch bản.
Sự sụt giảm Accuracy khi giữ lại cả kịch bản cho thấy giới hạn tổng quát hóa.
Mô hình demo có xác suất thô. Active Mode chính thức cần quy trình hiệu chuẩn và tập kiểm thử
độc lập riêng.

## Kiểm tra tích hợp trước buổi báo cáo

Mở PowerShell tại thư mục gốc dự án. Dùng môi trường `.venv` hiện có. Chỉ cài phụ thuộc khi
chuẩn bị môi trường mới.

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt -r backend\requirements-ml.txt "scikit-learn==1.9.1"
npm ci
npm run build
```

Kiểm tra cấu hình ở chế độ chỉ đọc và chạy một lượt kiểm thử tích hợp. Lệnh kiểm thử dùng
bản sao tạm, phát lại Raw Alert thu được trước đây qua API ingest và thay cả hai bộ gửi.
Nó kiểm tra cả quyền xếp hàng và chống bấm trùng của Train, Retrain và Analyze. Hai model
thử nghiệm được tạo trong thư mục tạm trong lượt kiểm tra.

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -B -m ops.machine4 --root ..
..\.venv\Scripts\python.exe -B -m ops.run_component notification --check-config
..\.venv\Scripts\python.exe -B -m ops.verify_shadow_demo --source ../tmp/final-evidence-review-20261127T041242Z/minisoc-review.db
```

Đọc `real_sends=0` ở cuối kết quả. Analyze xử lý cả 110 cảnh báo. Hai alert lưu sẵn
phát lại qua bộ gửi giả lập trong Shadow Mode. Bộ kiểm thử còn dùng đầu vào kiểm soát
để kiểm tra FP đủ điều kiện chỉ hiện trên Dashboard, FP thuộc diện bảo vệ vẫn gửi
và FP dưới ngưỡng đi theo fallback. Việc chặn hai bộ gửi cho FP đủ điều kiện chỉ diễn
ra bên trong bộ kiểm thử cách ly.

## Mở Dashboard demo cách ly

Từ `backend`, tạo một bản sao có tên mới. Giữ các file lịch sử và dữ liệu của SQLite chính.

```powershell
..\.venv\Scripts\python.exe -B -m ml.prepare_copy --source-db ../tmp/final-evidence-review-20261127T041242Z/minisoc-review.db --output-db demo-shadow.db
```

Trong mỗi cửa sổ Backend hoặc worker của demo, chuyển vào `backend` và đặt các biến bên
dưới. Dùng cùng đường dẫn database. Backend dùng cùng URL Frontend như cấu hình `.env.local`
hiện có. Nếu cổng 5000 đang có dịch vụ, chọn cổng khác và đặt `VITE_API_BASE_URL` tương ứng
trong cửa sổ Frontend trước khi chạy Vite.

```powershell
$env:MINISOC_IGNORE_LOCAL_ENV = '1'
$env:DATABASE_URL = 'sqlite:///demo-shadow.db'
$env:AI_MODE = 'shadow'
$env:POLICY_MODE = 'shadow'
$env:POLICY_ACTIVE_APPROVED = '0'
$env:MINISOC_AI_EXPERIMENTAL_RF = '1'
$env:FLASK_SECRET_KEY = [guid]::NewGuid().ToString('N')
$env:INGEST_API_KEY = [guid]::NewGuid().ToString('N')
$env:GMAIL_ENABLED = '0'
$env:GMAIL_ALLOW_REAL_SEND = '0'
Remove-Item Env:TELEGRAM_BOT_TOKEN,Env:TELEGRAM_ALERT_CHAT_ID,Env:ABUSEIPDB_API_KEY,Env:BLOCK_EXECUTOR -ErrorAction SilentlyContinue
```

Chạy từng lệnh dài hạn trong một cửa sổ riêng. Backend, AI Worker và policy worker chạy
từ `backend`. Frontend chạy từ thư mục gốc.

```powershell
# Backend
..\.venv\Scripts\python.exe -B -m flask --app app run --host 127.0.0.1 --port 5000

# AI Worker
..\.venv\Scripts\python.exe -B -m ops.run_component ai

# Policy worker
..\.venv\Scripts\python.exe -B -m ops.run_component policy

# Frontend, từ thư mục gốc
npm run dev
```

Mở `http://localhost:5173` và đăng nhập bằng tài khoản admin hiện có trong bản sao.
Backend demo dùng cấu hình cách ly. Giữ Wazuh forwarder hiện hành trỏ tới hệ thống
vận hành. Dùng kết quả kiểm thử tích hợp ở mục trước để trình bày luồng gửi.

## Kịch bản trình bày

1. Mở **Incidents** để giới thiệu bằng chứng Wazuh, rule ID và kết quả phản ứng K1.
   Mở **AI / Machine Learning** để chỉ ra model version, Shadow Mode, 200 cây và số
   mẫu huấn luyện. Mở một Incident để xem TP/FP, xác suất chưa hiệu chuẩn và phiên bản.
2. Chọn **Analyze Existing Incidents**, theo dõi tiến trình và mở lịch sử phiên bản kết quả
   của một Incident. Một lượt phân tích tạo generation mới trên mỗi job hiện có. Dashboard
   phân biệt dự đoán Random Forest với điểm rủi ro theo luật.
3. Chạy **Train AI** và **Retrain AI** lần lượt. Cả hai sao lưu và dùng bộ 110 cảnh báo
   cùng nhãn thực hành đã chốt. Xem hai phiên bản ứng viên và chỉ số ngoài fold trong
   **Tác vụ gần đây**. Worker demo dùng `rf-practice-110-v1`.
4. Mở **Trung tâm thông báo** để xem lý do các dự đoán FP được bảo vệ hoặc đi theo fallback.
   Chiếu kết quả phát lại và các trường hợp chính sách giả lập
   để minh họa Wazuh → Backend → Random Forest → Dashboard → Telegram/Gmail.
5. Kết thúc bằng giới hạn dữ liệu và tiêu chí mở Active Mode. Chỉ dùng model được phê duyệt
   riêng, có hiệu chuẩn và báo cáo holdout độc lập. Mức nghiêm trọng, quy tắc bảo vệ và
   fallback tiếp tục áp dụng.

## Lệnh vận hành theo cấu hình hiện có

Đây là các dịch vụ chạy với `backend/.env` và database đã cấu hình. Dùng các cửa sổ mới
sau khi kết thúc demo cách ly. Giữ `AI_MODE=shadow`, `POLICY_MODE=shadow` và
`POLICY_ACTIVE_APPROVED=0`. Kiểm tra `MINISOC_AI_EXPERIMENTAL_RF=1` trong cấu hình
đã nạp. Nếu schema trên database mới còn thiếu, kiểm tra bản sao trước khi áp dụng
lệnh `migrations.all_ai --database-url sqlite:///demo-shadow.db --apply` trên bản sao.
SQLite hiện hành đã có schema cần thiết.

```powershell
# Từ backend, mỗi dịch vụ trong một cửa sổ riêng
..\.venv\Scripts\python.exe -B -m flask --app app run --host 127.0.0.1 --port 5000
$env:MINISOC_AI_EXPERIMENTAL_RF = '1'
..\.venv\Scripts\python.exe -B -m ops.run_component ai
..\.venv\Scripts\python.exe -B -m ops.run_component policy
..\.venv\Scripts\python.exe -B -m ops.run_component telegram
..\.venv\Scripts\python.exe -B -m ops.run_component notification --check-config
..\.venv\Scripts\python.exe -B -m ops.run_component notification

# Chỉ khi bot đang dùng polling. Bot webhook giữ cách chạy hiện có.
..\.venv\Scripts\python.exe -B bot_poll.py
```

Mở Frontend bằng `npm run dev` tại thư mục gốc. Trên máy Wazuh đã cấu hình forwarder,
dùng các lệnh sau để kiểm tra và vận hành dịch vụ theo endpoint Backend đang được dùng.
Offset hiện có được giữ nguyên.

```bash
sudo systemctl status minisoc-forwarder.service
sudo systemctl start minisoc-forwarder.service
sudo journalctl -u minisoc-forwarder.service -n 30
```

Xem [quy trình xét duyệt Active Mode](backend/AI_ACTIVE_READINESS.md) khi có dữ liệu
đủ điều kiện. Lượt demo dùng Shadow Mode.

## Experimental Active Mode trên lab bốn máy

Chế độ lab dùng SQLite trên Máy 4. Cấu hình máy phải có `MINISOC_LAB_EXPERIMENTAL_ACTIVE=1`,
`MINISOC_AI_EXPERIMENTAL_RF=1` và `POLICY_MODE=shadow`. Trên Dashboard, quản trị viên mở
**Random Forest** để chuyển giữa **Experimental Active Mode** và **Shadow Mode**. Mỗi lần
chuyển được ghi vào Audit Log cùng tài khoản, phiên bản và SHA-256 mô hình.

TP, cảnh báo được bảo vệ và kết quả thiếu độ tin cậy tiếp tục đi qua hai kênh gửi.
FP chỉ được giữ ở Dashboard khi đạt mọi điều kiện lọc sẵn có, do đúng mô hình lab
xử lý kịp thời và phát sinh trong lần kích hoạt hiện tại. Các trạng thái gửi đã lưu
giữ nguyên khi đổi chế độ. Quy trình duyệt Active Mode chính thức áp dụng riêng.

Sau khi dừng các tiến trình cũ bằng công cụ đã dùng để khởi chạy, chạy mỗi lệnh trong
một cửa sổ riêng từ thư mục `backend`. Nếu dùng frontend sản xuất, phục vụ lại bản build
`dist` mới. Với Vite dev, chạy `npm run dev` từ thư mục gốc.

```powershell
..\.venv\Scripts\python.exe -B -m flask --app app run --host 0.0.0.0 --port 5000
..\.venv\Scripts\python.exe -B -m ops.run_component ai
..\.venv\Scripts\python.exe -B -m ops.run_component policy
..\.venv\Scripts\python.exe -B -m ops.run_component telegram
..\.venv\Scripts\python.exe -B -m ops.run_component notification
```
