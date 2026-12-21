# Kết quả migration production Máy 4

## Trạng thái: PARTIAL — Database/Flask đạt, Telegram chưa xác minh kết nối

Đã được người dùng phê duyệt cửa sổ dừng writer, backup, migration 1–5 và restart Flask/bot.
Không tự rollback, ghi đè/xóa Database, tạo incident, gán nhãn, train/approve model hoặc gửi thông báo thử.

## Các bước đã thực hiện

1. Xác nhận file `C:\Users\HP\Downloads\DoAnTest\backend\minisoc.db`, 14 incident,
   integrity `ok`, chưa có schema AI; đối chiếu toàn bộ dữ liệu với digest trước triển khai.
2. Kiểm tra role/cwd và quyền dừng của chính bốn PID thuộc dự án:
   bot 22616/18860, Flask 24352/12012. Không dừng Node/Vite hoặc tiến trình khác.
3. Lấy khóa SQLite `BEGIN EXCLUSIVE` để bảo đảm không có giao dịch đang hoạt động,
   dừng chính xác các process handle đã kiểm chứng bằng Windows API và chờ chúng thoát.
   Sau đó rollback giao dịch chỉ giữ khóa; không thực hiện DML trong bước dừng.
4. Khi writer đã dừng, SQLite Backup API tạo backup mới và phục hồi thử vào file riêng.
   Source/backup/restored đều 14 incident, cùng digest, integrity `ok`, 0 lỗi foreign key.
5. Chạy công cụ hiện có `python -B -m migrations.all_ai --database-url <đường dẫn SQLite production> --apply`,
   exit code **0**. Không chạy migration trên nhầm file hoặc dựa vào biến môi trường tương đối.
6. Kiểm tra versions `[1,2,3,4,5]`, integrity `ok`, 0 lỗi FK, 14 incident khớp **mọi cột** trước/sau.
7. Khởi động Flask và bot bằng virtual environment, cwd backend và cấu hình local cũ,
   giữ Flask `127.0.0.1:5000`, `AI_MODE=shadow`, `POLICY_MODE=shadow`.
8. Health/readiness Backend **200**, Frontend **200**. Các API admin/AI/policy/incident trả **401**
   khi không đăng nhập, xác nhận route được nạp và bảo vệ; không giả mạo phiên admin để kiểm thử production.

## Database sau migration

- 14 incident: K1=10, K2=3, K3=1, K4=0; dữ liệu lịch sử không đổi.
- Digest toàn bộ incident trước/sau:
  `be8f6d9b90838fd5167933bd45a054e22bbb49c9be4c712707ba51b64b926069`.
- SHA256 DB trước DDL: `595502b34da8843aa905903d9e4c585b5c98d32b6c5bef74499ab857278ddc64`.
- SHA256 DB ngay sau DDL: `80cd9c0ccb358ba7f2c86c75bf2f242958a12e1273927637c43d9b66f52873cc`.
  Hash toàn file đổi là dự kiến vì thêm schema; dữ liệu 14 incident được so sánh riêng và giữ nguyên.
- Raw/job/assessment/nhãn/phiên/kết luận/model/policy/outbox tự sinh: **0**.
- Schema đã sẵn sàng cho AI/Policy/điều tra; chưa có model được nghiệm thu và chưa có raw lịch sử.
- Không tự khởi động thêm AI/Policy/Notification Worker vốn chưa chạy trước cửa sổ này.

## Backup và nhật ký

Thư mục: `tmp/production-ai-migration-7ff18da631404e139bdc4a31cbf887b9/`.

- `before-migration.db`: backup cuối sau khi dừng writer.
- `restore-check.db`: bản phục hồi thử, không ghi đè production.
- `maintenance.json`: từng checkpoint, PID, backup, digest và kiểm tra cuối.
- `migration.stdout.log`, `migration.stderr.log`: kết quả CLI.
- `http-checks.json`: health/Frontend/API auth gate.
- `flask.stdout.log`, `flask.stderr.log`, `telegram.stdout.log`, `telegram.stderr.log`.
- `telegram-readonly-check.json`: chẩn đoán kết nối chỉ đọc, không gọi `sendMessage`.

## Lỗi khiến chưa thể nghiệm thu toàn bộ production

Flask mới: launcher PID **23684**, service PID **23732**, đang sẵn sàng.
Bot mới: launcher PID **7152**, service PID **3828**, đã khởi động nhưng ghi lỗi transport và retry 5 giây.
Kiểm tra Telegram **chỉ đọc** `getMe` không nhận được HTTP response, trả `ConnectionError`/
`MaxRetryError`; không gọi gửi tin, không hiển thị token hoặc URL chứa token.
Chưa đủ bằng chứng kết luận token sai hay nguyên nhân mạng cụ thể.

Theo yêu cầu khi có lỗi, dừng các thay đổi triển khai tiếp theo, giữ Database đã migration và backup,
không đổi token/proxy/firewall, không tự rollback hoặc khởi động thêm worker.
Bot giữ cơ chế retry hiện có; chưa tuyên bố Telegram đang hoạt động bình thường.
Chưa kiểm chứng Dashboard bằng phiên admin live; cần đăng nhập/làm mới để nghiệm thu form điều tra.
Kiểm thử giao diện với bản sao 14 incident và schema 1–5 đã PASS ở giai đoạn trước,
nhưng không được coi là phiên admin production đã được kiểm chứng trực tiếp.

## Còn phụ thuộc và bước tiếp theo

- Xác minh/khắc phục kết nối Telegram từ môi trường vận hành trước khi nghiệm thu bot.
- Kiểm tra Dashboard qua phiên admin hợp lệ; không cần gán TP/FP thử cho 14 incident thật.
- Worker chưa tự bật, model chưa có; không thực hiện train/approve bằng dữ liệu thiếu bằng chứng.
- Máy 1–3 cung cấp rule/log K5–K10 thật, raw Wazuh và bằng chứng nhãn TP/FP.
- Backend vẫn loopback theo cấu hình cũ. Kết nối Máy 2 qua mạng lab cần phê duyệt bind/firewall phù hợp;
  không tự đổi IP/port trong cửa sổ này. Gmail vẫn tắt và chưa kiểm tra gửi thật.
