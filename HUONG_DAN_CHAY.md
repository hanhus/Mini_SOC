# Hướng dẫn chạy Mini-SOC trên Windows

Các lệnh dưới đây dùng PowerShell. Chạy ba cửa sổ riêng: **A cho Flask**, **B cho bot Telegram**, **C cho frontend**. Cần Python 3.12+ và Node.js/npm đã cài. Flask và bot cùng đọc `backend/.env`, nên không cần nhập lại token ở mỗi cửa sổ.

## 1. Tạo bot Telegram

Trong Telegram, mở `@BotFather`, gửi `/newbot`, đặt tên và username kết thúc bằng `bot`. Lưu **bot token** và **username** (không có `@`). Không đưa token vào `.env.local` của frontend vì mọi biến `VITE_` có thể xuất hiện trong mã trình duyệt.

## 2. Cửa sổ A: cài và chạy backend

```powershell
cd D:\DA
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
cd backend
```

Tạo cấu hình cục bộ một lần:

```powershell
python configure_local.py
```

Nhập token bot mới (ký tự nhập được ẩn) và username bot không có `@`. Script tự sinh các secret khác, lưu vào `backend/.env` và file này đã được git bỏ qua. Nếu file đã tồn tại, script không ghi đè; sửa `backend/.env` khi muốn đổi cấu hình. File này được ưu tiên hơn biến `$env:` cũ trong PowerShell.

Khởi tạo cơ sở dữ liệu và tài khoản admin lần đầu:

```powershell
flask --app app init-db
flask --app app create-user admin --role admin
flask --app app trust-ip 192.168.1.20 --reason "SOC host"
flask --app app trust-ip 192.168.1.40 --reason "Admin host"
flask --app app run --host 127.0.0.1 --port 5000
```

Lệnh `create-user` yêu cầu nhập mật khẩu ít nhất 12 ký tự. Nếu tài khoản admin đã tồn tại thì **bỏ qua bước tạo tài khoản**, không xóa database. Mở `http://localhost:5000/api/health`; thấy `{"status":"ok"}` là Flask đã chạy. SQLite dùng để phát triển; khi chạy lab theo proposal, thay `DATABASE_URL` bằng `postgresql://user:password@host:5432/minisoc` rồi chạy `init-db` trên database PostgreSQL đã tạo.

## 3. Cửa sổ B: chạy bot polling

```powershell
cd D:\DA
.\.venv\Scripts\Activate.ps1
cd backend
python bot_poll.py
```

Khi thấy `Polling Telegram for Mini-SOC`, bot đang chờ tin nhắn. Cách này **không cần webhook URL**; script tự xóa webhook cũ nếu có. Chỉ chạy **một** bản polling cho cùng một bot. Nếu sau này dùng webhook công khai, URL là `https://<domain-cua-ban>/api/telegram/webhook`, đặt với `setWebhook` và dừng polling.

## 4. Cửa sổ C: chạy frontend

```powershell
cd D:\DA
@'
VITE_DATA_MODE=api
VITE_API_BASE_URL=http://localhost:5000
'@ | Set-Content .env.local
npm.cmd install
npm.cmd run dev
```

Mở `http://localhost:5173`. Mỗi khi sửa `.env.local`, dừng và chạy lại `npm.cmd run dev`. `VITE_DATA_MODE=api` là chữ cố định, không phải bot token hay API key. Nếu muốn xem giao diện mẫu mà không chạy backend, đổi thành `VITE_DATA_MODE=mock`.

## 5. Đăng ký và xác thực tài khoản thành viên

**Tự đăng ký:** Trên màn hình đăng nhập, bấm **Chưa có tài khoản? Đăng ký**, nhập username và mật khẩu ít nhất 12 ký tự. Sau khi bấm **Đăng ký**, tài khoản được tạo ở trạng thái chưa kích hoạt; web hiện link Telegram và ô nhập mã 2FA. Mở link, bấm **Start** trong bot. Bot gửi mã 6 số. Nhập mã trên web và bấm **Xác thực**; chỉ sau bước này mới vào được dashboard.

**Tài khoản do admin tạo:** Admin bấm avatar góc trên bên phải → **Profile** → **Tạo tài khoản ngẫu nhiên**. Sao chép username/mật khẩu vừa hiện, đăng xuất rồi đăng nhập bằng tài khoản thành viên đó. Web hiện link Telegram và ô mã 2FA; mở link, bấm **Start**, nhập mã bot gửi để kích hoạt tài khoản.

**Các lần đăng nhập sau:** Thành viên nhập username/mật khẩu; bot gửi mã 6 số mới. Nhập mã trên web trong vòng 3 phút để vào dashboard. Mỗi mã chỉ dùng một lần, tối đa 5 lần nhập sai. Admin vẫn đăng nhập bằng mật khẩu theo yêu cầu dự án. Trong Profile, có thể nhập mật khẩu hiện tại để tạo link Telegram mới; bấm **Start** và nhập mã để hoàn tất liên kết lại.

## 6. Dữ liệu sự cố và kiểm tra

Khi chưa kết nối Wazuh, dashboard API sẽ trống. Wazuh/playbook gửi alert JSON tới `POST http://localhost:5000/api/ingest` với header `X-Ingest-Key` bằng `INGEST_API_KEY`. Rule ID hỗ trợ: `100011` (K1), `100020` (K2), `100031` (K3), `100041` (K4). Chỉ K1 được phép tự động chặn IP; phải cấu hình `BLOCK_EXECUTOR` trên lab nếu muốn chặn thật. Chạy `flask --app app expire-blocks` định kỳ mỗi phút để gỡ các IP hết hạn. Cách triển khai đầy đủ cho 4 máy, Wazuh, systemd và kiểm thử nằm trong [wazuh/README.md](wazuh/README.md). Gửi `/chatid` cho bot để lấy chat ID dùng trong `TELEGRAM_ALERT_CHAT_ID`.

Kiểm tra mã:

```powershell
cd D:\DA
npm.cmd run build
cd backend
python -m unittest -v test_app.py
```

Lỗi thường gặp: `401` khi chưa đăng nhập hoặc phiên hết hạn; `403 Invalid CSRF token` khi frontend dùng phiên cũ, hãy tải lại trang; bot không phản hồi khi token/secret ở A và B khác nhau hoặc webhook cũ chưa xóa. Sau khi cập nhật mã nguồn backend, phải dừng Flask bằng `Ctrl+C` rồi chạy lại `flask --app app run --host 127.0.0.1 --port 5000`. Không chia sẻ ảnh chụp màn hình có bot token, mật khẩu thành viên hoặc các secret.
