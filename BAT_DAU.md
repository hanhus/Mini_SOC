# Chạy Mini-SOC trên Windows

Trong VS Code, chọn File → Open Folder và mở thư mục vừa giải nén có `package.json` và `backend`. Dùng PowerShell, Python 3.14 và Node.js 22.

## Cài đặt một lần sau khi giải nén

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt -r backend\requirements-ml.txt "scikit-learn==1.9.1"
npm.cmd ci
```

Bản ZIP đã có `backend/.env` và dữ liệu SQLite gốc. Dùng tài khoản quản trị hiện có để đăng nhập.

## Mở sáu terminal PowerShell trong VS Code

Mở mỗi terminal mới tại thư mục gốc có `package.json`. Chạy mỗi khối trong một terminal riêng.

### Terminal 1 — Backend

```powershell
Set-Location .\backend
..\.venv\Scripts\python.exe -B -m flask --app app run --host 0.0.0.0 --port 5000 --no-debugger --no-reload
```

Kiểm tra API tại <http://localhost:5000/api/health>.

### Terminal 2 — Frontend

```powershell
npm.cmd run dev
```

Mở <http://localhost:5173> và đăng nhập bằng tài khoản quản trị hiện có. Hai terminal đầu đủ để mở Dashboard.

### Terminal 3 — AI Worker

```powershell
Set-Location .\backend
$env:MINISOC_AI_EXPERIMENTAL_RF = '1'
..\.venv\Scripts\python.exe -B -m ops.run_component ai
```

### Terminal 4 — Telegram Worker

```powershell
Set-Location .\backend
..\.venv\Scripts\python.exe -B -m ops.run_component telegram
```

### Terminal 5 — Gmail Worker

```powershell
Set-Location .\backend
..\.venv\Scripts\python.exe -B -m ops.run_component notification
```

### Terminal 6 — Telegram Bot

```powershell
Set-Location .\backend
..\.venv\Scripts\python.exe bot_poll.py
```

## Cấu hình các dịch vụ khi trình diễn

- Telegram Worker, Telegram Bot và Gmail Worker đọc cấu hình sẵn có từ `backend/.env`. Giữ tệp này khi giải nén. Các dịch vụ phụ thuộc vào tài khoản và kết nối của môi trường gốc.
- Xem [hướng dẫn demo Random Forest](HUONG_DAN_DEMO_AI_MINISOC.md) để trình diễn AI trên bản sao SQLite và [hướng dẫn Wazuh](wazuh/README.md) để kết nối lab.
- Một số báo cáo cũ dẫn đến log hoặc bản sao kiểm thử trong `tmp`. Các kết quả đó có thể tạo lại theo từng hướng dẫn. Dữ liệu đối chiếu dùng cho demo AI nằm tại đường dẫn gốc.
