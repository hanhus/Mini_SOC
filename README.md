# Mini-SOC

**Giai đoạn 7 — dữ liệu Wazuh thật:** [WAZUH_TRAINING.md](backend/WAZUH_TRAINING.md)
hướng dẫn kiểm kê chỉ đọc, nhập bằng chứng vào bản sao, xác minh TP/FP và train/evaluate.
Không tự gán nhãn theo IP/mức độ và không bật lọc hoặc chặn IP theo AI.

**Mini SOC AI trên Máy 4:** xem [hướng dẫn Giai đoạn 3–6](backend/OPERATIONS_M4.md)
để chạy Gmail mock/outbox, AI Dashboard, ML pipeline và demo bằng Database bản sao.
AI/policy vẫn shadow; không tự migration Database thật hoặc bật gửi email thật.

**Hướng dẫn chạy đầy đủ:** [HUONG_DAN_CHAY.md](HUONG_DAN_CHAY.md).

**Chạy hệ thống:** Xem [hướng dẫn backend](backend/README.md) để tạo tài khoản admin/thành viên, cấu hình Telegram và chạy Flask. Sau đó tạo `.env.local` với `VITE_DATA_MODE=api` và `VITE_API_BASE_URL=http://localhost:5000`, chạy `npm.cmd install` rồi `npm.cmd run dev`, mở `http://localhost:5173`. Chế độ `mock` chỉ dùng để xem giao diện mẫu và không yêu cầu đăng nhập.

## Frontend

Dashboard React/Vite cho bốn phần: tổng quan, sự cố, IP đã chặn và chỉ số đánh giá. Giao diện hỗ trợ tiếng Việt/Anh, lưu ngôn ngữ đã chọn và thích ứng với màn hình nhỏ.

## Chạy dự án

```powershell
npm.cmd install
npm.cmd run dev
```

Mở `http://localhost:5173`. Chế độ mặc định là `mock`, có dữ liệu minh họa và các thao tác lọc, phân trang, xem chi tiết, xuất CSV, đánh dấu báo động giả, bỏ chặn IP. Các thao tác mô phỏng được lưu trong trình duyệt. Nút `VI / EN` ở thanh trên cùng đổi ngôn ngữ tức thì. Nút giao diện cạnh đó cho phép chọn chủ đề sáng/tối, tông màu và font; các lựa chọn được lưu trong trình duyệt. Nhấn `Esc` để đóng menu hoặc ngăn chi tiết.

## Kết nối Flask API

Tạo `.env.local`:

```env
VITE_DATA_MODE=api
VITE_API_BASE_URL=http://localhost:5000
```

Khởi động lại Vite sau khi đổi biến môi trường. API cần cho phép CORS từ địa chỉ frontend nếu chạy khác origin. Frontend lấy dữ liệu mỗi 10 giây và gọi:

| Endpoint | Dữ liệu mong đợi |
| --- | --- |
| `GET /api/stats` | `{ total_alerts, active_incidents, blocked_ips, unique_sources, risk_score? }` |
| `GET /api/incidents` | Mảng sự cố hoặc `{ incidents: [...] }` |
| `GET /api/timeline` | Mảng `{ hour, alerts }` hoặc `{ timeline: [...] }` |
| `GET /api/top_attackers` | Mảng `{ ip, count }` hoặc `{ top_attackers: [...] }`; giao diện tính từ sự cố khi endpoint chưa có |
| `GET /api/blocked_ips` | Mảng IP hoặc `{ blocked_ips: [...] }` |
| `GET /api/metrics` | `{ ttd, ttr, telegram_delay, dashboard_delay, false_positive_rate, coverage }` |
| `POST /api/mark_fp/:id` | Đánh dấu báo động giả |
| `POST /api/unblock/:ip` | Bỏ chặn IP |

Sự cố hỗ trợ các trường `id`/`incident_id`, `sourceIp`/`source_ip`, `ruleId`/`rule_id`, `timestamp`/`alert_timestamp`/`created_at`, `status`, `severity`, `title`, `description`, `scenario`, `target`, `action`, `mitre`. IP đã chặn hỗ trợ `ip`/`ip_address`, `blockedAt`/`blocked_at`, `expiresAt`/`expires_at`, `incidentId`/`incident_id`, `reason`. Frontend tải các trang sự cố với `page`, `per_page=100`, `page_size=100` khi API trả `total_pages` hoặc `total`; sau đó lọc và phân trang ở giao diện. Nếu API không trả metadata phân trang, endpoint cần trả toàn bộ danh sách để tìm kiếm trên tất cả bản ghi.

Trong chế độ API, giao diện không dùng dữ liệu minh họa. Nếu API chưa sẵn sàng, màn hình hiển thị lỗi kết nối. Chỉ K1 (SSH brute-force) được thiết kế để tự động chặn IP; K2–K4 chỉ cảnh báo.

## Kiểm tra bản build

```powershell
npm.cmd run build
```

## Chuẩn bị tiếp nhận K5–K10

Giai đoạn 10: xem [AI SOC, policy, Telegram/Gmail và kiểm thử bản sao an toàn](backend/PHASE10_AI_NOTIFICATION.md).

Giai đoạn 12: xem [schema AI, phiên điều tra và kiểm chứng migration trên bản sao](backend/PHASE12_DATABASE_READINESS.md).
Database production chưa được migration; cần phê duyệt riêng trước khi áp dụng.

## Vận hành Máy 4 và nghiệm thu giai đoạn 12–15

Chạy `.\start_m4.ps1` để kiểm tra chỉ đọc, không khởi động/dừng dịch vụ.
Sau phê duyệt production mới dùng `-Start`, `-WithTelegram`, `-WithWorkers` theo
[báo cáo nghiệm thu và hướng dẫn vận hành](backend/PHASE12_TO_15_FINAL_REPORT.md).
Không bật Gmail thật hoặc lọc active bằng launcher. Không tự migration khi khởi động.

Dashboard hiện có hỗ trợ chung K1–K10; các kịch bản mới mặc định tắt và chưa có
rule ID chính thức. Xem [hướng dẫn cấu hình, bật từng kịch bản và kiểm thử cô lập](backend/K5_K10_READINESS.md).
Không cần sửa lại giao diện sau khi Máy 2 xác nhận rule và nguồn log thực tế.
