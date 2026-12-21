# Nghiệm thu Máy 4 — Giai đoạn 12–15

> **Cập nhật production sau khi được phê duyệt:** migration 1–5 đã áp dụng, 14 incident nguyên vẹn,
> Flask health/readiness 200. Bot đã restart nhưng lỗi kết nối Telegram, nên production vẫn PARTIAL.
> Xem [kết quả triển khai mới nhất](PRODUCTION_MIGRATION_RESULT.md).
> Nội dung bên dưới giữ nguyên làm bản ghi nghiệm thu trước cửa sổ production.

## Trạng thái và giới hạn nghiệm thu

| Giai đoạn | Kết quả | Phạm vi đã kiểm chứng |
|---|---|---|
| 12 — Database production | **PARTIAL** | Backup, phục hồi thử, migration 1–5 trên bản sao và 14 incident nguyên vẹn PASS; chưa được xác nhận migration/dừng production |
| 13 — Dashboard/Backend/AI/thông báo | **PASS trong môi trường cô lập** | 161 Backend tests, 14 browser checks, TypeScript/Vite build |
| 14 — Vận hành Máy 4 | **PARTIAL** | Launcher check-only, kiểm kê tiến trình, readiness, lỗi DB, log rotation và hướng dẫn; chưa thử cold start/restart production |
| 15 — Nghiệm thu tổng thể | **PARTIAL** | Dữ liệu thật an toàn, integration trên bản sao PASS; chưa migration production và chưa end-to-end 4 máy |

Không nghiệm thu 100% đồ án. Không thay đổi Database thật, dừng/restart Flask/bot hoặc gửi thông báo thử thật.
Đã trình yêu cầu xác nhận riêng cho cửa sổ migration production; chưa nhận xác nhận nên chưa thực hiện.

## 1. Chức năng đã hoàn thiện

- Tái sử dụng ingest, K1–K10 catalog, AI Worker, policy shadow, outbox, registry và workflow điều tra đã có.
- Thêm `GET /api/admin/runtime-db` bảo vệ admin: PID, định danh DB từ **connection thực tế**
  (`PRAGMA database_list` với SQLite), incident count và schema versions; không trả DSN/env/token/password.
- Thêm `GET /api/ready`: Database/table sẵn sàng trả 200, lỗi trả 503 an toàn. `/api/health` cũ vẫn là liveness.
- Lỗi SQLite trong request trả 503 với thông báo chung, không đưa path/exception nhạy cảm ra API.
- Sửa lịch sử Telegram bị biến mất sau migration khi outbox còn rỗng: API đọc gộp lịch sử incident cũ
  chưa được worker quan sát, không tạo bản ghi gửi hoặc gửi lại. Pagination/incident filter vẫn hoạt động.
- GET ở Dashboard và workspace AI có timeout 10 giây; browser check xác nhận lỗi mất mạng và phục hồi.
- Che URL/token trong log exception gửi Telegram và log bot polling; không đổi OTP/callback/gửi cảnh báo.
- `.env.example` hướng về cấu hình Máy 4: SQLite, API thật, shadow, Gmail tắt/dry-run, K5–K10 tắt.
  File `.env` thật không sửa. Loader hỗ trợ các khóa worker/policy/Gmail/readiness mới; standalone worker cũ
  vẫn không tự đọc `.env`, entrypoint `ops.run_component` mới nạp có kiểm soát.
- Launcher `start_m4.ps1`: mặc định chỉ kiểm tra; `-Start` mới khởi động, process inventory + mutex + PID/start-time
  ledger chống trùng; không tạo Scheduled Task/startup. Không tự migration, train hoặc duyệt model.
- Log file app tùy chọn xoay vòng theo ngày UTC với `MINISOC_LOG_DIR`; giữ toàn bộ archive, không xóa lịch sử.
  Log console mỗi lần launcher chạy có tên riêng, không overwrite. Cần theo dõi dung lượng log; không tự dọn dữ liệu.

Các tính năng mới của Backend/bot đang chờ được nạp vào production qua lần restart được phê duyệt;
không suy diễn test trên bản sao là đã triển khai live.

## 2. File tạo/sửa trong phiên này

**Sửa:** `backend/app.py`, `backend/soc_api.py`, `backend/bot_poll.py`, `backend/local_config.py`,
`backend/run_tests.py`, `backend/.env.example`, `.env.example`, `.gitignore`, `src/App.tsx`,
`src/AiWorkspace.tsx`, README.

**Tạo:** `start_m4.ps1`, `backend/ops/__init__.py`, `backend/ops/processes.py`,
`backend/ops/machine4.py`, `backend/ops/run_component.py`, `backend/ops/logging_setup.py`,
`backend/ops/acceptance_server.py`, `backend/test_operations.py`, `scripts/ui_acceptance.mjs`, báo cáo này.

Các DB/report/profile/screenshot kiểm thử riêng nằm trong `tmp/`, không phải dữ liệu production.
Không sửa Wazuh rules, IP/port đang chạy hoặc file `.env` thật.

## 3. Kết quả kiểm thử

| Kiểm tra | Kết quả |
|---|---|
| `python -B backend/run_tests.py` | **161 PASS, 0 FAIL, 0 SKIP**, exit code 0 |
| Nhóm operations chạy lại sau chỉnh checker | **8/8 PASS**; là tập con, không cộng trùng |
| `npm.cmd run build` | **PASS** TypeScript/Vite |
| Browser acceptance trên DB copy | **14 PASS, 0 FAIL** |
| Migration 1–5 chạy lặp + 14 API chi tiết | **PASS** trên bản sao mới |
| Backup → bản phục hồi mới → kiểm tra toàn bộ incident | **PASS** |
| PowerShell syntax và launcher check-only | **PASS**; chưa chạy `-Start` production |

Tổng **175 checkpoint tự động độc lập PASS** (161 Backend + 14 browser), không tính lặp nhóm 8 test.
Backend suite bao gồm login/OTP/CSRF/admin, K1–K4/whitelist/block mock, K5–K10 feature flag,
ingest/dedup, Worker lease/retry/crash, RF artifact/schema/runtime, calibration, exporter/holdout,
policy an toàn, Gmail TLS/timeout/retry/dedup và điều tra migration 5.

Browser đã kiểm tra thật: tổng quan và SVG chart, 14 incident, K10 filter không nhầm K1,
tìm rule, lọc severity/status khớp Backend, CSV 14 dòng dữ liệu, chi tiết + form điều tra không ghi nhãn, 14 dòng AI không bịa probability,
legacy Telegram, model registry rỗng, viewport mobile 390px và menu cho cả năm workspace
không tràn ngang, cùng offline/recovery.
Overview 24 giờ có thể bằng 0 vì incident là lịch sử tháng 11; tổng lịch sử vẫn 14, không dựng số liệu mới.

## 4. Database thật và backup

File đã kiểm kê: `C:\Users\HP\Downloads\DoAnTest\backend\minisoc.db`.
Flask live: PID 24352, launcher 12012, cwd backend; runtime environment đã xác minh
`DATABASE_URL=sqlite:///minisoc.db`. Bot PID 22616, launcher 18860, chỉ gọi webhook Flask.
PID có thể thay đổi theo thời điểm; phải kiểm kê lại ngay trước cửa sổ bảo trì.

- **14 incident giữ nguyên toàn bộ cột**: K1=10, K2=3, K3=1, K4=0.
- Production vẫn **chưa có schema AI**; không có nhãn/model/incident mới do phiên làm việc này tạo.
- Hash source trước/sau: `595502b34da8843aa905903d9e4c585b5c98d32b6c5bef74499ab857278ddc64`.
- Hash Wazuh rules giữ nguyên: `20d904a080683aacd0403a1ddf34ac18397a734dee5bf65e3f27d6d880f5c648`.
- Backup mới: `tmp/phase12-15-preflight-5bcdfe4df2e74a7b8d4c2514c7054830/before-migration.db`.
- Phục hồi thử riêng: cùng thư mục, `restore-check.db`; không phục hồi đè production.
- Source/backup/restored: đều 14 incident, cùng digest toàn bộ dòng,
  `integrity=ok`, **0** FK violations. Manifest: `preflight.json`.
- Kiểm chứng migration cuối trên bản sao:
  `tmp/phase12-copy-657d5e017a0d4d628e51a7bf728416ec.db` và file `.report.json` cùng tên.
  Versions `[1,2,3,4,5]`, không tự sinh raw/job/assessment/label/session/finding/policy.

Backup đã có không thay thế backup **ngay sau khi dừng writer** nếu được phép migration sau này.

## 5. AI, nhãn và policy

Dependencies ML đã có. RF thật đã được kiểm tra bằng artifact kỹ thuật tạm trong suite;
không dùng đó làm precision/accuracy thực tế. **Chưa có model production được nghiệm thu**.
14 incident vẫn thiếu raw Wazuh, TP/FP đủ điều kiện train đều bằng 0; không train/approve/activate model.
Dashboard hiển thị AI chưa sẵn sàng; API trả `AI_UNAVAILABLE` khi không có model.
Risk theo quy tắc tách probability/confidence; không sinh confidence khi chưa calibration hợp lệ.
Nhãn điều tra migration 5 tách nhãn gắn raw, không tự đưa vào training hay giảm thông báo.
Mọi đường quyết định vẫn shadow, không có active suppression hoặc AI tự chặn IP.

## 6. Telegram/Gmail

Telegram có cấu hình bot/webhook, username liên kết và đích nhận cảnh báo theo kiểm tra presence;
không xuất giá trị. Bot hiện có vẫn chạy; không tạo bot thứ hai và không gửi thử.
OTP/callback/gửi cảnh báo đã test bằng mock. Log transport được sửa nhưng bot live chưa restart.
Gmail hiện **tắt**, mode `dry_run`, chưa có đủ SMTP credential/recipient theo config checker.
TLS/SMTP success/failure, timeout không xác định, retry giới hạn và dedup PASS bằng mock;
chưa chứng minh Gmail thật hoặc inbox delivery. Launcher không tự chạy sender khi cấu hình SMTP live.

## 7. K1–K10 và kết nối các máy

K1–K4 giữ nguyên rule/hành vi; chỉ K1 có executor chặn theo cơ chế cũ, test bằng mock.
K5–K10 source/catalog/API/UI đã sẵn sàng cấu hình nhưng mặc định khóa, không có rule ID giả.
Chỉ bật khi có rule và nguồn log thật xác nhận theo `K5_K10_READINESS.md`.

**Chưa sẵn sàng kết luận end-to-end liên máy:** Backend hiện bind `127.0.0.1:5000`,
nên Máy 2 không truy cập trực tiếp được qua địa chỉ mạng của Máy 4.
Không tự đổi bind/firewall trong phiên này. Cần phê duyệt cấu hình lắng nghe trên NIC lab,
kiểm tra firewall/routing và forwarder của nhóm; không đổi port hoặc bỏ ingest key.
Máy 1–3 còn phụ trách rule/log/agent K5–K10, nguyên liệu Wazuh thật, test flow và bằng chứng TP/FP.

## 8. Vận hành Máy 4 bằng PowerShell

Từ thư mục gốc:

```powershell
# Chỉ đọc cấu hình/Database/tiến trình; không khởi động/dừng dịch vụ.
.\start_m4.ps1

# Kiểm thử tách biệt và build.
.\.venv\Scripts\python.exe -B backend/run_tests.py
npm.cmd run build
.\.venv\Scripts\python.exe -B backend/phase12_copy_check.py
```

Sau khi migration/restart production đã được phê duyệt, các lệnh **vận hành thật** sau
chỉ do người vận hành có quyền chủ động chạy:

```powershell
.\start_m4.ps1 -Start
.\start_m4.ps1 -Start -WithTelegram
# Chỉ sau khi phê duyệt chạy worker trên DB đã migration:
.\start_m4.ps1 -Start -WithTelegram -WithWorkers
```

`-WithTelegram` kết nối Telegram thật cho vận hành bình thường, không dùng trong test.
Launcher kiểm tra `/api/ready` trước dịch vụ phụ thuộc; Backend phiên bản cũ chưa có endpoint
này cần được restart theo quy trình phê duyệt, không bị launcher tự kill/restart.
Port bận được bỏ qua; không chứng minh ứng dụng đang giữ port là đúng ứng dụng.
Process inspection không đầy đủ sẽ chặn start để tránh trùng. Không dùng launcher như công cụ
liệt kê mọi SQLite lock của Windows. Nó chỉ phân loại tiến trình Python đọc được trên Windows x64.
Ledger `tmp/m4-start-events.jsonl` lưu PID/start time, không chứa command line hoặc credentials.

Backend chạy bằng Flask và Frontend bằng Vite theo kiến trúc lab hiện tại, không tự tạo Windows service.
`MINISOC_LOG_DIR` tùy chọn bật daily archive; không có tác vụ tự xóa log.
Các worker trực tiếp vẫn có thể chạy từ thư mục backend:

```powershell
..\.venv\Scripts\python.exe -B -m ops.run_component ai
..\.venv\Scripts\python.exe -B -m ops.run_component policy
# Notification chỉ khi dry-run/mock đã cấu hình và được phép:
..\.venv\Scripts\python.exe -B -m ops.run_component notification
```

Không chạy đồng thời nhiều bản bot. Không chạy notification SMTP thật trong nghiệm thu.
Gmail cấu hình và điều kiện gửi thật xem `PHASE10_AI_NOTIFICATION.md`.

## 9. UI integration đã chạy như thế nào

Server `ops.acceptance_server` tạo backup mới từ dữ liệu thật, migration **chỉ bản sao**,
dùng session kiểm thử với admin đã có trên bản sao, chặn mọi POST/PATCH/DELETE và HTTP transport ngoài.
Không tạo tài khoản hoặc incident mẫu. UI build riêng có API base `/`, không trỏ về Flask production.
Edge headless có profile riêng dưới tmp, CDP chỉ cho truy cập server loopback kiểm thử;
Google Fonts bị chặn nên kiểm tra dùng font fallback. Không dùng cookie/profile của người dùng.
GPU sandbox Windows không chạy được; browser kiểm thử riêng dùng software/no-sandbox flags tạm,
không đổi cấu hình hoặc bảo vệ trình duyệt đang dùng của người dùng.

Artifacts cuối: `tmp/ui-acceptance-b2e16ba304fa4e90a88722b549ae6186/` gồm
`browser-report.json`, `server-report.json`, CSV và ảnh desktop/mobile/offline.
Kết thúc UI: copy vẫn 14 incident, **0 labels, 0 investigation findings**, source hash giữ nguyên.
Server và browser kiểm thử đã đóng; Flask/bot production không bị dừng.

## 10. Cửa sổ production còn chờ xác nhận

Kế hoạch cụ thể (chưa thực hiện): kiểm kê lại PID/config → dừng bot rồi Flask/writer đã xác nhận
→ backup mới + restore check → migration 1–5 → so sánh toàn bộ 14 incident, versions/integrity/FK
→ khởi động Flask và bot đúng cấu hình cũ → kiểm tra readiness và giao diện đã đăng nhập.
Không tự chạy các worker mới trên production hoặc bật Gmail live trong cửa sổ này.
Nếu migration lỗi, dừng quy trình, giữ DB và backup, báo cáo; không tự restore/ghi đè/xóa DB.
Lệnh migration và rollback chuẩn bị xem `PHASE12_DATABASE_READINESS.md`; rollback cần phê duyệt riêng.

## 11. Còn thiếu để hoàn thiện 100%

Phê duyệt và thực hiện migration/restart production; nghiệm thu bằng phiên admin live;
thử cold start launcher thực tế sau bảo trì; cho phép bind/firewall lab và kiểm thử forwarder liên máy;
rule/log K5–K10 thật; raw và nhãn đủ hai lớp; train/evaluate/duyệt model thực tế;
Gmail thật chỉ sau cấp credential/người nhận và phê duyệt gửi kiểm tra.
Chưa kiểm chứng PostgreSQL, tải dài hạn, khôi phục sau sự cố máy thật hoặc toàn bộ lab 4 máy.
