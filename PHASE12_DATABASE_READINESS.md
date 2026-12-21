# Giai đoạn 12 — Database AI và phiên điều tra trên Máy 4

## Nguyên nhân Dashboard báo chưa cập nhật AI

File Database production được kiểm kê trong giai đoạn này là
`C:\Users\HP\Downloads\DoAnTest\backend\minisoc.db`.
Kiểm kê chỉ đọc cho thấy Database này có 14 incident K1=10/K2=3/K3=1/K4=0,
nhưng chưa có `ai_schema_versions`, `raw_alerts`, `incident_labels`, model registry hoặc policy history.
Khi Backend trỏ file này, thông báo “Cơ sở dữ liệu chưa được cập nhật cho AI” phản ánh schema thực tế,
không phải lỗi dịch. Không đọc `.env` hoặc thay cấu hình tiến trình đang chạy để kiểm kê.
Không tự migration khi Flask khởi động. Vì chưa được phép migration production,
Dashboard trỏ Database thật vẫn có thể hiển thị cảnh báo này sau khi cập nhật source.

Ngoài thiếu schema, 14 incident không có JSON Wazuh gốc. API nhãn cũ yêu cầu `raw_alerts`
và FK `incident_labels.incident_id → raw_alerts.incident_id`. Chỉ migration 1–4 không giải quyết
được việc lưu điều tra cho incident lịch sử. Không dựng JSON giả để vượt ràng buộc này.

## Thay đổi source

- `migrations/incident_investigations.py`: migration 5 bổ sung ba bảng:
  `investigation_sessions`, `investigation_evidence`, `investigation_findings`.
- `migrations/all_ai.py`: chạy tuần tự migration 1–5, yêu cầu URL và `--apply` rõ ràng.
- `ai/investigations.py`: lưu/đọc phiên, bằng chứng và kết luận; chống gửi trùng, transaction và audit.
- `ai/api.py`: đăng ký API mới, nhãn có scope điều tra và thông tin version schema.
- `soc_api.py`: gộp lịch sử nhãn điều tra vào chi tiết và nhãn con người ở bảng phân tích.
- `src/InvestigationReview.tsx`, `src/AiWorkspace.tsx`, `src/ai-i18n.ts`: bổ sung ngay trong
  chi tiết sự cố hiện có; không tạo tab mới. Form nhãn gắn raw chỉ hiện khi raw checksum hợp lệ.
- `test_phase12.py`, `phase12_copy_check.py`: regression và kiểm tra bản sao thật.

Các migration tạo bảng/index/version theo cách có thể chạy lại; không ALTER/DROP bảng cũ,
không sửa incident, không tự tạo nhãn, raw, job, assessment hoặc policy.
Mỗi migration có transaction riêng; nếu một bước lỗi, sửa nguyên nhân rồi chạy lại từ đầu,
không coi toàn chuỗi là một transaction duy nhất.

## Hai loại kết quả xác minh phải phân biệt

1. **Nhãn gắn raw**: giữ nguyên API và bảng `incident_labels`/`label_evidence`.
   Có checksum raw, phương pháp xác minh, evidence reference, người và thời gian.
   Pipeline vẫn kiểm tra chất lượng/nguồn trước khi xuất train.
2. **Nhãn điều tra**: lưu ở bảng mới, liên kết incident và bằng chứng do admin cung cấp,
   có `label_scope=investigation_only`, `training_eligible=false`.
   Dùng được khi incident chưa có raw, nhưng không được exporter tự đưa vào dataset,
   không làm policy giảm thông báo, không đổi status incident, không được tính là kết quả AI.

Mặc định form mới chỉ lưu bằng chứng, chưa chọn TP/FP. Muốn ghi kết luận phải chọn nhãn,
nhập lý do và xác nhận đã đối chiếu. Không có nhãn nào được tự gán cho 14 sự cố.
Mỗi lần điều tra/kết luận mới là bản ghi bổ sung; không overwrite lịch sử cũ.
Gửi lại cùng nội dung cùng admin không tạo bản ghi trùng.

Nội dung ghi chú được che các mẫu secret trước khi lưu; SHA256 nội dung được máy chủ tính
và kiểm tra lúc đọc. Hash file ngoài là tùy chọn do admin cung cấp,
`external_checksum_verified=false`: không tuyên bố máy chủ đã tải/kiểm tra file ngoài.
Không upload raw, đọc đường dẫn tùy ý hoặc fetch URL từ nguồn bằng chứng.
Giới hạn chuỗi/nhãn và kiểm tra quyền/CSRF áp dụng ở Backend.

## API

| API | Quyền / ý nghĩa |
|---|---|
| GET `/api/ai/status` | Đăng nhập; schema versions và trạng thái migration điều tra |
| GET `/api/ai/labels/<incident_id>` | Đăng nhập; lịch sử nhãn raw và điều tra, có scope |
| POST `/api/ai/labels` | Admin + CSRF; hợp đồng raw cũ giữ nguyên |
| POST `/api/ai/labels` với `review_scope=investigation` | Admin + CSRF; ghi qua workflow điều tra mới |
| GET `/api/ai/investigations/<incident_id>` | Admin; phiên và nội dung bằng chứng bổ sung |
| POST `/api/ai/investigations/<incident_id>` | Admin + CSRF; tạo phiên/bằng chứng, kết luận tùy chọn |
| GET `/api/soc/incidents/<incident_id>` | Đăng nhập; chi tiết, lịch sử AI/nhãn và cờ schema điều tra |
| GET `/api/ai/policy/history/<incident_id>` | Lịch sử quyết định shadow hiện có |

Body điều tra gồm `event_group`, `evidence_ref`, `evidence_content`,
`external_sha256` tùy chọn. Nếu có `label` phải là `true_positive`, `false_positive` hoặc
`uncertain`, có `reason` và `verified=true`. Người/thời gian lấy từ session/server, không tin client.
API không cho người dùng thường tạo nhãn hoặc đọc ghi chú điều tra admin.
Lịch sử dự đoán AI theo generation và policy fingerprint dùng cơ chế sẵn có, không tạo lại.

## Kết quả kiểm tra trên bản sao thực tế

- Source không migration: `backend/minisoc.db`.
- Bản sao đã migration:
  `tmp/phase12-copy-fedc4b16786b4993b8b7b7644b0d25ba.db`.
- Report: file cùng tên, đuôi `.report.json`.
- SQLite Backup API, source `mode=ro` + `PRAGMA query_only=ON`.
- Migration 1–5 chạy hai lần thành công, version `[1,2,3,4,5]`.
- Incident trước/sau: **14/14**, toàn bộ cột/dữ liệu bằng nhau, không chỉ đếm ID.
- `integrity_check=ok`, **0** vi phạm foreign key.
- Đọc API chi tiết/nhãn/điều tra/policy history của cả **14** incident thành công trên bản sao.
  Kiểm tra chi tiết bằng Flask test client với session test của admin có sẵn trên bản sao,
  không sửa tài khoản hoặc thử mật khẩu production.
- Raw/job/assessment/nhãn/phiên/kết luận/policy mới đều **0** sau migration.
  Các lịch sử rỗng được trả đúng trạng thái, không bịa AI assessment hoặc nhãn để demo.
- Hash source trước/sau:
  `595502b34da8843aa905903d9e4c585b5c98d32b6c5bef74499ab857278ddc64`.

Không gửi Telegram/Gmail, không chạy bot, không gọi firewall hoặc các máy thành viên.
Không train/approve model. AI/Policy tiếp tục shadow.

## Chạy lại an toàn

Từ thư mục gốc:

```powershell
.\.venv\Scripts\python.exe -B backend/phase12_copy_check.py
.\.venv\Scripts\python.exe -B backend/run_tests.py
npm.cmd run build
```

Script đầu tạo tên bản sao mới mỗi lần, không overwrite file cũ, chỉ migration bản sao,
đọc API local bằng test client và in report. Không chỉnh cấu hình hệ thống đang chạy.
Toàn suite dùng SQLite/thư mục tạm; các dữ liệu kỹ thuật trong tests không ghi vào bản sao
14 incident hoặc DB production. Không cần thao tác Máy 1–3.

## Quy trình production — CHƯA ĐƯỢC THỰC HIỆN

Chỉ thực hiện sau khi người dùng phê duyệt riêng; hiện Database thật chưa migration.

1. Xác nhận `DATABASE_URL` của Backend/worker thực tế, đúng file được phê duyệt.
   Chọn cửa sổ bảo trì và kế hoạch dừng/khởi động writer theo quy trình được chấp thuận,
   không tự đổi URL để trỏ Dashboard production sang bản sao review.
2. Tạo backup mới bằng SQLite Backup API, không overwrite. Ví dụ **chỉ sao lưu** từ thư mục backend:

```powershell
..\.venv\Scripts\python.exe -B -m ml.prepare_copy --source-db minisoc.db --output-db ../tmp/backup-truoc-migration-production.db
```

3. Kiểm tra backup, digest các incident và số lượng/schema hiện hành. Thử lại migration
   trên backup mới nhất nếu dữ liệu/schema production đã thay đổi kể từ lần kiểm thử này.
4. Sau phê duyệt, operator chạy lệnh dưới đây với URL production đã xác nhận
   (**chưa chạy trong giai đoạn này**):

```powershell
..\.venv\Scripts\python.exe -B -m migrations.all_ai --database-url 'sqlite:///C:/Users/HP/Downloads/DoAnTest/backend/minisoc.db' --apply
```

5. Đối chiếu toàn bộ incident trước/sau, integrity/FK, versions 1–5, API và quyền/CSRF;
   giữ shadow, Gmail mặc định tắt, không tự backfill raw/labels/assessment từ description.
6. Reload Backend/Frontend theo quy trình triển khai. Nếu có lỗi, giữ backup và thực hiện
   phục hồi được phê duyệt, không DROP bảng hoặc reset Database để xử lý lỗi.

## Còn chờ phê duyệt / giới hạn

- Migration production và việc reload các tiến trình đang chạy: **chờ người dùng phê duyệt**.
- Thiếu raw Wazuh vẫn thiếu sau migration; schema không thể khôi phục bằng chứng đã không lưu.
- Chưa có mô hình được nghiệm thu; lịch sử AI chỉ có khi Worker thực sự xử lý raw.
- Nhãn điều tra không tự trở thành nhãn train hoặc policy giảm thông báo. Cần workflow
  đối chiếu raw và xác minh lại trước khi đưa vào pipeline.
- Chưa kiểm chứng PostgreSQL hoặc giao diện bằng trình duyệt; đã kiểm tra SQLite, API và build.
- Không cần triển khai thay đổi trên Máy 1, Máy 2 hoặc Máy 3 cho công việc giai đoạn này.

## Kết quả kiểm thử cuối

Toàn suite Backend/Wazuh: **153 PASS, 0 FAIL, 0 SKIP** sau khi sửa một kỳ vọng test:
POST không có CSRF bị middleware cũ chặn 403 trước kiểm tra đăng nhập; GET chưa đăng nhập trả 401.
Không thay đổi cơ chế CSRF/auth để làm test pass. Các test mới kiểm tra migration lặp lại,
nhãn lịch sử thiếu raw, ghi bằng chứng/actor/time, chống trùng, phân quyền, rollback,
không tự tạo mẫu train và lưu lịch sử kết luận. TypeScript/Vite build **PASS**.
CLI migration all_ai cũng đã chạy lại thành công **chỉ trên bản sao nêu trên**.
Kết quả API đã kiểm chứng bằng Flask test client; chưa kiểm chứng trực quan bằng trình duyệt.
