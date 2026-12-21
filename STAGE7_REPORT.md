# Kết quả Giai đoạn 7

## Kết quả đo thực tế

- Database gốc cục bộ: 14 incident (K1=10, K2=3, K3=1), chưa có raw_alerts,
  incident_labels hoặc model registry. Không xác nhận 14 incident là bằng chứng
  tấn công thật chỉ từ các hàng đã chuẩn hóa.
- JSON Wazuh thật mới thu thập trong phiên: **0**; không có file nguồn được cung
  cấp hoặc tìm thấy trong workspace ngoài artifact kiểm thử cũ.
- TP đã xác minh: **0**, FP đã xác minh: **0**; dataset xuất: **0 mẫu**.
- Lệnh train đã chạy với dataset hiện có và từ chối do thiếu hai lớp đủ nhãn;
  không tạo thư mục/model artifact hoặc accuracy giả.
- Backend local health: HTTP 200. Không dùng credentials hoặc gọi Wazuh Manager,
  Indexer, máy 1/2/3. Không đọc/sửa backend/.env hoặc cấu hình Telegram.
- Python .venv 3.14.7; sklearn/numpy/scipy/joblib chưa có. Pip không tìm được
  distribution scikit-learn từ nguồn hiện có, kể cả isolated/PyPI. Không sửa
  Python hệ thống; chưa khẳng định nguyên nhân cụ thể của lỗi pip.
- Tests: **114 tổng, 111 PASS, 0 FAIL, 3 SKIP** vì thiếu dependency ML.
- TypeScript/Vite production build: **PASS**.
- DB gốc và các file app.py, bot_poll.py, local_config.py, Wazuh rules giữ nguyên
  so với đầu phiên. Migration chỉ chạy trên DB test/bản sao.

## Chức năng đã bổ sung

- Kiểm kê dataset chỉ đọc, catalog tra cứu alert ID cũ (không dùng catalog làm train).
- SQLite Backup API tạo bản sao mới, từ chối ghi đè; migration evidence version 4.
- Import JSONL/NDJSON/JSON/Indexer/gzip offline, file/raw checksum, dedup/conflict,
  kiểm tra timestamp/level, chuẩn hóa IP thiếu/sai và rollback khi nguồn thay đổi.
- Không gọi ingest/Telegram/firewall khi nhập offline. Không tự tạo nhãn theo IP,
  severity, trạng thái incident hoặc dự đoán AI.
- Admin xem bằng chứng có redaction, nguồn file/hash; gán nhãn với người xác minh,
  thời gian, phương pháp và checksum raw. Bằng chứng hỏng không được gán nhãn.
- Export loại uncertain, simulation, JSON lỗi, bằng chứng thay đổi, nhãn chưa gắn
  bằng chứng trên schema 4. Có báo cáo bỏ qua và provenance người gán nhãn.
- Đặc trưng wazuh-v2, giữ tương thích v1; metadata nguồn/đích/time/agent và event
  type. Địa chỉ IP đầy đủ chỉ ở context tùy chọn, không đưa literal IP vào vector ML.
- Train/evaluate/registry/inference dùng cùng feature version, giữ shadow và approval.
- UI hiện có bổ sung nguồn bằng chứng, nhãn người xác minh riêng với dự đoán AI,
  bảng readiness và số TP/FP có thể xuất. Giữ giao diện VI/EN, không thiết kế lại.

## File tạo

- backend/ai/wazuh_context.py
- backend/migrations/wazuh_training.py
- backend/ml/evidence.py
- backend/ml/import_wazuh.py
- backend/ml/audit_data.py
- backend/ml/prepare_copy.py
- backend/test_wazuh_training.py
- backend/WAZUH_TRAINING.md
- backend/STAGE7_REPORT.md
- tmp/stage7-data-review/: bản sao, audit, catalog, dataset rỗng và báo cáo an toàn.
- tmp/stage7_ui.py: công cụ chỉnh sửa UI trong phiên, không phải chức năng runtime.

## File sửa

- backend/db.py: read-only connection và transaction không đóng connection giữa batch.
- backend/ai/features.py, engine.py, registry.py: đặc trưng v2 và compatibility v1.
- backend/ai/api.py: evidence/readiness API và nhãn gắn checksum.
- backend/soc_api.py: nhãn người xác minh và thông tin bằng chứng trong lịch sử.
- backend/ml/common.py, export_dataset.py, train.py, evaluate.py: quality checks,
  evidence provenance và feature-version validation; train từ chối dữ liệu thiếu.
- src/AiWorkspace.tsx, src/ai-i18n.ts, src/ai-soc.css: review bằng chứng/readiness.
- README.md, backend/README.md: liên kết hướng dẫn.
- dist/ và tsconfig.tsbuildinfo: artifact từ build.

## Phần chưa hoàn tất

Chưa thu JSON thật từ lab bốn máy vì chưa có file/nguồn truy cập được cung cấp.
Chưa có TP/FP xác minh, model train thật hoặc Precision/Recall/F1/Confusion Matrix
thực tế. Ba bài train/calibration kỹ thuật bằng thư viện thật bị skip; các fixture
trong test chỉ kiểm tra hợp đồng xử lý, không chứng minh hiệu quả trên Wazuh lab.
Chưa kiểm thử PostgreSQL hoặc trình duyệt tương tác. Không triển khai migration
lên DB vận hành, không bật active filtering/chặn IP dựa trên AI.

## Artifact và bước tiếp theo

- tmp/stage7-data-review/source-audit.json
- tmp/stage7-data-review/copy-audit.json
- tmp/stage7-data-review/incident-lookup.jsonl (tra cứu lịch sử, không phải dataset train)
- tmp/stage7-data-review/verified-wazuh-v2.jsonl (rỗng, đúng dữ liệu hiện có)
- tmp/stage7-data-review/export-report.json
- tmp/stage7-data-review/safety-check.json

Thực hiện các bước PowerShell tại [WAZUH_TRAINING.md](WAZUH_TRAINING.md). Cần bản
xuất Wazuh thật ở đường dẫn local và hồ sơ kiểm thử/hoạt động hợp lệ để admin xác
minh TP/FP. Mỗi lớp cần tối thiểu 20 mẫu train, 5 validation, 5 test và đủ group/time
để chia không rò rỉ; đây là ngưỡng kỹ thuật, chưa phải bảo đảm đủ chất lượng ML.
