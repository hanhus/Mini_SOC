# Giai đoạn 11 — Mức độ sẵn sàng dữ liệu huấn luyện Mini SOC

## Kết quả kiểm kê thực tế

Đọc `backend/minisoc.db` bằng SQLite URI `mode=ro`, `PRAGMA query_only=ON`,
không import Flask, không đọc `.env`, không migration hoặc gán nhãn production.
Theo xác nhận của người dùng, đây là lịch sử Wazuh từ các lần kiểm thử tấn công
được phép trong lab. Việc chưa xác minh TP bên dưới không phủ nhận nguồn lịch sử thật.

| Chỉ tiêu | Kết quả |
|---|---:|
| Incident thật đang lưu | 14 |
| Alert ID khác nhau | 14 |
| Incident có JSON Wazuh gốc tìm thấy trong DB | 0 |
| Bản ghi `incident_evidence` | 0 |
| Mẫu có raw đủ điều kiện trích feature | 0 |
| TP có nhãn và bằng chứng đã xác minh | 0 |
| FP có nhãn và bằng chứng đã xác minh | 0 |
| UNVERIFIED trong danh mục review riêng | 14 |
| Model đã train/phê duyệt ở giai đoạn này | 0 |

| Kịch bản | Rule ID hiện có | Incident | TP đã xác minh | FP đã xác minh |
|---|---|---:|---:|---:|
| K1 | 100011 | 10 | 0 | 0 |
| K2 | 100020 | 3 | 0 | 0 |
| K3 | 100031 | 1 | 0 | 0 |
| K4 | 100041 theo catalog, chưa có sự cố | 0 | 0 | 0 |
| K5–K10 | Chưa cấu hình rule chính thức | 0 | 0 | 0 |

Cả 14 incident có timestamp theo múi giờ, IP nguồn và tên máy đích; khoảng thời gian
2026-11-01 05:59:41.477 UTC đến 2026-11-06 09:49:42.102 UTC.
Rule ID của 14 bản ghi khớp catalog K1–K3. Không có agent ID hoặc rule level gốc để đối chiếu;
`target` chỉ là tên máy đích đã tổng hợp, không thay thế bằng chứng `agent.id` của Wazuh.
Không suy ra TP từ tên kịch bản, severity, IP Kali, trạng thái chặn, whitelist hoặc Telegram.

DB chưa có các bảng AI/raw/label/model registry. Không có migration tự động trong đợt này.
Kiểm kê file cục bộ thấy `tmp/k1-k4-incidents.csv` và danh mục 14 incident ở
`tmp/stage7-data-review/incident-lookup.jsonl`; đây là bản xuất incident, không phải raw events.
`tmp/stage7-data-review/verified-wazuh-v2.jsonl` có 0 byte/0 mẫu.
Không tìm thấy file raw Wazuh JSON/JSONL trong các file dữ liệu đã kiểm kê ở workspace;
không kết luận rằng raw không còn trên Máy 2 hoặc kho lưu trữ khác.
Các file `report.json` kiểm thử/demo không được tính là cảnh báo Wazuh thật.

## Sản phẩm review, không phải dataset train

- `tmp/phase11-training-review/readiness.json`: số liệu kiểm kê và blocker của pipeline.
- `tmp/phase11-training-review/incident-review.jsonl`: đủ 14 dòng định danh sự cố,
  alert ID, scenario, rule, severity, timestamp, source IP, target; trạng thái UNVERIFIED,
  raw/agent/feature readiness và lý do thiếu bằng chứng. Không có nhãn TP/FP tự tạo.
- `backend/ml/phase11_readiness.py`: có thể chạy lại với đường dẫn đầu ra mới,
  không ghi đè report cũ; không xuất feature mặc định giả từ incident thiếu raw.
- `backend/test_phase11.py`: kiểm tra chỉ đọc, tổng số, không tự tạo nhãn/feature và chống ghi đè.

SHA256 DB gốc trước/sau kiểm kê:
`595502b34da8843aa905903d9e4c585b5c98d32b6c5bef74499ab857278ddc64`.
Không sửa K1–K4, Dashboard, Telegram/Gmail hoặc cấu hình shadow.

## Có đủ điều kiện train Random Forest chưa?

**Chưa đủ.** Hiện có 0 mẫu TP/FP đủ bằng chứng, thiếu raw JSON và thiếu cả lớp FP.
Ngay cả nếu sau này xác minh được cả 14 là TP thì vẫn chỉ có một lớp, không đủ train bộ phân loại TP/FP.
10/14 incident thuộc K1; chưa có K4–K10. Nhiều lần cảnh báo trong cùng bài thử không được
coi là các nhóm độc lập để chia tập nhằm làm đẹp kết quả.

Pipeline hiện có yêu cầu train ít nhất 20 mẫu/lớp, validation ít nhất 5/lớp và test ít nhất 5/lớp;
ít nhất 5 event group độc lập, chia theo thời gian, không trùng incident/nhóm giữa các tập.
30 TP + 30 FP là mốc sàn cộng số lượng của pipeline, **không bảo đảm** chia được tập hoặc đủ
để nghiệm thu production. Từng partition phải có đủ hai lớp và nhóm thời gian không giao nhau.
Dependencies scikit-learn, numpy, scipy, joblib đang hiện diện trong `.venv`.
Không chạy train/evaluate hoặc tự phê duyệt model trong giai đoạn này.

Thiếu: raw có `id`, `rule.id`, `rule.level`, timestamp có timezone, agent, IP và log/bối cảnh;
nguồn file/hash và dòng sự kiện; lịch bài kiểm thử được phép; người xác minh, lý do và bằng chứng
riêng cho từng incident hoặc nhóm điều tra có thể đối chiếu; FP thật và dữ liệu đa dạng hơn.

## Cách lấy thêm bằng chứng từ Máy 2

Đây là quy trình cho quản trị Máy 2, **chưa thực hiện kết nối hoặc chạy lệnh từ Máy 4**:

1. Dùng alert ID, rule ID và khoảng thời gian trong `incident-review.jsonl` để tra Wazuh manager.
   Forwarder hiện đọc `/var/ossec/logs/alerts/alerts.json`. Với lịch sử tháng 11, cần tìm trong
   file lưu giữ/backup hoặc Wazuh Indexer nếu file hiện tại đã xoay vòng. Không đoán đường dẫn archive.
2. Xuất bản ghi đầy đủ JSON/JSONL theo cửa sổ thời gian và alert ID, bao gồm `rule`, `agent`,
   `data`, timestamp và log liên quan. Với Indexer, giữ `_source` của từng hit; pipeline hỗ trợ wrapper.
   Không chỉ chụp ảnh Dashboard, không dựng lại JSON từ CSV/description.
3. Ghi manifest: tên file, SHA256 (`sha256sum <file>`), nguồn manager/indexer, thời gian xuất UTC,
   bộ lọc truy vấn, số bản ghi, người xuất và tham chiếu bài kiểm thử. Giữ file gốc bất biến.
   Không xuất token/password/config; giữ log bằng chứng trong kênh lưu trữ nội bộ được phép.
4. Chuyển file theo kênh được nhóm phê duyệt vào thư mục review riêng trên Máy 4.
   Không tự reset forwarder offset hoặc replay vào `/api/ingest` production để lấy lịch sử.
5. Tạo bản sao mới bằng SQLite Backup API và migration **chỉ trên bản sao**. Import offline:

```powershell
# Từ thư mục backend; dùng tên file đầu ra mới, không ghi đè.
..\.venv\Scripts\python.exe -B -m ml.prepare_copy --source-db minisoc.db --output-db ../tmp/phase11-review-copy.db --migrate
$env:DATABASE_URL = 'sqlite:///C:/Users/HP/Downloads/DoAnTest/tmp/phase11-review-copy.db'
..\.venv\Scripts\python.exe -B -m ml.import_wazuh --database-url $env:DATABASE_URL --input ../tmp/duong-dan-file-wazuh-thuc-te.jsonl --source-name 'May 2 - Wazuh manager' --evidence-ref 'THAM-CHIEU-XUAT-VA-BAI-TEST-THUC-TE' --report ../tmp/phase11-import-report.json --apply
```

Thay các placeholder bằng file/tham chiếu có thật trước khi chạy. Lệnh import ghi bản sao,
không gọi ingest, Telegram hoặc firewall. Phải xem số rejected và đối chiếu trước bước tiếp.
Importer khớp alert ID + rule ID + timestamp chuẩn hóa + source IP khi có; không overwrite
payload khác cùng event ID. Không khớp thì điều tra thủ công, không sửa raw để ép khớp.

## Quy trình xác minh TP

Admin xem bằng chứng qua mục Phân tích AI trên Backend trỏ bản sao: đối chiếu raw/hash,
agent/Máy 1, source IP, thời gian và bản ghi thực thi bài thử được phép từ Máy 3.
Ghi reason, evidence reference, verification method `lab_attack_test`, event group và người xác minh.
Chỉ xác nhận TP cho những incident khớp đầy đủ; còn thiếu bằng chứng giữ UNVERIFIED trong
danh mục review (không đồng nhất UNVERIFIED với dự đoán AI `uncertain`).
API gán nhãn vẫn yêu cầu admin, session và CSRF; evidence gắn với checksum raw hiện tại.
Không gán nhãn production trong đợt này. Nếu raw lịch sử không khôi phục được,
giữ nguyên 14 incident để điều tra và thu thập các lần cảnh báo thật tiếp theo qua luồng đã có.

## Quy trình thu thập FP thật

1. Quan sát hoạt động bình thường/được phép vốn diễn ra trong lab, không chạy tấn công,
   không sửa rule hoặc cấu hình Máy 1–3 trong giai đoạn này.
2. Chỉ mở ứng viên FP khi **Wazuh thực sự phát cảnh báo**. Log bình thường không phát cảnh báo
   có thể làm bối cảnh, không phải mẫu FP cho bộ phân loại cảnh báo này.
3. Lưu JSON Wazuh nguyên bản, rule/time/agent/IP và bối cảnh nghiệp vụ: người thực hiện,
   mục đích, lịch bảo trì/ticket, log xác thực hoặc tiến trình liên quan.
4. Admin điều tra xem có hành vi nguy hiểm thật hay không. Hoạt động được phép không tự động
   là FP; cảnh báo vẫn có thể đúng về hành vi và cần xem lại mục tiêu rule. Không dùng severity thấp
   hoặc whitelist làm bằng chứng FP. Không đủ chứng cứ thì giữ UNVERIFIED.
5. FP được xác minh ghi phương pháp `benign_activity_review`, lý do, nguồn bằng chứng,
   người/thời điểm và event group. Xuất từ bản sao qua pipeline hiện có, không sửa 14 incident cũ.
6. Thu thập nhiều phiên/ngày/nguồn và kịch bản; tránh nhân bản một alert hoặc một cửa sổ sự kiện
   thành hàng chục mẫu độc lập. Không tạo FP synthetic để cân bằng lớp.

## Các bước tiếp theo để train/evaluate và lên Dashboard

Sau khi đủ dữ liệu thật được xác minh trên DB review:

```powershell
# Backend directory, DATABASE_URL vẫn là bản sao; tất cả output phải là đường dẫn mới.
..\.venv\Scripts\python.exe -B -m ml.export_dataset --database-url $env:DATABASE_URL --feature-version wazuh-v2 --output ../tmp/phase11-verified.jsonl --report ../tmp/phase11-export-report.json
..\.venv\Scripts\python.exe -B -m ml.split_dataset --dataset ../tmp/phase11-verified.jsonl --train ../tmp/phase11-train.jsonl --validation ../tmp/phase11-validation.jsonl --test ../tmp/phase11-test.jsonl
..\.venv\Scripts\python.exe -B -m ml.train --dataset ../tmp/phase11-train.jsonl --validation ../tmp/phase11-validation.jsonl --model-root ../tmp/phase11-models --model-id phase11-candidate
..\.venv\Scripts\python.exe -B -m ml.evaluate --dataset ../tmp/phase11-test.jsonl --model-root ../tmp/phase11-models --model-id phase11-candidate --output ../tmp/phase11-evaluation.json
```

Đây là hướng dẫn tương lai, **chưa chạy các lệnh train/evaluate trên dữ liệu hiện tại**.
Xem precision, recall, F1, confusion matrix, FNR/FPR và calibration; các ngưỡng nghiệm thu
phải được nhóm thống nhất theo rủi ro bỏ sót, không chỉ accuracy.
Đăng ký candidate bằng `ml.registry register`, admin xem holdout độc lập rồi mới `approve`
với reviewer/evaluation/decision thực tế. Không tự duyệt trong audit này.
Sau phê duyệt, AI Worker dùng đúng model-root và feature version; Dashboard hiện có hiển thị
dự đoán riêng với nhãn người xác minh. Giữ `AI_MODE=shadow`, `POLICY_MODE=shadow`.
Triển khai schema/model vào production là bước riêng cần backup, kiểm thử và phê duyệt.

## Chạy lại kiểm kê

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -B -m ml.phase11_readiness --source-db minisoc.db --output-dir ../tmp/phase11-training-review-lan2
```

Output phải là thư mục mới. Không cần bật Máy 2 để xem lại dữ liệu hiện có;
cần Máy 2 hoặc kho lưu trữ tương ứng để bổ sung raw thật.

## Kết quả kiểm thử

11 test liên quan PASS, 0 FAIL, 0 SKIP: ba test kiểm kê/xuất chỉ đọc mới và tám test
pipeline hiện có về khớp bằng chứng, admin/checksum, raw hỏng, thiếu nhãn/hai lớp,
backup, chống trùng và chia nhóm/thời gian. Các fixture của test pipeline chỉ tồn tại
trong SQLite/thư mục tạm, không đưa vào báo cáo 14 sự cố hoặc dataset thật.
Không chạy lại toàn suite/build vì không sửa Backend runtime, Dashboard hoặc transport.
Hash Database gốc, Wazuh rules, bot poll, `src/App.tsx`, `src/AiWorkspace.tsx` khớp trước/sau.
Không gửi Telegram/Gmail, không kết nối Máy 1–3, không train/phê duyệt model production.
