# Xác minh dữ liệu và nghiệm thu Mini SOC trên bốn máy

Dùng tài liệu này để lấy phần bằng chứng còn thiếu và nghiệm thu từng bước. Giữ Shadow Mode
cho đến khi có model mới đã hiệu chuẩn, báo cáo test độc lập và xác nhận triển khai riêng.
Lượt thu thập này dùng dữ liệu đã lưu và các hồ sơ vận hành thật.

## Kết quả rà soát trên Máy 4

- Bản sao có 110 Incident. Cả 96 dòng `label-review.csv` khớp Scenario, Rule ID và thời gian
  trong DB. Raw Alert tương ứng cũng qua kiểm tra SHA-256. CSV có 52 TP dự kiến,
  43 FP dự kiến và 1 TP đã xác minh. 96 dòng trong `evidence-review.csv` có trích đoạn
  log nhưng thiếu tham chiếu bằng chứng độc lập.
- Có 1 TP K4 và 1 nhóm đã đủ điều kiện xuất theo registry bằng chứng hiện hành.
  Sáu hồ sơ K1–K3 trên bản sao cũ có SHA-256 trùng dữ liệu chính nhưng tham chiếu mới
  dừng ở Alert ID. Sáu hồ sơ này được ưu tiên đối chiếu lại theo hồ sơ nguồn.
- Có 14 Incident thiếu JSON gốc. Kiểm tra kho bằng chứng cục bộ chưa tìm thấy JSON thay thế.
  Bảy nhóm của tập huấn luyện thử nghiệm chồng lấn theo thời gian. Các nhóm đó vẫn giữ nguyên.
- Mức thiếu tối thiểu hiện tại là 29 TP, 30 FP và 4 nhóm đã xác minh. Sau khi rà soát,
  ba tập vẫn phải có ít nhất 20/5/5 mẫu **mỗi lớp**, không trùng Incident, nhóm hoặc hash
  Raw Alert, và được sắp theo thời gian.

Tệp rà soát đã chuẩn bị trong `tmp/final-evidence-review-20261127T041242Z` gồm
`minisoc-review.db`, `incident-review-index.csv`, `missing-alert-ids.txt` và
`readiness-evidence.json`. Chia sẻ bằng kênh nội bộ vì có dữ liệu vận hành.

## 1. Máy 2 lấy JSON Wazuh đã lưu

Chuyển `missing-alert-ids.txt` sang Máy 2 qua kênh quản trị hiện có. Muốn đối chiếu sáu
hồ sơ TP, lấy thêm Alert ID của các dòng `priority_source_corroboration` trong CSV.
Trên Máy 2, tạo thư mục riêng và đặt danh sách vào `~/minisoc-review/alert-ids.txt`.

```bash
install -d -m 700 "$HOME/minisoc-review"
cd "$HOME/minisoc-review"
date -u
sudo systemctl is-active wazuh-manager minisoc-forwarder.service
sudo python3 - "$PWD/alert-ids.txt" "$PWD/wazuh-original.jsonl" <<'PY'
import gzip, json, os, pathlib, sys
os.umask(0o077)
ids = {line.strip() for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8-sig").splitlines() if line.strip()}
root = pathlib.Path("/var/ossec/logs/alerts")
found = set()
with open(sys.argv[2], "xb") as output:
    for path in root.rglob("*"):
        if not path.is_file() or not path.name.endswith((".json", ".json.gz")):
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rb") as source:
            for line in source:
                try:
                    record = json.loads(line)
                    identifier = str(record.get("id", ""))
                except (ValueError, AttributeError):
                    continue
                if identifier in ids:
                    output.write(line.rstrip(b"\r\n") + b"\n")
                    found.add(identifier)
print(f"matched={len(found)} requested={len(ids)}")
PY
sudo chown "$(id -u):$(id -g)" wazuh-original.jsonl
chmod 600 wazuh-original.jsonl
sha256sum wazuh-original.jsonl > wazuh-original.sha256
```

Dành cho các phiên vận hành lành tính đã ghi nhận, lọc JSON gốc theo cửa sổ UTC và Alert ID
đã đối chiếu. Giữ timestamp và nội dung JSON gốc, đi kèm tệp hash. Nếu archive đã hết hạn,
ghi nhận rằng JSON thiếu và giữ Incident ngoài tập huấn luyện.

## 2. Máy 1 và Máy 3 đối chiếu hồ sơ nguồn

Trên **Máy 1**, trong từng cửa sổ UTC có ở CSV hoặc biên bản, trích nhật ký dịch vụ đã tồn tại.
Ví dụ dùng nhật ký hệ thống Linux. Thay thời gian bằng khoảng thực tế của phiên.

```bash
install -d -m 700 "$HOME/minisoc-review"
cd "$HOME/minisoc-review"
read -r -p 'UTC start (YYYY-MM-DD HH:MM:SS): ' FROM
read -r -p 'UTC end (YYYY-MM-DD HH:MM:SS): ' TO
umask 077
sudo journalctl --utc --since "$FROM UTC" --until "$TO UTC" --no-pager -o short-iso-precise \
  -u wazuh-agent -u ssh -u sshd -u nginx -u apache2 > "target-$(date -u +%Y%m%dT%H%M%SZ).log"
sha256sum target-*.log > target.sha256
```

Trên **Máy 3**, chọn thư mục hồ sơ vận hành hoặc biên bản lab đã có. Gửi bản gốc nhật ký
tác vụ và phiếu bảo trì có thời gian UTC, nguồn, đích, mục đích và người thực hiện.

```bash
date -u
install -d -m 700 "$HOME/minisoc-review"
read -r -p 'Đường dẫn thư mục hồ sơ đã có: ' RECORDS
test -d "$RECORDS" || exit 1
umask 077
BUNDLE="$HOME/minisoc-review/source-$(date -u +%Y%m%dT%H%M%SZ).tar"
tar -cf "$BUNDLE" -C "$RECORDS" .
sha256sum "$BUNDLE" > "$BUNDLE.sha256"
```

Dùng bằng chứng tự nhiên từ công việc đã phê duyệt như bảo trì định kỳ, thay đổi hợp lệ
hoặc kiểm tra dịch vụ. Để đo mức giảm thông báo thực tế cần có FP xác minh ở **mức rủi ro
thấp**, ngoài diện bảo vệ. Cả 43 FP thử nghiệm hiện tại đều là `high`, rule level 10.
Chúng vẫn gửi cả khi đủ căn cứ gán nhãn FP. Một phiên hoặc tác vụ có nhiều alert giữ
cùng một event_group. Chỉ tách nhóm khi hồ sơ nguồn chứng minh đó là các phiên độc lập.

## 3. Máy 4 nhập thử và xác minh trên bản sao

Bàn giao các tệp qua kênh nội bộ, kiểm tra checksum trước khi nhập. Dùng `Get-FileHash`
và so giá trị với tệp `.sha256`. Lệnh dưới đây chạy từ thư mục `backend`.

```powershell
$reviewDb = 'sqlite:///../tmp/final-evidence-review-20261127T041242Z/minisoc-review.db'
Get-FileHash .\wazuh-original.jsonl -Algorithm SHA256
..\.venv\Scripts\python.exe -B -m ml.import_wazuh --database-url $reviewDb --input .\wazuh-original.jsonl --source-name 'M2 Wazuh archive' --evidence-ref 'M2 archive and SHA-256 review bundle' --report .\import-review.json --apply
..\.venv\Scripts\python.exe -B -m ml.audit_data --database-url $reviewDb --output .\readiness-after-review.json
```

Dùng quy trình mở Dashboard cách ly trong [hướng dẫn demo](HUONG_DAN_DEMO_AI_MINISOC.md),
đặt `DATABASE_URL` của tiến trình demo thành `$reviewDb`. Quản trị viên đối chiếu nguồn,
Alert ID, Rule ID, Agent ID, thời gian UTC, hash và phiên thực tế trước khi xác minh từng nhãn.
Khi đủ điều kiện xuất và chia tập, thực hiện [quy trình huấn luyện, hiệu chuẩn, đánh giá,
phê duyệt và rollback](backend/AI_ACTIVE_READINESS.md). Trên Máy 4 xuất đặc trưng với
`--load-local-routing --feature-version wazuh-v2` để dùng cùng cấu hình với inference.

## 4. Nghiệm thu theo thứ tự

1. Kiểm tra dịch vụ Máy 1–2, đồng hồ UTC, khả năng forwarder tới Máy 4 và sự trùng khớp
   Alert ID giữa Wazuh và Incident. Dùng cảnh báo đã lưu trong lượt kiểm tra ban đầu.
2. Trên Máy 4 chạy `ops.verify_shadow_demo` theo hướng dẫn demo. Kiểm tra Dashboard,
   tiến trình worker, phân loại theo Raw Alert và kết quả gửi giả lập ở hai kênh.
3. Khi có model đủ điều kiện, chạy Shadow với model đã duyệt. Kiểm thử TP, FP rủi ro thấp,
   cảnh báo được bảo vệ, thiếu dữ liệu, hết hạn, retry và chống gửi trùng trên bản sao.
4. Trước khi vận hành thật, xác nhận model ID, SHA-256, phiên cấu hình, hai kênh đích
   và phạm vi thử. Xin một xác nhận riêng trước khi bật Active Mode hoặc gửi thông báo
   thật. Giữ danh sách lịch sử và outbox để đối chiếu. Nếu cần quay về Shadow, dùng
   quy trình rollback trong tài liệu Active Mode.
