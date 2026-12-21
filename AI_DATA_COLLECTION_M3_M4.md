# Thu thập và xác minh dữ liệu AI trên Máy 3 và Máy 4

## Giai đoạn hiện tại – rà soát TP

Giữ Random Forest chờ giai đoạn phân loại hai lớp. Sáu nhãn TP chờ duyệt
đều có incident và JSON cùng SHA-256 trên production:

| Kịch bản | Incident | Alert ID | Nhóm trên bản sao |
|---|---|---|---|
| K1 | INC-5BEEAEB1DA | 1794985717.75695 | K1-LAB-01 |
| K1 | INC-2DD72D89E2 | 1794986472.85122 | K1-LAB-02 |
| K1 | INC-B7536C2D8E | 1794986899.93425 | K1-LAB-03 |
| K1 | INC-44BB1F00EF | 1794987424.153220 | K1-LAB-04 |
| K2 | INC-86E5F3F963 | 1794987566.167619 | K2-LAB-01 |
| K3 | INC-DF8087D044 | 1794987625.343695 | K3-LAB-01 |

Admin đối chiếu hồ sơ kiểm thử với bằng chứng và hash đã lưu của từng
incident. Nếu được phê duyệt, sao lưu SQLite, kiểm tra nhãn mới nhất và
lưu nhãn TP cho chính incident đó qua biểu mẫu xác minh hiện có. Điền hồ
sơ kiểm thử, lý do, phương pháp và nhóm sự kiện đã đối chiếu, rồi xác
nhận bằng chứng trước khi lưu. Kiểm tra lại tổng theo từng kịch bản sau
mỗi lần lưu. Bỏ qua incident đã có cùng nhãn và bằng chứng hoặc dừng để
rà lại nếu nhãn hiện tại xung đột. Luồng này chỉ tạo bản ghi nhãn và audit.
TP K4 đã xác minh trên production là INC-475B8EC78A.

## Máy 3 chuẩn bị hoạt động hợp lệ

1. Chọn hoạt động đã được quản trị viên phê duyệt. Ghi mã đợt, mục đích, người thực hiện, máy nguồn và đích, dịch vụ hoặc tệp dự kiến, thời điểm bắt đầu và kết thúc theo UTC.
2. Thực hiện hoạt động như trong vận hành bình thường. Giữ biên bản và bản sao log nguồn. Ghi cả những đợt không phát sinh cảnh báo để đối chứng. Dataset TP/FP chỉ dùng những cảnh báo có thể xác minh.
3. Nếu Wazuh tạo cảnh báo K1–K4, chuyển hồ sơ và Alert ID cho người rà soát trên Máy 4.

| Kịch bản | Hoạt động hợp lệ để quan sát | Bằng chứng bàn giao |
|---|---|---|
| K1 | Phiên quản trị SSH thông thường bằng tài khoản được cấp. Rà cảnh báo xác thực đã phát sinh trong đợt bảo trì. | Phiếu bảo trì, log xác thực có máy nguồn và thời gian, xác nhận của người quản trị tài khoản. |
| K2 | Rà cảnh báo trùng với đợt kiểm kê dịch vụ hoặc kiểm tra sức khỏe định kỳ đã phê duyệt. | Phạm vi đích đã duyệt, thời gian, nhật ký tác vụ và log firewall hoặc luồng mạng để đối chiếu. |
| K3 | Truy cập nghiệp vụ thông thường hoặc quan sát lưu lượng từ công cụ giám sát đã được phê duyệt. | Nhật ký tác vụ và access log có máy nguồn, thời gian, dịch vụ, định danh request nếu có. |
| K4 | Đối chiếu cảnh báo với thay đổi tệp trong đợt bảo trì đã duyệt. Dùng tệp thử không quan trọng nếu đã nằm trong phạm vi FIM hiện hành. | Phiếu thay đổi, log thao tác, đường dẫn và SHA-256 trước/sau nếu có. |

FP cần bằng chứng cho thấy alert phát sinh từ đúng hoạt động lành tính. Ví dụ, FIM có thể phát hiện đúng một thay đổi, nhưng thay đổi đó có thể là mẫu âm của bài toán phân biệt sự cố an ninh với bảo trì hợp lệ. Ghi rõ cơ sở quyết định trong hồ sơ.

## Máy 4 xác minh và lưu trên bản sao

- Đối chiếu Alert ID, Rule ID, Agent ID, timestamp UTC và máy nguồn/đích giữa incident, JSON Wazuh và hồ sơ vận hành. Kiểm tra SHA-256 của tệp nguồn và hash của payload đã lưu. Ghi nhãn của quản trị viên, phương pháp xác minh, tham chiếu bằng chứng và nhóm sự kiện.
- Nếu thiếu JSON, yêu cầu bản xuất từ Máy 2 cho đúng Alert ID và khoảng UTC. Log archive bổ sung ngữ cảnh. Trình nhập cần bản ghi cảnh báo gốc. Xem trước import trên bản sao và kiểm tra xung đột trước khi áp dụng. Dùng các lệnh trong [runbook Máy 4](AI_RUNBOOK_M4.md).
- Giữ trạng thái chưa xác minh nếu bằng chứng chỉ có chính cảnh báo Wazuh hoặc chưa phân biệt được hoạt động hợp lệ với hoạt động khác. Trước nghiệm thu, gắn hồ sơ thử nghiệm bên ngoài vào sáu tham chiếu theo Alert ID và bổ sung tham chiếu hồ sơ rõ ràng cho TP K4.

## Tổ chức các đợt

Giữ cùng event_group cho toàn bộ alert từ một lượt thử, một lần chạy tác vụ hoặc các lần thử lại thuộc cùng một đợt. Mỗi đợt độc lập có mã riêng. Nếu chưa phân biệt được hai chuỗi chồng lấn, gom chung nhóm hoặc chờ bằng chứng để tách.

Chốt ba cửa sổ UTC theo thứ tự train, validation và test. Kết thúc toàn bộ nhóm trước khi chuyển cửa sổ. Đối chiếu incident ID, Alert ID, hash và nhóm giữa các tập. Thu cả TP và FP trong từng cửa sổ, theo dõi độ phủ riêng cho K1–K4 và giữ tập test cho nghiệm thu.

Chỉ bắt đầu huấn luyện khi bộ chia chạy thành công trên dữ liệu thật với tối thiểu **20 TP/20 FP trong train**, **5 TP/5 FP trong validation**, **5 TP/5 FP trong test**, ít nhất **5 nhóm độc lập** và cửa sổ thời gian tách biệt. Chờ phê duyệt trước khi huấn luyện hoặc ghi production.
