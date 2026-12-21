# Báo cáo triển khai Giai đoạn 3–6 trên Máy 4

## Kết quả đã thực sự chạy

- Backend: **94 test, 92 đạt, 0 thất bại, 2 skipped** vì thiếu thư viện ML.
- `npm.cmd run build`: TypeScript + Vite production build thành công.
- Demo backup mới: `tmp/soc-demo-8jlbyug8/minisoc-demo.db`.
- Demo: 14 incident cũ + 4 fixture K1–K4, 4 Assessment unavailable, 18 policy
  proposals, 18 Gmail dry-run, 0 nhãn TP/FP được tạo, 0 Gmail thật/Telegram thật.
- 15 kiểm tra API qua Flask test client và 8 kiểm tra HTTP thật trên loopback:
  login, API SOC/AI/policy/notification, HTML và JS/CSS bundle. Server test đã đóng.
- Database gốc: SHA-256 trước/sau không đổi, vẫn 14 incident, không có migration
  AI/policy/outbox trên DB gốc. Telegram OTP/ingest/K1 giữ nguyên mã xử lý cũ.
- Kết quả máy đọc được: `tmp/stages-3-6-safety.json` và report trong thư mục demo.

Giai đoạn 3 PASS cho outbox/Gmail mock, transport TLS được kiểm tra bằng mock SMTP.
Giai đoạn 4 hoàn thiện code validation/split/calibration/evaluation/registry; chưa
PASS train/evaluate bằng thư viện thật. Pip trong .venv trả lỗi không tìm được
distribution scikit-learn từ nguồn hiện có; sklearn/joblib/numpy/scipy còn thiếu.
Không có dữ liệu TP/FP thật đủ để huấn luyện hoặc model production được duyệt.
Giai đoạn 5 PASS build/API; browser access host không khả dụng nên chưa nghiệm
thu trực quan/interactive desktop-mobile. Giai đoạn 6 PASS các kiểm tra khả dụng,
với hai bài ML được ghi skipped thay vì tuyên bố đã chạy.

## File mới

- `backend/migrations/notification_outbox.py`
- `backend/notifications/gmail.py`
- `backend/notifications/outbox.py`
- `backend/notification_worker.py`
- `backend/soc_api.py`
- `backend/ml/calibration.py`
- `backend/ml/split_dataset.py`
- `backend/test_notifications.py`
- `backend/test_ml.py`
- `backend/demo_m4.py`
- `backend/OPERATIONS_M4.md`
- `backend/IMPLEMENTATION_REPORT.md`
- `src/AiWorkspace.tsx`
- `src/ai-soc.css`
- Database bản sao và report kiểm thử trong `tmp/soc-demo-*/` (không xóa bản sao cũ).

## File sửa

- `backend/app.py`: đăng ký API đọc SOC/notification; không sửa sender/OTP/ingest/K1.
- `backend/ai_worker.py`, `backend/policy_worker.py`: activity heartbeat tùy schema.
- `backend/run_tests.py`: cô lập Gmail/AI environment cho tests.
- `backend/ai/engine.py`: confidence chỉ từ model calibrated đã duyệt.
- `backend/ml/common.py`: validation schema/range/duplicate chặt chẽ.
- `backend/ml/train.py`: optional validation-only sigmoid calibration, technical-only marker.
- `backend/ml/evaluate.py`: thêm F1/FNR/FPR/Brier/calibration bins/ECE.
- `backend/ml/registry.py`: chặn approval technical fixture, thêm rollback có audit.
- `backend/ml/export_dataset.py`: provenance và loại simulation khỏi export production.
- `backend/notifications/policy.py`, `backend/notifications/store.py`: xử lý numeric overflow an toàn.
- `backend/requirements-ml.txt`: liệt kê numpy/scipy rõ ràng.
- `src/App.tsx`: thêm navigation/panels AI, giữ shell/auth/SOC cũ; API/dark mặc định,
  vẫn hỗ trợ lựa chọn mock/light rõ ràng.
- `package.json`: Vite config runner để build/dev trong workspace Windows giới hạn.
- `README.md`, `backend/README.md`, `backend/AI_FOUNDATION.md`,
  `backend/NOTIFICATION_POLICY.md`: cập nhật tài liệu và liên kết vận hành.
- `dist/`, `tsconfig.tsbuildinfo`: artifact do build tạo.

## Hạn chế và phần cần nghiệm thu tiếp

Chưa gửi Gmail thật; SMTP chỉ mock. Chưa train/calibrate model bằng thư viện thật
hoặc dữ liệu thực tế, chưa có model được phê duyệt/activate. Isolation Forest chưa
triển khai. Chưa kiểm thử PostgreSQL, Wazuh VM và bốn máy thật. Không bật active
filtering hoặc chuyển Telegram sang outbox. Gmail ambiguous delivery cần đối
soát, không tự retry để tránh gửi trùng; SMTP không bảo đảm exactly-once/inbox.
Heartbeat là hoạt động gần đây, không phải bằng chứng chắc chắn process còn sống.

Xem [OPERATIONS_M4.md](OPERATIONS_M4.md) để cấu hình, chạy từng worker, train/evaluate,
demo giao diện và các bước cần làm trước khi kết nối bốn máy.
