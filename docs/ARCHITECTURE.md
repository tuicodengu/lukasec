# Kiến trúc Secure Wave Analyzer AI

Giao diện Tkinter có bốn mục chính gồm Quét Wi-Fi, Kết quả, Lịch sử và Cài đặt. Trên Ubuntu, ứng dụng tự thu dữ liệu bằng USB khi người dùng chọn mạng và xác nhận bắt đầu đánh giá.

~~~text
Quét Wi-Fi → Chọn mạng → Bắt đầu đánh giá → Tự động thu bằng USB
                                 |
                                 v
                       TShark allowlisted reader
                                 |
                       Chuẩn hóa và tổng hợp
                                 |
                       Full Evidence và Evidence ID
                                 |
                       Compact Evidence và Knowledge
                                 |
                       AIAnalyzer (nếu đã bật AI)
                                 |
                       Kiểm tra schema và tham chiếu
                                 |
                       Kết quả và Lịch sử
~~~

collector/ đọc các trường metadata được allowlist và dùng TShark. processing/ tạo compact projection và kiểm tra output. knowledge_base/ cung cấp topic retrieval Python thuần. ai_core/ định nghĩa analyzer contract và trạng thái chưa cấu hình. application/wifi_evidence/ điều phối pipeline. GUI gọi application service, không gọi shell trực tiếp. Scanner Windows hiện có tiếp tục dùng Native Wi-Fi API và Netsh.

Full Evidence giữ dữ liệu parser, tham chiếu nguồn và frame để kiểm chứng cục bộ. Compact Evidence bỏ SSID, BSSID, hash capture và chỉ số từng frame, đồng thời giữ mọi biến thể, trạng thái unknown, xung đột, số quan sát, thời gian tương đối và Evidence ID. Retrieval chỉ chọn kiến thức phù hợp theo tags. Kết luận Rules cũ không được đưa vào đầu vào AI.

Ứng dụng đọc bản ghi do USB tạo trong quá trình đánh giá. Lịch sử vẫn mở được các hồ sơ đã lưu trước đây và cho phép xuất dữ liệu ẩn danh.
