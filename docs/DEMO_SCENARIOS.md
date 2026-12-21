# Trình bày đồ án LukaSec

## Giới thiệu trang Quét Wi-Fi

[Trang Quét Wi-Fi](assets/assessment-v2/scanner-empty.png) đặt các nút thiết bị trên cùng một hàng. Khi chưa có dữ liệu, phần giữa màn hình hướng dẫn thao tác tiếp theo. Khi có kết quả, ô tìm kiếm lọc theo tên hoặc BSSID. Số bên cạnh **Danh sách mạng** cho biết số dòng đang hiển thị trên tổng số dòng khi lọc.

Khi [chọn mạng trong danh sách](assets/assessment-v2/scanner-selected.png), bạn có thể nhấn **Chi tiết** hoặc **Bắt đầu đánh giá**. Nếu đã bật Qwen, nút **Bắt đầu đánh giá** đổi thành **Bắt đầu phân tích**. Ảnh minh họa dùng dữ liệu mô phỏng.

## Mở lại phiên đánh giá

Trong **Lịch sử → Phiên đã lưu**, tìm theo tên mạng hoặc mã phiên và chọn trạng thái nếu cần. Chọn một dòng, sau đó nhấn **Xem kết quả**. Nút **Phân tích AI** chỉ hiện với phiên chưa hoàn tất hoặc cần xem lại. [Ảnh Lịch sử](assets/assessment-v2/history.png) dùng các phiên mô phỏng để minh họa bộ lọc và thao tác.

Mở [Cài đặt → AI và lưu trữ](assets/assessment-v2/settings.png) để chỉ ra mô hình đang dùng và nơi lưu phiên mới. Đường dẫn trên ảnh là ví dụ. Chọn **Kết quả** trên thanh bên để mở lại trang [Kết quả phân tích](assets/assessment-v2/wideai.png) và đọc ba chỉ số trong cùng một hàng.

## Trình bày một kết quả

Chọn một phiên đã phân tích trong **Lịch sử** rồi nhấn **Xem kết quả**. Trong **Kết luận**, nêu mức bảo vệ và mức rủi ro trong phạm vi liên kết Wi-Fi. **Dữ liệu đánh giá** cho biết liệu thông tin đã thu có đủ cho phạm vi đó hay chưa.

- Đọc **Bảo mật liên kết** để nêu chuẩn bảo mật, cách xác thực và bộ mã của chính mạng đang xem. Ví dụ, một hồ sơ WPA2-Personal ghi nhận khóa dùng chung (PSK) và CCMP-128 cho cả dữ liệu riêng lẫn dữ liệu nhóm.
- Đọc **Điểm hạn chế** theo từng cơ chế. Nếu mạng không hỗ trợ PMF, thiết bị không thể dùng PMF để xác minh nguồn gửi yêu cầu ngắt kết nối. Điều này chưa chứng minh mạng đang bị tấn công. Xem [tài liệu của Cisco về các khung quản lý được PMF bảo vệ](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/212576-configure-802-11w-management-frame-prote.html).
- Mở **Tiêu chí**. Đọc một hàng từ trái sang phải. Ví dụ, nếu dữ liệu riêng và nhóm đều dùng CCMP-128 và hồ sơ xác định được chuẩn bảo mật phù hợp, tiêu chí mã hóa đạt. Nếu chỉ có quảng bá WPS, trạng thái đăng ký bằng PIN vẫn chưa xác định.
- Mở [Số liệu mạng trên màn hình rộng](assets/assessment-v2/widefigures.png). Hai đầu thanh RSSI thể hiện giá trị nhỏ nhất và lớn nhất trong phiên. Biểu đồ tròn cho biết số khung quảng bá, phản hồi thăm dò và các loại khác. Xem [ví dụ có hai loại khung](assets/assessment-v2/mixedframes.png). Tín hiệu mạnh hay nhiều khung tin không chứng minh cấu hình an toàn.
- Khi giảng viên hỏi vì sao mạng có mức rủi ro này, mở [Căn cứ đánh giá](assets/assessment-v2/basis.png). Đối chiếu điều kiện và tác động với **Dữ liệu Wi-Fi**. Mở **Nguồn tham khảo** để chỉ ra tài liệu theo từng mã kiến thức.
- Khi giảng viên hỏi mô hình nhận được gì, mở [Đầu vào AI](assets/assessment-v2/input.png). Phần này dựng lại dữ liệu chọn lọc từ hồ sơ. Nếu đã có kết quả hợp lệ, chọn **Phản hồi AI** để xem quyết định của mô hình.

## Trình bày mạng mở và mạng có mật khẩu

Dùng `bash chay.sh --demo` để mở kết quả đã lưu với tên mạng được ẩn ở tiêu đề. Nếu chưa có phiên, hãy vào **Quét Wi-Fi** để đánh giá một mạng bạn được phép kiểm tra. Khi trình chiếu, lưu ý Lịch sử và tệp hồ sơ vẫn có thể chứa thông tin nhận dạng.

Mở lần lượt hai hồ sơ trong **Lịch sử → Xem kết quả**. Đối chiếu chuẩn bảo mật, mã hóa và xác thực. Mạng mở thông thường thiếu mã hóa Wi-Fi. Mạng WPA2-Personal có thể dùng PSK và CCMP, nhưng công cụ chưa xác minh độ mạnh của mật khẩu. OWE có mã hóa dù không yêu cầu mật khẩu. Chỉ gọi là trước và sau thay đổi nếu kiểm chứng được hai phiên thuộc cùng thiết bị.

## Năm tình huống có thể kiểm chứng

| Tình huống | Dữ liệu sử dụng | Trình bày trên Kết quả phân tích |
|---|---|---|
| Bảo vệ kém | Open đã xác định từ hồ sơ được phép hoặc mẫu thử open | Protocol và Encryption POOR. HIGH xét dữ liệu nhạy cảm chỉ dựa vào lớp liên kết. Không khẳng định ứng dụng mất mã hóa. |
| Cần cải thiện | WPA2, CCMP, hai bit PMF false hoặc mẫu thử pmf_off | Mức bảo vệ Cần cải thiện và rủi ro Trung bình. Router báo không hỗ trợ PMF. Thông tin WPS không ảnh hưởng kết quả này. |
| So sánh ba cấu hình | Các mẫu wpa2_ccmp, transition và sae | WPA2 có PMF và WPA2/WPA3 chuyển tiếp với PMF tùy chọn đạt Tốt. WPA3-SAE với PMF bắt buộc đạt Rất tốt. Cả ba có cùng mức rủi ro Thấp. |
| Thiếu hoặc mâu thuẫn | Phiên chỉ kết nối trong thư viện, hoặc mẫu thử missing/conflict | Phân biệt hồ sơ không được gửi AI với báo cáo hợp lệ kết luận INSUFFICIENT_EVIDENCE. Chỉ ra trường còn thiếu hoặc ID mâu thuẫn. |
| Trước và sau | Hai phiên có biên bản thay đổi cùng bộ định tuyến, hoặc hai mẫu thử open và wpa2_ccmp ghi rõ mô phỏng | Đối chiếu privacy, RSN, AKM, bộ mã, PMF, sau đó mới xem risk và giả định. Nếu chỉ có hai mạng khác nhau, trình bày là so sánh hai cấu hình. |

Dùng [hướng dẫn](AI_INTEGRATION_GUIDE.md) để chạy `tools/evaluate_assessment.py --synthetic` khi cần chứng minh mô hình hoạt động. Lệnh chạy thật trên 13 mẫu tổng hợp, chỉ in thống kê, không thêm mẫu vào Lịch sử.

## Cách trả lời khi giáo viên hỏi

- **Vì sao LOW nếu chưa biết mật khẩu?** Mức đó giới hạn ở cơ chế liên kết với giả định triển khai và khóa phù hợp. Mật khẩu, quản trị và firmware vẫn là UNKNOWN.
- **Vì sao PMF thiếu không tạo HIGH?** Xét chế độ bảo mật và khung được bảo vệ. Cùng một bit có ý nghĩa khác nhau ở WPA2, SAE-only và Transition.
- **Tại sao có AI nếu đã có quy tắc?** Quy tắc xác định sự kiện, điều kiện áp dụng và mức được phép theo kịch bản. Mô hình quyết định có đủ căn cứ áp dụng hay từ chối, tổng hợp tác động và ưu tiên hành động. Đối chiếu **Tiêu chí** với **Đầu vào AI**. Trình bày rõ khi mô hình chọn lại câu có sẵn.
- **Kiểm chứng ngoài thực tế thế nào?** Lập bảng độc lập cho từng phiên với mã hồ sơ, thời điểm, chế độ bảo mật thực sự cấu hình, bộ mã riêng/nhóm, AKM, PMF, WPS, nguồn xác nhận và người kiểm tra. Che thông tin nhận dạng và không ghi khóa. Chốt đáp án trước khi xem AI. Đánh dấu chưa xác minh nếu thiếu biên bản.

## Ảnh minh họa từ giao diện thực

Xem [kết luận cho WPA2](assets/assessment-v2/low.png), [bảng tiêu chí](assets/assessment-v2/criteria.png), [số liệu mạng](assets/assessment-v2/figures.png), [tùy chọn WPA1 cùng CCMP](assets/assessment-v2/medium.png) và [chỉ có kết nối, chưa chạy AI](assets/assessment-v2/connected-only.png).
