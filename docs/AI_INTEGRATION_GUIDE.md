# Tích hợp LukaSec

## Máy Ubuntu đã cài sẵn

Từ thư mục mã nguồn đã cài, chạy `bash chay.sh`. Máy mới cần làm theo [hướng dẫn cài đặt](../README.md#cài-đặt-lần-đầu). Dùng `--test` để kiểm tra tensor, bật/tắt LoRA và chạy một ví dụ tổng hợp. Dùng `--demo` để mở kết quả đã lưu và ẩn tên mạng ở tiêu đề. Lịch sử và dữ liệu kỹ thuật vẫn có thể chứa định danh mạng. Thêm `--cpu` khi cần CPU. Mô hình nạp theo nhu cầu, lần phân tích đầu gồm thời gian nạp. Khi thấy **Tự động · GPU** và **LoRA · Nạp khi phân tích**, GPU đã được chọn, mô hình có thể chưa vào VRAM.

1. Vào **Quét Wi-Fi** và chọn một mạng bạn được phép kiểm tra. Khi đã bật Qwen, nhấn **Bắt đầu phân tích** để xử lý trên máy và lưu kết quả. Khi AI đang tắt, nhấn **Bắt đầu đánh giá** để lưu hồ sơ. Kiểm tra thông tin mạng và xác nhận quyền đánh giá trước khi bắt đầu.
2. Thẻ **Tiêu chí** mở trước, cho biết dữ liệu thu được, điều kiện và kết quả từng mục. Mở **Kết luận** để xem các tiêu chí chính, điểm hạn chế và lý do xếp từng mức bảo vệ và rủi ro. Cột bên phải hiển thị thông số router và khuyến nghị khi có. Các ô tổng hợp nằm bên dưới. Dữ liệu đầy đủ chỉ áp dụng cho cấu hình liên kết được quảng bá. **Số liệu mạng** hiển thị khoảng cường độ tín hiệu RSSI, băng tần, kênh, tần số, thời gian thu và cơ cấu khung tin. Khi số lượng từng loại không khớp tổng, chỉ số tổng vẫn được giữ và vòng tròn không tô tỉ lệ. Các số liệu này không dùng để chấm rủi ro. Mở **Căn cứ đánh giá** để đối chiếu mã bằng chứng, nguồn kiến thức, giả định và khuyến nghị.
3. Vào **Lịch sử → Xem kết quả** để mở lại hồ sơ. Ô [Rủi ro liên kết](assets/assessment-v2/risk-reference.png) hiển thị **Thấp**, **Trung bình** hoặc **Cao**. Nếu thấy dấu **—**, xem lý do trong thẻ **Kết luận**. Khi AI chưa xếp mức, LukaSec có thể dùng tiêu chí của dự án và ghi rõ căn cứ tại đây. Nếu có dữ liệu phù hợp nhưng chưa có báo cáo, chọn **Chạy Qwen**. Nếu báo lỗi, kiểm tra bằng `--test` rồi thử lại trên hồ sơ đã lưu.
4. Mở **Đầu vào AI** để xem dữ liệu được dựng lại từ hồ sơ theo quy trình hiện tại. Đây là phần chọn lọc từ `ai_input.json`. Nó không phải bản ghi nguyên văn của mọi lượt gọi mô hình. Thẻ **Phản hồi AI** chỉ xuất hiện khi có quyết định đã được kiểm tra. Với phiên chỉ có kết nối, nút này bị vô hiệu hóa.
5. Trong **Lịch sử**, chọn phiên rồi chọn **Mở thư mục** để xem tệp gốc hoặc **Xuất dữ liệu** để tạo bản ẩn danh. Kiểm tra nội dung trước khi chia sẻ.

## Cài đặt trong ứng dụng

**AI và lưu trữ** hiển thị chế độ hiện tại và thư mục lưu kết quả. Khi AI đang tắt, chọn **Bật Qwen trên máy** để dùng mô hình cục bộ. **Chẩn đoán** nằm cạnh tiêu đề trang.

**API bên ngoài** dành riêng cho dịch vụ từ xa. Sau khi điền và lưu cấu hình, quay lại **AI và lưu trữ → Dùng API đã lưu** để xác nhận chuyển dịch vụ. Chọn **Hiện cài đặt nâng cao** để xem các tham số bổ sung hoặc xóa cấu hình API. Khóa nhập vào biểu mẫu được che lại khi chuyển thẻ hoặc rời trang.

## Máy mới và gói mã nguồn

Mở Terminal trong thư mục có `cai_dat.sh`. Trên Ubuntu Desktop 24.04 x86-64, dùng lệnh dưới đây để cài và chạy trên CPU. Đổi dòng đầu thành `bash cai_dat.sh --basic` nếu bạn chỉ cần xem lại kết quả đã lưu. Với GPU NVIDIA tương thích CUDA 12.8 và BF16, đổi dòng thứ hai thành `bash cai_dat.sh --ai-cuda`.

```bash
bash cai_dat.sh
bash cai_dat.sh --ai
bash chay.sh --test
bash chay.sh
```

Bộ cài lấy Qwen3-1.7B từ Hugging Face, lấy LoRA đã tinh chỉnh từ bản phát hành GitHub và kiểm tra từng tệp theo `scripts/models.sha256`. Nếu có sẵn gói LoRA, truyền đường dẫn sau `--ai` hoặc `--ai-cuda`. Có thể chạy lại lệnh cài sau khi mạng gián đoạn. Các tệp đã tải đầy đủ được kiểm tra lại. Nếu tệp khác mã kiểm tra, chuyển tệp đó ra ngoài thư mục mô hình trước khi cài lại.

Lúc khởi động, `chay.sh` đọc `models/Qwen3-1.7B` và `models/adapter` trong thư mục mã nguồn. Có thể chỉ định hai thư mục đã có bằng `SECURE_WAVE_QWEN_BASE_MODEL` và `SECURE_WAVE_QWEN_ADAPTER`. Dùng `SECURE_WAVE_AUTO_QWEN=0 bash chay.sh` để tắt lựa chọn tự động. Khi chạy cục bộ, mô hình chỉ đọc tệp trên máy. GPU cần hỗ trợ BF16 và còn ít nhất 3 GiB VRAM trống. CPU cần ít nhất 8 GiB RAM trống.

## Chạy lại phép đo cục bộ

```bash
source scripts/ai_env.sh
export HF_HUB_OFFLINE=1
export SECURE_WAVE_QWEN_BASE_MODEL="$PWD/models/Qwen3-1.7B"
export SECURE_WAVE_QWEN_ADAPTER="$PWD/models/adapter"
py=.venv/bin/python
"$py" -m pytest -q tests/test_scoped_assessment.py
"$py" tools/evaluate_assessment.py --synthetic
# Chỉ khi bạn có bộ dữ liệu được phép sử dụng
# "$py" tools/evaluate_assessment.py "/duong/dan/ho-so.zip"
"$py" -m pytest -q -rs
```

Công cụ nhận ZIP, thư mục có ai_input.json hoặc từng gói dữ liệu. Có thể thêm `--repeat 3`. Chỉ in tổng hợp, đọc trực tiếp trong ZIP, không sửa nguồn. Nhãn ở lượt hợp lệ đầu tiên được tính một lần mỗi ID. Thời gian tính mọi lượt hợp lệ sau khi mô hình nạp. Chạy hồi quy GUI trong phiên Desktop hoặc bằng xvfb-run. Không phân tích dữ liệu thật nếu chưa được phép.

## Phase 4 — Luồng tích hợp và tương thích

- **Thụ động 1.1, thụ động nâng cao 1.2, có kết nối và quảng bá 1.3** dùng chung phần quảng bá đã được kiểm tra. Cả hai dịch vụ AI dùng cùng yêu cầu. Phiên đã xác minh được ghi riêng cục bộ. Không suy luận sự cố hay an toàn từ IP hoặc sự kiện quản lý.
- **Chỉ có dữ liệu kết nối 1.4** chỉ hiển thị. Bản cũ chưa đúng contract vẫn đọc được phần hiển thị nếu cấu trúc cơ bản hợp lệ. Không tự vá hoặc gửi dịch vụ AI. Bản thiếu assessment_context có thể xem và xuất.
- **Qwen trên máy** dùng structured decoding và tối đa một lượt chọn câu lại nếu lời giải thích vượt ràng buộc. **OpenAI-compatible** dùng cùng projection và kiểm tra một lượt. Chỉ cấu hình dịch vụ ngoài khi có quyền gửi dữ liệu. Chưa thử endpoint thật.
- **Lưu trữ**. Assessment mới dùng đầu ra v2 tại workflow hiện hành. Chạy lại bản đã lưu dùng bản sao tạm, xuất riêng dưới `~/.config/secure-wave/assessment-analyses/<digest>/assessment-v2.json` với Qwen. Không xóa file cũ. Thay đổi đường dẫn hồ sơ làm thay đổi digest. Đầu ra lịch sử không dùng làm mức hiện tại. Schema 1.x được duy trì để đọc.
- **Lỗi**. Thiếu dịch vụ AI, lỗi nạp, JSON sai, trích dẫn sai hoặc thiếu kiến thức tin cậy đều không tạo HIGH. Dữ liệu đã lưu không bị xóa khi AI lỗi. Không tự sửa gói dữ liệu gốc để vượt kiểm tra.

## Ngôn ngữ hiển thị

Hệ thống trình bày kết quả bằng tiếng Việt theo tình huống AI đã chọn, các điều kiện và dữ kiện đã được kiểm tra. Mở **Căn cứ đánh giá → Nguồn tham khảo** để đọc phần tóm tắt theo từng mã kiến thức. Trong **Đầu vào AI**, phần dữ liệu kỹ thuật giữ nguyên tên trường, thuật ngữ và mã tham chiếu. Mở hai cửa sổ này không chạy lại mô hình, không thay đổi mức rủi ro và không gửi hồ sơ ra ngoài.

## WPS trong kết quả

Mở **Tiêu chí** và tìm dòng **WPS**. Trạng thái **Phát hiện WPS** cho biết router có quảng bá WPS. Thông tin này không làm tăng mức rủi ro và không xuất hiện trong thẻ **Kết luận**. Trong ví dụ [mạng mở](assets/assessment-v2/ket-luan.png), rủi ro ở mức **Cao** vì mạng thiếu xác thực và mã hóa.

**Không ghi nhận WPS** nghĩa là có bản tin nhưng không tìm thấy thông tin WPS trong mẫu. **Thiếu dữ liệu WPS** nghĩa là không có bản tin hoặc không đọc được thông tin cần thiết. Cả hai đều chưa đủ để khẳng định router đã tắt WPS.

Chỉ quy rủi ro cao cho WPS khi có xác nhận độc lập về sự cố nghiêm trọng, ví dụ thiết bị đăng ký trái phép qua WPS. Quét Wi-Fi không đọc nhật ký quản trị router, không thử mã PIN và không tự xác nhận được sự cố này. Nếu thấy thông báo khóa thiết lập, hãy đối chiếu với nhật ký của router. [Hướng dẫn của TP-Link](https://www.tp-link.com/us/support/faq/4352/) phân biệt cách ghép nối bằng nút bấm và mã PIN.

## PMF và phiên kết nối USB

Chọn **Thụ động** để đọc chuẩn bảo mật, phương thức xác thực và bộ mã mà router quảng bá. Chọn **Có kết nối** để kiểm tra thêm phiên USB. LukaSec chỉ dùng mật khẩu Wi-Fi để kết nối, không đăng nhập trang quản trị router.

Trong [Kết luận](assets/assessment-v2/pmf-session.png), LukaSec tập trung vào xác thực, mã hóa dữ liệu, chuẩn cũ và kết quả kiểm tra mật khẩu nếu có. Ảnh minh họa dùng dữ liệu mô phỏng.

- Với WPA2 dùng CCMP hoặc GCMP, xem **PMF của router** trong **Tiêu chí**. Từ bản 2.4, router hỗ trợ PMF tùy chọn hoặc bắt buộc được xếp **Tốt**, rủi ro **Thấp**. Nếu router báo không hỗ trợ PMF, mức bảo vệ là **Cần cải thiện**, rủi ro **Trung bình**. Khi chưa đọc được khả năng hỗ trợ PMF, mức bảo vệ là **Chưa xác định**. Xem [bảng phân mức](SECURITY_ASSESSMENT_METHODOLOGY.md#ba-kết-quả-độc-lập).
- Để xem PMF của **phiên USB**, mở **Căn cứ đánh giá → Dữ liệu Wi-Fi**. **Đang dùng** và **Không dùng** mô tả lần kết nối đó. **Chưa xác minh** nghĩa là thiếu thông tin đáng tin cậy hoặc hai nguồn báo khác nhau. Ba trạng thái đều không quyết định điểm của router hay khả năng hỗ trợ của card.
- Với WPA3-Personal, LukaSec vẫn cảnh báo nếu router không yêu cầu PMF. Ở chế độ WPA2/WPA3 chuyển tiếp, router cần quảng bá khả năng hỗ trợ PMF. Xem [hướng dẫn WPA3 của Cisco](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/17-13/config-guide/b_wl_17_13_cg/m_wpa3.html).

Khi mở **Lịch sử → Xem kết quả**, LukaSec đối chiếu cấu hình đã lưu với tiêu chí hiện tại. Hồ sơ gốc và quyết định của AI được giữ nguyên. Nếu Ubuntu giới hạn quyền đọc thông số phiên, có thể bật **Cho phép Ubuntu hỏi quyền đọc trạng thái Wi-Fi nếu bị giới hạn** khi bắt đầu phiên mới. Tùy chọn này mặc định tắt.

## Kiểm tra mật khẩu trên máy

Chọn mạng của bạn, nhấn **Bắt đầu phân tích → Có kết nối** rồi nhập mật khẩu. Hộp nhập không hiển thị đánh giá độ dài. Sau khi xác thực thành công, xem **Mật khẩu Wi-Fi** trong **Kết luận** và ngay sau dòng **Xác thực** trong **Tiêu chí**. Xem khuyến nghị từ mô hình tại **Căn cứ đánh giá** khi đã có phân tích AI.

Nếu xác thực thất bại, nhập lại mật khẩu rồi nhấn **Kết nối lại**. LukaSec giữ dữ liệu đã thu của mạng đã chọn và chỉ đánh giá mật khẩu của lần kết nối thành công. Nhấn **Hủy** để dừng phiên. Nếu chỉ cần xem cấu hình router, hãy chọn **Thụ động** khi bắt đầu.

Hai điều kiện cơ bản của đồ án là từ 12 ký tự và không lặp nguyên mẫu. LukaSec không ghi mật khẩu, mã băm hay độ dài chính xác vào hồ sơ. AI chỉ nhận loại kết quả. Không thể dùng mục này để xác nhận mật khẩu chưa bị lộ, chưa được dùng lại hoặc chắc chắn an toàn. Không có nhận định mới về mật khẩu trong chế độ thụ động hoặc khi xác thực thất bại.

Khi Ubuntu không báo phương thức xác thực đã thỏa thuận, LukaSec vẫn giữ kết quả kiểm tra nếu đã xác minh đúng hồ sơ cá nhân và đúng điểm truy cập. Nếu phiên cũ báo **Chưa đánh giá**, hãy tạo một phiên **Có kết nối** mới. Phân tích lại hồ sơ cũ không thể khôi phục kết quả kiểm tra còn thiếu.
