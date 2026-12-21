# LukaSec

**Phân tích cấu hình bảo mật Wi-Fi trên Ubuntu bằng Qwen3-1.7B và LoRA đã tinh chỉnh.** LukaSec hiển thị riêng các cơ chế bảo vệ, rủi ro của liên kết và mức độ đầy đủ của bằng chứng. Giao diện và hướng dẫn sử dụng bằng tiếng Việt.

[Tải mã nguồn ZIP](https://github.com/tuicodengu/lukasec/archive/refs/heads/main.zip) · [Hướng dẫn PDF](docs/HUONG_DAN_SU_DUNG_LukaSec.pdf) · [Bản phát hành và LoRA](https://github.com/tuicodengu/lukasec/releases/tag/v2.0.0)

![Kết luận của LukaSec với dữ liệu mô phỏng](docs/assets/assessment-v2/ket-luan.png)

*Ảnh minh họa dùng dữ liệu mô phỏng. Chỉ đánh giá những mạng bạn được phép kiểm tra.*

## Cài đặt lần đầu

Dùng **Ubuntu Desktop 24.04 LTS x86-64** với Python 3.12 và Internet. Nên dành khoảng 20 GB trống cho mô hình, thư viện và tệp tải tạm. Chạy AI bằng CPU cần ít nhất 8 GiB RAM khả dụng. Bạn có thể quét Wi-Fi và xem lại các phiên đã lưu khi chưa cài AI.

Giải nén ZIP vào thư mục cá nhân, mở Terminal trong thư mục có `cai_dat.sh` và `chay.sh`. Nếu dùng Git, lấy mã nguồn bằng hai lệnh sau.

```bash
git clone https://github.com/tuicodengu/lukasec.git
cd lukasec
```

### 1. Cài ứng dụng

Để dùng đầy đủ tính năng trên máy có USB Wi-Fi tương thích, chạy lệnh sau bằng tài khoản thường.

```bash
bash cai_dat.sh
```

Ubuntu sẽ hỏi quyền quản trị để cài các gói hệ thống và thành phần hỗ trợ USB Wi-Fi. Nếu có thông báo thiếu quyền Wireshark, làm theo [hướng dẫn Ubuntu](docs/UBUNTU_SETUP.md), đăng xuất rồi đăng nhập lại và chạy `bash cai_dat.sh --check`. Không chạy giao diện bằng `sudo`.

**Nếu chỉ muốn xem giao diện và kết quả đã lưu**, có thể chọn `bash cai_dat.sh --basic` thay cho bước cài đầy đủ. Sau đó dùng `bash chay.sh --demo` để mở trang kết quả. Máy mới chưa có lịch sử. Lệnh này không tạo hồ sơ mẫu.

### 2. Cài AI trên máy

Chọn **một** lệnh phù hợp.

| Máy sử dụng | Lệnh cài |
| --- | --- |
| CPU hoặc chưa rõ loại GPU | `bash cai_dat.sh --ai` |
| GPU NVIDIA hỗ trợ BF16, trình điều khiển tương thích CUDA 12.8 | `bash cai_dat.sh --ai-cuda` |

Trình cài tải [Qwen3-1.7B](https://huggingface.co/Qwen/Qwen3-1.7B) từ nhà phát hành và [LoRA của LukaSec](https://github.com/tuicodengu/lukasec/releases/download/v2.0.0/LukaSec-LoRA.zip) từ GitHub, kiểm tra [SHA-256](scripts/models.sha256) rồi lưu trong `models/`. Nếu đã có tệp LoRA, có thể chạy `bash cai_dat.sh --ai ~/Downloads/LukaSec-LoRA.zip`. Khi chạy AI cục bộ, bạn không cần khóa API.

### 3. Kiểm tra và mở LukaSec

```bash
bash chay.sh --test
bash chay.sh
```

Lệnh kiểm tra dùng dữ liệu mô phỏng và xác minh bộ LoRA thực sự tác động đến mô hình. Khi thấy `LoRA OK`, `Status: completed`, `JSON valid: True` và `Contract valid: True`, lượt thử đã hoàn tất. Các lần sau chỉ cần chạy **`bash chay.sh`**. Dùng `bash chay.sh --cpu` nếu muốn chạy bằng CPU.

## Đọc kết quả

- Trong **Quét Wi-Fi**, chọn một mạng được phép kiểm tra rồi nhấn **Bắt đầu phân tích** hoặc **Bắt đầu đánh giá**. Sau khi hoàn tất, LukaSec mở **Kết quả**.
- [**Bảng xếp mức bảo vệ và rủi ro Wi-Fi**](docs/SECURITY_ASSESSMENT_METHODOLOGY.md#ba-kết-quả-độc-lập) áp dụng từ bản 2.4. Với WPA2 và CCMP/GCMP, router có PMF được xếp **Tốt** và rủi ro **Thấp**. Khi xác nhận không hỗ trợ PMF, mức bảo vệ là **Cần cải thiện**, rủi ro **Trung bình**.
- [**Tiêu chí**](docs/assets/assessment-v2/tieu-chi.png) mở trước để bạn đối chiếu từng thông số với điều kiện đánh giá. [**Kết luận**](docs/assets/assessment-v2/ket-luan.png) nêu tiêu chí đạt và điểm hạn chế, sau đó giải thích riêng **mức bảo vệ Wi-Fi** và **rủi ro liên kết**. Khuyến nghị nằm cạnh thông số router. **Căn cứ đánh giá** cung cấp mã bằng chứng và tài liệu tham khảo.
- Xem thông tin **WPS** trong thẻ **Tiêu chí**. Việc router quảng bá WPS không làm tăng rủi ro. [Cách đọc kết quả WPS](docs/AI_INTEGRATION_GUIDE.md#wps-trong-kết-quả).
- Trong chế độ **Có kết nối**, [kết quả](docs/assets/assessment-v2/pmf-session.png) hiển thị phương thức xác thực và mã hóa mà router quảng bá. Xem [PMF của phiên USB](docs/AI_INTEGRATION_GUIDE.md#pmf-và-phiên-kết-nối-usb) trong **Căn cứ đánh giá → Dữ liệu Wi-Fi**. LukaSec không đăng nhập trang quản trị router.
- **Mật khẩu Wi-Fi** chỉ có nhận định mới khi phiên kết nối được xác minh. Việc thấy WPA2 hoặc WPA3 khi quét không cho biết độ mạnh của mật khẩu. AI chỉ nhận loại kết quả kiểm tra.
- **Lịch sử** cho phép mở lại hồ sơ. Không chia sẻ tệp gốc có thông tin nhận diện mạng hoặc thiết bị.

Phạm vi đánh giá là cấu hình liên kết Wi-Fi quan sát được. Mức rủi ro thấp không bảo đảm toàn bộ mạng nội bộ, bộ định tuyến hay ứng dụng đều an toàn. LoRA hiện cần thông tin bảo mật quảng bá. Hồ sơ chỉ có dữ liệu phiên kết nối vẫn xem được trên giao diện.

## Tài liệu

- [Cài AI và sử dụng từng màn hình](docs/AI_INTEGRATION_GUIDE.md) · [Hướng dẫn Ubuntu](docs/UBUNTU_SETUP.md)
- [Phương pháp đánh giá](docs/SECURITY_ASSESSMENT_METHODOLOGY.md) · [Kết quả thử nghiệm](docs/AI_EVALUATION_REPORT.md) · [Kịch bản trình bày](docs/DEMO_SCENARIOS.md)
- [Mã nguồn ban đầu của nhóm Secure Wave Analyzer](https://github.com/Sugar062/ATMKD) · [Giấy phép mã nguồn MIT](LICENSE) · [Nguồn dữ liệu nhà sản xuất](data/oui_vendors_ATTRIBUTION.txt)

Mã nguồn không kèm khóa API, dữ liệu quét cá nhân, môi trường Python hoặc trọng số Qwen. Mô hình gốc có [giấy phép riêng](https://huggingface.co/Qwen/Qwen3-1.7B/blob/main/LICENSE).
