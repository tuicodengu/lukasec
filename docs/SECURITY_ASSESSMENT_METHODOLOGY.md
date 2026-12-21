# Phương pháp đánh giá cấu hình Wi-Fi 2.4

## Phase 3 — Phạm vi và căn cứ

Đơn vị phân tích là các biến thể quảng bá của cùng một hồ sơ. Câu hỏi là mức bảo vệ liên kết nếu một máy khách sử dụng lựa chọn đã quảng bá dưới các giả định được ghi rõ. Cách đặt điều kiện, khả năng xảy ra, tác động và rủi ro định tính tham khảo [NIST SP 800-30 Rev.1, mục 3.2, nhiệm vụ 2-4 đến 2-6](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf). Các mức gắn với Wi-Fi bên dưới là chính sách định tính của đồ án. NIST không ấn định các mức này. Không có trọng số, xác suất đo được hay điểm 0–100.

Định nghĩa kỹ thuật tham chiếu [danh mục IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/), [hướng dẫn cấu hình Wi-Fi của Apple](https://support.apple.com/en-ca/102766), [bảo mật Wi-Fi trên thiết bị Apple](https://support.apple.com/en-ie/guide/security/sec8a67fa93d/web), [triển khai WPA3 của Cisco, mục Personal và Transition](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/technical-reference/wpa3-dg.pdf#page=6), [RFC 8110, mục 2 và 5](https://www.rfc-editor.org/rfc/rfc8110.html) và [CERT VU#723755 về WPS PIN](https://www.kb.cert.org/vuls/id/723755). Không xác nhận độc lập số điều khoản IEEE hoặc bản đầy đủ Wi-Fi Alliance. Không dùng 800-97 đã rút làm căn cứ phân mức hiện hành. Không tìm được ZIP bài giảng để đối chiếu.

## Ba kết quả độc lập

Từ phiên bản 2.1, trạng thái INFORMATIONAL ghi nhận dữ liệu tham khảo và không tham gia xếp loại. Khi mở hồ sơ cũ, ứng dụng xác minh báo cáo AI theo phiên bản gốc và tính lại phần cấu hình theo quy tắc hiện tại trong bộ nhớ. Quyết định của AI và các tệp đã lưu không thay đổi. Nếu bản tin đầy đủ của hồ sơ cũ xác nhận WPA2 không có PMF, cả Lịch sử và Kết quả hiển thị mức Trung bình theo tiêu chí 2.4 thay cho mức Thấp trước đây.

**Mức bảo vệ Wi-Fi** và **mức rủi ro** được đối chiếu theo cùng bảng tiêu chí của LukaSec. Bảng áp dụng khi bản tin đủ dữ liệu và nhất quán. Trong các dòng dùng CCMP, cả dữ liệu riêng và dữ liệu nhóm đều dùng mã hóa hiện đại. GCMP được đánh giá như CCMP.

| Cấu hình bảo mật | Mức bảo vệ | Mức rủi ro |
|---|---|---|
| WPA3-Personal + CCMP + PMF bắt buộc | Rất tốt | Thấp |
| WPA2/WPA3 chuyển tiếp + CCMP + PMF phù hợp | Tốt | Thấp |
| WPA2 + CCMP + PMF tùy chọn hoặc bắt buộc | Tốt | Thấp |
| WPA2 + CCMP + không hỗ trợ PMF | Cần cải thiện | Trung bình |
| WPA3-Personal thiếu PMF bắt buộc | Cần cải thiện | Trung bình |
| WPA1/WPA2 + TKIP/CCMP | Kém | Trung bình |
| WPA1 + TKIP | Kém | Cao |
| WEP hoặc mạng mở truyền thống không mã hóa | Kém | Cao |

WPA2 trong bảng gồm WPA2-Personal và WPA2-Enterprise khi đã nhận diện rõ. LukaSec dùng khả năng hỗ trợ PMF của router, kể cả khi thiết bị USB không dùng PMF. WPA2 không yêu cầu phải bật PMF theo chuẩn. Mức Trung bình khi router báo không hỗ trợ là quy ước của đồ án. Với WPA2/WPA3 chuyển tiếp, PMF phù hợp khi router hỗ trợ PMF và không buộc mọi thiết bị WPA2 dùng PMF.

Khi bản tin mâu thuẫn hoặc không có bản tin, hiển thị **Chưa xác định**. Nếu đã xác nhận cơ chế ở mức Kém, giữ mức đó ngay cả khi thiếu trường khác. Chưa đọc được khả năng hỗ trợ PMF của WPA2 không có nghĩa là router đã tắt PMF. Thiếu căn cứ thì không tự gán mức rủi ro. Thông tin WPS và trạng thái của phiên USB không quyết định mức bảo vệ của router.

**Bằng chứng liên kết** đo việc có đủ dữ kiện áp dụng tiêu chí liên kết. INSUFFICIENT nếu không có quảng bá hoặc không nhận diện được cơ chế liên quan. PARTIAL nếu có dữ kiện nhưng thiếu điều kiện, chất lượng nguồn chưa đạt hoặc xung đột. SUFFICIENT khi đủ cho phạm vi này. Một profile OWE đầy đủ vẫn có thể chưa đủ cơ sở chọn kịch bản vì thiếu yêu cầu xác thực danh tính. **Mức độ đầy đủ khi xét toàn mạng** tối đa PARTIAL với mẫu quảng bá hoặc phiên đã xác minh, ngược lại INSUFFICIENT. Chưa kiểm tra mật khẩu, firmware, quản trị, firewall và cô lập máy. Không tính RSSI, tốc độ, số frame hoặc Internet thành mức an toàn.

**Rủi ro theo AI** đánh giá kịch bản. Rules xác nhận tiền đề và thu hẹp danh sách hợp lệ. Qwen chọn kịch bản hoặc từ chối, chọn góc phân tích, giải thích và ưu tiên một hành động. Hệ thống gắn mức quy định sẵn với kịch bản được chọn. Một đề xuất có thể cải thiện cấu hình mà không tạo finding rủi ro. Nếu chưa có báo cáo hợp lệ, cột AI trong lịch sử cho biết trạng thái phân tích. Khi AI chọn `unresolved`, báo cáo gốc vẫn ghi `INSUFFICIENT_EVIDENCE`.

**Rủi ro liên kết** hiển thị **Thấp**, **Trung bình** hoặc **Cao**. Khi AI chọn `unresolved`, LukaSec có thể xếp mức nếu dữ liệu đầy đủ khớp với đúng một kịch bản hoặc nếu một quy tắc áp dụng trực tiếp cho dữ liệu còn thiếu trường nhưng không mâu thuẫn. Ví dụ, quy tắc `WIFI-PROT-002` xếp mức **Cao** khi đã ghi nhận WPA1 dù chưa đọc được phương thức xác thực WPA. Thẻ **Kết luận** giải thích căn cứ xếp mức. Nếu chưa có báo cáo hợp lệ hoặc chưa đủ căn cứ, ô rủi ro hiển thị **—**. Trong lịch sử, bộ lọc **Đã xếp mức** gồm cả hai nguồn. Chọn **Theo tiêu chí LukaSec** để xem riêng các phiên do quy tắc của dự án xếp mức.

## Cách đọc cơ chế

| Tiêu chí | Điều kiện và diễn giải | Giới hạn, hành động |
|---|---|---|
| Protocol | Open truyền thống cần privacy=false, nguồn đạt yêu cầu, không xung đột và không quan sát thấy RSN/WPA, AKM, cipher trên dữ liệu đủ. WPA1 hoặc WEP đã giải mã là POOR. RSN với AKM nhận diện được là ứng viên profile. PSK cùng SAE là chế độ chuyển tiếp WPA2/WPA3. | Privacy=true riêng lẻ không xác nhận WEP. Không suy TKIP từ WPA. Kiểm tra khả năng bỏ lựa chọn cũ. |
| Encryption | So sánh riêng pairwise, group, các suite WPA. CCMP/GCMP hiện đại ở cả hai vai trò và profile rõ là GOOD. WEP40/104, TKIP hoặc Open rõ là POOR. | BIP quản lý không phải mã hóa dữ liệu. Không biết lựa chọn thực tế của client. Xem riêng lưu lượng nhóm. |
| Authentication | PSK, SAE, 802.1X trong profile phù hợp là chỉ báo kiểm soát truy nhập. Open truyền thống không có xác thực. OWE có mã hóa nhưng thiếu xác thực ngang hàng. | Không suy chất lượng khóa, kiểm tra chứng thư hay đăng nhập thành công. Đối chiếu yêu cầu danh tính. |
| PMF | Đọc MFPC và MFPR theo thứ tự. Với WPA2, MFPC=1 cho biết có hỗ trợ và MFPC=0 cho biết không hỗ trợ. Với SAE-only thường cần 11. Chế độ chuyển tiếp cơ sở thường là 10. | Nếu bit mâu thuẫn, bản tin lỗi hoặc có ngoại lệ chưa xử lý thì không tự kết luận. Thiếu dữ liệu bắt buộc trên WPA3 vẫn làm giảm mức đầy đủ. |
| WPS | Từ bản 2.2, thông tin quảng bá WPS được ghi nhận để tham khảo. Việc thấy WPS, trạng thái khóa thiết lập hoặc dấu hiệu đang ghép nối không tự làm tăng mức rủi ro. | Các bản tin không xác nhận việc chấp nhận PIN hay đăng ký thiết bị trái phép. Thiếu bản tin không chứng minh WPS đã tắt. |
| Legacy compatibility | WPA1 hoặc cipher cũ là POOR. PSK và SAE cùng quảng bá là lựa chọn tương thích, không chứng minh hạ cấp. | Kiểm tra client trước khi loại bỏ chế độ cũ. |
| Connected security | Chỉ ghi các trường phiên đã báo rõ khi xác minh đúng liên kết. Các mục Xác thực và Mã hóa trên giao diện chỉ phản ánh thông tin router quảng bá. PMF của phiên USB nằm trong Dữ liệu Wi-Fi. | Không dùng kết nối thành công, thất bại, DHCP, DNS, gateway hoặc IP để nâng/hạ rủi ro. Không suy sự cố từ sự kiện rời rạc. |

**PMF của router** lấy từ MFPC và MFPR. Nếu TShark không tách sẵn một trường, bộ đọc có thể lấy bit tương ứng trong RSN Capabilities (MFPC `0x0080`, MFPR `0x0040`) khi có đúng một giá trị 16 bit, một phiên bản RSN bằng 1 và bản tin không bị đánh dấu lỗi hay cắt ngắn. Trường tách sẵn mâu thuẫn với giá trị gốc sẽ được coi là chưa xác minh. Thiếu cả hai nguồn không chứng minh router tắt PMF.

**PMF của phiên USB** chỉ dùng trạng thái do máy báo khi đã xác minh đúng điểm truy cập và giữ kết nối trong lúc lấy mẫu. Trong **Căn cứ đánh giá → Dữ liệu Wi-Fi**, `true` hiển thị **Đang dùng**, `false` hiển thị **Không dùng**. Nếu thiếu trạng thái hoặc hai nguồn báo khác nhau thì hiển thị **Chưa xác minh**. Thông số phiên không được chấm đạt hay cần cải thiện và không cho biết khả năng tối đa của card.

## Điều kiện phân mức

Riêng với WPS, mức **Cao** đòi hỏi bằng chứng độc lập về sự cố nghiêm trọng, chẳng hạn xác nhận thiết bị đã đăng ký trái phép qua WPS. Bộ chấm điểm cũ trong `core` chỉ nhận xác nhận này từ bên gọi và đã bỏ khoản cộng 20 điểm cho WPS. Quy trình quét thông thường không có nhật ký quản trị router nên không thể tự xác nhận sự cố đó. Mạng mở hoặc bộ mã lỗi thời vẫn có thể dẫn tới mức **Cao** theo tiêu chí riêng. [CERT VU#723755](https://www.kb.cert.org/vuls/id/723755/) giải thích rủi ro của cơ chế PIN.

| Kịch bản | Điều kiện, khả năng và tác động trong phạm vi | Mức |
|---|---|---|
| protected_link | Profile xác thực nhất quán, mã hóa dữ liệu hiện đại ở cả hai vai trò, có hỗ trợ PMF phù hợp với chế độ bảo mật. Giả định khóa, triển khai và lựa chọn của máy khách phù hợp. Khả năng mất bảo vệ qua cơ chế mã hóa đã quan sát là thấp trong giả định này. | LOW, cần phát hiện tích cực và refs. Không yêu cầu điểm yếu. |
| legacy_option | Máy khách tương thích có thể chọn chế độ cũ bên cạnh chế độ hiện đại. Suy giảm bảo vệ phụ thuộc lựa chọn thực tế. | MEDIUM |
| legacy_group | Group cipher cũ dù pairwise có lựa chọn hiện đại. Nhược điểm áp dụng khi dùng suite nhóm đó, kể cả khi unicast hiện đại. Tác động xét riêng lưu lượng nhóm. | MEDIUM |
| wpa2_no_pmf | Đã xác nhận WPA2 với mã hóa hiện đại và MFPC=0. Dữ liệu vẫn được mã hóa, nhưng một số khung quản lý thiếu bảo vệ PMF. Kết nối có thể bị gián đoạn. | MEDIUM |
| pmf_gap | Profile cơ sở cụ thể yêu cầu bảo vệ nhưng bit đã đọc không đáp ứng. Nếu không có ngoại lệ, có khả năng thiếu bảo vệ khung quản lý liên quan hoặc vấn đề tương thích. | MEDIUM |
| open_link | Mẫu xác định Open truyền thống. Dữ liệu nhạy cảm chỉ dựa vào lớp Wi-Fi sẽ thiếu bảo mật đường truyền tại lớp đó. Bảo vệ ứng dụng có thể giảm tác động. | HIGH |
| obsolete_data | Có cipher dữ liệu lỗi thời trực tiếp, không có lựa chọn pairwise hiện đại phù hợp. Khi dùng cho dữ liệu nhạy cảm có khả năng mất đáng kể tính bí mật hoặc toàn vẹn. | HIGH |
| unresolved | Thiếu tiền đề, xung đột, nhiều kịch bản chưa thể phân xử, OWE thiếu yêu cầu danh tính, hoặc AI không đủ cơ sở chọn. | INSUFFICIENT_EVIDENCE |

Các biến thể được đọc riêng. Không ghép AKM từ biến thể này với cipher của biến thể khác. Trường mâu thuẫn được đánh dấu UNKNOWN và liệt kê ID. Khi nhiều biến thể không thống nhất về kịch bản, hệ thống từ chối phân mức. Các kết luận quan trọng có evidence_refs và knowledge_refs tại tiêu chí hoặc kịch bản. Hàng không có quan sát không được bịa ID. Kiểm tra bằng [ma trận thử](AI_EVALUATION_REPORT.md) và [mã chính sách](../processing/scoped_assessment.py).

## Mật khẩu Wi-Fi trong phiên Có kết nối

LukaSec kiểm tra cục bộ mật khẩu do người dùng cung cấp. Sau khi xác thực thành công với đúng điểm truy cập bằng PSK hoặc SAE, hồ sơ có thể chứa một trong ba kết quả ở trường `connected.connected_security.passphrase_check`. Mã bằng chứng là `connected-link`, mã kiến thức là `wifi.passphrase_policy`.

| Kết quả cơ bản | Điều kiện | Cách hiển thị |
|---|---|---|
| `below_minimum` | Dưới 12 ký tự Unicode | Cần cải thiện |
| `repeating` | Từ 12 ký tự nhưng toàn bộ giá trị lặp lại cùng một mẫu ngắn hơn | Cần cải thiện |
| `basic_checks_met` | Từ 12 ký tự, không trùng mẫu lặp toàn chuỗi | Đạt tiêu chí cơ bản |

Mốc 12 ký tự là chính sách của đồ án theo PASS-001, tách biệt với yêu cầu định dạng khóa khi kết nối. [NIST SP 800-63B-4, mục 3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html) là tài liệu tham khảo chung về độ dài và giá trị dễ đoán trong xác thực tập trung. Tiêu chí này không kiểm tra danh sách mật khẩu bị lộ, giá trị mặc định, việc dùng lại hay khả năng chống đoán thực tế.

Ứng dụng không lưu mật khẩu, mã băm, mẫu ký tự hay độ dài chính xác. Khi có bản tin quảng bá, AI nhận kết quả phân loại để chọn một khuyến nghị riêng trong `credential_action`. Bộ kiểm tra chỉ chấp nhận khuyến nghị phù hợp với kết quả này. Xếp hạng rủi ro và mức bảo vệ liên kết vẫn chỉ xét cơ chế được quảng bá. Nếu chỉ xác minh được kết nối thì hiển thị kiểm tra cục bộ, không xếp rủi ro liên kết bằng AI.

Phiên thụ động, bản nhập từ tệp, mạng mở, lần xác thực thất bại, khóa PSK thô 64 ký tự hệ 16, phiên chưa xác minh được việc dùng mật khẩu và hồ sơ cũ không có dữ liệu này đều không sinh thêm nhận định về mật khẩu. Không suy diễn từ tên chuẩn bảo mật.

Một số phiên đã xác thực nhưng hệ điều hành không trả về phương thức xác thực đã thỏa thuận (AKM). Nếu hệ thống xác minh đúng mật khẩu của hồ sơ cá nhân tạm thời và hoàn tất phiên trên đúng điểm truy cập, `personal_profile_verified` cho phép giữ kết quả kiểm tra cục bộ. Các trường AKM và giao thức chưa quan sát được vẫn giữ giá trị chưa biết. Không dùng thông số quảng bá để điền thay thông số phiên.

Khi mở hồ sơ cá nhân đã kết nối nhưng thiếu kết quả kiểm tra mật khẩu, giao diện hiển thị mục **Mật khẩu Wi-Fi** ở trạng thái chưa đánh giá. Thông báo này chỉ xuất hiện trên giao diện, không sửa bằng chứng, báo cáo AI hay mức rủi ro cũ.
