# Lab 9 — Secure RPC & KDC Authentication

## Thông tin bài nộp

- Sinh viên: **Lê Hồng Thái**
- Mã sinh viên: **N23DCCN054**
- Email trường: **n23dccn054@student.ptithcm.edu.vn**
- Đơn vị: Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông – Phân viện TP. Hồ Chí Minh
- Môn học: **INT1405 – Hệ thống Phân tán**

Đề: `lect09_security_concepts.pdf, slide 39–40 (trang PDF 45–46)` trong Htpt.zip.

## Chạy

Từ thư mục chứa file chạy, dùng Python 3.10 trở lên. Trên Windows dùng `py -m venv .venv` và thay `.venv/bin/python` bằng `.venv\Scripts\python.exe`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Mở http://127.0.0.1:5109. Ctrl+C để dừng.

## Cách hoạt động và ví dụ

Ba tiến trình TCP riêng: KDC, Client Alice, Server Bob. Chỉ KDC/Alice có Ka, chỉ KDC/Bob có Kb. KDC cấp Kab mới; khóa ở RAM và không đưa lên API trạng thái.

```text
Alice → KDC: A, B, Na
KDC → Alice: {Na, B, Kab, ticket_B}Ka
Alice → Bob: ticket_B = {A, Kab, session, expiry}Kb
Bob → Alice: {Nb, session}Kab
Alice → Bob: {Nb−1, session}Kab
Alice ↔ Bob: RPC / response được mã hóa và HMAC
```

**Bắt tay & gửi RPC**: xác minh Na, ticket, Nb−1 rồi thay đổi số dư server từ 1000 lên 1100. **Chặn replay**: gửi nguyên gói RPC đã dùng, nonce/sequence trùng nên bị từ chối và không cộng tiền lại. **Chặn sửa gói tin**: lật một bit ciphertext, giữ nguyên MAC; server từ chối HMAC trước khi giải mã. Mỗi demo dựng phiên mới để kết quả dễ đối chiếu. Có thể tự Bắt tay, Gửi RPC, Phát lại, Sửa ciphertext.

AES-256-CBC sử dụng IV ngẫu nhiên 16 byte mỗi gói và PKCS7 padding. Từ secret phiên, HMAC với nhãn khác nhau sinh hai khóa 256-bit tách biệt cho AES và HMAC; tag HMAC-SHA256 bao phủ AAD, IV và ciphertext (Encrypt-then-MAC). Phản hồi RPC cũng được mã hóa/HMAC. Server chỉ thực thi sau xác thực, HMAC hợp lệ, nonce mới và sequence tăng. Ticket có hạn 5 phút; cùng ticket không được mở lại phiên trên server.

Client state hiển thị session ID và gói ciphertext/IV/MAC, không có secret key. Server state có số dư, sequence và số gói từ chối. Reset xóa tất cả phiên và tạo lại khóa demo.

Đây là bài học giao thức đối xứng, không thay thế TLS/Kerberos triển khai thực tế. Anti-replay cache ở RAM; không mô phỏng đối thủ lấy cắp session key cũ hay bảo vệ hệ điều hành. API điều khiển chỉ phục vụ localhost.

Tài liệu thư viện: [Symmetric encryption — cryptography](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/).

## Cấu trúc

`app.py` phục vụ web và API Flask, `engine.py` chứa thuật toán của bài, `core.py` cung cấp tiện ích nền. Giao diện nằm trong `templates/` và `static/`. Có thể tải trace JSON trực tiếp từ trang web.

## Minh chứng

- [Ảnh chụp thực nghiệm](evidence/demo.png)
- [Trace bắt tay, RPC và chặn yêu cầu lặp](evidence/authenticated-rpc-trace.json)
- [Ảnh bắt tay và RPC](evidence/demo-auth.png)
- [Nhật ký console](evidence/console.txt)
