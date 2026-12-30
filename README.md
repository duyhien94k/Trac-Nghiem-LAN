# TracnghiemLAN 2 (Rust)

Viết lại từ bản VB.NET, thiết kế lại an toàn, cài đồng loạt bản mới
(không tương thích giao thức cũ).

## Khác biệt chính so với bản cũ
- Đáp án không bao giờ xuống máy học sinh; Server parse đề, xáo trộn riêng
  từng máy, chỉ gửi câu hỏi và tự chấm lại.
- Mã phòng là khóa bí mật dùng chung, không truyền dạng rõ: tìm máy chủ
  bằng HMAC proof, mọi frame TCP mã hóa ChaCha20-Poly1305 (giao thức v2,
  cài đồng loạt Server/Client mới) + counter chống replay, khóa phiên
  riêng từng học sinh. Ngân hàng đề .docx cũ vẫn đọc nguyên cú pháp cũ.
- Không truyền file theo tên từ mạng -> hết path traversal. File nộp
  được kiểm tra đuôi + cấu trúc Office, tên trên đĩa do Server sinh,
  không ghi đè, có SHA-256.
- Nộp một lần rồi khóa; Server kiểm tra hạn nộp + ân hạn cấu hình được
  (mặc định 60 giây), chống gửi trùng/đáp án trùng; giáo viên mở lại
  được từng học sinh và hệ thống ghi nhật ký kiểm toán.
- Code Python/C++ của học sinh chỉ chạy trong sandbox bubblewrap trên
  Linux (không mạng, hệ thống chỉ đọc, giới hạn tài nguyên). Không có
  sandbox thì không chạy tự động, giáo viên tự xem và cho điểm.
- Dữ liệu Server ở thư mục dữ liệu người dùng
  (Linux `~/.local/share/TracnghiemLAN/Server`,
  Windows `%APPDATA%\TracnghiemLAN\Server`); dữ liệu cũ cạnh exe
  được migration tự động, không xóa bản cũ.
- ACK/trạng thái online thật, báo danh lại không bị chặn trùng STT,
  autosave bài làm khôi phục sau crash, thu bài thủ công hoạt động,
  bảng điểm lưu bền, xuất Excel ô số.
- Bộ cài tự tạo rule Firewall (UDP 9411 + TCP 9410, Private/Domain).

## Cấu trúc
- `crates/core` — model đề, parser .docx (cú pháp cũ), chấm điểm, giao thức.
- `crates/server` — TN-Server (giáo viên), egui.
- `crates/client` — TN-Client (học sinh), egui; không khóa màn hình khi làm
  bài (học sinh chuyển qua Word/Excel/PowerPoint làm rồi quay lại tải lên).
- `installer/TracnghiemLAN2.iss` — script Inno Setup.

## Build
```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
# Windows: rustup target add x86_64-pc-windows-gnu (cần mingw-w64)
cargo build --release --target x86_64-pc-windows-gnu
```

## Định dạng đề
Giữ nguyên cú pháp bản cũ: `[PHẦN] 1..4`, `Số điểm mỗi câu đúng: x`,
`Số điểm mỗi ý đúng: a b c d`, `[BÀI] ... N câu`, `Câu 1.`, gạch chân chữ
cái đáp án đúng (phần 1/2), `ĐA: ...` (phần 3), `[MẬT KHẨU] ...`.

## Font
Be Vietnam Pro (`assets/BeVietnamPro-Regular.ttf`) được đóng gói và nạp qua
`egui::FontDefinitions` trong cả TN-Server và TN-Client; giao diện không dùng
emoji làm icon.

## Đa nền tảng (Linux-first, Windows tương thích chuyển tiếp)
- Định hướng lâu dài là Linux vì chuyển dịch sang mã nguồn mở; Windows
  vẫn build/chạy được trong giai đoạn chuyển tiếp. Chấm code tự động
  cần Linux + bubblewrap.
- `tn-core` parser đề, chấm điểm, giao thức chạy như nhau trên
  Windows/Linux; riêng sandbox chạy code là phần phụ thuộc Linux.
- Giao diện egui/eframe chạy cả Windows và Linux từ cùng một mã nguồn;
  thư mục dữ liệu tự chọn theo hệ (%APPDATA% trên Windows,
  ~/.local/share trên Linux). Không registry, không hook bàn phím.
- Build Linux: `cargo build --release` ngay trên máy Linux.
- Build Windows từ Linux: dùng zig cc làm linker cho target
  x86_64-pc-windows-gnu (xem build-windows.sh), hoặc build trực tiếp
  trên Windows bằng MSVC.
- Phần riêng theo hệ điều hành chỉ còn: bộ cài (Inno Setup cho Windows;
  Linux đóng gói .tar.gz/AppImage/.deb sau) và rule Firewall
  (Windows netsh; Linux ufw/firewalld mở UDP 9411 + TCP 9410 khi cần).

## Đã có thêm (25/12/2026)
- Form Soạn đề trong TN-Server: thêm/xóa/sắp xếp câu đủ 4 phần, nhập/xuất
  Word, kiểm tra đề báo lỗi từng câu, nháp tự lưu và khôi phục khi mở lại.
- Trả lời ngắn hai chế độ giáo viên chọn: Linh hoạt (nhiều đáp án cách nhau
  `|`, dung sai số) hoặc Nghiêm ngặt (so khớp chặt kiểu cũ).
- Tự luận theo loại giáo viên chọn: Viết trình bày (trình soạn kiểu diễn
  đàn), Python/C++/HTML (trình soạn kiểu Notepad++, số dòng, tô màu cú pháp),
  Word/Excel/PowerPoint (học sinh tải file lên, tối đa 20 MB).
- Bộ test Python/C++ chạy bài trong sandbox và **chỉ báo lỗi ở đâu**
  (test qua/rớt, mong đợi so với thực tế); điểm gợi ý theo tỉ lệ test
  chỉ tham khảo, giáo viên tự cho điểm rồi lưu mới tính vào tổng,
  chưa chấm hiện "Chờ chấm".
- Xem đáp án bằng mật khẩu `[MẬT KHẨU]` chỉ sau khi giáo viên kết thúc
  buổi thi; khóa màn hình thi là tùy chọn tương lai, mặc định tắt.
- Chế độ demo `TN_DEMO=1`: Server hiện 30 học sinh + 4 đề Tin học mẫu,
  Client mở thẳng màn hình làm bài mẫu; không kết nối/gửi bài/autosave.

## Ý tưởng tương lai (chưa làm)
- AI hỗ trợ chấm trình bày/tự luận theo rubric, giáo viên duyệt cuối;
  cân nhắc API free (Gemini/Groq/OpenRouter) hoặc mô hình offline (Qwen3).
  Phần mềm chủ yếu phục vụ kiểm tra Tin học cấp 2-3.
- Gợi ý tính năng (chưa làm): khóa màn hình thi tùy chọn cho giáo viên
  bật/tắt (fullscreen + luôn trên cùng, cảnh báo khi chuyển cửa sổ);
  hiện tại chưa cần khóa cứng.
- Gợi ý tính năng (chưa làm, cần báo cáo + duyệt trước khi triển khai):
  tự cho điểm tự luận theo tỉ lệ test qua, hoặc dùng AI chấm/gợi ý điểm.
