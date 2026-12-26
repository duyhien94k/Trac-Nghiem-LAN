# Dự định & gợi ý sắp làm — TracnghiemLAN 2

Cập nhật: 26/12/2026. Trạng thái: bản test đã chạy thử trên Windows thật
(luồng cơ bản thông: học sinh vào phòng, gửi đề tự khóa phòng, nộp bài,
tự luận Chờ chấm). Chưa thử cả phòng máy.

## Đã làm (bản test hiện tại)
- Ngân hàng đề: chọn thư mục, quét cây thư mục, menu sổ từng cấp
  (sâu hơn 4 cấp mở bảng chọn có tìm kiếm), dùng chung Phòng thi/Soạn đề.
- Nút Lưu đề riêng; nút Dùng đề này cho phòng thi giữ nguyên.
- Xem bài toàn bộ; bấm Chờ chấm/Đã chấm để chấm từng câu tự luận.
- Kết thúc buổi thi: lưu trữ kết quả theo ngày giờ, làm trống bảng.
- Xóa dữ liệu tạm; dọn file rác trên máy học sinh từ máy giáo viên.
- Khóa phòng chống vào muộn/mạo danh; học sinh rớt mạng vào lại được.
- Soạn đề: icon thao tác, kéo giãn/bung toàn màn hình mọi ô nội dung
  (cả phía học sinh), nhãn Trả lời A/B/C/D, thang điểm ngưỡng Đúng/Sai.
- Trả lời ngắn Linh hoạt/Nghiêm ngặt; tự luận Viết trình bày, Python,
  C++, HTML, nộp file Word/Excel/PowerPoint; bộ test báo lỗi,
  giáo viên tự cho điểm (điểm tỉ lệ test chỉ là gợi ý tham khảo).

## Dự định gần (ưu tiên)
1. Thử nghiệm phòng máy thật: 2 máy → 1 phòng → triển khai đồng loạt;
   ghi lại lỗi mạng/Firewall/thời gian nộp bài đồng loạt.
2. Đưa giao diện bản test vào bản chính sau khi test ổn.
3. Bộ cài hoàn chỉnh: biên dịch Inno Setup, tự tạo rule Firewall,
   shortcut, gỡ cài đặt sạch; đóng gói Linux (.deb/AppImage).
4. Xem đáp án sau nộp bằng mật khẩu (Server chỉ trả đáp án khi đã nộp
   và đúng mật khẩu) — hiện mật khẩu đã lưu trong đề, luồng chưa hoàn chỉnh.
5. Ảnh/công thức trong đề .docx: trích và hiển thị ảnh ở máy học sinh.

## Gợi ý tính năng (chờ báo cáo + phê duyệt mới làm)
- Tự cho điểm tự luận theo tỉ lệ test qua (hiện chỉ điểm gợi ý).
- AI hỗ trợ chấm trả lời ngắn/tự luận theo rubric, giáo viên duyệt cuối:
  cân nhắc AI offline tại máy giáo viên (Ollama + Qwen3) và/hoặc API;
  chú ý riêng tư dữ liệu học sinh.
- Khóa màn hình thi tùy chọn giáo viên bật/tắt (hiện không khóa để học
  sinh chuyển qua Word/Excel/PowerPoint làm bài).
- Nút Chạy thử mã phía học sinh trước khi nộp (Python/C++).
- Kiểm tra HTML/CSS bằng luật cấu trúc; kiểm tra file Office bằng luật
  (nội dung, định dạng, công thức Excel).
- Ký số bộ cài/file exe để tránh cảnh báo SmartScreen.
- Ôn tập: chế độ luyện tập không tính điểm từ ngân hàng đề (ý tưởng,
  bản cũ không có mục này).

## Nguyên tắc giữ nguyên
- Đáp án không xuống máy học sinh; Server chấm lại.
- Bộ test chỉ báo lỗi ở đâu, giáo viên tự cho điểm.
- Thang điểm Phần Đúng/Sai theo ngưỡng số ý đúng.
- Không khóa màn hình mặc định; tính năng mới qua báo cáo + duyệt.
