#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]
//! TN-Client — học sinh làm bài trắc nghiệm trong mạng LAN.
//!
//! Thiết kế lại an toàn (so với bản VB.NET cũ):
//! - Mã phòng không bao giờ gửi qua mạng; giao thức v2 mã hóa
//!   ChaCha20-Poly1305, discovery chỉ gửi bằng chứng HMAC.
//! - Đáp án đúng không nằm trên máy học sinh; Server chấm điểm.
//! - Có ACK qua kết nối TCP, ping giữ kết nối, autosave đáp án xuống đĩa
//!   để khôi phục sau crash/mất điện, nộp lại được khi mất mạng.
//! - Không ghi registry, không hook bàn phím, không khóa màn hình: cửa sổ
//!   bình thường để học sinh chuyển qua Word/Excel/PowerPoint làm bài rồi
//!   quay lại tải lên. (Khóa màn hình thi: gợi ý tính năng tương lai.)

use eframe::egui;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tn_core::{
    discover_proof, discover_reply_proof, open, random_hex, read_frame, read_frame_limited,
    room_key, seal, session_key, write_frame, Answer, AnswerKeyItem, ClientMsg, Discover,
    DiscoverReply, EssayKind, PublicQuestion, QuestionKind, Score, ServerMsg, MAX_PREAUTH_FRAME,
    TCP_PORT, UDP_PORT,
};

// ------------------------------------------------------------ kênh GUI <-> mạng

struct ConnectParams {
    room: String,
    stt: String,
    name: String,
    class: String,
}

enum GuiCmd {
    Connect(ConnectParams),
    Submit {
        submission_id: String,
        answers: Vec<Answer>,
    },
    RequestAnswers(String),
    /// ACK đã dọn file tạm (removed = số file đã xóa) để thread mạng gửi
    /// ClientMsg::Cleaned với counter/HMAC đúng thứ tự như mọi frame khác.
    Cleaned {
        removed: usize,
    },
    Disconnect,
}

enum NetEvent {
    Status(String),
    Connected {
        session: String,
    },
    Exam {
        questions: Vec<PublicQuestion>,
        duration_secs: u64,
        start_at_unix: u64,
    },
    CollectNow,
    /// Giáo viên ra lệnh dọn file rác (autosave.json + *.tmp của app).
    CleanTemp,
    Result(Score),
    Answers(Vec<AnswerKeyItem>),
    Reopened,
    ServerError(String),
    Disconnected(String),
}

// ------------------------------------------------------------ autosave

#[derive(Serialize, Deserialize, Default)]
struct Autosave {
    session: String,
    /// Vân tay bộ câu hỏi: khôi phục được cả khi phiên mới (mở lại app).
    fingerprint: u64,
    stt: String,
    name: String,
    class: String,
    answers: BTreeMap<usize, Vec<String>>,
}

fn data_dir() -> std::path::PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(std::path::PathBuf::from)
    } else {
        std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share"))
    };
    base.unwrap_or_else(std::env::temp_dir)
        .join("TracnghiemLAN")
}

fn autosave_path() -> std::path::PathBuf {
    data_dir().join("autosave.json")
}

fn load_autosave() -> Option<Autosave> {
    let data = std::fs::read(autosave_path()).ok()?;
    serde_json::from_slice(&data).ok()
}

fn save_autosave(save: &Autosave) {
    let dir = data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let Ok(data) = serde_json::to_vec(save) else {
        return;
    };
    let tmp = dir.join("autosave.json.tmp");
    if std::fs::write(&tmp, data).is_ok() {
        let _ = std::fs::rename(&tmp, autosave_path());
    }
}

fn clear_autosave() {
    let _ = std::fs::remove_file(autosave_path());
}

/// Dọn file rác trong ĐÚNG một thư mục (thư mục dữ liệu của chính app):
/// chỉ xóa file thường nằm trực tiếp trong `dir` có tên `autosave.json`
/// hoặc đuôi `.tmp`. TUYỆT ĐỐI không đệ quy thư mục con, không theo
/// symlink, không đụng bất kỳ file/thư mục nào khác. Trả về số file đã
/// xóa được; thư mục không tồn tại/không đọc được thì trả 0.
/// Hàm thuần theo đường dẫn để unit test được với thư mục tạm.
fn clean_temp_files_in(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        // Chỉ file thường trực tiếp trong dir: thư mục con (kể cả tên
        // *.tmp) và symlink đều bị bỏ qua, không bao giờ xóa đệ quy.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if (name == "autosave.json" || name.ends_with(".tmp"))
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Dọn file rác trong thư mục dữ liệu của app
/// (%APPDATA%\TracnghiemLAN trên Windows, ~/.local/share/TracnghiemLAN
/// trên Linux). Chỉ gọi khi nhận lệnh CleanTemp thật từ máy giáo viên;
/// chế độ demo không gọi hàm này.
fn clean_temp_files() -> usize {
    clean_temp_files_in(&data_dir())
}

fn fingerprint(questions: &[PublicQuestion]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for q in questions {
        q.id.hash(&mut h);
        q.text.hash(&mut h);
        q.choices.hash(&mut h);
    }
    h.finish()
}

// ------------------------------------------------------------ file nộp / mã

const MAX_FILE_BYTES: u64 = 20 * 1024 * 1024;

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Đáp án file có dạng "FILE:<tên file>:<base64>".
/// Autosave chỉ giữ "FILE:<tên file>:" (base64 rỗng) để không phình file lưu.
fn parse_file_answer(v: &str) -> Option<(&str, &str)> {
    let rest = v.strip_prefix("FILE:")?;
    let (name, b64) = rest.split_once(':')?;
    Some((name, b64))
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn essay_kind_label(kind: EssayKind) -> &'static str {
    match kind {
        EssayKind::Text => "Tự luận · Viết trình bày",
        EssayKind::Python => "Tự luận · Viết mã Python",
        EssayKind::Cpp => "Tự luận · Viết mã C++",
        EssayKind::Html => "Tự luận · Viết mã HTML",
        EssayKind::WordFile => "Tự luận · Nộp file Word (.docx)",
        EssayKind::ExcelFile => "Tự luận · Nộp file Excel (.xlsx)",
        EssayKind::PowerPointFile => "Tự luận · Nộp file PowerPoint (.pptx)",
    }
}

fn char_to_byte(text: &str, char_idx: usize) -> usize {
    text.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

fn byte_to_char(text: &str, byte_idx: usize) -> usize {
    text[..byte_idx.min(text.len())].chars().count()
}

/// Vị trí (dòng, cột) 1-based của con trỏ ký tự `char_idx`.
fn cursor_line_col(text: &str, char_idx: usize) -> (usize, usize) {
    let byte_idx = char_to_byte(text, char_idx);
    let before = &text[..byte_idx];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    (line, col)
}

// ------------------------------------------------------------ trình soạn trình bày

#[derive(Clone, Copy, PartialEq)]
enum FormatAction {
    Bold,
    Italic,
    Underline,
    BulletList,
    NumberedList,
    Paragraph,
}

/// Áp dụng định dạng markdown nhẹ lên vùng chọn hiện tại của ô soạn trình bày.
/// Trả về true nếu nội dung thay đổi.
fn apply_format(ui: &egui::Ui, id: egui::Id, text: &mut String, action: FormatAction) -> bool {
    let mut state = egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
    let total_chars = text.chars().count();
    let (sel_start, sel_end) = state
        .cursor
        .char_range()
        .map(|r| {
            let a = r.primary.index.min(total_chars);
            let b = r.secondary.index.min(total_chars);
            (a.min(b), a.max(b))
        })
        .unwrap_or((total_chars, total_chars));
    let start = char_to_byte(text, sel_start);
    let end = char_to_byte(text, sel_end);

    let (new_cursor_start, new_cursor_end) = match action {
        FormatAction::Bold | FormatAction::Italic | FormatAction::Underline => {
            let marker = match action {
                FormatAction::Bold => "**",
                FormatAction::Italic => "*",
                _ => "__",
            };
            if sel_start == sel_end {
                let placeholder = "văn bản";
                text.insert_str(start, &format!("{marker}{placeholder}{marker}"));
                let inner_start = sel_start + marker.chars().count();
                (inner_start, inner_start + placeholder.chars().count())
            } else {
                let selected = text[start..end].to_string();
                text.replace_range(start..end, &format!("{marker}{selected}{marker}"));
                let inner_start = sel_start + marker.chars().count();
                (inner_start, inner_start + (sel_end - sel_start))
            }
        }
        FormatAction::BulletList | FormatAction::NumberedList => {
            // Mở rộng vùng chọn ra trọn các dòng chạm vào.
            let line_start = text[..start].rfind('\n').map(|p| p + 1).unwrap_or(0);
            let line_end = if end > start && text[..end].ends_with('\n') {
                end - 1
            } else {
                text[end..]
                    .find('\n')
                    .map(|p| end + p)
                    .unwrap_or(text.len())
            };
            let block = text[line_start..line_end].to_string();
            let lines: Vec<&str> = block.split('\n').collect();
            let all_bulleted = action == FormatAction::BulletList
                && lines.iter().all(|l| l.trim_start().starts_with("- "));
            let mut new_lines: Vec<String> = Vec::with_capacity(lines.len());
            for (i, line) in lines.iter().enumerate() {
                if all_bulleted {
                    let trimmed = line.trim_start();
                    let indent_len = line.len() - trimmed.len();
                    new_lines.push(format!("{}{}", &line[..indent_len], &trimmed[2..]));
                } else if action == FormatAction::BulletList {
                    new_lines.push(format!("- {line}"));
                } else {
                    new_lines.push(format!("{}. {line}", i + 1));
                }
            }
            let new_block = new_lines.join("\n");
            let delta_chars = new_block.chars().count() as isize - block.chars().count() as isize;
            text.replace_range(line_start..line_end, &new_block);
            let new_end = (byte_to_char(text, line_start + new_block.len())) as isize;
            let _ = delta_chars;
            (byte_to_char(text, line_start), new_end.max(0) as usize)
        }
        FormatAction::Paragraph => {
            let before = &text[..start];
            let insert = if before.is_empty() || before.ends_with("\n\n") {
                ""
            } else if before.ends_with('\n') {
                "\n"
            } else {
                "\n\n"
            };
            text.insert_str(start, insert);
            let pos = sel_start + insert.chars().count();
            (pos, pos)
        }
    };

    state
        .cursor
        .set_char_range(Some(egui::text::CCursorRange::two(
            egui::text::CCursor::new(new_cursor_start),
            egui::text::CCursor::new(new_cursor_end),
        )));
    state.store(ui.ctx(), id);
    ui.memory_mut(|m| m.request_focus(id));
    true
}

fn toolbar_button(ui: &mut egui::Ui, label: &str, tooltip: &str) -> bool {
    ui.add(
        egui::Button::new(egui::RichText::new(label).size(13.5).strong().color(TEXT))
            .fill(BG)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(7.0)
            .min_size(egui::vec2(0.0, 32.0)),
    )
    .on_hover_text(tooltip)
    .clicked()
}

/// Nút icon bung toàn màn hình, vẽ bằng nét để không phụ thuộc glyph font
/// (cùng kiểu với bản test phía Server).
fn expand_icon_button(ui: &mut egui::Ui, tooltip: &str) -> bool {
    let resp = ui.add_sized(
        egui::vec2(28.0, 28.0),
        egui::Button::new("")
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(8.0),
    );
    let c = resp.rect.center();
    let col = if resp.hovered() { INDIGO } else { TEXT };
    let s = egui::Stroke::new(1.8_f32, col);
    let pt = ui.painter();
    pt.line_segment(
        [
            egui::pos2(c.x - 5.0, c.y + 5.0),
            egui::pos2(c.x + 5.0, c.y - 5.0),
        ],
        s,
    );
    pt.line_segment(
        [
            egui::pos2(c.x + 0.5, c.y - 5.0),
            egui::pos2(c.x + 5.0, c.y - 5.0),
        ],
        s,
    );
    pt.line_segment(
        [
            egui::pos2(c.x + 5.0, c.y - 0.5),
            egui::pos2(c.x + 5.0, c.y - 5.0),
        ],
        s,
    );
    pt.line_segment(
        [
            egui::pos2(c.x - 5.0, c.y + 0.5),
            egui::pos2(c.x - 5.0, c.y + 5.0),
        ],
        s,
    );
    pt.line_segment(
        [
            egui::pos2(c.x - 0.5, c.y + 5.0),
            egui::pos2(c.x - 5.0, c.y + 5.0),
        ],
        s,
    );
    resp.on_hover_text(tooltip).clicked()
}

/// Hàng tiêu đề cao cố định 28px: nhãn căn trái, icon bung (nếu có) căn
/// phải — mọi thẻ câu hỏi thẳng hàng dù có icon hay không.
/// Trả về true khi bấm icon bung.
fn header_row(
    ui: &mut egui::Ui,
    label: &str,
    label_color: egui::Color32,
    expand_tooltip: Option<&str>,
) -> bool {
    let mut clicked = false;
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        egui::vec2(width, 28.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.label(
                egui::RichText::new(label)
                    .size(12.5)
                    .strong()
                    .color(label_color),
            );
            if let Some(tooltip) = expand_tooltip {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    clicked = expand_icon_button(ui, tooltip);
                });
            }
        },
    );
    clicked
}

/// Tay nắm kéo giãn chiều cao ô bài làm: thanh nắm nhỏ căn giữa ngay dưới ô,
/// kéo lên/xuống để đổi `height` (kẹp trong [min_h, max_h]).
fn height_drag_handle(ui: &mut egui::Ui, qid: usize, height: &mut f32, min_h: f32, max_h: f32) {
    let width = ui.available_width();
    let old_spacing = ui.spacing().item_spacing;
    ui.spacing_mut().item_spacing.y = 2.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 14.0), egui::Sense::hover());
    ui.spacing_mut().item_spacing = old_spacing;
    let resp = ui.interact(
        rect,
        egui::Id::new(("height-drag", qid)),
        egui::Sense::drag(),
    );
    if resp.dragged() {
        *height = (*height + resp.drag_delta().y).clamp(min_h, max_h);
    }
    if resp.hovered() || resp.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    let col = if resp.hovered() || resp.dragged() {
        INDIGO
    } else {
        BORDER
    };
    let pill = egui::Rect::from_center_size(rect.center(), egui::vec2(52.0, 5.0));
    ui.painter()
        .rect_filled(pill, egui::Rounding::same(2.5), col);
    resp.on_hover_text("Kéo lên/xuống để giãn chiều cao ô bài làm");
}

/// Số hàng chữ vừa trong chiều cao ô `height` (đã trừ lề dọc của ô soạn).
fn rows_for_height(height: f32, row_height: f32, margin_y: f32) -> usize {
    (((height - margin_y) / row_height).floor() as i32).max(1) as usize
}

/// Câu hỏi đủ dài để đáng có icon bung xem toàn màn hình (chỉ đọc).
fn is_long_question(q: &PublicQuestion) -> bool {
    q.text.chars().count() > 160
        || q.text.contains('\n')
        || q.choices.iter().map(|c| c.chars().count()).sum::<usize>() > 320
}

/// Id ô soạn bài làm của một câu (bản trong thẻ / bản bung toàn màn hình
/// dùng id khác nhau để không tranh con trỏ, nội dung vẫn là một).
fn answer_editor_id(q: &PublicQuestion, expanded: bool) -> egui::Id {
    match q.kind {
        QuestionKind::Short => egui::Id::new(("short-answer-editor", q.id, expanded)),
        QuestionKind::Essay => match q.essay_kind {
            EssayKind::Python | EssayKind::Cpp | EssayKind::Html => {
                egui::Id::new(("code-editor", q.id, expanded))
            }
            _ => egui::Id::new(("essay-text-editor", q.id, expanded)),
        },
        _ => egui::Id::new(("answer-editor", q.id, expanded)),
    }
}

/// Chép trạng thái con trỏ/vùng chọn giữa ô trong thẻ và ô bung toàn màn
/// hình để học sinh soạn tiếp đúng chỗ đang viết.
fn copy_editor_state(ctx: &egui::Context, from: egui::Id, to: egui::Id) {
    if let Some(state) = egui::text_edit::TextEditState::load(ctx, from) {
        state.store(ctx, to);
    }
}

/// Trình soạn viết trình bày kiểu diễn đàn: thanh công cụ định dạng markdown
/// nhẹ, ô viết cao thoáng, đếm từ/ký tự. `height` là chiều cao ô viết
/// (kéo giãn được bằng tay nắm dưới ô; trong modal bung thì lấp đầy modal).
fn essay_text_editor(
    ui: &mut egui::Ui,
    qid: usize,
    text: &mut String,
    height: &mut f32,
    expanded: bool,
) -> bool {
    let id = egui::Id::new(("essay-text-editor", qid, expanded));
    let mut changed = false;

    egui::Frame::default()
        .fill(BG)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(8.0, 6.0))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                if toolbar_button(ui, "B  Đậm", "Bôi đậm vùng chọn (**văn bản**)") {
                    changed |= apply_format(ui, id, text, FormatAction::Bold);
                }
                if toolbar_button(ui, "I  Nghiêng", "In nghiêng vùng chọn (*văn bản*)") {
                    changed |= apply_format(ui, id, text, FormatAction::Italic);
                }
                if toolbar_button(ui, "U  Gạch chân", "Gạch chân vùng chọn (__văn bản__)")
                {
                    changed |= apply_format(ui, id, text, FormatAction::Underline);
                }
                if toolbar_button(ui, "•  Danh sách", "Danh sách gạch đầu dòng") {
                    changed |= apply_format(ui, id, text, FormatAction::BulletList);
                }
                if toolbar_button(ui, "1.  Đánh số", "Danh sách đánh số") {
                    changed |= apply_format(ui, id, text, FormatAction::NumberedList);
                }
                if toolbar_button(ui, "¶  Xuống đoạn", "Bắt đầu đoạn mới") {
                    changed |= apply_format(ui, id, text, FormatAction::Paragraph);
                }
            });
        });
    ui.add_space(8.0);

    // Ô viết cuộn trong chiều cao đã chọn: kéo tay nắm để giãn/thu,
    // bài dài hơn ô thì cuộn bên trong thay vì đẩy dài cả thẻ câu hỏi.
    let box_h = *height;
    let row_height = ui.fonts(|f| f.row_height(&egui::FontId::proportional(15.0)));
    let rows = rows_for_height(box_h, row_height, 20.0).max(3);
    egui::ScrollArea::vertical()
        .id_salt(("essay-scroll", qid, expanded))
        .max_height(box_h)
        // ScrollArea lồng trong vùng cuộn chính dễ bị sụp chiều cao khi thẻ
        // nằm dưới màn hình; min_scrolled_height giữ đúng chiều cao ô.
        .min_scrolled_height(box_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let output = egui::TextEdit::multiline(text)
                .id(id)
                .desired_rows(rows)
                .desired_width(f32::INFINITY)
                .hint_text("Viết bài trình bày tại đây. Bôi đen chữ rồi bấm Đậm/Nghiêng/Gạch chân để định dạng.")
                .text_color(TEXT)
                .margin(egui::Margin::symmetric(12.0, 10.0))
                .show(ui);
            changed |= output.response.changed();
        });
    if !expanded {
        height_drag_handle(ui, qid, height, 90.0, 900.0);
    }

    let words = text.split_whitespace().count();
    let chars = text.chars().count();
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{words} từ · {chars} ký tự"))
                .size(12.5)
                .color(MUTED),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new("Định dạng lưu dạng **đậm** · *nghiêng* · __gạch chân__")
                    .size(12.5)
                    .color(MUTED),
            );
        });
    });
    changed
}

/// Ô trả lời ngắn: mặc định một hàng, kéo giãn chiều cao / bung toàn màn
/// hình được như các ô bài làm khác. Vẫn là đáp án một dòng — Enter hoặc
/// dán nhiều dòng sẽ thành khoảng trắng để không lệch chấm điểm.
fn short_answer_editor(
    ui: &mut egui::Ui,
    qid: usize,
    text: &mut String,
    height: &mut f32,
    expanded: bool,
) -> bool {
    let id = egui::Id::new(("short-answer-editor", qid, expanded));
    let box_h = *height;
    let row_height = ui.fonts(|f| f.row_height(&egui::FontId::proportional(15.0)));
    let rows = rows_for_height(box_h, row_height, 20.0);
    let mut changed = false;
    egui::ScrollArea::vertical()
        .id_salt(("short-scroll", qid, expanded))
        .max_height(box_h)
        // ScrollArea lồng trong vùng cuộn chính dễ bị sụp chiều cao khi thẻ
        // nằm dưới màn hình; min_scrolled_height giữ đúng chiều cao ô.
        .min_scrolled_height(box_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let output = egui::TextEdit::multiline(text)
                .id(id)
                .desired_rows(rows)
                .desired_width(f32::INFINITY)
                .hint_text("Nhập đáp án ngắn")
                .text_color(TEXT)
                .margin(egui::Margin::symmetric(12.0, 10.0))
                .show(ui);
            changed = output.response.changed();
        });
    if changed && (text.contains('\n') || text.contains('\r')) {
        *text = text.replace(['\n', '\r'], " ");
    }
    if !expanded {
        height_drag_handle(ui, qid, height, 44.0, 400.0);
    }
    changed
}

// ------------------------------------------------------------ tô màu cú pháp

const SYN_KEYWORD: egui::Color32 = egui::Color32::from_rgb(0x7C, 0x3A, 0xED);
const SYN_STRING: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x94, 0x88);
const SYN_NUMBER: egui::Color32 = egui::Color32::from_rgb(0xD9, 0x77, 0x06);
const SYN_COMMENT: egui::Color32 = egui::Color32::from_rgb(0x9C, 0xA3, 0xAF);
const SYN_TAG: egui::Color32 = egui::Color32::from_rgb(0x25, 0x63, 0xEB);

fn is_keyword(kind: EssayKind, word: &str) -> bool {
    match kind {
        EssayKind::Python => matches!(
            word,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
                | "print"
                | "input"
                | "len"
                | "range"
                | "int"
                | "float"
                | "str"
                | "list"
                | "dict"
                | "set"
                | "tuple"
                | "bool"
        ),
        EssayKind::Cpp => matches!(
            word,
            "alignas"
                | "alignof"
                | "and"
                | "auto"
                | "bool"
                | "break"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "constexpr"
                | "continue"
                | "default"
                | "delete"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "explicit"
                | "extern"
                | "false"
                | "float"
                | "for"
                | "friend"
                | "goto"
                | "if"
                | "inline"
                | "int"
                | "long"
                | "mutable"
                | "namespace"
                | "new"
                | "noexcept"
                | "nullptr"
                | "operator"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "short"
                | "signed"
                | "sizeof"
                | "static"
                | "struct"
                | "switch"
                | "template"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "typedef"
                | "typename"
                | "union"
                | "unsigned"
                | "using"
                | "virtual"
                | "void"
                | "volatile"
                | "while"
                | "include"
                | "define"
                | "cout"
                | "cin"
                | "endl"
                | "string"
                | "vector"
                | "std"
        ),
        _ => false,
    }
}

/// Chia mã thành các đoạn (byte_range, màu, nghiêng) phủ kín toàn bộ văn bản,
/// không bỏ sót byte nào để con trỏ/chọn chữ không bị lệch.
fn highlight_sections(
    kind: EssayKind,
    text: &str,
) -> Vec<(std::ops::Range<usize>, egui::Color32, bool)> {
    let bytes = text.as_bytes();
    let mut sections: Vec<(std::ops::Range<usize>, egui::Color32, bool)> = Vec::new();
    let push = |range: std::ops::Range<usize>,
                color: egui::Color32,
                italics: bool,
                sections: &mut Vec<(std::ops::Range<usize>, egui::Color32, bool)>| {
        if range.is_empty() {
            return;
        }
        if let Some(last) = sections.last_mut() {
            if last.0.end == range.start && last.1 == color && last.2 == italics {
                last.0.end = range.end;
                return;
            }
        }
        sections.push((range, color, italics));
    };

    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &text[i..];
        let c = rest.chars().next().unwrap();

        // Chú thích
        let comment_len = match kind {
            EssayKind::Python if c == '#' => Some(rest.find('\n').unwrap_or(rest.len())),
            EssayKind::Cpp if rest.starts_with("//") => Some(rest.find('\n').unwrap_or(rest.len())),
            EssayKind::Cpp if rest.starts_with("/*") => {
                Some(rest[2..].find("*/").map(|p| p + 4).unwrap_or(rest.len()))
            }
            EssayKind::Html if rest.starts_with("<!--") => {
                Some(rest[4..].find("-->").map(|p| p + 7).unwrap_or(rest.len()))
            }
            _ => None,
        };
        if let Some(len) = comment_len {
            push(i..i + len, SYN_COMMENT, true, &mut sections);
            i += len;
            continue;
        }

        // Chuỗi (kể cả chuỗi ba dấu nháy của Python)
        if c == '"' || c == '\'' {
            let triple = kind == EssayKind::Python
                && (rest.starts_with("\"\"\"") || rest.starts_with("'''"));
            let len = if triple {
                let delim = &rest[..3];
                rest[3..].find(delim).map(|p| p + 6).unwrap_or(rest.len())
            } else {
                let mut j = c.len_utf8();
                let mut escaped = false;
                while j < rest.len() {
                    let ch = rest[j..].chars().next().unwrap();
                    if ch == '\n' && kind != EssayKind::Html {
                        break;
                    }
                    j += ch.len_utf8();
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' && kind != EssayKind::Html {
                        escaped = true;
                    } else if ch == c {
                        break;
                    }
                }
                j
            };
            push(i..i + len, SYN_STRING, false, &mut sections);
            i += len;
            continue;
        }

        // Thẻ HTML: <ten-the thuoc-tinh="...">
        if kind == EssayKind::Html && c == '<' {
            let mut j = 1usize;
            if rest[j..].starts_with('/') || rest[j..].starts_with('!') {
                j += 1;
            }
            let name_start = j;
            while j < rest.len() {
                let ch = rest[j..].chars().next().unwrap();
                if ch.is_alphanumeric() || ch == '-' {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            if j > name_start {
                push(i..i + name_start, SYN_TAG, false, &mut sections);
                push(i + name_start..i + j, SYN_TAG, false, &mut sections);
                i += j;
                continue;
            }
            push(i..i + 1, SYN_TAG, false, &mut sections);
            i += 1;
            continue;
        }
        if kind == EssayKind::Html && c == '>' {
            push(i..i + 1, SYN_TAG, false, &mut sections);
            i += 1;
            continue;
        }

        // Số
        if c.is_ascii_digit() {
            let mut j = 0usize;
            let mut seen_dot = false;
            while j < rest.len() {
                let ch = rest.as_bytes()[j] as char;
                if ch.is_ascii_digit() || ch == '_' {
                    j += 1;
                } else if ch == '.'
                    && !seen_dot
                    && rest[j + 1..]
                        .chars()
                        .next()
                        .is_some_and(|n| n.is_ascii_digit())
                {
                    seen_dot = true;
                    j += 1;
                } else if (ch == 'e' || ch == 'E')
                    && rest[j + 1..]
                        .chars()
                        .next()
                        .is_some_and(|n| n.is_ascii_digit() || n == '+' || n == '-')
                {
                    j += 1;
                    if matches!(rest.as_bytes().get(j), Some(b'+') | Some(b'-')) {
                        j += 1;
                    }
                } else {
                    break;
                }
            }
            push(i..i + j, SYN_NUMBER, false, &mut sections);
            i += j;
            continue;
        }

        // Từ khóa / tên thuộc tính HTML / định danh thường
        if c.is_alphabetic() || c == '_' {
            let mut j = 0usize;
            while j < rest.len() {
                let ch = rest[j..].chars().next().unwrap();
                if ch.is_alphanumeric() || ch == '_' || (kind == EssayKind::Html && ch == '-') {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            let word = &rest[..j];
            let color = if is_keyword(kind, word) {
                SYN_KEYWORD
            } else if kind == EssayKind::Html && rest[j..].trim_start().starts_with('=') {
                SYN_NUMBER
            } else {
                TEXT
            };
            push(i..i + j, color, false, &mut sections);
            i += j;
            continue;
        }

        // Ký tự còn lại (dấu câu, khoảng trắng, tiếng Việt trong chú thích...)
        let len = c.len_utf8();
        push(i..i + len, TEXT, false, &mut sections);
        i += len;
    }
    if sections.is_empty() {
        sections.push((0..0, TEXT, false));
    }
    sections
}

fn highlighted_job(kind: EssayKind, text: &str, wrap_width: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob {
        text: text.to_string(),
        wrap: egui::text::TextWrapping {
            max_width: wrap_width,
            ..Default::default()
        },
        break_on_newline: true,
        ..Default::default()
    };
    for (range, color, italics) in highlight_sections(kind, text) {
        job.sections.push(egui::text::LayoutSection {
            leading_space: 0.0,
            byte_range: range,
            format: egui::TextFormat {
                font_id: egui::FontId::monospace(14.0),
                color,
                italics,
                ..Default::default()
            },
        });
    }
    job
}

/// Cặp đóng tương ứng của ký tự mở ngoặc/nháy.
fn closing_pair(c: char) -> Option<char> {
    match c {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '"' => Some('"'),
        '\'' => Some('\''),
        _ => None,
    }
}

/// Trình soạn mã kiểu Notepad++: cột số dòng thẳng hàng (kể cả dòng bị ngắt
/// do dài), tô màu cú pháp, Tab 4 khoảng trắng, Enter giữ thụt lề (thêm một
/// cấp sau dấu ':'/'{' của Python/C++), tự đóng ngoặc/nháy, hiện dòng/cột.
/// `height` là chiều cao vùng soạn (kéo giãn được; mã dài hơn thì cuộn
/// bên trong, số dòng cuộn cùng mã). Dùng lại nguyên vẹn trong modal bung
/// toàn màn hình nên số dòng/tô màu giữ nguyên ở đó.
fn code_editor(
    ui: &mut egui::Ui,
    qid: usize,
    kind: EssayKind,
    text: &mut String,
    hint: &str,
    height: &mut f32,
    expanded: bool,
) -> bool {
    let id = egui::Id::new(("code-editor", qid, expanded));
    let focused = ui.memory(|m| m.has_focus(id));

    // Chặn Tab/Enter và ký tự mở/đóng ngoặc trước khi TextEdit xử lý,
    // để tự chèn cặp đóng và giữ thụt lề.
    let mut tab = false;
    let mut enter = false;
    let mut pair_insert: Option<char> = None;
    let mut skip_closing: Option<char> = None;
    if focused {
        tab = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab));
        enter = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
        let cursor_char = egui::text_edit::TextEditState::load(ui.ctx(), id)
            .and_then(|s| s.cursor.char_range())
            .map(|r| r.primary.index);
        ui.input_mut(|i| {
            let mut kept = Vec::with_capacity(i.events.len());
            for event in i.events.drain(..) {
                let mut consumed = false;
                if pair_insert.is_none() && skip_closing.is_none() {
                    if let egui::Event::Text(s) = &event {
                        let mut chars = s.chars();
                        if let (Some(c), None) = (chars.next(), chars.next()) {
                            // Dấu nháy đơn giữa một từ (don't) là dấu lược, không tự đóng.
                            let prev_is_word = cursor_char
                                .and_then(|idx| idx.checked_sub(1))
                                .and_then(|idx| text.chars().nth(idx))
                                .is_some_and(|p| p.is_alphanumeric() || p == '_');
                            if closing_pair(c).is_some() && !(c == '\'' && prev_is_word) {
                                // Gõ nháy đóng khi ngay sau con trỏ đã có nháy đóng:
                                // bước qua thay vì chèn trùng.
                                let next_char = cursor_char.and_then(|idx| text.chars().nth(idx));
                                if (c == '"' || c == '\'') && next_char == Some(c) {
                                    skip_closing = Some(c);
                                } else {
                                    pair_insert = Some(c);
                                }
                                consumed = true;
                            } else if matches!(c, ')' | ']' | '}') {
                                let next_char = cursor_char.and_then(|idx| text.chars().nth(idx));
                                if next_char == Some(c) {
                                    skip_closing = Some(c);
                                    consumed = true;
                                }
                            }
                        }
                    }
                }
                if !consumed {
                    kept.push(event);
                }
            }
            i.events = kept;
        });
    }

    // Bề rộng: cột số dòng cố định + ô soạn phần còn lại.
    let total_width = ui.available_width();
    let line_count = text.matches('\n').count() + 1;
    let gutter_width = if line_count >= 1000 {
        52.0
    } else if line_count >= 100 {
        44.0
    } else {
        36.0
    };
    let editor_width = (total_width - gutter_width).max(120.0);
    let margin = egui::Margin::symmetric(12.0, 10.0);
    let wrap_width = (editor_width - margin.sum().x).max(24.0);
    let row_height = ui.fonts(|f| f.row_height(&egui::FontId::monospace(14.0)));

    // Bố cục trước để biết mỗi dòng logic chiếm mấy hàng hiển thị (dòng dài
    // bị ngắt) — số dòng nhờ vậy luôn thẳng với mã.
    let pre_galley = ui.fonts(|f| f.layout_job(highlighted_job(kind, text, wrap_width)));
    let visual_rows = pre_galley.rows.len().max(1);
    let box_h = *height;
    let min_rows = rows_for_height(box_h, row_height, margin.sum().y).max(3);
    let editor_height = (visual_rows.max(min_rows) as f32) * row_height + margin.sum().y;

    let cursor_before = egui::text_edit::TextEditState::load(ui.ctx(), id)
        .and_then(|s| s.cursor.char_range())
        .map(|r| r.primary.index.min(text.chars().count()))
        .unwrap_or(0);
    let (cursor_line, _) = cursor_line_col(text, cursor_before);

    let mut output_holder: Option<egui::text_edit::TextEditOutput> = None;
    egui::ScrollArea::vertical()
        .id_salt(("code-scroll", qid, expanded))
        .max_height(box_h)
        // ScrollArea lồng trong vùng cuộn chính dễ bị sụp chiều cao khi thẻ
        // nằm dưới màn hình; min_scrolled_height giữ đúng chiều cao ô.
        .min_scrolled_height(box_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);

                // Cột số dòng
                let (gutter_rect, _) = ui.allocate_exact_size(
                    egui::vec2(gutter_width, editor_height),
                    egui::Sense::hover(),
                );
                let painter = ui.painter_at(gutter_rect);
                painter.rect(
                    gutter_rect,
                    egui::Rounding {
                        nw: 10.0,
                        ne: 0.0,
                        sw: 10.0,
                        se: 0.0,
                    },
                    BG,
                    egui::Stroke::new(1.0_f32, BORDER),
                );
                let mut logical_line = 1usize;
                for (row_idx, row) in pre_galley.rows.iter().enumerate() {
                    let y = gutter_rect.top() + margin.top + row.rect.top();
                    if row_idx == 0 || pre_galley.rows[row_idx - 1].ends_with_newline {
                        if logical_line == cursor_line && focused {
                            let hl = egui::Rect::from_min_size(
                                egui::pos2(gutter_rect.left() + 1.0, y),
                                egui::vec2(gutter_width - 2.0, row_height),
                            );
                            painter.rect_filled(hl, egui::Rounding::same(4.0), SELECTED_BG);
                        }
                        painter.text(
                            egui::pos2(gutter_rect.right() - 8.0, y + row_height / 2.0),
                            egui::Align2::RIGHT_CENTER,
                            logical_line.to_string(),
                            egui::FontId::monospace(12.5),
                            if logical_line == cursor_line && focused {
                                INDIGO_DARK
                            } else {
                                MUTED
                            },
                        );
                        logical_line += 1;
                    }
                }
                // Ô soạn mã
                let mut layouter = |ui: &egui::Ui, s: &str, wrap: f32| {
                    ui.fonts(|f| f.layout_job(highlighted_job(kind, s, wrap)))
                };
                let output = egui::TextEdit::multiline(text)
                    .id(id)
                    .code_editor()
                    .desired_rows(min_rows)
                    .desired_width(editor_width)
                    .hint_text(hint)
                    .text_color(TEXT)
                    .margin(margin)
                    .layouter(&mut layouter)
                    .show(ui);
                output_holder = Some(output);
            });
        });
    if !expanded {
        height_drag_handle(ui, qid, height, 90.0, 900.0);
    }

    let mut output = output_holder.expect("code editor output");
    let mut changed = output.response.changed();
    let mut cursor_now = output
        .state
        .cursor
        .char_range()
        .map(|r| r.primary.index)
        .unwrap_or(0);

    // Xử lý Tab / Enter / tự đóng ngoặc sau khi TextEdit đã cập nhật con trỏ.
    if tab || enter || pair_insert.is_some() || skip_closing.is_some() {
        if let Some(range) = output.state.cursor.char_range() {
            let total = text.chars().count();
            let primary = range.primary.index.min(total);
            let secondary = range.secondary.index.min(total);
            let (sel_start, sel_end) = (primary.min(secondary), primary.max(secondary));

            if skip_closing.is_some() {
                let pos = (primary + 1).min(total);
                output
                    .state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(
                        egui::text::CCursor::new(pos),
                    )));
            } else if let Some(open) = pair_insert {
                let close = closing_pair(open).unwrap();
                if sel_start != sel_end {
                    // Bọc vùng chọn trong cặp ngoặc/nháy.
                    let start_b = char_to_byte(text, sel_start);
                    let end_b = char_to_byte(text, sel_end);
                    let selected = text[start_b..end_b].to_string();
                    text.replace_range(start_b..end_b, &format!("{open}{selected}{close}"));
                    output
                        .state
                        .cursor
                        .set_char_range(Some(egui::text::CCursorRange::two(
                            egui::text::CCursor::new(sel_start + 1),
                            egui::text::CCursor::new(sel_end + 1),
                        )));
                } else {
                    let byte_idx = char_to_byte(text, primary);
                    text.insert_str(byte_idx, &format!("{open}{close}"));
                    output
                        .state
                        .cursor
                        .set_char_range(Some(egui::text::CCursorRange::one(
                            egui::text::CCursor::new(primary + 1),
                        )));
                }
                changed = true;
            } else {
                // Tab / Enter: thay vùng chọn (nếu có) như gõ ký tự thường.
                let start_b = char_to_byte(text, sel_start);
                let end_b = char_to_byte(text, sel_end);
                let insert = if tab {
                    "    ".to_string()
                } else {
                    let line_start = text[..start_b].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    let mut indent: String = text[line_start..start_b]
                        .chars()
                        .take_while(|c| *c == ' ' || *c == '\t')
                        .collect();
                    let trimmed = text[line_start..start_b].trim_end();
                    if (kind == EssayKind::Python && trimmed.ends_with(':'))
                        || (kind == EssayKind::Cpp && trimmed.ends_with('{'))
                        || (kind == EssayKind::Html
                            && trimmed.ends_with('>')
                            && !trimmed.ends_with("/>"))
                    {
                        indent.push_str("    ");
                    }
                    format!("\n{indent}")
                };
                text.replace_range(start_b..end_b, &insert);
                let pos = sel_start + insert.chars().count();
                output
                    .state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(
                        egui::text::CCursor::new(pos),
                    )));
                changed = true;
            }
            cursor_now = output
                .state
                .cursor
                .char_range()
                .map(|r| r.primary.index)
                .unwrap_or(0);
            output.state.store(ui.ctx(), id);
        }
    }

    // Thanh trạng thái: dòng/cột con trỏ + tổng số dòng.
    let cursor_now = cursor_now.min(text.chars().count());
    let (line, col) = cursor_line_col(text, cursor_now);
    let total_lines = text.matches('\n').count() + 1;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("Dòng {line}, Cột {col} · {total_lines} dòng"))
                .size(12.5)
                .color(MUTED),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new("Tab = thụt lề · ngoặc/nháy tự đóng")
                    .size(12.5)
                    .color(MUTED),
            );
        });
    });
    changed
}

// ------------------------------------------------------------ thread mạng

fn discover(key: &[u8; 32]) -> Result<SocketAddr, String> {
    let sock = UdpSocket::bind(("0.0.0.0", 0)).map_err(|e| format!("Không mở được UDP: {e}"))?;
    sock.set_broadcast(true).ok();
    for attempt in 1..=3 {
        let nonce = random_hex(16);
        let msg = Discover {
            proof: discover_proof(key, &nonce),
            nonce: nonce.clone(),
        };
        let data = serde_json::to_vec(&msg).unwrap();
        sock.send_to(&data, ("255.255.255.255", UDP_PORT))
            .map_err(|e| format!("Không gửi được tín hiệu tìm máy giáo viên: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 2048];
        while let Some(remain) = deadline.checked_duration_since(Instant::now()) {
            sock.set_read_timeout(Some(remain)).ok();
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if let Ok(reply) = serde_json::from_slice::<DiscoverReply>(&buf[..n]) {
                        if reply.proof == discover_reply_proof(key, &nonce) {
                            let port = if reply.tcp_port == 0 {
                                TCP_PORT
                            } else {
                                reply.tcp_port
                            };
                            return Ok(SocketAddr::new(src.ip(), port));
                        }
                        // Máy trả lời nhưng sai mã phòng: chờ tiếp tới hết hạn.
                    }
                }
                Err(_) => break,
            }
        }
        let _ = attempt;
    }
    Err(
        "Không tìm thấy máy giáo viên. Kiểm tra: máy giáo viên đã mở chưa, \
         hai máy có cùng mạng LAN không, mã phòng có đúng không, \
         tường lửa có chặn chương trình không."
            .into(),
    )
}

/// Bắt tay: frame đầu tiên dùng room_key chứa Hello, nhận Welcome{session},
/// sau đó mọi frame dùng session_key. Trả về (stream, session, session_key,
/// counter gửi tiếp theo).
fn handshake(
    addr: SocketAddr,
    key: &[u8; 32],
    p: &ConnectParams,
) -> Result<(TcpStream, String, [u8; 32], u64), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("Không kết nối được tới máy giáo viên ({addr}): {e}"))?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();

    let hello = ClientMsg::Hello {
        stt: p.stt.clone(),
        name: p.name.clone(),
        class: p.class.clone(),
    };
    let payload = serde_json::to_string(&hello).unwrap();
    write_frame(&mut stream, &seal(key, 1, &payload))
        .map_err(|e| format!("Gửi thông tin báo danh thất bại: {e}"))?;

    let frame = read_frame_limited(&mut stream, MAX_PREAUTH_FRAME)
        .map_err(|e| format!("Máy giáo viên không phản hồi báo danh: {e}"))?;
    let payload = open(key, &frame, 0)
        .ok_or("Phản hồi của máy giáo viên không xác thực được (sai mã phòng?)")?;
    let session = match serde_json::from_str::<ServerMsg>(&payload) {
        Ok(ServerMsg::Welcome { session }) => session,
        Ok(ServerMsg::Error { message }) => return Err(message),
        _ => return Err("Máy giáo viên trả lời không đúng định dạng.".into()),
    };
    stream.set_read_timeout(Some(Duration::from_secs(180))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let skey = session_key(key, &session);
    Ok((stream, session, skey, 2))
}

fn reader_loop(
    mut stream: TcpStream,
    skey: [u8; 32],
    tx: Sender<NetEvent>,
    alive: Arc<AtomicBool>,
) {
    // Counter phía Server reset theo khóa phiên mới nên bắt đầu từ 0.
    let mut last_counter: u64 = 0;
    loop {
        match read_frame(&mut stream) {
            Ok(frame) => {
                let Some(payload) = open(&skey, &frame, last_counter) else {
                    let _ = tx.send(NetEvent::Disconnected(
                        "Nhận được dữ liệu không xác thực từ mạng, đã ngắt kết nối.".into(),
                    ));
                    break;
                };
                last_counter = frame.counter;
                match serde_json::from_str::<ServerMsg>(&payload) {
                    Ok(ServerMsg::Exam {
                        questions,
                        duration_secs,
                        start_at_unix,
                    }) => {
                        let _ = tx.send(NetEvent::Exam {
                            questions,
                            duration_secs,
                            start_at_unix,
                        });
                    }
                    Ok(ServerMsg::CollectNow) => {
                        let _ = tx.send(NetEvent::CollectNow);
                    }
                    Ok(ServerMsg::CleanTemp) => {
                        let _ = tx.send(NetEvent::CleanTemp);
                    }
                    Ok(ServerMsg::Result { score }) => {
                        let _ = tx.send(NetEvent::Result(score));
                    }
                    Ok(ServerMsg::Answers { items }) => {
                        let _ = tx.send(NetEvent::Answers(items));
                    }
                    Ok(ServerMsg::Reopened) => {
                        let _ = tx.send(NetEvent::Reopened);
                    }
                    Ok(ServerMsg::Error { message }) => {
                        let _ = tx.send(NetEvent::ServerError(message));
                    }
                    // Pong/Welcome thừa và message lạ từ server bản mới
                    // hơn (Unknown): bỏ qua frame, giữ nguyên kết nối.
                    // Frame đã qua kiểm HMAC/chống replay ở trên và
                    // last_counter đã cập nhật nên không mở lỗ replay.
                    Ok(ServerMsg::Pong)
                    | Ok(ServerMsg::Welcome { .. })
                    | Ok(ServerMsg::Unknown) => {}
                    // Payload không parse được (định dạng tương lai):
                    // bỏ qua frame thay vì ngắt kết nối.
                    Err(_) => {}
                }
            }
            Err(e) => {
                let _ = tx.send(NetEvent::Disconnected(format!(
                    "Mất kết nối tới máy giáo viên: {e}"
                )));
                break;
            }
        }
    }
    alive.store(false, Ordering::SeqCst);
}

fn net_loop(cmd_rx: Receiver<GuiCmd>, evt_tx: Sender<NetEvent>) {
    loop {
        // Chờ lệnh kết nối (bỏ qua Submit/Disconnect khi chưa kết nối;
        // GUI giữ pending_submit và gửi lại sau khi kết nối thành công).
        let params = loop {
            match cmd_rx.recv() {
                Ok(GuiCmd::Connect(p)) => break p,
                Ok(_) => continue,
                Err(_) => return,
            }
        };

        let key = room_key(&params.room);
        let _ = evt_tx.send(NetEvent::Status(
            "Đang tìm máy giáo viên trong mạng LAN…".into(),
        ));
        let addr = match discover(&key) {
            Ok(a) => a,
            Err(e) => {
                let _ = evt_tx.send(NetEvent::Disconnected(e));
                continue;
            }
        };
        let _ = evt_tx.send(NetEvent::Status(format!(
            "Đã thấy máy giáo viên tại {}, đang báo danh…",
            addr.ip()
        )));
        let (mut stream, session, skey, mut counter) = match handshake(addr, &key, &params) {
            Ok(v) => v,
            Err(e) => {
                let _ = evt_tx.send(NetEvent::Disconnected(e));
                continue;
            }
        };

        let alive = Arc::new(AtomicBool::new(true));
        match stream.try_clone() {
            Ok(read_half) => {
                let tx = evt_tx.clone();
                let alive2 = alive.clone();
                std::thread::spawn(move || reader_loop(read_half, skey, tx, alive2));
            }
            Err(e) => {
                let _ = evt_tx.send(NetEvent::Disconnected(format!("Lỗi kết nối: {e}")));
                continue;
            }
        }
        let _ = evt_tx.send(NetEvent::Connected { session });

        // Vòng ghi: ping mỗi 5 giây, nhận lệnh nộp bài từ GUI.
        let mut last_ping = Instant::now();
        'connected: loop {
            if !alive.load(Ordering::SeqCst) {
                break 'connected;
            }
            match cmd_rx.recv_timeout(Duration::from_millis(400)) {
                Ok(GuiCmd::Submit {
                    submission_id,
                    answers,
                }) => {
                    let payload = serde_json::to_string(&ClientMsg::Submit {
                        submission_id,
                        answers,
                    })
                    .unwrap();
                    if write_frame(&mut stream, &seal(&skey, counter, &payload)).is_err() {
                        let _ = evt_tx.send(NetEvent::Disconnected(
                            "Gửi bài nộp thất bại do mất kết nối. Bài làm vẫn được lưu trên máy này, hãy kết nối lại để nộp lại."
                                .into(),
                        ));
                        break 'connected;
                    }
                    counter += 1;
                }
                Ok(GuiCmd::RequestAnswers(password)) => {
                    let payload =
                        serde_json::to_string(&ClientMsg::RequestAnswers { password }).unwrap();
                    if write_frame(&mut stream, &seal(&skey, counter, &payload)).is_err() {
                        let _ = evt_tx.send(NetEvent::Disconnected(
                            "Mất kết nối tới máy giáo viên.".into(),
                        ));
                        break 'connected;
                    }
                    counter += 1;
                }
                Ok(GuiCmd::Cleaned { removed }) => {
                    let payload = serde_json::to_string(&ClientMsg::Cleaned { removed }).unwrap();
                    if write_frame(&mut stream, &seal(&skey, counter, &payload)).is_err() {
                        let _ = evt_tx.send(NetEvent::Disconnected(
                            "Mất kết nối tới máy giáo viên.".into(),
                        ));
                        break 'connected;
                    }
                    counter += 1;
                }
                Ok(GuiCmd::Disconnect) => {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    break 'connected;
                }
                Ok(GuiCmd::Connect(_)) => {
                    // GUI chỉ gửi Connect khi chưa kết nối; bỏ qua cho an toàn.
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            if last_ping.elapsed() >= Duration::from_secs(5) {
                last_ping = Instant::now();
                let payload = serde_json::to_string(&ClientMsg::Ping).unwrap();
                if write_frame(&mut stream, &seal(&skey, counter, &payload)).is_err() {
                    let _ = evt_tx.send(NetEvent::Disconnected(
                        "Mất kết nối tới máy giáo viên.".into(),
                    ));
                    break 'connected;
                }
                counter += 1;
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

// ------------------------------------------------------------ giao diện

// ------------------------------------------------------------ theme

const BG: egui::Color32 = egui::Color32::from_rgb(0xF4, 0xF6, 0xFB);
const CARD: egui::Color32 = egui::Color32::WHITE;
const BORDER: egui::Color32 = egui::Color32::from_rgb(0xE5, 0xE9, 0xF2);
const INDIGO: egui::Color32 = egui::Color32::from_rgb(0x4F, 0x46, 0xE5);
const INDIGO_DARK: egui::Color32 = egui::Color32::from_rgb(0x43, 0x38, 0xCA);
const TEAL: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x94, 0x88);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0x1F, 0x29, 0x37);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x6B, 0x72, 0x80);
const SELECTED_BG: egui::Color32 = egui::Color32::from_rgb(0xEE, 0xF2, 0xFF);
const RED: egui::Color32 = egui::Color32::from_rgb(0xDC, 0x26, 0x26);
const RED_BG: egui::Color32 = egui::Color32::from_rgb(0xFE, 0xF2, 0xF2);
const RED_BORDER: egui::Color32 = egui::Color32::from_rgb(0xFE, 0xCA, 0xCA);

fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(16.0, 10.0);
    style.spacing.interact_size.y = 36.0;
    style.spacing.window_margin = egui::Margin::same(20.0);
    use egui::{FontFamily::Proportional, FontId, TextStyle};
    style.text_styles = [
        (TextStyle::Heading, FontId::new(24.0, Proportional)),
        (TextStyle::Body, FontId::new(15.0, Proportional)),
        (TextStyle::Button, FontId::new(15.0, Proportional)),
        (TextStyle::Small, FontId::new(12.5, Proportional)),
        (
            TextStyle::Monospace,
            FontId::new(14.0, egui::FontFamily::Monospace),
        ),
    ]
    .into();

    let mut v = egui::Visuals::light();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.faint_bg_color = BG;
    v.extreme_bg_color = CARD;
    v.code_bg_color = BG;
    v.hyperlink_color = INDIGO;
    v.selection.bg_fill = SELECTED_BG;
    v.selection.stroke = egui::Stroke::new(1.0_f32, INDIGO);
    v.window_rounding = egui::Rounding::same(16.0);
    v.window_stroke = egui::Stroke::new(1.0_f32, BORDER);
    v.menu_rounding = egui::Rounding::same(12.0);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = CARD;
    w.noninteractive.weak_bg_fill = CARD;
    w.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.noninteractive.rounding = egui::Rounding::same(10.0);
    w.inactive.bg_fill = CARD;
    w.inactive.weak_bg_fill = CARD;
    w.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.inactive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.inactive.rounding = egui::Rounding::same(8.0);
    w.hovered.bg_fill = SELECTED_BG;
    w.hovered.weak_bg_fill = SELECTED_BG;
    w.hovered.bg_stroke = egui::Stroke::new(1.0_f32, INDIGO);
    w.hovered.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.hovered.rounding = egui::Rounding::same(8.0);
    w.active.bg_fill = SELECTED_BG;
    w.active.weak_bg_fill = SELECTED_BG;
    w.active.bg_stroke = egui::Stroke::new(1.5_f32, INDIGO);
    w.active.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.active.rounding = egui::Rounding::same(8.0);
    w.open.bg_fill = CARD;
    w.open.weak_bg_fill = CARD;
    w.open.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.open.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.open.rounding = egui::Rounding::same(8.0);
    style.visuals = v;
    ctx.set_style(style);
}

fn card_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .rounding(16.0)
        .inner_margin(egui::Margin::symmetric(28.0, 24.0))
}

fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool, width: f32) -> bool {
    let fill = if enabled {
        INDIGO
    } else {
        egui::Color32::from_rgb(0xC7, 0xD2, 0xFE)
    };
    ui.add_enabled(
        enabled,
        egui::Button::new(
            egui::RichText::new(text)
                .size(15.0)
                .strong()
                .color(egui::Color32::WHITE),
        )
        .fill(fill)
        .stroke(egui::Stroke::NONE)
        .rounding(8.0)
        .min_size(egui::vec2(width, 44.0)),
    )
    .clicked()
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> bool {
    ui.add(
        egui::Button::new(egui::RichText::new(text).size(15.0).strong().color(TEAL))
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, TEAL))
            .rounding(8.0)
            .min_size(egui::vec2(0.0, 40.0)),
    )
    .clicked()
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(egui::RichText::new(label).size(12.5).strong().color(MUTED));
    ui.add_space(2.0);
    let width = ui.available_width();
    ui.add_sized(
        [width, 42.0],
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .text_color(TEXT)
            .margin(egui::Margin::symmetric(12.0, 10.0)),
    );
    ui.add_space(6.0);
}

fn error_banner(ui: &mut egui::Ui, err: &str) {
    egui::Frame::default()
        .fill(RED_BG)
        .stroke(egui::Stroke::new(1.0_f32, RED_BORDER))
        .rounding(12.0)
        .inner_margin(egui::Margin::symmetric(16.0, 12.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(err).size(14.0).color(RED));
        });
    ui.add_space(12.0);
}

/// Thẻ căn giữa theo chiều ngang, rộng tối đa `max_width`.
fn centered_card(ui: &mut egui::Ui, max_width: f32, add: impl FnOnce(&mut egui::Ui)) {
    let avail = ui.available_width();
    let width = max_width.min(avail);
    ui.horizontal(|ui| {
        ui.add_space(((avail - width) / 2.0).max(0.0));
        ui.allocate_ui_with_layout(
            egui::vec2(width, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(width);
                card_frame().show(ui, add);
            },
        );
    });
}

/// Hàng lựa chọn bấm được: badge chữ cái + nội dung, viền, nền khi đã chọn.
fn choice_row(ui: &mut egui::Ui, letter: &str, text: &str, selected: bool) -> bool {
    let width = ui.available_width();
    let font = egui::FontId::proportional(15.0);
    let galley = ui
        .painter()
        .layout(text.to_string(), font, TEXT, (width - 76.0).max(80.0));
    let height = (galley.size().y + 24.0).max(48.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    let painter = ui.painter();
    let fill = if selected {
        SELECTED_BG
    } else if resp.hovered() {
        BG
    } else {
        CARD
    };
    let stroke = if selected {
        egui::Stroke::new(1.5_f32, INDIGO)
    } else {
        egui::Stroke::new(1.0_f32, BORDER)
    };
    painter.rect(rect, egui::Rounding::same(12.0), fill, stroke);
    let center = egui::pos2(rect.left() + 28.0, rect.center().y);
    painter.circle_filled(center, 15.0, if selected { INDIGO } else { SELECTED_BG });
    painter.text(
        center,
        egui::Align2::CENTER_CENTER,
        letter,
        egui::FontId::proportional(14.0),
        if selected {
            egui::Color32::WHITE
        } else {
            INDIGO_DARK
        },
    );
    painter.galley(
        egui::pos2(rect.left() + 56.0, rect.center().y - galley.size().y / 2.0),
        galley,
        TEXT,
    );
    resp.clicked()
}

fn pill_button(ui: &mut egui::Ui, text: &str, selected: bool, color: egui::Color32) -> bool {
    let (fill, fg, stroke) = if selected {
        (
            color,
            egui::Color32::WHITE,
            egui::Stroke::new(1.0_f32, color),
        )
    } else {
        (CARD, MUTED, egui::Stroke::new(1.0_f32, BORDER))
    };
    ui.add(
        egui::Button::new(egui::RichText::new(text).size(14.0).strong().color(fg))
            .fill(fill)
            .stroke(stroke)
            .rounding(10.0)
            .min_size(egui::vec2(84.0, 38.0)),
    )
    .clicked()
}

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Login,
    Connecting,
    WaitingExam,
    Exam,
    Result,
}

/// Ô đang bung gần toàn màn hình: soạn bài làm của một câu, hoặc xem
/// nội dung câu hỏi dài (chỉ đọc).
#[derive(PartialEq, Clone, Copy)]
enum ExpandedView {
    Answer(usize),
    Question(usize),
}

struct App {
    room: String,
    stt: String,
    name: String,
    class: String,
    phase: Phase,
    connected: bool,
    status: String,
    error: Option<String>,
    session: Option<String>,
    questions: Vec<PublicQuestion>,
    answers: BTreeMap<usize, Vec<String>>,
    deadline_unix: Option<u64>,
    confirm_submit: bool,
    /// Đã bấm nộp (hoặc bị thu bài/hết giờ) nhưng chưa nhận Result.
    pending_submit: bool,
    /// ID lần nộp hiện tại: giữ nguyên khi gửi lại do mất mạng để Server
    /// nhận diện trùng; giáo viên mở lại thì sinh ID mới.
    submission_id: Option<String>,
    answer_password: String,
    answer_key: Option<Vec<AnswerKeyItem>>,
    score: Option<Score>,
    last_saved_json: String,
    /// Chế độ demo TN_DEMO=1: dữ liệu mẫu, không kết nối/gửi bài/autosave.
    demo: bool,
    demo_scroll_target: Option<usize>,
    demo_scroll_frames: u8,
    /// Chiều cao ô bài làm học sinh đã kéo giãn (theo id câu hỏi).
    editor_heights: BTreeMap<usize, f32>,
    /// Modal bung toàn màn hình đang mở (nếu có).
    expanded: Option<ExpandedView>,
    cmd_tx: Sender<GuiCmd>,
    evt_rx: Receiver<NetEvent>,
}

impl App {
    fn new() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (evt_tx, evt_rx) = mpsc::channel();
        std::thread::spawn(move || net_loop(cmd_rx, evt_tx));

        if std::env::var("TN_DEMO").map(|v| v == "1").unwrap_or(false) {
            return Self::demo(cmd_tx, evt_rx);
        }

        // Điền sẵn thông tin học sinh từ lần làm bài trước (nếu có autosave).
        let old = load_autosave();
        let (stt, name, class) = match &old {
            Some(s) => (s.stt.clone(), s.name.clone(), s.class.clone()),
            None => Default::default(),
        };
        App {
            room: String::new(),
            stt,
            name,
            class,
            phase: Phase::Login,
            connected: false,
            status: String::new(),
            error: None,
            session: None,
            questions: Vec::new(),
            answers: BTreeMap::new(),
            deadline_unix: None,
            confirm_submit: false,
            pending_submit: false,
            submission_id: None,
            answer_password: String::new(),
            answer_key: None,
            score: None,
            last_saved_json: String::new(),
            demo: false,
            demo_scroll_target: None,
            demo_scroll_frames: 0,
            editor_heights: BTreeMap::new(),
            expanded: None,
            cmd_tx,
            evt_rx,
        }
    }

    /// Demo giao diện làm bài (TN_DEMO=1): học sinh mẫu, đề Tin học gồm
    /// trắc nghiệm/Đúng-Sai/ngắn và 4 câu tự luận đủ loại, điền sẵn bài mẫu.
    /// TN_DEMO_ESSAY=text|python|html|excel để cuộn thẳng tới câu đó;
    /// TN_DEMO_EXPAND=text|python|html|short|question để mở sẵn modal bung.
    fn demo(cmd_tx: Sender<GuiCmd>, evt_rx: Receiver<NetEvent>) -> Self {
        fn q(
            id: usize,
            part: u8,
            kind: QuestionKind,
            text: &str,
            choices: &[&str],
            points: f64,
            essay_kind: EssayKind,
        ) -> PublicQuestion {
            PublicQuestion {
                id,
                part,
                kind,
                text: text.into(),
                choices: choices.iter().map(|s| s.to_string()).collect(),
                points,
                essay_kind,
            }
        }
        let questions = vec![
            q(1, 1, QuestionKind::Single,
              "Thiết bị nào sau đây là bộ nhớ trong của máy tính?",
              &["Ổ cứng SSD", "RAM", "USB", "Thẻ nhớ"], 0.25, EssayKind::Text),
            q(2, 1, QuestionKind::Single,
              "Trong Python, lệnh nào dùng để in dữ liệu ra màn hình?",
              &["input()", "print()", "len()", "type()"], 0.25, EssayKind::Text),
            q(3, 2, QuestionKind::TrueFalse,
              "Xét các nhận định sau về mạng máy tính:",
              &["Mạng LAN kết nối các máy trong phạm vi hẹp như phòng học.",
                "Internet là mạng toàn cầu kết nối nhiều mạng với nhau.",
                "Địa chỉ IP dùng để định danh thiết bị trên mạng.",
                "Wi-Fi truyền dữ liệu bằng cáp quang."],
              1.0, EssayKind::Text),
            q(4, 3, QuestionKind::Short,
              "Kết quả của biểu thức Python 7 // 2 là bao nhiêu?",
              &[], 0.5, EssayKind::Text),
            q(5, 3, QuestionKind::Short,
              "Hàm Python dùng để đọc dữ liệu từ bàn phím tên là gì?",
              &[], 0.5, EssayKind::Text),
            q(6, 4, QuestionKind::Essay,
              "So sánh RAM và ROM: nêu vai trò, khả năng lưu trữ khi mất điện và ví dụ ứng dụng của mỗi loại.",
              &[], 2.0, EssayKind::Text),
            q(7, 4, QuestionKind::Essay,
              "Viết chương trình Python đọc số nguyên n từ bàn phím và in ra tổng 1 + 2 + ... + n.\nYêu cầu: dùng vòng lặp for để cộng dồn; nếu n <= 0 thì in ra 0; kết quả in trên một dòng duy nhất, không kèm chữ giải thích.",
              &[], 2.0, EssayKind::Python),
            q(8, 4, QuestionKind::Essay,
              "Tạo trang HTML giới thiệu bản thân gồm tiêu đề, đoạn văn và danh sách sở thích.",
              &[], 2.0, EssayKind::Html),
            q(9, 4, QuestionKind::Essay,
              "Tạo bảng điểm trong Excel gồm cột Họ tên, Toán, Văn, Tin; tính điểm trung bình bằng công thức và xếp loại bằng hàm IF. Lưu file rồi tải bài lên.",
              &[], 2.0, EssayKind::ExcelFile),
        ];
        let mut answers: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        answers.insert(1, vec!["B".into()]);
        answers.insert(2, vec!["B".into()]);
        answers.insert(3, vec!["Đ".into(), "Đ".into(), "Đ".into(), "S".into()]);
        answers.insert(4, vec!["3".into()]);
        answers.insert(5, vec!["input".into()]);
        answers.insert(6, vec![
            "**RAM** là bộ nhớ truy cập ngẫu nhiên, dùng lưu dữ liệu và chương trình đang chạy. Khi tắt máy, dữ liệu trong RAM bị mất.\n\n**ROM** là bộ nhớ chỉ đọc, lưu chương trình khởi động của máy. Dữ liệu trong ROM vẫn còn khi mất điện.\n\n- RAM: mở ứng dụng, chạy chương trình.\n- ROM: lưu firmware, chương trình khởi động.".into()]);
        answers.insert(7, vec![
            "# Tính tổng 1 + 2 + ... + n\nn = int(input(\"Nhập n: \"))\ntong = 0\nfor i in range(1, n + 1):\n    tong += i\nprint(tong)".into()]);
        answers.insert(8, vec![
            "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n    <meta charset=\"UTF-8\">\n    <title>Giới thiệu bản thân</title>\n</head>\n<body>\n    <h1>Nguyễn Văn An</h1>\n    <p>Em học lớp 10A1, thích môn Tin học.</p>\n    <h2>Sở thích</h2>\n    <ul>\n        <li>Lập trình Python</li>\n        <li>Đọc sách</li>\n        <li>Chơi bóng đá</li>\n    </ul>\n</body>\n</html>".into()]);
        answers.insert(
            9,
            vec![format!(
                "FILE:BangDiem.xlsx:{}",
                base64_encode(&vec![0u8; 18 * 1024])
            )],
        );
        let target = match std::env::var("TN_DEMO_ESSAY").unwrap_or_default().as_str() {
            "short" => Some(4),
            "python" => Some(7),
            "html" => Some(8),
            "excel" => Some(9),
            _ => Some(6),
        };
        // TN_DEMO_EXPAND=text|python|html|short|question: mở sẵn modal bung
        // toàn màn hình của ô bài làm / nội dung câu hỏi dài để chụp demo.
        let expanded = match std::env::var("TN_DEMO_EXPAND").unwrap_or_default().as_str() {
            "text" => Some(ExpandedView::Answer(6)),
            "python" => Some(ExpandedView::Answer(7)),
            "html" => Some(ExpandedView::Answer(8)),
            "short" => Some(ExpandedView::Answer(4)),
            "question" => Some(ExpandedView::Question(7)),
            _ => None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        App {
            room: "PhongTH".into(),
            stt: "1".into(),
            name: "Nguyễn Văn An".into(),
            class: "10A1".into(),
            phase: Phase::Exam,
            connected: true,
            status: "Demo giao diện làm bài".into(),
            error: None,
            session: None,
            questions,
            answers,
            deadline_unix: Some(now + 45 * 60),
            confirm_submit: false,
            pending_submit: false,
            submission_id: None,
            answer_password: String::new(),
            answer_key: None,
            score: None,
            last_saved_json: String::new(),
            demo: true,
            demo_scroll_target: target,
            demo_scroll_frames: 30,
            editor_heights: BTreeMap::new(),
            expanded,
            cmd_tx,
            evt_rx,
        }
    }

    fn connect(&mut self) {
        self.error = None;
        self.phase = Phase::Connecting;
        self.status = "Đang kết nối…".into();
        let _ = self.cmd_tx.send(GuiCmd::Connect(ConnectParams {
            room: self.room.trim().to_string(),
            stt: self.stt.trim().to_string(),
            name: self.name.trim().to_string(),
            class: self.class.trim().to_string(),
        }));
    }

    fn collect_answers(&self) -> Vec<Answer> {
        self.questions
            .iter()
            .map(|q| Answer {
                question_id: q.id,
                values: self.answers.get(&q.id).cloned().unwrap_or_default(),
            })
            .collect()
    }

    fn submit_cmd(&mut self) -> GuiCmd {
        let id = self
            .submission_id
            .get_or_insert_with(|| random_hex(16))
            .clone();
        GuiCmd::Submit {
            submission_id: id,
            answers: self.collect_answers(),
        }
    }

    fn do_submit(&mut self) {
        if self.demo {
            self.confirm_submit = false;
            self.status = "Demo: bài mẫu không được gửi đi.".into();
            return;
        }
        self.pending_submit = true;
        self.confirm_submit = false;
        if self.connected {
            let cmd = self.submit_cmd();
            let _ = self.cmd_tx.send(cmd);
            self.status = "Đã gửi bài, đang chờ máy giáo viên chấm…".into();
        } else {
            self.error = Some(
                "Chưa có kết nối nên bài chưa gửi được. Bài làm đã lưu trên máy, hãy bấm Kết nối lại — bài sẽ tự gửi lại."
                    .into(),
            );
        }
    }

    fn answered_count(&self) -> usize {
        self.questions
            .iter()
            .filter(|q| {
                self.answers
                    .get(&q.id)
                    .map(|v| {
                        v.iter().any(|s| {
                            !s.trim().is_empty()
                                && parse_file_answer(s)
                                    .map(|(_, b64)| !b64.is_empty())
                                    .unwrap_or(true)
                        })
                    })
                    .unwrap_or(false)
            })
            .count()
    }

    fn autosave_if_changed(&mut self) {
        if self.demo || self.phase != Phase::Exam || self.questions.is_empty() {
            return;
        }
        // Autosave không lưu nội dung file nộp (chỉ tên file) để tránh phình.
        let stripped: BTreeMap<usize, Vec<String>> = self
            .answers
            .iter()
            .map(|(id, vals)| {
                (
                    *id,
                    vals.iter()
                        .map(|v| match parse_file_answer(v) {
                            Some((name, _)) => format!("FILE:{name}:"),
                            None => v.clone(),
                        })
                        .collect(),
                )
            })
            .collect();
        let Ok(json) = serde_json::to_string(&stripped) else {
            return;
        };
        if json == self.last_saved_json {
            return;
        }
        self.last_saved_json = json;
        save_autosave(&Autosave {
            session: self.session.clone().unwrap_or_default(),
            fingerprint: fingerprint(&self.questions),
            stt: self.stt.trim().to_string(),
            name: self.name.trim().to_string(),
            class: self.class.trim().to_string(),
            answers: stripped,
        });
    }

    fn handle_events(&mut self, _ctx: &egui::Context) {
        while let Ok(evt) = self.evt_rx.try_recv() {
            match evt {
                NetEvent::Status(s) => self.status = s,
                NetEvent::Connected { session } => {
                    self.connected = true;
                    self.session = Some(session);
                    self.error = None;
                    if self.phase == Phase::Connecting {
                        self.phase = Phase::WaitingExam;
                        self.status =
                            "Đã báo danh thành công. Chờ giáo viên gửi đề và lệnh bắt đầu…".into();
                    }
                    // Nộp lại bài còn pending sau khi kết nối lại.
                    if self.pending_submit && !self.questions.is_empty() {
                        let cmd = self.submit_cmd();
                        let _ = self.cmd_tx.send(cmd);
                        self.status = "Đã kết nối lại và gửi lại bài nộp, đang chờ kết quả…".into();
                    }
                }
                NetEvent::Exam {
                    questions,
                    duration_secs,
                    start_at_unix,
                } => {
                    // Khôi phục đáp án autosave nếu cùng phiên hoặc cùng bộ
                    // câu hỏi và cùng học sinh.
                    let fp = fingerprint(&questions);
                    if let Some(save) = load_autosave() {
                        let same_student = save.stt == self.stt.trim()
                            && save.name == self.name.trim()
                            && save.class == self.class.trim();
                        let same_exam =
                            save.fingerprint == fp || Some(&save.session) == self.session.as_ref();
                        if same_student && same_exam && !save.answers.is_empty() {
                            let need_reselect = save.answers.values().flatten().any(|v| {
                                parse_file_answer(v)
                                    .map(|(_, b64)| b64.is_empty())
                                    .unwrap_or(false)
                            });
                            self.answers = save.answers;
                            self.status = if need_reselect {
                                "Đã khôi phục bài làm đã lưu. Câu nộp file Word/Excel/PowerPoint: hãy tải lại file trước khi nộp.".into()
                            } else {
                                "Đã khôi phục bài làm đã lưu trên máy này.".into()
                            };
                        }
                    }
                    self.questions = questions;
                    if !self.pending_submit {
                        self.submission_id = None;
                        self.answer_key = None;
                        self.score = None;
                    }
                    self.deadline_unix = Some(start_at_unix + duration_secs);
                    self.phase = Phase::Exam;
                    self.error = None;
                    self.last_saved_json = String::new();
                    // Không ép fullscreen/always-on-top: học sinh cần chuyển
                    // qua Word/Excel/PowerPoint làm bài rồi quay lại tải lên.
                    if self.pending_submit {
                        let cmd = self.submit_cmd();
                        let _ = self.cmd_tx.send(cmd);
                    }
                }
                NetEvent::CollectNow => {
                    if self.phase == Phase::Exam && self.score.is_none() {
                        self.status = "Giáo viên thu bài, đang nộp bài ngay…".into();
                        self.do_submit();
                    }
                }
                NetEvent::CleanTemp => {
                    // Demo không kết nối thật nên không bao giờ nhận lệnh
                    // này; vẫn chặn cứng để demo không xóa file thật.
                    if !self.demo {
                        let removed = clean_temp_files();
                        self.status = format!(
                            "Đã dọn {removed} file tạm của chương trình theo lệnh giáo viên."
                        );
                        let _ = self.cmd_tx.send(GuiCmd::Cleaned { removed });
                    }
                }
                NetEvent::Result(score) => {
                    self.score = Some(score);
                    self.pending_submit = false;
                    self.phase = Phase::Result;
                    self.error = None;
                    clear_autosave();
                }
                NetEvent::Answers(items) => {
                    self.answer_key = Some(items);
                    self.error = None;
                    self.status = "Đáp án của đề bạn đã làm:".into();
                }
                NetEvent::Reopened => {
                    self.score = None;
                    self.pending_submit = false;
                    self.submission_id = None;
                    self.answer_key = None;
                    self.phase = Phase::Exam;
                    self.error = None;
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    self.deadline_unix = Some(now + 10 * 60);
                    self.status =
                        "Giáo viên đã mở lại bài. Bạn có thêm 10 phút để sửa và nộp lại.".into();
                }
                NetEvent::ServerError(message) => {
                    // Bài đã khóa/quá hạn: không còn chờ kết quả nữa.
                    if message.contains("đã khóa") || message.contains("quá hạn") {
                        self.pending_submit = false;
                    }
                    self.error = Some(message);
                }
                NetEvent::Disconnected(message) => {
                    self.connected = false;
                    if self.phase == Phase::Result {
                        // Đã có điểm rồi, mất kết nối không còn quan trọng.
                    } else if self.phase == Phase::Exam {
                        // Giữ nguyên màn hình làm bài + đáp án, cho kết nối lại.
                        self.error = Some(message);
                    } else {
                        self.phase = Phase::Login;
                        self.error = Some(message);
                    }
                }
            }
        }
    }

    fn remaining_secs(&self) -> Option<i64> {
        let deadline = self.deadline_unix?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        Some(deadline as i64 - now)
    }

    fn ui_login(&mut self, ui: &mut egui::Ui) {
        ui.add_space(36.0);
        let valid = [&self.room, &self.stt, &self.name, &self.class]
            .iter()
            .all(|s| !s.trim().is_empty());
        let connecting = self.phase == Phase::Connecting;
        let mut do_connect = false;
        centered_card(ui, 420.0, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new("Trắc nghiệm LAN")
                        .size(24.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(2.0);
                ui.label(egui::RichText::new("Máy học sinh").size(14.0).color(MUTED));
            });
            ui.add_space(20.0);
            field(ui, "Mã phòng", &mut self.room, "Ví dụ: PhongTH");
            field(ui, "STT / Mã máy", &mut self.stt, "Ví dụ: 12");
            field(ui, "Họ và tên", &mut self.name, "Nhập họ và tên của bạn");
            field(ui, "Lớp", &mut self.class, "Ví dụ: 12A1");
            ui.add_space(8.0);
            let width = ui.available_width();
            if primary_button(
                ui,
                if connecting {
                    "Đang kết nối…"
                } else {
                    "Sẵn sàng"
                },
                valid && !connecting,
                width,
            ) {
                do_connect = true;
            }
            if !valid {
                ui.add_space(8.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(
                            "Nhập đầy đủ mã phòng, STT, họ tên và lớp để tiếp tục.",
                        )
                        .size(12.5)
                        .color(MUTED),
                    );
                });
            }
            if connecting {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(egui::RichText::new(&self.status).size(14.0).color(MUTED));
                });
            }
        });
        if do_connect {
            self.connect();
        }
    }

    fn ui_waiting(&mut self, ui: &mut egui::Ui) {
        ui.add_space(56.0);
        centered_card(ui, 460.0, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new(format!("Xin chào {}", self.name))
                        .size(24.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(format!("Lớp {} · STT {}", self.class, self.stt))
                        .size(14.0)
                        .color(MUTED),
                );
                ui.add_space(20.0);
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 6.0, TEAL);
                    ui.label(
                        egui::RichText::new("Đã kết nối tới máy giáo viên")
                            .size(15.0)
                            .strong()
                            .color(TEAL),
                    );
                });
                ui.add_space(12.0);
                ui.spinner();
                ui.add_space(8.0);
                ui.label(egui::RichText::new(&self.status).size(14.0).color(MUTED));
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Giữ nguyên màn hình này, đề sẽ tự hiện khi giáo viên bắt đầu.",
                    )
                    .size(12.5)
                    .color(MUTED),
                );
            });
        });
    }

    fn ui_exam(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let remaining = self.remaining_secs().unwrap_or(0);
        let answered = self.answered_count();
        let total = self.questions.len();

        // Thanh trên trắng
        egui::Frame::default()
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(16.0)
            .inner_margin(egui::Margin::symmetric(20.0, 14.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(&self.name)
                                .size(16.0)
                                .strong()
                                .color(TEXT),
                        );
                        ui.label(
                            egui::RichText::new(format!("Lớp {} · STT {}", self.class, self.stt))
                                .size(12.5)
                                .color(MUTED),
                        );
                    });
                    ui.add_space(24.0);
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(format!("Đã làm {answered}/{total} câu"))
                                .size(14.0)
                                .strong()
                                .color(TEXT),
                        );
                        let frac = if total == 0 {
                            0.0
                        } else {
                            answered as f32 / total as f32
                        };
                        ui.add(egui::ProgressBar::new(frac).fill(TEAL).desired_width(180.0));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.pending_submit {
                            ui.label(egui::RichText::new("Đang nộp bài…").size(14.0).color(MUTED));
                        } else if primary_button(ui, "Nộp bài", true, 120.0) {
                            self.confirm_submit = true;
                        }
                        ui.add_space(16.0);
                        let (m, s) = (remaining.max(0) / 60, remaining.max(0) % 60);
                        let color = if remaining <= 60 { RED } else { INDIGO };
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new(format!("{m:02}:{s:02}"))
                                    .size(26.0)
                                    .strong()
                                    .color(color),
                            );
                            ui.label(
                                egui::RichText::new("thời gian còn lại")
                                    .size(12.5)
                                    .color(MUTED),
                            );
                        });
                    });
                });
            });
        ui.add_space(12.0);

        if self.demo {
            egui::Frame::default()
                .fill(CARD)
                .stroke(egui::Stroke::new(1.0_f32, BORDER))
                .rounding(12.0)
                .inner_margin(egui::Margin::symmetric(16.0, 10.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Demo tự luận:")
                                .size(14.0)
                                .strong()
                                .color(TEXT),
                        );
                        let labels = [
                            (6usize, "Viết trình bày"),
                            (7, "Python"),
                            (8, "HTML"),
                            (9, "Nộp file Excel"),
                        ];
                        let bw = ((ui.available_width() - 8.0 * 3.0) / 4.0).max(120.0);
                        for (qid, label) in labels {
                            let selected = self.demo_scroll_target == Some(qid);
                            let btn = egui::Button::new(
                                egui::RichText::new(label)
                                    .size(14.0)
                                    .strong()
                                    .color(if selected { egui::Color32::WHITE } else { TEXT }),
                            )
                            .fill(if selected { INDIGO } else { CARD })
                            .stroke(egui::Stroke::new(1.0_f32, BORDER))
                            .rounding(10.0)
                            .min_size(egui::vec2(bw, 38.0));
                            if ui.add(btn).clicked() {
                                self.demo_scroll_target = Some(qid);
                                self.demo_scroll_frames = 30;
                            }
                        }
                    });
                });
            ui.add_space(12.0);
        }

        if !self.connected {
            egui::Frame::default()
                .fill(RED_BG)
                .stroke(egui::Stroke::new(1.0_f32, RED_BORDER))
                .rounding(12.0)
                .inner_margin(egui::Margin::symmetric(16.0, 12.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(
                                "Mất kết nối tới máy giáo viên. Bài làm vẫn được lưu trên máy này.",
                            )
                            .size(14.0)
                            .color(RED),
                        );
                        if secondary_button(ui, "Kết nối lại") {
                            self.error = None;
                            self.connect();
                            self.phase = Phase::Exam;
                        }
                    });
                });
            ui.add_space(12.0);
        }

        let part_names = [
            (1u8, "Phần 1 · Trắc nghiệm một lựa chọn"),
            (2u8, "Phần 2 · Đúng / Sai"),
            (3u8, "Phần 3 · Trả lời ngắn"),
            (4u8, "Phần 4 · Tự luận"),
        ];
        // Rect thẻ đích của demo: cuộn ở cuối vùng cuộn chính (xem dưới).
        let mut demo_target_rect: Option<egui::Rect> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (part, title) in part_names {
                let qs: Vec<PublicQuestion> =
                    self.questions.iter().filter(|q| q.part == part).cloned().collect();
                if qs.is_empty() {
                    continue;
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(4.0, 22.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, egui::Rounding::same(2.0), TEAL);
                    ui.label(egui::RichText::new(title).size(16.0).strong().color(TEXT));
                    ui.label(egui::RichText::new(format!("{} câu", qs.len())).size(12.5).color(MUTED));
                });
                ui.add_space(8.0);
                for (i, q) in qs.iter().enumerate() {
                    let card_resp = card_frame().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        // Câu hỏi dài có icon bung xem toàn màn hình (chỉ đọc).
                        let expand_tip = if is_long_question(q) {
                            Some("Bung xem toàn màn hình nội dung câu hỏi (chỉ đọc)")
                        } else {
                            None
                        };
                        if header_row(ui, &format!("Câu {}", i + 1), INDIGO, expand_tip) {
                            self.expanded = Some(ExpandedView::Question(q.id));
                        }
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new(&q.text).size(15.0).color(TEXT));
                        ui.add_space(10.0);
                        match q.kind {
                            QuestionKind::Single => {
                                let cur = self.answers.get(&q.id)
                                    .and_then(|v| v.first()).cloned().unwrap_or_default();
                                for (j, choice) in q.choices.iter().enumerate() {
                                    let letter = ((b'A' + j as u8) as char).to_string();
                                    if choice_row(ui, &letter, choice, cur == letter) {
                                        self.answers.insert(q.id, vec![letter]);
                                    }
                                    ui.add_space(8.0);
                                }
                            }
                            QuestionKind::TrueFalse => {
                                let mut vals = self.answers.get(&q.id).cloned().unwrap_or_default();
                                vals.resize(q.choices.len(), String::new());
                                let mut changed = false;
                                for (j, choice) in q.choices.iter().enumerate() {
                                    let letter = ((b'a' + j as u8) as char).to_string();
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new(format!("{letter})"))
                                            .size(15.0).strong().color(INDIGO_DARK));
                                        ui.add(egui::Label::new(
                                            egui::RichText::new(choice).size(15.0).color(TEXT),
                                        ).wrap());
                                    });
                                    ui.horizontal(|ui| {
                                        ui.add_space(28.0);
                                        if pill_button(ui, "Đúng", vals[j] == "Đ", TEAL) {
                                            vals[j] = "Đ".into();
                                            changed = true;
                                        }
                                        if pill_button(ui, "Sai", vals[j] == "S", RED) {
                                            vals[j] = "S".into();
                                            changed = true;
                                        }
                                    });
                                    ui.add_space(10.0);
                                }
                                if changed {
                                    self.answers.insert(q.id, vals);
                                }
                            }
                            QuestionKind::Short => {
                                if header_row(ui, "Trả lời ngắn", TEAL,
                                    Some("Bung toàn màn hình để soạn bài làm"))
                                {
                                    self.open_expanded_answer(ui.ctx(), q);
                                }
                                ui.add_space(4.0);
                                let mut text = self.answers.get(&q.id)
                                    .and_then(|v| v.first()).cloned().unwrap_or_default();
                                let mut height = *self.editor_heights
                                    .entry(q.id).or_insert(44.0);
                                if short_answer_editor(ui, q.id, &mut text, &mut height, false) {
                                    self.answers.insert(q.id, vec![text]);
                                }
                                self.editor_heights.insert(q.id, height);
                            }
                            QuestionKind::Essay => {
                                // Câu nộp file không có ô soạn nên không có icon bung.
                                let expand_tip = match q.essay_kind {
                                    EssayKind::WordFile | EssayKind::ExcelFile
                                    | EssayKind::PowerPointFile => None,
                                    _ => Some("Bung toàn màn hình để soạn bài làm"),
                                };
                                if header_row(ui, essay_kind_label(q.essay_kind), TEAL, expand_tip) {
                                    self.open_expanded_answer(ui.ctx(), q);
                                }
                                ui.add_space(4.0);
                                match q.essay_kind {
                                    EssayKind::Python | EssayKind::Cpp | EssayKind::Html => {
                                        let mut text = self.answers.get(&q.id)
                                            .and_then(|v| v.first()).cloned().unwrap_or_default();
                                        let hint = match q.essay_kind {
                                            EssayKind::Python => "# Viết mã Python tại đây (Tab = thụt lề 4 khoảng trắng)",
                                            EssayKind::Cpp => "// Viết mã C++ tại đây (Tab = thụt lề 4 khoảng trắng)",
                                            _ => "<!-- Viết mã HTML tại đây (Tab = thụt lề 4 khoảng trắng) -->",
                                        };
                                        let mut height = *self.editor_heights
                                            .entry(q.id).or_insert(280.0);
                                        if code_editor(ui, q.id, q.essay_kind, &mut text, hint,
                                            &mut height, false)
                                        {
                                            self.answers.insert(q.id, vec![text]);
                                        }
                                        self.editor_heights.insert(q.id, height);
                                    }
                                    EssayKind::WordFile | EssayKind::ExcelFile | EssayKind::PowerPointFile => {
                                        let (ext, kind_name) = match q.essay_kind {
                                            EssayKind::WordFile => ("docx", "Word"),
                                            EssayKind::ExcelFile => ("xlsx", "Excel"),
                                            _ => ("pptx", "PowerPoint"),
                                        };
                                        let cur = self.answers.get(&q.id)
                                            .and_then(|v| v.first()).cloned().unwrap_or_default();
                                        let parsed = parse_file_answer(&cur);
                                        let has_file = matches!(parsed, Some((_, b64)) if !b64.is_empty());
                                        let needs_reselect = matches!(parsed, Some((_, b64)) if b64.is_empty());

                                        egui::Frame::default()
                                            .fill(BG)
                                            .stroke(egui::Stroke::new(1.0_f32, BORDER))
                                            .rounding(12.0)
                                            .inner_margin(egui::Margin::symmetric(16.0, 14.0))
                                            .show(ui, |ui| {
                                                match parsed {
                                                    Some((name, b64)) if !b64.is_empty() => {
                                                        let padding = b64.bytes().rev()
                                                            .take_while(|b| *b == b'=').count() as u64;
                                                        let size = (b64.len() as u64 / 4) * 3;
                                                        let size = size.saturating_sub(padding);
                                                        ui.label(egui::RichText::new(format!(
                                                            "Đã tải bài lên: {name}"))
                                                            .size(15.0).strong().color(TEXT));
                                                        ui.label(egui::RichText::new(format!(
                                                            "Dung lượng {} · File sẽ được gửi cho giáo viên khi nộp bài.",
                                                            format_size(size)))
                                                            .size(13.0).color(MUTED));
                                                    }
                                                    Some((name, _)) => {
                                                        ui.label(egui::RichText::new(format!(
                                                            "Trước đó bạn đã chọn {name}, nhưng nội dung file không được lưu tự động. Hãy tải lại file."))
                                                            .size(14.0).color(RED));
                                                    }
                                                    _ => {
                                                        ui.label(egui::RichText::new(format!(
                                                            "Làm bài bằng {kind_name} trên máy của bạn, lưu file rồi tải bài lên tại đây."))
                                                            .size(14.0).color(TEXT));
                                                        ui.label(egui::RichText::new(format!(
                                                            "Chỉ nhận file .{ext}, tối đa 20 MB."))
                                                            .size(13.0).color(MUTED));
                                                    }
                                                }
                                                ui.add_space(10.0);
                                                ui.horizontal(|ui| {
                                                    let upload_label = if has_file || needs_reselect {
                                                        format!("Chọn lại file {kind_name} (.{ext})")
                                                    } else {
                                                        format!("Tải bài lên (.{ext})")
                                                    };
                                                    if primary_button(ui, &upload_label, true, 240.0) {
                                                        if let Some(path) = rfd::FileDialog::new()
                                                            .add_filter(kind_name, &[ext])
                                                            .pick_file()
                                                        {
                                                            let picked_ext = path.extension()
                                                                .map(|e| e.to_string_lossy().to_lowercase())
                                                                .unwrap_or_default();
                                                            if picked_ext != ext {
                                                                self.error = Some(format!(
                                                                    "File không đúng định dạng .{ext}. Hãy chọn lại file {kind_name}."));
                                                            } else {
                                                                match std::fs::metadata(&path) {
                                                                    Ok(m) if m.len() > MAX_FILE_BYTES => {
                                                                        self.error = Some(format!(
                                                                            "File quá lớn ({}), tối đa 20 MB. Hãy chọn file nhỏ hơn.",
                                                                            format_size(m.len())));
                                                                    }
                                                                    Ok(_) => match std::fs::read(&path) {
                                                                        Ok(data) => {
                                                                            let name = path.file_name()
                                                                                .map(|n| n.to_string_lossy().replace(':', "_"))
                                                                                .unwrap_or_else(|| format!("bai-nop.{ext}"));
                                                                            self.answers.insert(q.id, vec![format!(
                                                                                "FILE:{name}:{}", base64_encode(&data))]);
                                                                            self.error = None;
                                                                        }
                                                                        Err(e) => {
                                                                            self.error = Some(format!("Không đọc được file: {e}"));
                                                                        }
                                                                    },
                                                                    Err(e) => {
                                                                        self.error = Some(format!("Không đọc được thông tin file: {e}"));
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if has_file && secondary_button(ui, "Xóa file") {
                                                        self.answers.remove(&q.id);
                                                        self.error = None;
                                                    }
                                                });
                                            });
                                    }
                                    EssayKind::Text => {
                                        let mut text = self.answers.get(&q.id)
                                            .and_then(|v| v.first()).cloned().unwrap_or_default();
                                        let mut height = *self.editor_heights
                                            .entry(q.id).or_insert(220.0);
                                        if essay_text_editor(ui, q.id, &mut text, &mut height, false) {
                                            self.answers.insert(q.id, vec![text]);
                                        }
                                        self.editor_heights.insert(q.id, height);
                                    }
                                }
                            }
                        }
                    });
                    if self.demo && self.demo_scroll_target == Some(q.id)
                        && self.demo_scroll_frames > 0
                    {
                        demo_target_rect = Some(card_resp.response.rect);
                    }
                    ui.add_space(12.0);
                }
            }
            // Cuộn demo phải gọi sau mọi ScrollArea con trong các ô bài làm,
            // nếu không vùng cuộn con sẽ nhận mất lệnh cuộn của vùng chính.
            if let Some(rect) = demo_target_rect {
                ui.scroll_to_rect(rect, Some(egui::Align::TOP));
            }
            if self.demo && self.demo_scroll_frames > 0 {
                self.demo_scroll_frames -= 1;
            }
            ui.add_space(8.0);
            if self.pending_submit {
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.label(egui::RichText::new(&self.status).size(14.0).color(MUTED));
                    if !self.connected && secondary_button(ui, "Kết nối lại để nộp bài") {
                        self.error = None;
                        self.connect();
                        self.phase = Phase::Exam;
                    }
                });
            }
            ui.add_space(24.0);
            if self.demo {
                // Đệm cuối trang để câu tự luận cuối cuộn lên đầu màn hình được.
                ui.add_space(520.0);
            }
        });

        // Modal bung toàn màn hình (soạn bài làm / xem câu hỏi dài).
        self.expanded_ui(ctx);

        if self.confirm_submit {
            egui::Window::new("Xác nhận nộp bài")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Bạn đã làm {answered}/{total} câu. Nộp bài rồi sẽ không sửa được nữa."
                        ))
                        .size(15.0)
                        .color(TEXT),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Nộp bài", true, 120.0) {
                            self.do_submit();
                        }
                        if secondary_button(ui, "Làm tiếp") {
                            self.confirm_submit = false;
                        }
                    });
                });
        }
    }

    /// Mở modal bung soạn bài làm: chép con trỏ sang ô bung và đưa tiêu
    /// điểm vào đó để học sinh viết tiếp ngay.
    fn open_expanded_answer(&mut self, ctx: &egui::Context, q: &PublicQuestion) {
        copy_editor_state(ctx, answer_editor_id(q, false), answer_editor_id(q, true));
        ctx.memory_mut(|m| m.request_focus(answer_editor_id(q, true)));
        self.expanded = Some(ExpandedView::Answer(q.id));
    }

    /// Số thứ tự câu trong phần của nó (khớp nhãn "Câu n" trên thẻ).
    fn question_number(&self, qid: usize) -> usize {
        let Some(q) = self.questions.iter().find(|q| q.id == qid) else {
            return 0;
        };
        self.questions
            .iter()
            .filter(|other| other.part == q.part)
            .position(|other| other.id == qid)
            .map(|i| i + 1)
            .unwrap_or(0)
    }

    /// Modal gần hết cửa sổ: soạn bài làm (cùng nội dung với ô trong thẻ,
    /// sửa là áp dụng ngay) hoặc xem nội dung câu hỏi dài chỉ đọc.
    /// Không khóa màn hình: vẫn là cửa sổ thường, đóng bằng nút Đóng,
    /// dấu × hoặc phím Esc.
    fn expanded_ui(&mut self, ctx: &egui::Context) {
        let Some(view) = self.expanded else { return };
        let qid = match view {
            ExpandedView::Answer(id) | ExpandedView::Question(id) => id,
        };
        let Some(q) = self.questions.iter().find(|q| q.id == qid).cloned() else {
            self.expanded = None;
            return;
        };
        let number = self.question_number(qid);
        let (title, note) = match view {
            ExpandedView::Answer(_) => {
                let kind_label = match q.kind {
                    QuestionKind::Short => "Trả lời ngắn",
                    _ => essay_kind_label(q.essay_kind),
                };
                (
                    format!("Bung toàn màn hình · Câu {number} — {kind_label}"),
                    "Nội dung sửa tại đây áp dụng ngay vào bài làm.",
                )
            }
            ExpandedView::Question(_) => (
                format!("Nội dung câu hỏi · Câu {number} (chỉ đọc)"),
                "Chỉ đọc — đóng cửa sổ này để quay lại làm bài.",
            ),
        };

        // Làm mờ nền phía sau để rõ đây là cửa sổ đang thao tác. Lớp
        // Background nằm trên panel chính nhưng dưới cửa sổ modal (Middle).
        let screen = ctx.screen_rect();
        ctx.layer_painter(egui::LayerId::new(
            egui::Order::Background,
            egui::Id::new("expanded-dim"),
        ))
        .rect_filled(
            screen,
            egui::Rounding::ZERO,
            egui::Color32::from_black_alpha(90),
        );

        let mut open = true;
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            // fixed_size là kích thước phần nội dung; trừ thanh tiêu đề +
            // lề cửa sổ để cả modal chiếm ~94% × 90% cửa sổ ứng dụng.
            .fixed_size(egui::vec2(
                (screen.width() * 0.94 - 40.0).max(320.0),
                (screen.height() * 0.90 - 84.0).max(320.0),
            ))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                // Chừa chỗ cho hàng nút Đóng ở cuối modal.
                let footer_h = 84.0;
                match view {
                    ExpandedView::Answer(_) => {
                        ui.label(egui::RichText::new(format!("Đề bài · Câu {number}"))
                            .size(12.5).strong().color(INDIGO));
                        ui.add_space(2.0);
                        egui::ScrollArea::vertical()
                            .id_salt(("expanded-prompt", qid))
                            .max_height(120.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(&q.text).size(15.0).color(TEXT));
                            });
                        ui.add_space(10.0);

                        // Phần phụ của trình soạn (thanh công cụ / dòng trạng
                        // thái) nằm ngoài chiều cao ô soạn.
                        let extras = match q.kind {
                            QuestionKind::Short => 0.0,
                            QuestionKind::Essay if q.essay_kind == EssayKind::Text => 98.0,
                            _ => 42.0,
                        };
                        let mut height =
                            (ui.available_height() - footer_h - extras).max(120.0);
                        let mut text = self.answers.get(&qid)
                            .and_then(|v| v.first()).cloned().unwrap_or_default();
                        let changed = match q.kind {
                            QuestionKind::Short => short_answer_editor(
                                ui, qid, &mut text, &mut height, true),
                            QuestionKind::Essay => match q.essay_kind {
                                EssayKind::Python | EssayKind::Cpp | EssayKind::Html => {
                                    let hint = match q.essay_kind {
                                        EssayKind::Python => "# Viết mã Python tại đây (Tab = thụt lề 4 khoảng trắng)",
                                        EssayKind::Cpp => "// Viết mã C++ tại đây (Tab = thụt lề 4 khoảng trắng)",
                                        _ => "<!-- Viết mã HTML tại đây (Tab = thụt lề 4 khoảng trắng) -->",
                                    };
                                    code_editor(ui, qid, q.essay_kind, &mut text, hint,
                                        &mut height, true)
                                }
                                EssayKind::Text => {
                                    essay_text_editor(ui, qid, &mut text, &mut height, true)
                                }
                                // Câu nộp file không mở modal soạn (không có ô viết).
                                _ => {
                                    ui.label(egui::RichText::new(
                                        "Câu này nộp file, hãy đóng cửa sổ và tải file lên tại thẻ câu hỏi.")
                                        .size(15.0).color(TEXT));
                                    false
                                }
                            },
                            _ => false,
                        };
                        if changed {
                            self.answers.insert(qid, vec![text]);
                        }
                    }
                    ExpandedView::Question(_) => {
                        let body_h = (ui.available_height() - footer_h).max(120.0);
                        egui::ScrollArea::vertical()
                            .id_salt(("expanded-question", qid))
                            .max_height(body_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(&q.text).size(16.0).color(TEXT));
                                if q.kind == QuestionKind::Essay {
                                    ui.add_space(10.0);
                                    ui.label(egui::RichText::new(
                                        essay_kind_label(q.essay_kind))
                                        .size(12.5).strong().color(TEAL));
                                }
                                if !q.choices.is_empty() {
                                    ui.add_space(14.0);
                                    let chosen = self.answers.get(&qid)
                                        .cloned().unwrap_or_default();
                                    for (j, choice) in q.choices.iter().enumerate() {
                                        let (letter, selected) = match q.kind {
                                            QuestionKind::TrueFalse => (
                                                ((b'a' + j as u8) as char).to_string(),
                                                chosen.get(j).map(|v| !v.is_empty())
                                                    .unwrap_or(false),
                                            ),
                                            _ => {
                                                let letter =
                                                    ((b'A' + j as u8) as char).to_string();
                                                let selected = chosen.first()
                                                    .map(|v| *v == letter).unwrap_or(false);
                                                (letter, selected)
                                            }
                                        };
                                        let suffix = if selected {
                                            match q.kind {
                                                QuestionKind::TrueFalse => {
                                                    if chosen[j] == "Đ" { "  (đã chọn: Đúng)" }
                                                    else { "  (đã chọn: Sai)" }
                                                }
                                                _ => "  (đã chọn)",
                                            }
                                        } else {
                                            ""
                                        };
                                        ui.label(egui::RichText::new(
                                            format!("{letter}. {choice}{suffix}"))
                                            .size(15.0)
                                            .color(if selected { INDIGO_DARK } else { TEXT }));
                                        ui.add_space(8.0);
                                    }
                                }
                            });
                    }
                }
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Đóng", true, 120.0) {
                        close = true;
                    }
                    ui.label(egui::RichText::new(note).size(12.5).color(MUTED));
                });
            });
        if close || !open {
            // Trả con trỏ về ô trong thẻ để soạn tiếp đúng chỗ.
            if let ExpandedView::Answer(_) = view {
                copy_editor_state(ctx, answer_editor_id(&q, true), answer_editor_id(&q, false));
                ctx.memory_mut(|m| m.request_focus(answer_editor_id(&q, false)));
            }
            self.expanded = None;
        }
    }

    fn ui_result(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.add_space(48.0);
        let mut exit = false;
        centered_card(ui, 560.0, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new("Đã nộp bài")
                        .size(24.0)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} · Lớp {} · STT {}",
                        self.name, self.class, self.stt
                    ))
                    .size(14.0)
                    .color(MUTED),
                );
            });
            if let Some(sc) = &self.score {
                ui.add_space(20.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{:.2}", sc.total))
                            .size(52.0)
                            .strong()
                            .color(INDIGO),
                    );
                    ui.label(egui::RichText::new("tổng điểm").size(12.5).color(MUTED));
                });
                ui.add_space(20.0);
                let has_essay =
                    self.questions.iter().any(|q| q.kind == QuestionKind::Essay) || sc.essay > 0.0;
                let mut parts = vec![
                    ("Phần 1", "Trắc nghiệm", sc.part1),
                    ("Phần 2", "Đúng / Sai", sc.part2),
                    ("Phần 3", "Trả lời ngắn", sc.part3),
                ];
                if has_essay {
                    parts.push(("Phần 4", "Tự luận", sc.essay));
                }
                let ncols = parts.len();
                ui.columns(ncols, |cols| {
                    for (col, (title, sub, value)) in cols.iter_mut().zip(parts.iter()) {
                        egui::Frame::default()
                            .fill(BG)
                            .stroke(egui::Stroke::new(1.0_f32, BORDER))
                            .rounding(12.0)
                            .inner_margin(egui::Margin::symmetric(12.0, 14.0))
                            .show(col, |ui| {
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!("{value:.2}"))
                                            .size(22.0)
                                            .strong()
                                            .color(TEXT),
                                    );
                                    ui.label(
                                        egui::RichText::new(*title).size(12.5).strong().color(TEAL),
                                    );
                                    ui.label(egui::RichText::new(*sub).size(12.5).color(MUTED));
                                });
                            });
                    }
                });
                ui.add_space(14.0);
                if has_essay {
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new(
                            "Điểm tự luận có thể được giáo viên điều chỉnh sau khi xem lại bài.")
                            .size(12.5).color(MUTED));
                    });
                }
            }
            ui.add_space(20.0);
            // Xem đáp án: chỉ sau khi giáo viên kết thúc buổi thi và nhập
            // đúng mật khẩu trong đề; Server kiểm tra cả hai điều kiện.
            ui.separator();
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new("Xem đáp án sau buổi thi")
                    .strong()
                    .color(TEXT),
            );
            ui.horizontal(|ui| {
                ui.add_sized(
                    egui::vec2(220.0, 36.0),
                    egui::TextEdit::singleline(&mut self.answer_password)
                        .password(true)
                        .hint_text("Mật khẩu giáo viên cung cấp"),
                );
                if secondary_button(ui, "Xem đáp án") {
                    let pw = self.answer_password.clone();
                    let _ = self.cmd_tx.send(GuiCmd::RequestAnswers(pw));
                }
            });
            if let Some(items) = &self.answer_key {
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for item in items {
                            ui.label(format!(
                                "Phần {} · Câu {}: {}",
                                item.part,
                                item.question_id,
                                item.correct.join(" / ")
                            ));
                        }
                    });
            }
            ui.add_space(16.0);
            let width = ui.available_width();
            if primary_button(ui, "Thoát", true, width) {
                exit = true;
            }
        });
        if exit {
            let _ = self.cmd_tx.send(GuiCmd::Disconnect);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_events(ctx);

        // Hết giờ: tự nộp.
        if self.phase == Phase::Exam
            && !self.pending_submit
            && self.score.is_none()
            && self.remaining_secs().map(|r| r <= 0).unwrap_or(false)
        {
            self.status = "Hết thời gian làm bài, đang tự động nộp bài…".into();
            self.do_submit();
        }

        self.autosave_if_changed();

        let panel = egui::CentralPanel::default().frame(
            egui::Frame::default()
                .fill(BG)
                .inner_margin(egui::Margin::same(24.0)),
        );
        panel.show(ctx, |ui| {
            if let Some(err) = self.error.clone() {
                if self.phase != Phase::Exam {
                    error_banner(ui, &err);
                    if self.phase == Phase::Login {
                        ui.horizontal(|ui| {
                            if secondary_button(ui, "Thử lại") {
                                self.error = None;
                                self.connect();
                            }
                        });
                        ui.add_space(12.0);
                    }
                }
            }
            match self.phase {
                Phase::Login | Phase::Connecting => self.ui_login(ui),
                Phase::WaitingExam => self.ui_waiting(ui),
                Phase::Exam => self.ui_exam(ctx, ui),
                Phase::Result => self.ui_result(ctx, ui),
            }
        });

        // Cập nhật đồng hồ đếm ngược và nhận sự kiện mạng kịp thời.
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Trắc nghiệm LAN – Học sinh")
            .with_inner_size(
                if std::env::var("TN_DEMO").map(|v| v == "1").unwrap_or(false) {
                    [1280.0, 900.0]
                } else {
                    [960.0, 700.0]
                },
            ),
        ..Default::default()
    };
    eframe::run_native(
        "Trắc nghiệm LAN – Học sinh",
        options,
        Box::new(|cc| {
            install_vietnamese_font(&cc.egui_ctx);
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(App::new()))
        }),
    )
}

fn install_vietnamese_font(ctx: &eframe::egui::Context) {
    let mut fonts = eframe::egui::FontDefinitions::default();
    fonts.font_data.insert(
        "be-vietnam".to_owned(),
        eframe::egui::FontData::from_static(include_bytes!(
            "../../../assets/BeVietnamPro-Regular.ttf"
        )),
    );
    for family in [
        eframe::egui::FontFamily::Proportional,
        eframe::egui::FontFamily::Monospace,
    ] {
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, "be-vietnam".to_owned());
    }
    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::{
        base64_encode, clean_temp_files_in, cursor_line_col, highlight_sections, is_long_question,
        parse_file_answer, rows_for_height, EssayKind, PublicQuestion, QuestionKind, SYN_COMMENT,
        SYN_KEYWORD, SYN_NUMBER, SYN_STRING, SYN_TAG,
    };

    #[test]
    fn base64_known_values() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(
            parse_file_answer("FILE:bai.docx:Zm9v"),
            Some(("bai.docx", "Zm9v"))
        );
        assert_eq!(parse_file_answer("FILE:bai.docx:"), Some(("bai.docx", "")));
    }

    #[test]
    fn clean_temp_only_removes_autosave_and_tmp_in_dir() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "tn-clean-temp-test-{}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("thu-muc-con")).unwrap();
        std::fs::create_dir_all(dir.join("giong-tmp.tmp")).unwrap();
        for name in [
            "autosave.json",
            "x.tmp",
            "autosave.json.tmp",
            "file-khac.txt",
            "giu-lai.json",
            "CHU-HOA.TMP",
        ] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        // File cùng tên rác nhưng nằm trong thư mục con: không được đụng.
        std::fs::write(dir.join("thu-muc-con").join("autosave.json"), b"x").unwrap();
        std::fs::write(dir.join("giong-tmp.tmp").join("ben-trong.txt"), b"x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("file-khac.txt"), dir.join("link.tmp")).unwrap();

        let removed = clean_temp_files_in(&dir);

        assert_eq!(removed, 3, "chỉ autosave.json + 2 file .tmp trực tiếp");
        assert!(!dir.join("autosave.json").exists());
        assert!(!dir.join("x.tmp").exists());
        assert!(!dir.join("autosave.json.tmp").exists());
        assert!(dir.join("file-khac.txt").exists());
        assert!(dir.join("giu-lai.json").exists());
        assert!(dir.join("CHU-HOA.TMP").exists());
        assert!(dir.join("thu-muc-con").join("autosave.json").exists());
        assert!(dir.join("giong-tmp.tmp").join("ben-trong.txt").exists());
        #[cfg(unix)]
        assert!(dir.join("link.tmp").symlink_metadata().is_ok());
        // Dọn lần nữa: không còn gì để xóa, không lỗi.
        assert_eq!(clean_temp_files_in(&dir), 0);
        // Thư mục không tồn tại: trả 0, không panic.
        assert_eq!(clean_temp_files_in(&dir.join("khong-ton-tai")), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn highlight_covers_every_byte() {
        for (kind, code) in [
            (
                EssayKind::Python,
                "def f(x): # chú thích\n    return f\"tổng {x + 1.5}\"  # 42\n",
            ),
            (
                EssayKind::Cpp,
                "#include <bits/stdc++.h>\nint main() { /* c */ std::cout << \"hi\" << 3.14; }",
            ),
            (
                EssayKind::Html,
                "<!-- ghi chú --><p class=\"x\">Xin chào 123</p>",
            ),
            (EssayKind::Python, ""),
            (EssayKind::Python, "x = 'chưa đóng nháy"),
        ] {
            let sections = highlight_sections(kind, code);
            let mut pos = 0;
            for (range, _, _) in &sections {
                assert_eq!(range.start, pos, "lỗ hổng tại {pos} trong {code:?}");
                assert!(code.is_char_boundary(range.start) && code.is_char_boundary(range.end));
                pos = range.end;
            }
            assert_eq!(pos, code.len());
        }
    }

    #[test]
    fn highlight_colors() {
        let py = highlight_sections(EssayKind::Python, "if x == 42: print('ok') # xong");
        assert!(py.iter().any(|(r, c, _)| *c == SYN_KEYWORD && r.start == 0));
        assert!(py.iter().any(|(_, c, _)| *c == SYN_NUMBER));
        assert!(py.iter().any(|(_, c, _)| *c == SYN_STRING));
        assert!(py.iter().any(|(_, c, i)| *c == SYN_COMMENT && *i));
        let html = highlight_sections(EssayKind::Html, "<div id=\"a\">x</div>");
        assert!(html.iter().any(|(_, c, _)| *c == SYN_TAG));
        assert!(html.iter().any(|(_, c, _)| *c == SYN_STRING));
    }

    #[test]
    fn cursor_position() {
        assert_eq!(cursor_line_col("abc\nde", 0), (1, 1));
        assert_eq!(cursor_line_col("abc\nde", 4), (2, 1));
        assert_eq!(cursor_line_col("abc\nde", 6), (2, 3));
        assert_eq!(cursor_line_col("tiếng\nviệt", 6), (2, 1));
    }

    #[test]
    fn long_question_and_rows() {
        let q = |text: &str, choices: Vec<String>| PublicQuestion {
            id: 1,
            part: 1,
            kind: QuestionKind::Single,
            text: text.into(),
            choices,
            points: 0.25,
            essay_kind: EssayKind::Text,
        };
        assert!(!is_long_question(&q("Câu ngắn?", vec!["A".into()])));
        assert!(is_long_question(&q(&"dài ".repeat(50), vec![])));
        assert!(is_long_question(&q("Dòng một\nDòng hai", vec![])));
        assert!(is_long_question(&q("Ngắn?", vec!["x".repeat(400)])));
        assert_eq!(rows_for_height(220.0, 20.0, 20.0), 10);
        assert_eq!(rows_for_height(44.0, 20.0, 20.0), 1);
        assert_eq!(rows_for_height(10.0, 20.0, 20.0), 1);
    }
}
