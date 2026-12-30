#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]
//! TN-Server (giáo viên) — TracnghiemLAN 2.
//!
//! - Mở phòng: nghe UDP discovery (HMAC proof theo mã phòng) + TCP.
//! - Handshake: frame đầu tiên dùng room_key trực tiếp (counter bắt đầu 1)
//!   chứa ClientMsg::Hello; server trả Welcome{session} (frame room_key),
//!   sau đó mọi frame dùng session_key với counter tăng dần, chống replay
//!   bằng tn_core::open.
//! - Đáp án không xuống máy học sinh: server make_paper riêng từng máy,
//!   giữ key theo STT và tự chấm khi nhận Submit.
//! - Kết quả lưu bền trong thư mục dữ liệu người dùng
//!   (Linux ~/.local/share/TracnghiemLAN/Server, Windows %APPDATA%),
//!   ghi lại mỗi lần nộp; dữ liệu cũ cạnh exe được migration tự động.
//! - Giao thức v2 mã hóa ChaCha20-Poly1305; ngân hàng đề .docx cũ vẫn đọc được.

mod bank;

use bank::BankNode;
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tn_core::{
    base64_decode, discover_proof, discover_reply_proof, essay_test_score, export_docx, make_paper,
    open, parse_exam_docx, random_hex, read_frame, read_frame_limited, room_key, run_tests,
    sanitize_answers, score, seal, session_key, sha256_hex, submission_deadline, validate_exam,
    validate_office_file, write_frame, Answer, AnswerKeyItem, ClientMsg, Discover, DiscoverReply,
    EssayKind, Exam, PublicQuestion, Question, QuestionKind, Score, ServerMsg, ShortMode, TestCase,
    TestResult, MAX_PREAUTH_FRAME, TCP_PORT, UDP_PORT,
};

const ONLINE_TIMEOUT: Duration = Duration::from_secs(15);
// ------------------------------------------------------------------ theme
// Phong cách chung Server/Client: sáng, indigo + teal, thẻ trắng bo góc.

const BG: egui::Color32 = egui::Color32::from_rgb(0xF4, 0xF6, 0xFB);
const CARD: egui::Color32 = egui::Color32::WHITE;
const BORDER: egui::Color32 = egui::Color32::from_rgb(0xE5, 0xE9, 0xF2);
const INDIGO: egui::Color32 = egui::Color32::from_rgb(0x4F, 0x46, 0xE5);
const INDIGO_DARK: egui::Color32 = egui::Color32::from_rgb(0x43, 0x38, 0xCA);
const TEAL: egui::Color32 = egui::Color32::from_rgb(0x0D, 0x94, 0x88);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0x1F, 0x29, 0x37);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x6B, 0x72, 0x80);
const SOFT: egui::Color32 = egui::Color32::from_rgb(0xEE, 0xF2, 0xFF);
const ROW_ALT: egui::Color32 = egui::Color32::from_rgb(0xF8, 0xFA, 0xFC);
/// Lưới form thống nhất: mọi hàng nhãn/điều khiển dùng cùng cột nhãn và
/// cùng chiều cao điều khiển để các hàng thẳng nhịp với nhau.
const FORM_LABEL_W: f32 = 190.0;
const CONTROL_H: f32 = 36.0;

fn install_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    // Menu ngân hàng đề đủ rộng cho tên file dài, các cấp submenu bằng nhau.
    style.spacing.menu_width = 300.0;
    style.spacing.menu_spacing = 2.0;
    style.spacing.window_margin = egui::Margin::same(16.0);
    use egui::{FontFamily::Proportional, FontId, TextStyle};
    style.text_styles = [
        (TextStyle::Heading, FontId::new(22.0, Proportional)),
        (TextStyle::Body, FontId::new(14.5, Proportional)),
        (TextStyle::Button, FontId::new(14.5, Proportional)),
        (TextStyle::Small, FontId::new(12.5, Proportional)),
        (
            TextStyle::Monospace,
            FontId::new(13.0, egui::FontFamily::Monospace),
        ),
    ]
    .into();

    let mut v = egui::Visuals::light();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.faint_bg_color = ROW_ALT;
    v.extreme_bg_color = egui::Color32::from_rgb(0xF9, 0xFA, 0xFB);
    v.code_bg_color = SOFT;
    v.hyperlink_color = INDIGO;
    v.selection.bg_fill = SOFT;
    v.selection.stroke = egui::Stroke::new(1.0_f32, INDIGO);
    let rounding = egui::Rounding::same(8.0);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = rounding;
        w.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    }
    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    v.widgets.inactive.bg_fill = CARD;
    v.widgets.inactive.weak_bg_fill = CARD;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    v.widgets.hovered.bg_fill = SOFT;
    v.widgets.hovered.weak_bg_fill = SOFT;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, INDIGO);
    v.widgets.active.bg_fill = SOFT;
    v.widgets.active.weak_bg_fill = SOFT;
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, INDIGO);
    style.visuals = v;
    ctx.set_style(style);
}

fn card() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .rounding(12.0)
        .inner_margin(egui::Margin::same(16.0))
        .shadow(egui::epaint::Shadow {
            offset: egui::vec2(0.0, 1.0),
            blur: 6.0,
            spread: 0.0,
            color: egui::Color32::from_black_alpha(10),
        })
}

fn section_title(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).size(12.5).strong().color(MUTED));
    ui.add_space(2.0);
}

fn primary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text)
                .color(egui::Color32::WHITE)
                .strong(),
        )
        .fill(INDIGO)
        .rounding(8.0),
    )
}
fn secondary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(TEXT))
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(8.0),
    )
}

fn secondary_button_sized(ui: &mut egui::Ui, width: f32, text: &str) -> egui::Response {
    ui.add_sized(
        egui::vec2(width, CONTROL_H),
        egui::Button::new(egui::RichText::new(text).color(TEXT))
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(8.0),
    )
}
fn primary_button_enabled_sized(
    ui: &mut egui::Ui,
    enabled: bool,
    width: f32,
    text: &str,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        ui.add_sized(
            egui::vec2(width, CONTROL_H),
            egui::Button::new(
                egui::RichText::new(text)
                    .color(egui::Color32::WHITE)
                    .strong(),
            )
            .fill(if enabled {
                INDIGO
            } else {
                egui::Color32::from_rgb(0xC7, 0xD2, 0xFE)
            })
            .rounding(8.0),
        )
    })
    .inner
}
fn teal_button_enabled_sized(
    ui: &mut egui::Ui,
    enabled: bool,
    width: f32,
    text: &str,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        ui.add_sized(
            egui::vec2(width, CONTROL_H),
            egui::Button::new(
                egui::RichText::new(text)
                    .color(egui::Color32::WHITE)
                    .strong(),
            )
            .fill(if enabled {
                TEAL
            } else {
                egui::Color32::from_rgb(0x99, 0xF6, 0xE4)
            })
            .rounding(8.0),
        )
    })
    .inner
}
fn secondary_button_enabled_sized(
    ui: &mut egui::Ui,
    enabled: bool,
    width: f32,
    text: &str,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| secondary_button_sized(ui, width, text))
        .inner
}

fn pill_tab(ui: &mut egui::Ui, selected: bool, text: &str) -> egui::Response {
    let (fill, color) = if selected {
        (INDIGO, egui::Color32::WHITE)
    } else {
        (BG, MUTED)
    };
    ui.add(
        egui::Button::new(egui::RichText::new(text).color(color).strong())
            .fill(fill)
            .stroke(egui::Stroke::NONE)
            .rounding(999.0),
    )
}

/// Thẻ có kích thước tối thiểu cố định (tính cả inner margin 16px) để
/// không co theo nội dung: các thẻ cạnh nhau luôn bằng nhau, full chiều ngang.
fn card_sized<R>(
    ui: &mut egui::Ui,
    width: f32,
    height: f32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    card()
        .show(ui, |ui| {
            ui.set_min_width((width - 32.0).max(0.0));
            if height > 0.0 {
                ui.set_min_height((height - 32.0).max(0.0));
            }
            add(ui)
        })
        .inner
}

fn stat_card(ui: &mut egui::Ui, width: f32, label: &str, value: usize, accent: egui::Color32) {
    card()
        .inner_margin(egui::Margin::symmetric(18.0, 12.0))
        .show(ui, |ui| {
            ui.set_min_width((width - 36.0).max(0.0));
            ui.set_min_height(60.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new(value.to_string())
                        .size(24.0)
                        .strong()
                        .color(accent),
                );
                ui.label(egui::RichText::new(label).size(12.5).color(MUTED));
            });
        });
}

/// Nhãn bề rộng cố định để các ô nhập thẳng hàng theo cột.
fn fixed_label(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, CONTROL_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.label(text);
        },
    );
}

/// Bề rộng chữ ở cỡ Body/Button (14.5) để chia cột một hàng cho cân xứng.
fn text_width(ui: &egui::Ui, text: &str) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), egui::FontId::proportional(14.5), TEXT)
        .size()
        .x
}

/// Nhãn một dòng trong cột bề rộng cố định: dài quá thì cắt "…", rê chuột
/// xem đầy đủ. `job` gồm các đoạn chữ (nhãn mờ + giá trị đậm).
fn truncated_label(ui: &mut egui::Ui, width: f32, job: egui::text::LayoutJob, hover: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, CONTROL_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.add(egui::Label::new(job).truncate())
                .on_hover_text(hover.to_owned());
        },
    );
}

/// Đoạn chữ cho LayoutJob của truncated_label.
fn label_job(parts: &[(&str, egui::Color32)]) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    for (text, color) in parts {
        job.append(
            text,
            0.0,
            egui::TextFormat {
                font_id: egui::FontId::proportional(14.5),
                color: *color,
                ..Default::default()
            },
        );
    }
    job
}

/// Một hàng form theo lưới chung: cột nhãn FORM_LABEL_W, điều khiển bắt đầu
/// cùng một x, cao CONTROL_H, căn giữa theo chiều dọc (cùng baseline).
fn form_row<R>(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), CONTROL_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            ui.spacing_mut().interact_size.y = CONTROL_H;
            fixed_label(ui, FORM_LABEL_W, label);
            add(ui)
        },
    )
    .inner
}

/// Nút icon vuông nhỏ kèm tooltip tiếng Việt (bản test giao diện).
fn icon_button(ui: &mut egui::Ui, icon: &str, tooltip: &str) -> egui::Response {
    let resp = ui.add_sized(
        egui::vec2(34.0, 34.0),
        egui::Button::new("")
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(8.0),
    );
    // Vẽ icon bằng nét vẽ để không phụ thuộc glyph của font.
    let c = resp.rect.center();
    let col = TEXT;
    let s = egui::Stroke::new(1.8_f32, col);
    let pt = ui.painter();
    match icon {
        "+" => {
            pt.line_segment([egui::pos2(c.x - 6.0, c.y), egui::pos2(c.x + 6.0, c.y)], s);
            pt.line_segment([egui::pos2(c.x, c.y - 6.0), egui::pos2(c.x, c.y + 6.0)], s);
        }
        "up" => {
            pt.line_segment([egui::pos2(c.x, c.y + 7.0), egui::pos2(c.x, c.y - 7.0)], s);
            pt.line_segment(
                [egui::pos2(c.x - 5.0, c.y - 2.0), egui::pos2(c.x, c.y - 7.0)],
                s,
            );
            pt.line_segment(
                [egui::pos2(c.x + 5.0, c.y - 2.0), egui::pos2(c.x, c.y - 7.0)],
                s,
            );
        }
        "down" => {
            pt.line_segment([egui::pos2(c.x, c.y - 7.0), egui::pos2(c.x, c.y + 7.0)], s);
            pt.line_segment(
                [egui::pos2(c.x - 5.0, c.y + 2.0), egui::pos2(c.x, c.y + 7.0)],
                s,
            );
            pt.line_segment(
                [egui::pos2(c.x + 5.0, c.y + 2.0), egui::pos2(c.x, c.y + 7.0)],
                s,
            );
        }
        "dup" => {
            pt.rect_stroke(
                egui::Rect::from_min_size(egui::pos2(c.x - 7.0, c.y - 3.0), egui::vec2(10.0, 10.0)),
                2.0,
                s,
            );
            pt.rect_stroke(
                egui::Rect::from_min_size(egui::pos2(c.x - 3.0, c.y - 7.0), egui::vec2(10.0, 10.0)),
                2.0,
                s,
            );
        }
        "expand" => {
            pt.line_segment(
                [
                    egui::pos2(c.x - 6.0, c.y + 6.0),
                    egui::pos2(c.x + 6.0, c.y - 6.0),
                ],
                s,
            );
            pt.line_segment(
                [
                    egui::pos2(c.x + 1.0, c.y - 6.0),
                    egui::pos2(c.x + 6.0, c.y - 6.0),
                ],
                s,
            );
            pt.line_segment(
                [
                    egui::pos2(c.x + 6.0, c.y - 1.0),
                    egui::pos2(c.x + 6.0, c.y - 6.0),
                ],
                s,
            );
            pt.line_segment(
                [
                    egui::pos2(c.x - 6.0, c.y + 1.0),
                    egui::pos2(c.x - 6.0, c.y + 6.0),
                ],
                s,
            );
            pt.line_segment(
                [
                    egui::pos2(c.x - 1.0, c.y + 6.0),
                    egui::pos2(c.x - 6.0, c.y + 6.0),
                ],
                s,
            );
        }
        _ => {
            // "x" xóa
            pt.line_segment(
                [
                    egui::pos2(c.x - 5.0, c.y - 5.0),
                    egui::pos2(c.x + 5.0, c.y + 5.0),
                ],
                s,
            );
            pt.line_segment(
                [
                    egui::pos2(c.x + 5.0, c.y - 5.0),
                    egui::pos2(c.x - 5.0, c.y + 5.0),
                ],
                s,
            );
        }
    }
    resp.on_hover_text(tooltip)
}

/// Tay nắm kéo giãn chiều cao ở góc dưới-phải của một ô soạn.
fn editor_resize_handle(
    ui: &mut egui::Ui,
    rect: egui::Rect,
    heights: &mut std::collections::HashMap<String, f32>,
    key: &str,
    height: f32,
    min_h: f32,
) {
    let handle = egui::Rect::from_min_size(
        egui::pos2(rect.right() - 18.0, rect.bottom() - 18.0),
        egui::vec2(18.0, 18.0),
    );
    let drag = ui.interact(handle, ui.id().with(("resize", key)), egui::Sense::drag());
    if drag.dragged() {
        let nh = (height + drag.drag_delta().y).clamp(min_h, 520.0);
        heights.insert(key.to_string(), nh);
    }
    let col = if drag.hovered() || drag.dragged() {
        INDIGO
    } else {
        MUTED
    };
    for i in 0..3 {
        let o = 4.0 + i as f32 * 4.0;
        ui.painter().line_segment(
            [
                egui::pos2(handle.right() - o, handle.bottom() - 2.0),
                egui::pos2(handle.right() - 2.0, handle.bottom() - o),
            ],
            egui::Stroke::new(1.2_f32, col),
        );
    }
    drag.on_hover_text("Kéo để giãn chiều cao ô soạn");
}

/// Thân ô soạn nhiều dòng có chiều cao kéo giãn được (không kèm tiêu đề/icon).
#[allow(clippy::too_many_arguments)]
fn resizable_text_box(
    ui: &mut egui::Ui,
    heights: &mut std::collections::HashMap<String, f32>,
    key: &str,
    text: &mut String,
    width: f32,
    default_h: f32,
    min_h: f32,
    monospace: bool,
    hint: &str,
) {
    let h = *heights.entry(key.to_string()).or_insert(default_h);
    let mut edit = egui::TextEdit::multiline(text)
        .desired_width(width)
        .desired_rows(1)
        .margin(egui::vec2(10.0, 8.0));
    if !hint.is_empty() {
        edit = edit.hint_text(hint);
    }
    if monospace {
        edit = edit.font(egui::TextStyle::Monospace);
    }
    let resp = ui.add_sized(egui::vec2(width, h), edit);
    editor_resize_handle(ui, resp.rect, heights, key, h, min_h);
}

/// Ô lựa chọn/ý nằm trong một hàng form: nội dung kéo giãn chiều cao +
/// icon bung toàn màn hình ngay bên phải ô. `width` gồm cả icon.
#[allow(clippy::too_many_arguments)]
fn resizable_inline_editor(
    ui: &mut egui::Ui,
    heights: &mut std::collections::HashMap<String, f32>,
    expanded: &mut Option<ExpandTarget>,
    key: &str,
    text: &mut String,
    width: f32,
    hint: &str,
    target: ExpandTarget,
) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, CONTROL_H),
        egui::Layout::left_to_right(egui::Align::Min),
        |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let box_w = (width - 40.0).max(60.0);
            resizable_text_box(
                ui, heights, key, text, box_w, CONTROL_H, CONTROL_H, false, hint,
            );
            if icon_button(ui, "expand", "Bung toàn màn hình để soạn").clicked() {
                *expanded = Some(target);
            }
        },
    );
}

/// Ô soạn nhiều dòng kéo giãn chiều cao bằng tay nắm góc dưới-phải,
/// kèm icon bung toàn màn hình ở hàng tiêu đề.
#[allow(clippy::too_many_arguments)]
fn resizable_editor(
    ui: &mut egui::Ui,
    heights: &mut std::collections::HashMap<String, f32>,
    expanded: &mut Option<ExpandTarget>,
    key: &str,
    label: &str,
    text: &mut String,
    default_h: f32,
    monospace: bool,
    target: ExpandTarget,
) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).size(13.0).strong().color(TEXT));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icon_button(ui, "expand", "Bung toàn màn hình để soạn").clicked() {
                *expanded = Some(target);
            }
        });
    });
    let w = ui.available_width();
    resizable_text_box(ui, heights, key, text, w, default_h, 54.0, monospace, "");
}

/// Hàng chọn câu hỏi: số thứ tự và [Phần n] là cột cố định, nội dung wrap
/// với mép trái thẳng tuyệt đối (Button mặc định căn giữa nên dòng wrap bị thụt).
fn question_row(ui: &mut egui::Ui, index: usize, part: u8, excerpt: &str, selected: bool) -> bool {
    let width = ui.available_width();
    let num_w = 36.0;
    let part_w = 74.0;
    let text_w = (width - num_w - part_w - 24.0).max(60.0);
    let color = if selected { INDIGO_DARK } else { TEXT };
    let font = egui::FontId::proportional(14.5);
    let galley = ui
        .painter()
        .layout(excerpt.to_owned(), font.clone(), color, text_w);
    let height = (galley.size().y + 14.0).max(34.0);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    let painter = ui.painter();
    if selected {
        painter.rect_filled(rect, 8.0, SOFT);
    } else if response.hovered() {
        painter.rect_filled(rect, 8.0, ROW_ALT);
    }
    let y = rect.top() + 7.0;
    painter.text(
        egui::pos2(rect.left() + 10.0, y),
        egui::Align2::LEFT_TOP,
        format!("{}.", index + 1),
        font.clone(),
        color,
    );
    painter.text(
        egui::pos2(rect.left() + 10.0 + num_w, y),
        egui::Align2::LEFT_TOP,
        format!("[Phần {part}]"),
        font,
        if selected { INDIGO_DARK } else { MUTED },
    );
    painter.galley(
        egui::pos2(rect.left() + 10.0 + num_w + part_w, y),
        galley,
        color,
    );
    response.clicked()
}

/// Vẽ một ô chữ trong bảng theo cột cố định: align 0=trái, 1=giữa, 2=phải.
#[allow(clippy::too_many_arguments)]
fn table_cell(
    painter: &egui::Painter,
    x: f32,
    width: f32,
    y: f32,
    align: u8,
    text: &str,
    font: egui::FontId,
    color: egui::Color32,
) {
    let (pos, anchor) = match align {
        1 => (egui::pos2(x + width / 2.0, y), egui::Align2::CENTER_CENTER),
        2 => (egui::pos2(x + width - 8.0, y), egui::Align2::RIGHT_CENTER),
        _ => (egui::pos2(x + 8.0, y), egui::Align2::LEFT_CENTER),
    };
    painter.text(pos, anchor, text, font, color);
}

/// Bỏ emoji/ký hiệu đầu chuỗi trạng thái khi hiển thị.
fn clean_status(s: &str) -> &str {
    s.trim_start_matches(|c: char| !c.is_alphanumeric())
        .trim_start()
}

// ------------------------------------------------------------------ state

#[derive(Clone)]
struct Student {
    stt: String,
    name: String,
    class: String,
    ip: String,
    conn_id: u64,
    last_seen: Instant,
    connected: bool,
    status: String,
    score: Option<Score>,
    /// Đã nộp nhưng còn câu tự luận giáo viên chưa cho điểm.
    essay_pending: bool,
}

impl Student {
    fn online(&self) -> bool {
        self.connected && self.last_seen.elapsed() <= ONLINE_TIMEOUT
    }
}

/// Chi tiết một câu tự luận trong bài nộp: bài viết/mã, kết quả bộ test,
/// file nộp kèm và điểm giáo viên chốt (None = chưa chấm).
#[derive(Clone, Serialize, Deserialize)]
struct EssayDetail {
    question_id: usize,
    text: String,
    kind: EssayKind,
    /// Bài viết/mã học sinh nộp (file nộp thì để trống, xem file_name).
    answer: String,
    max_points: f64,
    awarded: Option<f64>,
    /// Điểm gợi ý theo tỉ lệ test qua — chỉ tham khảo, KHÔNG tự cộng vào tổng;
    /// giáo viên tự quyết điểm chốt (awarded).
    #[serde(default)]
    suggested: Option<f64>,
    #[serde(default)]
    tests: Vec<TestResult>,
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    file_error: Option<String>,
    #[serde(default)]
    file_sha256: Option<String>,
    #[serde(default)]
    file_size: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ResultRecord {
    stt: String,
    name: String,
    class: String,
    score: Score,
    answers: Vec<Answer>,
    submitted_at_unix: u64,
    #[serde(default)]
    submission_id: String,
    #[serde(default)]
    essay_details: Vec<EssayDetail>,
}

fn essay_kind_label(kind: EssayKind) -> &'static str {
    match kind {
        EssayKind::Text => "Viết trình bày",
        EssayKind::Python => "Python",
        EssayKind::Cpp => "C++",
        EssayKind::Html => "HTML",
        EssayKind::WordFile => "Nộp file Word",
        EssayKind::ExcelFile => "Nộp file Excel",
        EssayKind::PowerPointFile => "Nộp file PowerPoint",
    }
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// Còn câu tự luận nào giáo viên chưa cho điểm không.
fn essay_pending(details: &[EssayDetail]) -> bool {
    details.iter().any(|d| d.awarded.is_none())
}

/// Tính lại điểm tự luận + tổng từ chi tiết từng câu.
fn recompute_essay(rec: &mut ResultRecord) {
    rec.score.essay = round2(
        rec.essay_details
            .iter()
            .map(|d| d.awarded.unwrap_or(0.0))
            .sum(),
    );
    rec.score.total = round2(rec.score.part1 + rec.score.part2 + rec.score.part3 + rec.score.essay);
}

/// Chữ hiện ở cột Điểm TL: còn câu chưa chấm thì "Chờ chấm" (dù đã chấm
/// một phần), chấm xong hết thì điểm kèm nhãn "Đã chấm" để bấm sửa lại.
fn essay_cell_label(details: &[EssayDetail]) -> String {
    if details.is_empty() {
        return String::new();
    }
    if essay_pending(details) {
        "Chờ chấm".to_string()
    } else {
        let sum: f64 = details.iter().map(|d| d.awarded.unwrap_or(0.0)).sum();
        format!("{:.2} · Đã chấm", round2(sum))
    }
}

/// Dung lượng dễ đọc cho hộp thoại Xóa dữ liệu tạm.
fn format_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Mốc lưu trữ "YYYYMMDD-HHMM" theo giờ Việt Nam (UTC+7) từ unix giây.
/// Thuần tính lịch Gregorian, không cần thư viện ngày giờ.
fn archive_stamp_from_unix(unix_secs: u64) -> String {
    let vn = unix_secs + 7 * 3600;
    let days = (vn / 86400) as i64;
    let secs = vn % 86400;
    // Thuật toán civil-from-days (Howard Hinnant), gốc 1970-01-01.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}",
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Đường dẫn lưu trữ khi kết thúc buổi thi trong thư mục dữ liệu Server:
/// (luu-tru/results-<mốc>.json, luu-tru/bai-nop-<mốc>).
fn archive_paths(base_dir: &Path, stamp: &str) -> (PathBuf, PathBuf) {
    let dir = base_dir.join("luu-tru");
    (
        dir.join(format!("results-{stamp}.json")),
        dir.join(format!("bai-nop-{stamp}")),
    )
}

/// Nếu đường dẫn lưu trữ đã tồn tại (kết thúc hai buổi trong cùng một
/// phút) thì thêm hậu tố -2, -3… trước phần mở rộng, không ghi đè bản cũ.
fn unique_archive_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path.extension().map(|s| s.to_string_lossy().into_owned());
    for n in 2..1000 {
        let name = match &ext {
            Some(ext) => format!("{stem}-{n}.{ext}"),
            None => format!("{stem}-{n}"),
        };
        let cand = parent.join(name);
        if !cand.exists() {
            return cand;
        }
    }
    path.to_path_buf()
}

/// File rác .tmp còn sót (kết quả ghi nguyên tử bị ngắt giữa chừng…).
fn is_tmp_file_name(name: &str) -> bool {
    name.to_lowercase().ends_with(".tmp")
}

// ---------------------------------------------------------- file nộp kèm

const MAX_SUBMIT_FILE: usize = 20 * 1024 * 1024;

/// Tên file hiển thị an toàn: bỏ mọi thành phần đường dẫn, ký tự lạ thành '_'.
/// Chỉ để hiển thị; tên thật trên đĩa do Server sinh.
fn sanitize_file_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("bai-nop");
    let mut name: String = base
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    name = name.trim().trim_start_matches('.').to_string();
    if name.is_empty() {
        name = "bai-nop".into();
    }
    if name.chars().count() > 120 {
        name = name.chars().take(120).collect();
    }
    name
}

fn safe_stt(stt: &str) -> String {
    let v: String = stt
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if v.is_empty() {
        "hs".into()
    } else {
        v
    }
}

fn bai_nop_dir(stt: &str) -> PathBuf {
    bai_nop_root().join(safe_stt(stt))
}

struct SavedFile {
    display_name: String,
    path: String,
    sha256: String,
    size: u64,
}

/// Lưu file nộp kèm sau khi kiểm tra whitelist đuôi + cấu trúc Office.
/// Tên thật do Server sinh (STT-câu-ngẫu nhiên.đuôi), ghi bằng create_new
/// nên không bao giờ ghi đè file cũ và không dùng tên từ mạng làm đường dẫn.
fn save_submitted_file(
    stt: &str,
    question_id: usize,
    kind: EssayKind,
    answer: &str,
) -> Result<Option<SavedFile>, String> {
    let Some(rest) = answer.strip_prefix("FILE:") else {
        return Ok(None);
    };
    if !kind.is_file() {
        return Err("Câu này không nhận file nộp kèm.".into());
    }
    let Some((raw_name, b64)) = rest.split_once(':') else {
        return Err("Định dạng file nộp không hợp lệ.".into());
    };
    if b64.is_empty() {
        return Ok(None);
    }
    if b64.len() > (MAX_SUBMIT_FILE / 3 + 2) * 4 {
        return Err("File nộp vượt quá 20MB.".into());
    }
    let data = base64_decode(b64)?;
    if data.len() > MAX_SUBMIT_FILE {
        return Err("File nộp vượt quá 20MB.".into());
    }
    let ext = validate_office_file(kind, raw_name, &data)?;
    let dir = bai_nop_dir(stt);
    std::fs::create_dir_all(&dir).map_err(|e| format!("Không tạo được thư mục bai-nop: {e}"))?;
    let sha256 = sha256_hex(&data);
    for _ in 0..16 {
        let name = format!(
            "{}-q{}-{}.{}",
            safe_stt(stt),
            question_id,
            random_hex(6),
            ext
        );
        let path = dir.join(&name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(&data)
                    .map_err(|e| format!("Không lưu được file nộp: {e}"))?;
                return Ok(Some(SavedFile {
                    display_name: sanitize_file_name(raw_name),
                    path: path.display().to_string(),
                    sha256,
                    size: data.len() as u64,
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Không lưu được file nộp: {e}")),
        }
    }
    Err("Không tạo được tên file nộp duy nhất.".into())
}

/// Mở file bằng ứng dụng mặc định của hệ điều hành.
fn open_with_default_app(path: &str) -> Result<(), String> {
    #[cfg(windows)]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", path]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Đề đã gửi cho một học sinh (để gửi lại khi máy kết nối lại).
#[derive(Clone)]
struct SentPaper {
    questions: Vec<PublicQuestion>,
    duration_secs: u64,
    start_at_unix: u64,
}

struct Shared {
    /// Khóa theo STT viết thường; báo danh lại cùng STT cập nhật dòng cũ.
    students: BTreeMap<String, Student>,
    /// Kênh gửi lệnh tới từng kết nối đang sống (conn_id -> sender).
    senders: HashMap<u64, mpsc::Sender<ServerMsg>>,
    /// Đáp án theo STT (chỉ ở server).
    keys: HashMap<String, BTreeMap<usize, Question>>,
    papers: HashMap<String, SentPaper>,
    results: Vec<ResultRecord>,
    /// Phòng đã khóa: không nhận học sinh mới (STT chưa có trong danh sách),
    /// chống người ngoài tự nhập mã phòng vào thi hộ/gian lận. Học sinh đã
    /// có trong danh sách vẫn kết nối lại được nếu họ tên khớp.
    room_locked: bool,
    /// Đợt dọn file rác máy học sinh gần nhất (lệnh CleanTemp): số máy đã
    /// gửi lệnh, số máy đã ACK Cleaned, và các conn_id còn chờ phản hồi.
    /// Gửi đợt mới sẽ đặt lại cả ba. ACK trùng/không thuộc đợt chờ không
    /// được đếm hai lần; máy ngắt kết nối khi còn chờ sẽ bị loại khỏi
    /// danh sách chờ (và ghi nhật ký chưa phản hồi).
    clean_sent: usize,
    clean_acked: usize,
    clean_pending: HashSet<u64>,
    /// STT -> submission_id đã khóa (nộp một lần). Gửi lại cùng id được
    /// trả lại kết quả cũ; id khác bị từ chối trừ khi giáo viên mở lại.
    submitted: HashMap<String, String>,
    /// STT giáo viên đã mở lại cho nộp lại (bỏ qua hạn + khóa một lần).
    reopened: HashSet<String>,
    /// Thời điểm giáo viên bấm Thu bài (rút ngắn hạn nộp).
    collect_at_unix: Option<u64>,
    /// Ân hạn nộp sau hạn/thu bài, giây (giáo viên cấu hình, mặc định 60).
    grace_secs: u64,
    /// Đề đang thi + mốc bắt đầu để phát đề cho học sinh vào muộn
    /// sau khi giáo viên mở khóa phòng duyệt bổ sung.
    current_exam: Option<Exam>,
    exam_start_unix: u64,
    exam_duration_secs: u64,
    /// Mật khẩu xem đáp án của đề đang thi và trạng thái kết thúc buổi.
    answer_password: String,
    session_ended: bool,
    /// Key giữ lại sau khi kết thúc để trả đáp án khi đúng mật khẩu.
    review_keys: HashMap<String, BTreeMap<usize, Question>>,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            students: BTreeMap::new(),
            senders: HashMap::new(),
            keys: HashMap::new(),
            papers: HashMap::new(),
            results: Vec::new(),
            room_locked: false,
            clean_sent: 0,
            clean_acked: 0,
            clean_pending: HashSet::new(),
            submitted: HashMap::new(),
            reopened: HashSet::new(),
            collect_at_unix: None,
            grace_secs: 60,
            current_exam: None,
            exam_start_unix: 0,
            exam_duration_secs: 0,
            answer_password: String::new(),
            session_ended: false,
            review_keys: HashMap::new(),
        }
    }
}

/// Ghi nhật ký kiểm toán (mở lại bài, nộp muộn bị từ chối...) vào
/// audit.log trong thư mục dữ liệu Server.
fn append_audit(message: &str) {
    let dir = server_data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("audit.log"))
    {
        let _ = writeln!(f, "{} {}", now_unix(), message);
    }
}

/// Trạng thái đợt dọn file rác gần nhất, để giao diện hiển thị
/// (đã gửi / đã phản hồi / còn chờ). Xem ServerApp::clean_temp_status.
#[derive(Clone, Copy, Default)]
struct CleanTempStatus {
    sent: usize,
    acked: usize,
    pending: usize,
}

/// Chuẩn hóa họ tên để so khớp khi kết nối lại vào phòng đã khóa:
/// bỏ khoảng trắng thừa, không phân biệt hoa thường.
fn normalize_name(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Quyết định cho vào phòng khi Hello: phòng mở thì ai có mã phòng cũng vào;
/// phòng đã khóa chỉ nhận STT đã có trong danh sách với họ tên khớp
/// (chống mạo danh STT của bạn khác). Err(true) = STT lạ, Err(false) = sai tên.
fn admission(locked: bool, existing_name: Option<&str>, name: &str) -> Result<(), bool> {
    if !locked {
        return Ok(());
    }
    match existing_name {
        None => Err(true),
        Some(existing) if normalize_name(existing) == normalize_name(name) => Ok(()),
        Some(_) => Err(false),
    }
}

fn stt_key(stt: &str) -> String {
    stt.trim().to_lowercase()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Thư mục chứa file exe (chỉ còn dùng để migration dữ liệu cũ).
fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Thư mục dữ liệu Server: Linux ~/.local/share/TracnghiemLAN/Server,
/// Windows %APPDATA%\TracnghiemLAN\Server. Không ghi vào thư mục cài đặt
/// (Program Files) nên giáo viên chạy quyền thường vẫn lưu được kết quả.
fn server_data_dir() -> PathBuf {
    data_dir().join("Server")
}

fn results_path() -> PathBuf {
    server_data_dir().join("results.json")
}

fn bai_nop_root() -> PathBuf {
    server_data_dir().join("bai-nop")
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if !to.exists() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// Migration một lần từ thư mục exe cũ sang thư mục dữ liệu mới:
/// chỉ sao chép khi đích chưa có, không xóa dữ liệu cũ.
fn migrate_legacy_from(legacy: &Path, dest: &Path) {
    let _ = std::fs::create_dir_all(dest);
    let legacy_results = legacy.join("results.json");
    let dest_results = dest.join("results.json");
    if legacy_results.is_file() && !dest_results.exists() {
        let _ = std::fs::copy(&legacy_results, &dest_results);
    }
    for name in ["bai-nop", "luu-tru"] {
        let src = legacy.join(name);
        let dst = dest.join(name);
        if src.is_dir() && !dst.exists() {
            let _ = copy_dir_recursive(&src, &dst);
        }
    }
}

fn migrate_legacy_data() {
    migrate_legacy_from(&exe_dir(), &server_data_dir());
}

/// Tổng dung lượng một file/thư mục (đệ quy), không theo symlink thư mục.
fn path_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            total += path_size(&entry.path());
        }
    }
    total
}

/// Các file .tmp còn sót ở tầng trên cùng của các thư mục cho trước.
/// Không bao giờ lấy file nằm trong thư mục ngân hàng đề (`bank_dir`).
fn collect_tmp_files(dirs: &[PathBuf], bank_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in dirs {
        if let Some(bank) = bank_dir {
            if dir.starts_with(bank) {
                continue;
            }
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_tmp = is_tmp_file_name(&entry.file_name().to_string_lossy());
                if is_tmp && path.is_file() {
                    if let Some(bank) = bank_dir {
                        if path.starts_with(bank) {
                            continue;
                        }
                    }
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Ghi results.json nguyên tử (file tạm + rename), gọi mỗi lần có bài nộp.
fn save_results(records: &[ResultRecord]) -> std::io::Result<()> {
    let path = results_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_string_pretty(records).unwrap_or_else(|_| "[]".into());
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

fn load_results() -> Vec<ResultRecord> {
    migrate_legacy_data();
    let path = results_path();
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Thư mục dữ liệu người dùng (đa nền tảng): Windows %APPDATA%, Linux ~/.local/share.
fn data_dir() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
    };
    base.unwrap_or_else(std::env::temp_dir)
        .join("TracnghiemLAN")
}

fn draft_path() -> PathBuf {
    data_dir().join("de-nhap.json")
}

/// Lưu bản nháp đề nguyên tử (file tạm + rename).
fn save_draft_json(json: &str) -> std::io::Result<()> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    let path = draft_path();
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

fn load_draft() -> Option<Exam> {
    let s = std::fs::read_to_string(draft_path()).ok()?;
    serde_json::from_str(&s).ok()
}

/// config.json trong thư mục dữ liệu người dùng (cạnh de-nhap.json):
/// hiện chỉ nhớ thư mục ngân hàng đề, gộp khóa để không mất dữ liệu khác.
fn config_path() -> PathBuf {
    data_dir().join("config.json")
}

fn load_bank_dir_config() -> Option<PathBuf> {
    let s = std::fs::read_to_string(config_path()).ok()?;
    bank::bank_dir_from_config(&s)
}

/// Ghi thư mục ngân hàng vào config.json nguyên tử (file tạm + rename),
/// giữ nguyên các khóa khác; config cũ hỏng thì báo lỗi, không ghi đè.
fn save_bank_dir_config(dir: &Path) -> Result<(), String> {
    let path = config_path();
    let existing = match std::fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Không đọc được config.json: {e}")),
    };
    let json = bank::merge_bank_dir_config(existing.as_deref(), dir)?;
    let data = data_dir();
    std::fs::create_dir_all(&data).map_err(|e| format!("Không tạo được thư mục dữ liệu: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("Không ghi được config.json: {e}"))?;
        f.write_all(json.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("Không ghi được config.json: {e}"))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("Không ghi được config.json: {e}"))
}

/// Giờ Việt Nam (UTC+7) dạng HH:MM:SS cho dòng trạng thái tự lưu.
fn clock_hms_vn() -> String {
    let secs = (now_unix() + 7 * 3600) % 86400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ------------------------------------------------------------------ network

fn discovery_thread(key: [u8; 32], log: mpsc::Sender<String>) {
    let socket = match UdpSocket::bind(("0.0.0.0", UDP_PORT)) {
        Ok(s) => s,
        Err(e) => {
            let _ = log.send(format!("❌ Không mở được cổng UDP {UDP_PORT}: {e}"));
            return;
        }
    };
    let _ = log.send(format!("📡 Đang nghe tìm phòng qua UDP {UDP_PORT}"));
    let mut buf = [0u8; 2048];
    let mut seen: HashMap<std::net::IpAddr, Vec<Instant>> = HashMap::new();
    loop {
        let (n, addr) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        // Giới hạn tần suất discovery theo IP: tối đa 30 lần/phút.
        let now = Instant::now();
        let hits = seen.entry(addr.ip()).or_default();
        hits.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if hits.len() >= 30 {
            continue;
        }
        hits.push(now);
        let Ok(disc) = serde_json::from_slice::<Discover>(&buf[..n]) else {
            continue;
        };
        if disc.nonce.len() > 128 || disc.proof.len() > 128 {
            continue;
        }
        // Chỉ trả lời khi proof đúng mã phòng; mã phòng không đi trên mạng.
        if disc.proof != discover_proof(&key, &disc.nonce) {
            continue;
        }
        let reply = DiscoverReply {
            tcp_port: TCP_PORT,
            proof: discover_reply_proof(&key, &disc.nonce),
        };
        if let Ok(data) = serde_json::to_vec(&reply) {
            let _ = socket.send_to(&data, addr);
        }
    }
}

fn tcp_thread(
    key: [u8; 32],
    shared: Arc<Mutex<Shared>>,
    log: mpsc::Sender<String>,
    next_conn: Arc<AtomicU64>,
) {
    let listener = match TcpListener::bind(("0.0.0.0", TCP_PORT)) {
        Ok(l) => l,
        Err(e) => {
            let _ = log.send(format!("❌ Không mở được cổng TCP {TCP_PORT}: {e}"));
            return;
        }
    };
    let _ = log.send(format!("🔌 Đang nghe học sinh kết nối TCP {TCP_PORT}"));
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                // Trần kết nối đồng thời: chống mở hàng nghìn thread từ LAN.
                if active.load(Ordering::SeqCst) >= 128 {
                    let _ = log.send("⚠️ Từ chối kết nối mới: đã đạt trần 128 kết nối.".into());
                    drop(stream);
                    continue;
                }
                let conn_id = next_conn.fetch_add(1, Ordering::SeqCst);
                let (key, shared, log) = (key, Arc::clone(&shared), log.clone());
                let active = Arc::clone(&active);
                active.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    handle_client(stream, conn_id, key, shared, log);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => {
                let _ = log.send(format!("⚠️ Lỗi chấp nhận kết nối: {e}"));
            }
        }
    }
}

fn handle_client(
    mut stream: TcpStream,
    conn_id: u64,
    key: [u8; 32],
    shared: Arc<Mutex<Shared>>,
    log: mpsc::Sender<String>,
) {
    let ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "?".into());
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    // --- Handshake: frame đầu tiên dùng room_key, mã hóa AEAD, counter từ 1.
    // Giới hạn frame trước xác thực rất nhỏ để chống cấp phát bộ nhớ.
    let hello = match read_frame_limited(&mut stream, MAX_PREAUTH_FRAME)
        .ok()
        .and_then(|f| {
            let counter = f.counter;
            open(&key, &f, 0).map(|payload| (counter, payload))
        }) {
        Some((counter, payload)) => match serde_json::from_str::<ClientMsg>(&payload) {
            Ok(ClientMsg::Hello { stt, name, class }) => (counter, stt, name, class),
            _ => {
                let _ = log.send(format!(
                    "⚠️ {ip}: frame đầu tiên không phải Hello, đóng kết nối"
                ));
                return;
            }
        },
        None => {
            let _ = log.send(format!(
                "⚠️ {ip}: handshake sai mã phòng/replay, đóng kết nối"
            ));
            return;
        }
    };
    let (mut last_counter, stt, name, class) = hello;
    let stt = stt.trim().to_string();
    let name = name.trim().to_string();
    let class = class.trim().to_string();
    if stt.is_empty()
        || stt.chars().count() > 32
        || name.is_empty()
        || name.chars().count() > 100
        || class.chars().count() > 32
    {
        let _ = log.send(format!(
            "⚠️ {ip}: thông tin báo danh không hợp lệ, đóng kết nối"
        ));
        return;
    }
    // Sau handshake: ping của client mỗi 5 giây nên timeout đọc 180 giây
    // đủ rộng cho mạng chập chờn mà không giữ thread vô hạn.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(180)));
    let skey = stt_key(&stt);

    // --- Kiểm tra khóa phòng + ghi danh trong cùng một lần giữ khóa, để
    // không ai lọt vào giữa lúc kiểm tra và lúc ghi vào danh sách.
    // Phòng đã khóa: STT lạ hoặc STT có sẵn nhưng họ tên không khớp đều bị
    // từ chối (chống tự nhập mã phòng vào thi hộ/mạo danh).
    let already_scored = {
        let mut sh = shared.lock().unwrap();
        let existing_name = sh.students.get(&skey).map(|s| s.name.clone());
        match admission(sh.room_locked, existing_name.as_deref(), &name) {
            Ok(()) => {}
            Err(is_new_stt) => {
                drop(sh);
                let message = "Phòng thi đã khóa, không nhận thêm học sinh. Liên hệ giáo viên.";
                let payload = serde_json::to_string(&ServerMsg::Error {
                    message: message.into(),
                })
                .unwrap();
                let _ = write_frame(&mut stream, &seal(&key, 1, &payload));
                if is_new_stt {
                    let _ = log.send(format!(
                        "⛔ Từ chối vào phòng đã khóa: STT {stt} - {name} ({class}) từ {ip} (STT chưa có trong danh sách)"));
                } else {
                    let _ = log.send(format!(
                        "⛔ Từ chối vào phòng đã khóa: STT {stt} khai tên \"{name}\" từ {ip} không khớp họ tên đã ghi (nghi mạo danh)"));
                }
                return;
            }
        }
        // Báo danh lại cùng STT: cập nhật dòng cũ, không chặn.
        let already_scored = sh
            .students
            .get(&skey)
            .map(|s| s.score.is_some())
            .unwrap_or(false);
        let status = if already_scored {
            "📥 Đã nộp bài".to_string()
        } else if sh.papers.contains_key(&skey) {
            "🚀 Đang làm bài".to_string()
        } else {
            "🟢 Sẵn sàng".to_string()
        };
        let score = sh.students.get(&skey).and_then(|s| s.score.clone());
        let pending = sh
            .students
            .get(&skey)
            .map(|s| s.essay_pending)
            .unwrap_or(false);
        sh.students.insert(
            skey.clone(),
            Student {
                stt: stt.clone(),
                name: name.clone(),
                class: class.clone(),
                ip: ip.clone(),
                conn_id,
                last_seen: Instant::now(),
                connected: true,
                status,
                score,
                essay_pending: pending,
            },
        );
        already_scored
    };

    // --- Welcome bằng room_key, rồi chuyển sang session_key.
    let session = random_hex(16);
    let welcome = serde_json::to_string(&ServerMsg::Welcome {
        session: session.clone(),
    })
    .unwrap();
    if write_frame(&mut stream, &seal(&key, 1, &welcome)).is_err() {
        let mut sh = shared.lock().unwrap();
        if let Some(s) = sh.students.get_mut(&skey) {
            if s.conn_id == conn_id {
                s.connected = false;
            }
        }
        return;
    }
    let sess_key = session_key(&key, &session);

    // Kênh lệnh từ GUI -> writer thread (counter server bắt đầu từ 2).
    let (tx, rx) = mpsc::channel::<ServerMsg>();
    {
        let mut sh = shared.lock().unwrap();
        sh.senders.insert(conn_id, tx.clone());
        // Kết nối lại giữa buổi thi: gửi lại đúng đề đã phát (cùng start_at).
        if !already_scored {
            if let Some(paper) = sh.papers.get(&skey).cloned() {
                let _ = tx.send(ServerMsg::Exam {
                    questions: paper.questions,
                    duration_secs: paper.duration_secs,
                    start_at_unix: paper.start_at_unix,
                });
                let _ = log.send(format!("↩️ {stt} - {name} kết nối lại, đã gửi lại đề"));
            } else if let Some(exam) = sh.current_exam.clone() {
                // Học sinh vào muộn sau khi giáo viên mở khóa duyệt bổ sung:
                // phát đề riêng, vẫn tính hạn từ mốc bắt đầu chung.
                let deadline = submission_deadline(
                    sh.exam_start_unix,
                    sh.exam_duration_secs,
                    sh.grace_secs,
                    sh.collect_at_unix,
                );
                if now_unix() <= deadline && !sh.session_ended {
                    let seed: u64 = rand::random();
                    let (questions, key) = make_paper(&exam, seed);
                    let (dur, start) = (sh.exam_duration_secs, sh.exam_start_unix);
                    sh.keys.insert(skey.clone(), key);
                    sh.papers.insert(
                        skey.clone(),
                        SentPaper {
                            questions: questions.clone(),
                            duration_secs: dur,
                            start_at_unix: start,
                        },
                    );
                    if let Some(st) = sh.students.get_mut(&skey) {
                        st.status = "🚀 Đang làm bài".into();
                    }
                    let _ = tx.send(ServerMsg::Exam {
                        questions,
                        duration_secs: dur,
                        start_at_unix: start,
                    });
                    let _ = log.send(format!("🚀 {stt} - {name} vào muộn, đã phát đề bổ sung"));
                }
            }
        }
    }
    let _ = log.send(format!("🟢 {stt} - {name} ({class}) từ {ip} đã vào phòng"));

    // Writer thread: mọi frame sau handshake dùng session_key.
    let mut write_half = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    std::thread::spawn(move || {
        let mut counter: u64 = 1; // Welcome đã dùng 1; frame phiên bắt đầu 2
        while let Ok(msg) = rx.recv() {
            counter += 1;
            let payload = match serde_json::to_string(&msg) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if write_frame(&mut write_half, &seal(&sess_key, counter, &payload)).is_err() {
                break;
            }
        }
        let _ = write_half.shutdown(std::net::Shutdown::Both);
    });

    // --- Vòng đọc frame của client (session_key, chống replay).
    while let Ok(frame) = read_frame(&mut stream) {
        let Some(payload) = open(&sess_key, &frame, last_counter) else {
            let _ = log.send(format!(
                "⚠️ {stt} ({ip}): frame sai HMAC/replay, đóng kết nối"
            ));
            break;
        };
        last_counter = frame.counter;
        let msg: ClientMsg = match serde_json::from_str(&payload) {
            Ok(m) => m,
            // Payload không parse được (định dạng tương lai): bỏ qua frame
            // thay vì ngắt kết nối. Frame đã qua kiểm HMAC/chống replay ở
            // trên và last_counter đã cập nhật nên không mở lỗ replay.
            Err(_) => continue,
        };
        match msg {
            ClientMsg::Ping => {
                touch(&shared, &skey, conn_id);
                let _ = tx.send(ServerMsg::Pong);
            }
            ClientMsg::Hello { .. } => {
                touch(&shared, &skey, conn_id);
            }
            ClientMsg::Submit {
                submission_id,
                answers,
            } => {
                touch(&shared, &skey, conn_id);
                handle_submit(
                    &shared,
                    &log,
                    &tx,
                    &skey,
                    &stt,
                    &name,
                    &class,
                    submission_id,
                    answers,
                );
            }
            ClientMsg::RequestAnswers { password } => {
                touch(&shared, &skey, conn_id);
                handle_request_answers(&shared, &log, &tx, &skey, &stt, &name, &password);
            }
            ClientMsg::Cleaned { removed } => {
                touch(&shared, &skey, conn_id);
                let (was_pending, acked, pending) = {
                    let mut sh = shared.lock().unwrap();
                    let was_pending = sh.clean_pending.remove(&conn_id);
                    if was_pending {
                        sh.clean_acked += 1;
                    }
                    (was_pending, sh.clean_acked, sh.clean_pending.len())
                };
                if was_pending {
                    let _ = log.send(format!(
                        "🧹 {stt} - {name} đã dọn file tạm ({removed} file). Đã phản hồi {acked}/{} máy{}",
                        acked + pending,
                        if pending == 0 {
                            " — hoàn tất đợt dọn.".to_string()
                        } else {
                            format!(", còn chờ {pending} máy.")
                        }
                    ));
                } else {
                    // ACK không thuộc đợt đang chờ (gửi trùng hoặc đợt cũ):
                    // ghi nhận nhưng không đếm thêm.
                    let _ = log.send(format!(
                        "🧹 {stt} - {name} báo đã dọn file tạm ({removed} file)."
                    ));
                }
            }
            ClientMsg::Unknown => {
                // Message lạ từ client bản mới hơn: bỏ qua, giữ kết nối;
                // vẫn tính là máy còn sống vì frame đã xác thực HMAC.
                touch(&shared, &skey, conn_id);
            }
        }
    }

    // Ngắt kết nối: chỉ đánh dấu offline nếu dòng vẫn thuộc kết nối này
    // (học sinh có thể đã báo danh lại bằng kết nối mới).
    let clean_still_pending = {
        let mut sh = shared.lock().unwrap();
        sh.senders.remove(&conn_id);
        // Còn chờ ACK dọn file mà đã ngắt: loại khỏi danh sách chờ để
        // số máy chưa phản hồi không bị treo vĩnh viễn.
        let clean_still_pending = sh.clean_pending.remove(&conn_id);
        if let Some(s) = sh.students.get_mut(&skey) {
            if s.conn_id == conn_id {
                s.connected = false;
                if s.score.is_none() && s.status.contains("Sẵn sàng") {
                    s.status = "⚪ Mất kết nối".into();
                }
            }
        }
        clean_still_pending
    };
    if clean_still_pending {
        let _ = log.send(format!(
            "⚠️ {stt} - {name} ngắt kết nối khi chưa phản hồi lệnh dọn file tạm."
        ));
    }
    let _ = log.send(format!("⚪ {stt} - {name} ({ip}) đã ngắt kết nối"));
}

fn touch(shared: &Arc<Mutex<Shared>>, skey: &str, conn_id: u64) {
    let mut sh = shared.lock().unwrap();
    if let Some(s) = sh.students.get_mut(skey) {
        if s.conn_id == conn_id {
            s.last_seen = Instant::now();
            s.connected = true;
        }
    }
}

fn handle_request_answers(
    shared: &Arc<Mutex<Shared>>,
    log: &mpsc::Sender<String>,
    tx: &mpsc::Sender<ServerMsg>,
    skey: &str,
    stt: &str,
    name: &str,
    password: &str,
) {
    let reply = {
        let sh = shared.lock().unwrap();
        if !sh.session_ended {
            Err("Chỉ xem được đáp án sau khi giáo viên kết thúc buổi thi.".to_string())
        } else if sh.answer_password.is_empty() || password.trim() != sh.answer_password {
            Err("Mật khẩu xem đáp án không đúng.".to_string())
        } else if let Some(key) = sh.review_keys.get(skey).or_else(|| sh.keys.get(skey)) {
            let mut items: Vec<AnswerKeyItem> = key
                .values()
                .filter(|q| q.kind != QuestionKind::Essay)
                .map(|q| AnswerKeyItem {
                    question_id: q.id,
                    part: q.part,
                    correct: q.correct.clone(),
                })
                .collect();
            items.sort_by_key(|i| (i.part, i.question_id));
            Ok(items)
        } else {
            Err("Không tìm thấy đề của học sinh này trong buổi thi vừa kết thúc.".to_string())
        }
    };
    match reply {
        Ok(items) => {
            let _ = log.send(format!("🔑 {stt} - {name} đã xem đáp án sau buổi thi."));
            append_audit(&format!("view-answers stt={stt} name={name}"));
            let _ = tx.send(ServerMsg::Answers { items });
        }
        Err(message) => {
            let _ = tx.send(ServerMsg::Error { message });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_submit(
    shared: &Arc<Mutex<Shared>>,
    log: &mpsc::Sender<String>,
    tx: &mpsc::Sender<ServerMsg>,
    skey: &str,
    stt: &str,
    name: &str,
    class: &str,
    submission_id: String,
    answers: Vec<Answer>,
) {
    let submission_id = if submission_id.trim().is_empty() {
        random_hex(16)
    } else {
        submission_id.trim().chars().take(64).collect::<String>()
    };
    // Kiểm tra + khóa bài trong cùng một lần giữ khóa: hạn nộp, nộp một
    // lần, gửi trùng cùng submission_id, đáp án hợp lệ. Đặt chỗ submitted
    // ngay tại đây để hai frame Submit song song không cùng lọt qua.
    let prepared = {
        let mut sh = shared.lock().unwrap();
        let Some(key) = sh.keys.get(skey).cloned() else {
            drop(sh);
            let _ = tx.send(ServerMsg::Error {
                message: "Máy chủ chưa phát đề cho STT này.".into(),
            });
            let _ = log.send(format!("⚠️ {stt} - {name} nộp bài nhưng chưa được phát đề"));
            return;
        };
        if let Some(prev_id) = sh.submitted.get(skey).cloned() {
            if prev_id == submission_id {
                // Gửi lại do mất mạng: trả lại kết quả cũ, không chấm lại.
                let score = sh
                    .results
                    .iter()
                    .find(|r| stt_key(&r.stt) == skey)
                    .map(|r| r.score.clone());
                drop(sh);
                if let Some(score) = score {
                    let _ = tx.send(ServerMsg::Result { score });
                } else {
                    let _ = tx.send(ServerMsg::Error {
                        message: "Bài đã được ghi nhận, đang chấm. Hãy chờ kết quả.".into(),
                    });
                }
                return;
            }
            if !sh.reopened.contains(skey) {
                drop(sh);
                let _ = tx.send(ServerMsg::Error {
                    message: "Bài đã nộp và đã khóa. Liên hệ giáo viên nếu cần mở lại.".into(),
                });
                let _ = log.send(format!("⛔ {stt} - {name} nộp lại nhưng bài đã khóa"));
                append_audit(&format!("resubmit-rejected stt={stt} name={name}"));
                return;
            }
        }
        let reopened = sh.reopened.contains(skey);
        if !reopened {
            if let Some(paper) = sh.papers.get(skey) {
                let deadline = submission_deadline(
                    paper.start_at_unix,
                    paper.duration_secs,
                    sh.grace_secs,
                    sh.collect_at_unix,
                );
                if now_unix() > deadline {
                    drop(sh);
                    let _ = tx.send(ServerMsg::Error {
                        message: "Đã quá hạn nộp bài (kể cả thời gian ân hạn). Liên hệ giáo viên."
                            .into(),
                    });
                    let _ = log.send(format!("⛔ {stt} - {name} nộp muộn quá hạn, đã từ chối"));
                    append_audit(&format!("late-submit-rejected stt={stt} name={name}"));
                    return;
                }
            }
        }
        let answers = match sanitize_answers(&key, &answers) {
            Ok(a) => a,
            Err(message) => {
                drop(sh);
                let _ = tx.send(ServerMsg::Error {
                    message: message.clone(),
                });
                let _ = log.send(format!(
                    "⚠️ {stt} - {name} nộp đáp án không hợp lệ: {message}"
                ));
                return;
            }
        };
        sh.submitted.insert(skey.to_string(), submission_id.clone());
        sh.reopened.remove(skey);
        (key, answers)
    };
    let (key, answers) = prepared;
    // Chấm ở thread riêng: chạy bộ test Python/C++ trong sandbox có thể
    // mất vài giây, không chặn vòng đọc mạng của các máy khác.
    let (shared, log, tx) = (Arc::clone(shared), log.clone(), tx.clone());
    let (skey, stt, name, class) = (
        skey.to_string(),
        stt.to_string(),
        name.to_string(),
        class.to_string(),
    );
    std::thread::spawn(move || {
        let mut sc = score(&key, &answers);
        let mut essay_details = Vec::new();
        for q in key.values().filter(|q| q.kind == QuestionKind::Essay) {
            let raw = answers
                .iter()
                .find(|a| a.question_id == q.id)
                .and_then(|a| a.values.first().cloned())
                .unwrap_or_default();
            let mut detail = EssayDetail {
                question_id: q.id,
                text: q.text.clone(),
                kind: q.essay_kind,
                answer: raw.clone(),
                max_points: q.essay_points,
                awarded: None,
                suggested: None,
                tests: Vec::new(),
                file_name: None,
                file_path: None,
                file_error: None,
                file_sha256: None,
                file_size: None,
            };
            if q.essay_kind.is_code() && !q.tests.is_empty() {
                // Chỉ chạy trong sandbox; không sandbox thì run_tests từ chối.
                detail.tests = run_tests(q, &raw);
                let ran = detail.tests.iter().any(|t| {
                    t.passed
                        || t.error
                            .as_deref()
                            .map(|e| !e.contains("sandbox"))
                            .unwrap_or(false)
                });
                detail.suggested = if ran {
                    Some(essay_test_score(q, &detail.tests))
                } else {
                    None
                };
            }
            if q.essay_kind.is_file() || raw.starts_with("FILE:") {
                match save_submitted_file(&stt, q.id, q.essay_kind, &raw) {
                    Ok(Some(saved)) => {
                        detail.answer = String::new();
                        detail.file_name = Some(saved.display_name);
                        detail.file_path = Some(saved.path);
                        detail.file_sha256 = Some(saved.sha256);
                        detail.file_size = Some(saved.size);
                    }
                    Ok(None) => {
                        detail.file_error = Some("Học sinh chưa nộp file cho câu này.".into());
                    }
                    Err(e) => detail.file_error = Some(e),
                }
            }
            essay_details.push(detail);
        }
        let pending = essay_pending(&essay_details);
        sc.essay = round2(essay_details.iter().map(|d| d.awarded.unwrap_or(0.0)).sum());
        sc.total = round2(sc.part1 + sc.part2 + sc.part3 + sc.essay);

        let records = {
            let mut sh = shared.lock().unwrap();
            let record = ResultRecord {
                stt: stt.clone(),
                name: name.clone(),
                class: class.clone(),
                score: sc.clone(),
                answers,
                submitted_at_unix: now_unix(),
                submission_id: submission_id.clone(),
                essay_details,
            };
            // Bản ghi mới thay bản cũ chỉ khi giáo viên đã mở lại bài.
            sh.results.retain(|r| stt_key(&r.stt) != skey);
            sh.results.push(record);
            if let Some(s) = sh.students.get_mut(&skey) {
                s.score = Some(sc.clone());
                s.essay_pending = pending;
                s.status = "📥 Đã nộp bài".into();
                s.last_seen = Instant::now();
            }
            sh.results.clone()
        };
        match save_results(&records) {
            Ok(()) => {
                let _ = log.send(format!(
                    "📥 {stt} - {name} ({class}) nộp bài: TN {:.2} | Đ/S {:.2} | Ngắn {:.2} | TL {} | Tổng {:.2}{}",
                    sc.part1, sc.part2, sc.part3,
                    if pending { "chờ chấm".to_string() } else { format!("{:.2}", sc.essay) },
                    sc.total,
                    if pending { " (chưa gồm tự luận)" } else { "" }
                ));
            }
            Err(e) => {
                let _ = log.send(format!("❌ Không ghi được results.json: {e}"));
            }
        }
        append_audit(&format!(
            "submit stt={stt} name={name} total={:.2}",
            sc.total
        ));
        let _ = tx.send(ServerMsg::Result { score: sc });
    });
}

// ------------------------------------------------------------------ GUI

#[derive(Clone, Copy, PartialEq)]
enum ExpandTarget {
    QuestionText(usize),
    /// Ô lựa chọn (Phần 1) / ý (Phần 2): (chỉ số câu, chỉ số lựa chọn 0..4).
    ChoiceText(usize, usize),
    TestInput(usize, usize),
    TestExpected(usize, usize),
}

/// Menu/bảng chọn ngân hàng được mở từ đâu: chọn để thi (thẻ Đề thi)
/// hay chọn để mở sửa (tab Soạn đề).
#[derive(Clone, Copy, PartialEq)]
enum BankTarget {
    Room,
    Editor,
}

/// Hành động chọn trong menu ngân hàng, thực thi sau khi menu đóng
/// (tránh mượn self trong lúc vẽ menu).
enum BankAction {
    ChooseFolder,
    Refresh,
    OpenFile(PathBuf),
    OpenPicker(BankNode),
}

/// Bảng chọn ngân hàng lớn (cây sâu >4 cấp hoặc thư mục >30 mục).
struct BankPicker {
    target: BankTarget,
    /// Cây con được mở bảng chọn (thư mục sâu/nhiều mục, hoặc cả gốc).
    root: BankNode,
    search: String,
    selected: Option<PathBuf>,
}

/// Hộp thoại "Lưu đề" trong app: nhập tên, rồi hỏi ghi đè khi trùng tên.
struct SaveBankDialog {
    name: String,
    /// Some(path) khi file đã tồn tại, đang chờ chọn Ghi đè/Đổi tên.
    confirm_overwrite: Option<PathBuf>,
    error: Option<String>,
}

/// Bảng chấm tự luận của một học sinh: chọn từng câu để chấm độc lập.
struct GradeDialog {
    skey: String,
    /// Chỉ số câu tự luận đang chọn trong essay_details.
    idx: usize,
}

/// Hộp thoại Xóa dữ liệu tạm: tích chọn từng loại kèm dung lượng đo lúc mở.
struct CleanDataDialog {
    draft: bool,
    results: bool,
    tmp: bool,
    draft_size: Option<u64>,
    results_size: Option<u64>,
    bai_nop_size: Option<u64>,
    tmp_files: Vec<PathBuf>,
    tmp_size: u64,
}

/// Hộp thoại xác nhận Kết thúc buổi thi.
struct EndSessionDialog {
    clean_students: bool,
}

struct ServerApp {
    room_code: String,
    duration_min: u64,
    grace_secs: u64,
    exam: Option<Exam>,
    exam_path: String,
    room_open: bool,
    exam_started: bool,
    shared: Arc<Mutex<Shared>>,
    log_tx: mpsc::Sender<String>,
    log_rx: mpsc::Receiver<String>,
    logs: Vec<String>,
    tab: Tab,
    editor: Exam,
    editor_selected: Option<usize>,
    editor_messages: Vec<String>,
    editor_valid: Option<bool>,
    /// JSON bản nháp lần lưu gần nhất (để chỉ ghi khi nội dung đổi).
    draft_last_json: String,
    draft_saved_at: Option<String>,
    draft_last_check: Instant,
    demo: bool,
    /// Đề mẫu Tin học đang chọn trong demo (0..=3).
    demo_exam_idx: usize,
    /// Học sinh đang chọn trong bảng (stt_key) để xem/chấm tự luận.
    selected_student: Option<String>,
    /// Điểm tự luận giáo viên đang nhập: (stt_key, question_id) -> điểm.
    detail_scores: HashMap<(String, usize), f64>,
    /// Chiều cao ô soạn kéo giãn được (bản test giao diện).
    editor_heights: HashMap<String, f32>,
    /// Ô đang bung toàn màn hình để soạn.
    expanded_editor: Option<ExpandTarget>,
    /// Thư mục ngân hàng đề đã chọn (nhớ trong config.json; TN_BANK_DIR
    /// ghi đè khi khởi động để chụp demo, không ghi config).
    bank_dir: Option<PathBuf>,
    /// Cây ngân hàng đã quét/lọc; quét lại khi mở app, đổi thư mục,
    /// bấm Làm mới và sau khi Lưu đề.
    bank_tree: Option<Rc<BankNode>>,
    /// Tên file đề đang mở trong editor (để hiện ở hàng ngân hàng).
    editor_file_name: Option<String>,
    /// File ngân hàng của đề đang mở: Lưu đề ghi đè đúng file này.
    /// None = đề mới/nhập từ ngoài ngân hàng, Lưu đề sẽ hỏi tên.
    editor_bank_path: Option<PathBuf>,
    bank_picker: Option<BankPicker>,
    save_bank_dialog: Option<SaveBankDialog>,
    /// TN_DEMO_BANK_MENU=1: tự sổ menu ngân hàng đầu tiên để chụp demo.
    demo_open_bank_menu: bool,
    /// Cửa sổ Xem bài (chỉ đọc): stt_key của học sinh đang xem.
    view_student: Option<String>,
    /// Bảng chấm tự luận đang mở (bấm Chờ chấm/Đã chấm trong bảng).
    grade_dialog: Option<GradeDialog>,
    clean_data_dialog: Option<CleanDataDialog>,
    /// Hộp xác nhận Dọn máy học sinh đang mở.
    confirm_clean_students: bool,
    end_session_dialog: Option<EndSessionDialog>,
    /// Đã xuất Excel bảng điểm trong phiên này chưa (cảnh báo khi kết thúc).
    exported_excel: bool,
    /// Mã phòng của luồng nghe mạng đã khởi động (không dừng được luồng;
    /// đổi mã phòng cần khởi động lại app — xem open_room).
    listener_room_code: Option<String>,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Room,
    Editor,
}

fn empty_exam() -> Exam {
    Exam {
        questions: Vec::new(),
        answer_password: String::new(),
        pick: BTreeMap::new(),
        warnings: Vec::new(),
    }
}

fn kind_of(part: u8) -> QuestionKind {
    match part {
        1 => QuestionKind::Single,
        2 => QuestionKind::TrueFalse,
        3 => QuestionKind::Short,
        _ => QuestionKind::Essay,
    }
}

/// Bảo đảm cấu trúc tối thiểu để form sửa không panic với đề nhập từ Word.
fn normalize_question(q: &mut Question) {
    q.kind = kind_of(q.part);
    match q.kind {
        QuestionKind::Single => {
            q.choices.resize(4, String::new());
            q.choices.truncate(4);
            if !matches!(
                q.correct.first().map(|s| s.as_str()),
                Some("A" | "B" | "C" | "D")
            ) {
                q.correct = vec!["A".into()];
            }
            if q.points <= 0.0 {
                q.points = 0.25;
            }
        }
        QuestionKind::TrueFalse => {
            q.choices.resize(4, String::new());
            q.choices.truncate(4);
            q.correct.resize(4, "S".into());
            q.correct.truncate(4);
            for c in &mut q.correct {
                if c != "Đ" && c != "S" {
                    *c = "S".into();
                }
            }
            q.part_points.resize(4, 0.0);
            q.part_points.truncate(4);
            if q.part_points.iter().all(|v| *v <= 0.0) {
                q.part_points = vec![0.1, 0.25, 0.5, 1.0];
            }
        }
        QuestionKind::Short => {
            if q.correct.is_empty() {
                q.correct = vec![String::new()];
            }
            if q.points <= 0.0 {
                q.points = 0.5;
            }
        }
        QuestionKind::Essay => {
            if q.essay_points <= 0.0 {
                q.essay_points = 1.0;
            }
        }
    }
}

fn new_question(part: u8, section: &str) -> Question {
    let mut q = Question {
        id: 0,
        part,
        section: section.to_string(),
        kind: kind_of(part),
        text: String::new(),
        choices: Vec::new(),
        correct: Vec::new(),
        points: 0.0,
        part_points: Vec::new(),
        short_mode: ShortMode::default(),
        essay_kind: EssayKind::default(),
        tests: Vec::new(),
        essay_points: 0.0,
    };
    normalize_question(&mut q);
    q
}

/// Tổng điểm tối đa từng phần, có tính số câu chọn ngẫu nhiên theo bài.
fn max_scores(exam: &Exam) -> [f64; 4] {
    let mut groups: BTreeMap<String, Vec<&Question>> = BTreeMap::new();
    for q in &exam.questions {
        groups
            .entry(format!("{}::{}", q.part, q.section))
            .or_default()
            .push(q);
    }
    let mut totals = [0.0f64; 4];
    for (key, qs) in groups {
        let n = exam
            .pick
            .get(&key)
            .copied()
            .unwrap_or(qs.len())
            .min(qs.len());
        // Điểm tối đa: lấy n câu điểm cao nhất trong bài.
        let mut pts: Vec<f64> = qs
            .iter()
            .map(|q| match q.kind {
                QuestionKind::TrueFalse => q.part_points.last().copied().unwrap_or(0.0),
                QuestionKind::Essay => q.essay_points,
                _ => q.points,
            })
            .collect();
        pts.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
        if let Some(first) = qs.first() {
            if (1..=4).contains(&first.part) {
                totals[(first.part - 1) as usize] += pts.iter().take(n).sum::<f64>();
            }
        }
    }
    totals
}

/// Bốn đề mẫu môn Tin học cho chế độ demo (TN_DEMO=1), mỗi đề một loại
/// tự luận khác nhau để test tính năng: Viết trình bày / Python / HTML /
/// Nộp file Excel. Mỗi đề đủ Phần 1–4; Phần 3 có câu Linh hoạt và Nghiêm ngặt.
fn demo_exams() -> Vec<Exam> {
    fn q(
        id: usize,
        part: u8,
        section: &str,
        text: &str,
        choices: &[&str],
        correct: &[&str],
        points: f64,
    ) -> Question {
        Question {
            id,
            part,
            section: section.into(),
            kind: kind_of(part),
            text: text.into(),
            choices: choices.iter().map(|s| s.to_string()).collect(),
            correct: correct.iter().map(|s| s.to_string()).collect(),
            points,
            part_points: if part == 2 {
                vec![0.25, 0.5, 0.75, 1.0]
            } else {
                Vec::new()
            },
            short_mode: ShortMode::Flexible,
            essay_kind: EssayKind::Text,
            tests: Vec::new(),
            essay_points: if part == 4 { 1.0 } else { 0.0 },
        }
    }
    fn exam(
        mut questions: Vec<Question>,
        essay_kind: EssayKind,
        strict_id: usize,
        tests: Vec<TestCase>,
    ) -> Exam {
        for qq in &mut questions {
            if qq.id == strict_id {
                qq.short_mode = ShortMode::Strict;
            }
            if qq.part == 4 {
                qq.essay_kind = essay_kind;
                // Bộ test gắn cho câu tự luận 1; câu tự luận 2 giáo viên
                // chấm tay (demo chấm từng câu độc lập).
                if qq.id == 15 {
                    qq.tests = tests.clone();
                }
            }
        }
        Exam {
            questions,
            answer_password: "1234".into(),
            pick: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    // ---- Đề 1: Phần cứng — tự luận Viết trình bày
    let de1 = exam(vec![
        q(1, 1, "Bài 1 – Phần cứng", "Bộ phận nào được coi là \"bộ não\" của máy tính, thực hiện các phép tính và điều khiển hoạt động của máy?", &["RAM", "CPU", "Ổ cứng SSD", "Card màn hình"], &["B"], 0.25),
        q(2, 1, "Bài 1 – Phần cứng", "Đặc điểm nào sau đây đúng với RAM?", &["Lưu dữ liệu vĩnh viễn khi tắt máy", "Chỉ đọc, không ghi được", "Mất dữ liệu khi tắt máy", "Là thiết bị xuất dữ liệu"], &["C"], 0.25),
        q(3, 1, "Bài 1 – Phần cứng", "ROM thường chứa nội dung gì?", &["Chương trình khởi động máy (firmware/BIOS)", "Bài làm của học sinh", "Ảnh chụp màn hình", "File nhạc đang phát"], &["A"], 0.25),
        q(4, 1, "Bài 1 – Phần cứng", "Thiết bị lưu trữ nào không có bộ phận chuyển động cơ học, tốc độ đọc/ghi nhanh?", &["Đĩa CD", "Ổ cứng HDD", "Ổ SSD", "Băng từ"], &["C"], 0.25),
        q(5, 1, "Bài 2 – Thiết bị vào/ra", "Thiết bị nào sau đây là thiết bị vào (input)?", &["Máy in", "Bàn phím", "Loa", "Màn hình"], &["B"], 0.25),
        q(6, 1, "Bài 2 – Thiết bị vào/ra", "Thiết bị nào sau đây là thiết bị ra (output)?", &["Chuột", "Máy quét (scanner)", "Micro", "Máy chiếu"], &["D"], 0.25),
        q(7, 1, "Bài 2 – Thiết bị vào/ra", "1 byte bằng bao nhiêu bit?", &["4 bit", "8 bit", "16 bit", "1024 bit"], &["B"], 0.25),
        q(8, 1, "Bài 2 – Thiết bị vào/ra", "Phần mềm nào quản lý tài nguyên máy tính và là nền để chạy các ứng dụng?", &["Trình duyệt web", "Phần mềm diệt virus", "Hệ điều hành", "Phần mềm soạn thảo"], &["C"], 0.25),
        q(9, 2, "Bài 1 – Nhận định", "Xét các nhận định sau về bộ nhớ máy tính. Đánh dấu Đúng/Sai cho từng ý.",
          &["RAM lưu dữ liệu tạm thời trong lúc máy đang chạy.",
            "Tắt máy thì dữ liệu trong ROM bị mất hết.",
            "Dung lượng RAM lớn giúp máy chạy nhiều chương trình cùng lúc mượt hơn.",
            "Ổ cứng là bộ nhớ trong (bộ nhớ chính) của máy tính."],
          &["Đ", "S", "Đ", "S"], 0.0),
        q(10, 2, "Bài 1 – Nhận định", "Xét các nhận định sau về thiết bị lưu trữ. Đánh dấu Đúng/Sai cho từng ý.",
          &["SSD thường nhanh hơn HDD khi khởi động máy.",
            "USB flash drive dùng để lưu trữ và di chuyển dữ liệu.",
            "Đĩa CD chỉ ghi được dữ liệu, không đọc được.",
            "Sao lưu dữ liệu giúp phòng tránh mất dữ liệu khi ổ cứng hỏng."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(11, 3, "Bài 1 – Trả lời ngắn", "1 KB bằng bao nhiêu byte?", &[], &["1024"], 0.5),
        q(12, 3, "Bài 1 – Trả lời ngắn", "Viết tắt tiếng Anh của bộ xử lý trung tâm là gì? (viết đúng 3 chữ cái in hoa)", &[], &["CPU"], 0.5),
        q(13, 3, "Bài 1 – Trả lời ngắn", "Bộ nhớ truy cập ngẫu nhiên được viết tắt là gì?", &[], &["RAM | bộ nhớ RAM"], 0.5),
        q(14, 3, "Bài 1 – Trả lời ngắn", "Số nhị phân 1010 bằng bao nhiêu trong hệ thập phân?", &[], &["10"], 0.5),
        q(15, 4, "Bài 1 – Tự luận", "So sánh RAM và ROM: nêu điểm giống nhau, khác nhau về khả năng đọc/ghi, tính chất mất dữ liệu khi tắt máy và vai trò của mỗi loại trong máy tính.", &[], &[], 0.0),
        q(16, 4, "Bài 1 – Tự luận", "Nêu vai trò của hệ điều hành trong máy tính và cho hai ví dụ về hệ điều hành mà em biết.", &[], &[], 0.0),
    ], EssayKind::Text, 12, Vec::new());

    // ---- Đề 2: Python — tự luận viết mã, có bộ test
    let de2 = exam(vec![
        q(1, 1, "Bài 1 – Python cơ bản", "Lệnh nào dùng để in ra màn hình trong Python?", &["echo()", "print()", "printf()", "cout"], &["B"], 0.25),
        q(2, 1, "Bài 1 – Python cơ bản", "Sau lệnh x = 5, kiểu dữ liệu của x là gì?", &["str", "float", "int", "bool"], &["C"], 0.25),
        q(3, 1, "Bài 1 – Python cơ bản", "Hàm input() trong Python trả về dữ liệu kiểu gì?", &["int", "str", "float", "list"], &["B"], 0.25),
        q(4, 1, "Bài 1 – Python cơ bản", "range(1, 5) tạo ra dãy số nào?", &["1, 2, 3, 4, 5", "0, 1, 2, 3, 4", "1, 2, 3, 4", "5, 4, 3, 2, 1"], &["C"], 0.25),
        q(5, 1, "Bài 2 – Cấu trúc điều khiển", "Từ khóa nào dùng để khai báo vòng lặp với số lần biết trước trong Python?", &["while", "for", "loop", "repeat"], &["B"], 0.25),
        q(6, 1, "Bài 2 – Cấu trúc điều khiển", "Kí hiệu nào dùng để viết chú thích một dòng trong Python?", &["//", "/* */", "#", "--"], &["C"], 0.25),
        q(7, 1, "Bài 2 – Cấu trúc điều khiển", "Cho a = [10, 20, 30]. Giá trị của a[1] là gì?", &["10", "20", "30", "Lỗi"], &["B"], 0.25),
        q(8, 1, "Bài 2 – Cấu trúc điều khiển", "Phép toán nào cho phần dư của phép chia trong Python?", &["/", "//", "%", "**"], &["C"], 0.25),
        q(9, 2, "Bài 1 – Nhận định", "Xét đoạn chương trình:\nn = 4\ns = 0\nfor i in range(1, n + 1):\n    s = s + i\nprint(s)\nĐánh dấu Đúng/Sai cho từng nhận định.",
          &["Vòng lặp chạy 4 lần.", "Giá trị cuối cùng của s là 10.",
            "Chương trình in ra 1 2 3 4.", "Biến i nhận các giá trị 1, 2, 3, 4."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(10, 2, "Bài 1 – Nhận định", "Xét các nhận định sau về Python. Đánh dấu Đúng/Sai cho từng ý.",
          &["Python phân biệt chữ hoa và chữ thường trong tên biến.",
            "Dấu hai chấm (:) là bắt buộc sau câu lệnh if.",
            "Thụt lề trong Python chỉ để đẹp, không ảnh hưởng chương trình.",
            "int(\"15\") cho kết quả là số nguyên 15."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(11, 3, "Bài 1 – Trả lời ngắn", "Kết quả của biểu thức 2 + 3 * 4 trong Python là bao nhiêu?", &[], &["14"], 0.5),
        q(12, 3, "Bài 1 – Trả lời ngắn", "Viết đúng tên hàm dùng để đếm số phần tử của một danh sách trong Python (chỉ ghi tên hàm, không có dấu ngoặc).", &[], &["len"], 0.5),
        q(13, 3, "Bài 1 – Trả lời ngắn", "print(7 // 2) in ra số nào?", &[], &["3"], 0.5),
        q(14, 3, "Bài 1 – Trả lời ngắn", "Từ khóa nào dùng để định nghĩa một hàm trong Python?", &[], &["def"], 0.5),
        q(15, 4, "Bài 1 – Tự luận", "Viết chương trình Python đọc một số nguyên dương n từ bàn phím, tính và in ra tổng S = 1 + 2 + ... + n. Ví dụ: nhập 5 thì in ra 15.", &[], &[], 0.0),
        q(16, 4, "Bài 1 – Tự luận", "Viết chương trình Python đọc một số nguyên dương n từ bàn phím, in ra các số chẵn từ 1 đến n, cách nhau bởi dấu cách. Ví dụ: nhập 7 thì in ra 2 4 6.", &[], &[], 0.0),
    ], EssayKind::Python, 12, vec![
        TestCase { input: "5".into(), expected: "15".into() },
        TestCase { input: "1".into(), expected: "1".into() },
        TestCase { input: "10".into(), expected: "55".into() },
    ]);

    // ---- Đề 3: HTML — tự luận viết mã HTML
    let de3 = exam(vec![
        q(1, 1, "Bài 1 – HTML cơ bản", "Thẻ nào dùng để tạo một đoạn văn trong HTML?", &["<para>", "<p>", "<text>", "<div2>"], &["B"], 0.25),
        q(2, 1, "Bài 1 – HTML cơ bản", "Thuộc tính nào của thẻ <a> chứa địa chỉ liên kết?", &["src", "link", "href", "url"], &["C"], 0.25),
        q(3, 1, "Bài 1 – HTML cơ bản", "Thẻ nào dùng để chèn hình ảnh vào trang web?", &["<image>", "<pic>", "<img>", "<photo>"], &["C"], 0.25),
        q(4, 1, "Bài 1 – HTML cơ bản", "Tiêu đề lớn nhất trong HTML dùng thẻ nào?", &["<h6>", "<head>", "<title>", "<h1>"], &["D"], 0.25),
        q(5, 1, "Bài 2 – Cấu trúc trang", "Danh sách không thứ tự (gạch đầu dòng) dùng cặp thẻ nào?", &["<ol> và <li>", "<ul> và <li>", "<list> và <item>", "<dl> và <dt>"], &["B"], 0.25),
        q(6, 1, "Bài 2 – Cấu trúc trang", "Thẻ nào dùng để xuống dòng trong HTML?", &["<break>", "<newline>", "<br>", "<lb>"], &["C"], 0.25),
        q(7, 1, "Bài 2 – Cấu trúc trang", "Nội dung hiển thị trên thanh tiêu đề của trình duyệt nằm trong thẻ nào?", &["<title>", "<header>", "<h1>", "<meta>"], &["A"], 0.25),
        q(8, 1, "Bài 2 – Cấu trúc trang", "Trong CSS, thuộc tính nào đổi màu chữ?", &["font-color", "text-color", "color", "background"], &["C"], 0.25),
        q(9, 2, "Bài 1 – Nhận định", "Xét các nhận định sau về HTML. Đánh dấu Đúng/Sai cho từng ý.",
          &["HTML là ngôn ngữ đánh dấu để tạo trang web.",
            "Mọi thẻ HTML đều bắt buộc có thẻ đóng.",
            "Thẻ <img> dùng thuộc tính src để chỉ đường dẫn ảnh.",
            "Trình duyệt hiển thị nguyên văn các thẻ HTML cho người đọc."],
          &["Đ", "S", "Đ", "S"], 0.0),
        q(10, 2, "Bài 1 – Nhận định", "Xét đoạn mã: <a href=\"https://example.com\">Trang chủ</a>. Đánh dấu Đúng/Sai cho từng nhận định.",
          &["Đoạn mã tạo một liên kết bấm được.",
            "Chữ hiển thị trên trang là \"Trang chủ\".",
            "href là tên thẻ, a là thuộc tính.",
            "Bấm vào liên kết sẽ mở địa chỉ https://example.com."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(11, 3, "Bài 1 – Trả lời ngắn", "Thẻ tiêu đề lớn nhất trong HTML là thẻ nào? (ghi tên thẻ)", &[], &["h1 | <h1>"], 0.5),
        q(12, 3, "Bài 1 – Trả lời ngắn", "Viết đúng thẻ đóng của thẻ đoạn văn <p> (gồm cả dấu ngoặc nhọn).", &[], &["</p>"], 0.5),
        q(13, 3, "Bài 1 – Trả lời ngắn", "Thuộc tính nào của thẻ <img> chứa đường dẫn tới file ảnh?", &[], &["src"], 0.5),
        q(14, 3, "Bài 1 – Trả lời ngắn", "Ngôn ngữ dùng để định dạng màu sắc, bố cục cho trang web được viết tắt là gì?", &[], &["CSS"], 0.5),
        q(15, 4, "Bài 1 – Tự luận", "Viết mã HTML tạo trang giới thiệu bản thân gồm: tiêu đề lớn là họ tên của em, một đoạn văn giới thiệu lớp và sở thích, một danh sách gạch đầu dòng gồm 3 môn học yêu thích, và một liên kết tới trang web của trường.", &[], &[], 0.0),
        q(16, 4, "Bài 1 – Tự luận", "Viết mã HTML tạo một bảng (table) thời khóa biểu gồm 2 cột Thứ và Môn học đầu tiên, với 3 hàng dữ liệu cho Thứ 2, Thứ 3 và Thứ 4.", &[], &[], 0.0),
    ], EssayKind::Html, 12, Vec::new());

    // ---- Đề 4: Excel — tự luận nộp file Excel
    let de4 = exam(vec![
        q(1, 1, "Bài 1 – Excel cơ bản", "Hàm nào dùng để tính tổng một vùng ô trong Excel?", &["AVERAGE", "SUM", "COUNT", "MAX"], &["B"], 0.25),
        q(2, 1, "Bài 1 – Excel cơ bản", "Công thức trong Excel luôn bắt đầu bằng kí tự nào?", &["#", "@", "=", "+"], &["C"], 0.25),
        q(3, 1, "Bài 1 – Excel cơ bản", "Địa chỉ ô nằm ở cột C, hàng 5 được viết là gì?", &["5C", "C5", "C:5", "Hàng 5 cột C"], &["B"], 0.25),
        q(4, 1, "Bài 1 – Excel cơ bản", "Hàm AVERAGE dùng để làm gì?", &["Tìm giá trị lớn nhất", "Đếm số ô", "Tính giá trị trung bình", "Làm tròn số"], &["C"], 0.25),
        q(5, 1, "Bài 2 – Hàm và công thức", "Công thức =SUM(A1:A3) tính tổng của những ô nào?", &["A1 và A3", "A1, A2, A3", "Từ A1 đến A3 theo hàng ngang", "Toàn bộ cột A"], &["B"], 0.25),
        q(6, 1, "Bài 2 – Hàm và công thức", "Hàm nào tìm giá trị lớn nhất trong một vùng ô?", &["MIN", "MAX", "LARGE nhất", "TOP"], &["B"], 0.25),
        q(7, 1, "Bài 2 – Hàm và công thức", "Khi sao chép công thức =A1+B1 từ ô C1 xuống ô C2, công thức ở C2 sẽ là gì?", &["=A1+B1", "=A2+B2", "=B1+C1", "=A1+B2"], &["B"], 0.25),
        q(8, 1, "Bài 2 – Hàm và công thức", "Thao tác nào sắp xếp dữ liệu theo thứ tự tăng dần?", &["Filter", "Sort A to Z", "Freeze Panes", "Merge Cells"], &["B"], 0.25),
        q(9, 2, "Bài 1 – Nhận định", "Cho bảng điểm: B2=8, C2=7, D2=9. Xét các nhận định sau. Đánh dấu Đúng/Sai cho từng ý.",
          &["=SUM(B2:D2) cho kết quả 24.", "=AVERAGE(B2:D2) cho kết quả 8.",
            "=MAX(B2:D2) cho kết quả 7.", "=MIN(B2:D2) cho kết quả 7."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(10, 2, "Bài 1 – Nhận định", "Xét các nhận định sau về Excel. Đánh dấu Đúng/Sai cho từng ý.",
          &["Địa chỉ tuyệt đối $A$1 không thay đổi khi sao chép công thức.",
            "Ô chứa công thức hiển thị kết quả tính, không hiển thị công thức.",
            "Không thể tạo biểu đồ từ dữ liệu trong bảng tính.",
            "Hàm COUNT đếm số ô chứa số trong vùng được chọn."],
          &["Đ", "Đ", "S", "Đ"], 0.0),
        q(11, 3, "Bài 1 – Trả lời ngắn", "Viết công thức tính tổng các ô từ B2 đến B6 (gồm dấu = ở đầu).", &[], &["=SUM(B2:B6) | =sum(B2:B6)"], 0.5),
        q(12, 3, "Bài 1 – Trả lời ngắn", "Viết đúng tên hàm tính giá trị trung bình trong Excel (chữ in hoa, không có dấu ngoặc).", &[], &["AVERAGE"], 0.5),
        q(13, 3, "Bài 1 – Trả lời ngắn", "Ô A1 chứa 6, ô A2 chứa 4. Công thức =A1*A2+2 cho kết quả bao nhiêu?", &[], &["26"], 0.5),
        q(14, 3, "Bài 1 – Trả lời ngắn", "Địa chỉ tuyệt đối của ô B3 được viết như thế nào?", &[], &["$B$3"], 0.5),
        q(15, 4, "Bài 1 – Tự luận", "Tạo file Excel bảng điểm gồm cột Họ tên, Toán, Văn, Anh cho 5 học sinh; dùng công thức tính Điểm trung bình cho từng học sinh và xếp loại (Giỏi nếu trung bình từ 8, Khá nếu từ 6.5, còn lại Trung bình) bằng hàm IF. Định dạng tiêu đề in đậm, căn giữa. Làm xong tải file .xlsx lên.", &[], &[], 0.0),
        q(16, 4, "Bài 1 – Tự luận", "Tạo file Excel thống kê số học sinh giỏi, khá, trung bình của lớp bằng hàm COUNTIF trên cột Xếp loại của bảng điểm ở Câu 1, rồi tải file .xlsx lên.", &[], &[], 0.0),
    ], EssayKind::ExcelFile, 12, Vec::new());

    vec![de1, de2, de3, de4]
}

const DEMO_EXAM_LABELS: [&str; 4] = [
    "Đề 1 · Viết trình bày",
    "Đề 2 · Python",
    "Đề 3 · HTML",
    "Đề 4 · Nộp file Excel",
];

/// Hai bài tự luận mẫu của một học sinh đã nộp, khớp đề demo đang chọn
/// (mỗi đề mẫu có 2 câu tự luận, mỗi câu 1 điểm). `i` là chỉ số học sinh
/// (0-based): STT chẵn đã chấm cả hai câu; STT lẻ còn chờ chấm câu 1,
/// trong đó một nửa đã chấm câu 2 — để thấy chấm từng câu độc lập và
/// cột Điểm TL vẫn "Chờ chấm" khi còn câu chưa chấm.
fn demo_essay_details(exam_idx: usize, i: usize) -> Vec<EssayDetail> {
    let exam = &demo_exams()[exam_idx];
    let essay_qs: Vec<&Question> = exam.questions.iter().filter(|q| q.part == 4).collect();
    let awarded1 = if i % 2 == 1 {
        Some([0.75, 1.0, 0.5, 0.75, 0.5, 1.0, 0.75, 0.5, 0.75][(i / 2) % 9])
    } else {
        None
    };
    let awarded2 = if i % 2 == 1 {
        Some([0.5, 0.75, 1.0, 0.5, 0.75, 0.5, 1.0, 0.75, 0.5][(i / 2) % 9])
    } else if i % 4 == 0 {
        Some(0.75)
    } else {
        None
    };
    let mut details: Vec<EssayDetail> = essay_qs
        .iter()
        .enumerate()
        .map(|(k, q)| EssayDetail {
            question_id: q.id,
            text: q.text.clone(),
            kind: q.essay_kind,
            answer: String::new(),
            max_points: q.essay_points,
            awarded: if k == 0 { awarded1 } else { awarded2 },
            suggested: None,
            tests: Vec::new(),
            file_name: None,
            file_path: None,
            file_error: None,
            file_sha256: None,
            file_size: None,
        })
        .collect();
    match exam_idx {
        0 => {
            details[0].answer = "RAM và ROM đều là bộ nhớ trong của máy tính. RAM (bộ nhớ truy cập ngẫu nhiên) cho phép đọc và ghi dữ liệu, dùng để chứa chương trình và dữ liệu đang xử lí; khi tắt máy, dữ liệu trong RAM bị mất. ROM (bộ nhớ chỉ đọc) chứa chương trình khởi động máy, dữ liệu trong ROM không mất khi tắt máy và thường không ghi lại được. Vì vậy RAM quyết định khả năng chạy nhiều chương trình cùng lúc, còn ROM giúp máy khởi động được.".into();
            details[1].answer = "Hệ điều hành quản lý tài nguyên của máy tính như CPU, bộ nhớ, ổ đĩa và các thiết bị vào/ra; đồng thời là nền để chạy các phần mềm ứng dụng và giúp người dùng giao tiếp với máy qua giao diện đồ họa. Hai hệ điều hành em biết là Windows và Linux (ngoài ra còn có macOS, Android).".into();
        }
        1 => {
            if i == 0 {
                // Bài mẫu có lỗi: range(1, n) quên cộng số n nên cả 3 test rớt,
                // để giáo viên thấy bộ test báo lỗi ở đâu rồi tự cho điểm.
                details[0].answer =
                    "n = int(input())\ns = 0\nfor i in range(1, n):\n    s = s + i\nprint(s)"
                        .into();
                details[0].suggested = Some(0.0);
                details[0].tests = vec![
                    TestResult { passed: false, input: "5".into(), expected: "15".into(),
                        actual: "10".into(),
                        error: Some("Kết quả sai: mong đợi 15 nhưng chương trình in ra 10 (thiếu cộng số n).".into()) },
                    TestResult { passed: false, input: "1".into(), expected: "1".into(),
                        actual: "0".into(),
                        error: Some("Kết quả sai: mong đợi 1 nhưng chương trình in ra 0.".into()) },
                    TestResult { passed: false, input: "10".into(), expected: "55".into(),
                        actual: "45".into(),
                        error: Some("Kết quả sai: mong đợi 55 nhưng chương trình in ra 45 (thiếu cộng số n).".into()) },
                ];
            } else {
                details[0].answer =
                    "n = int(input())\ns = 0\nfor i in range(1, n + 1):\n    s = s + i\nprint(s)"
                        .into();
                details[0].suggested = Some(1.0);
                details[0].tests = vec![
                    TestResult {
                        passed: true,
                        input: "5".into(),
                        expected: "15".into(),
                        actual: "15".into(),
                        error: None,
                    },
                    TestResult {
                        passed: true,
                        input: "1".into(),
                        expected: "1".into(),
                        actual: "1".into(),
                        error: None,
                    },
                    TestResult {
                        passed: true,
                        input: "10".into(),
                        expected: "55".into(),
                        actual: "55".into(),
                        error: None,
                    },
                ];
            }
            details[1].answer =
                "n = int(input())\nfor i in range(2, n + 1, 2):\n    print(i, end=' ')".into();
            details[1].suggested = Some(1.0);
            details[1].tests = vec![
                TestResult {
                    passed: true,
                    input: "7".into(),
                    expected: "2 4 6".into(),
                    actual: "2 4 6".into(),
                    error: None,
                },
                TestResult {
                    passed: true,
                    input: "10".into(),
                    expected: "2 4 6 8 10".into(),
                    actual: "2 4 6 8 10".into(),
                    error: None,
                },
            ];
        }
        2 => {
            details[0].answer = "<!DOCTYPE html>\n<html>\n<head><title>Giới thiệu bản thân</title></head>\n<body>\n  <h1>Nguyễn Văn An</h1>\n  <p>Em học lớp 10A1, sở thích của em là lập trình và đá bóng.</p>\n  <ul>\n    <li>Tin học</li>\n    <li>Toán</li>\n    <li>Tiếng Anh</li>\n  </ul>\n  <a href=\"https://example.com\">Trang web của trường</a>\n</body>\n</html>".into();
            details[1].answer = "<table border=\"1\">\n  <tr><th>Thứ</th><th>Môn học đầu tiên</th></tr>\n  <tr><td>Thứ 2</td><td>Toán</td></tr>\n  <tr><td>Thứ 3</td><td>Ngữ văn</td></tr>\n  <tr><td>Thứ 4</td><td>Tin học</td></tr>\n</table>".into();
        }
        _ => {
            for (k, detail) in details.iter_mut().enumerate() {
                let fname = if k == 0 {
                    format!("BangDiem_STT{:02}.xlsx", i + 1)
                } else {
                    format!("ThongKe_STT{:02}.xlsx", i + 1)
                };
                detail.file_path = Some(format!("bai-nop/{}/{fname}", i + 1));
                detail.file_name = Some(fname);
            }
        }
    }
    details
}

/// Đáp án mẫu của học sinh demo cho mọi câu (để Xem bài hiện từng câu).
/// Đúng/sai theo mẫu xác định theo học sinh để điểm từng phần khớp với
/// đáp án khi chấm lại bằng tn_core::score.
fn demo_answers(exam: &Exam, details: &[EssayDetail], i: usize) -> Vec<Answer> {
    exam.questions
        .iter()
        .map(|q| {
            let wrong = (i * 31 + q.id * 17) % 10 < (i % 4);
            let values = match q.kind {
                QuestionKind::Single => {
                    let correct = q.correct.first().cloned().unwrap_or_else(|| "A".into());
                    if wrong {
                        let pos = (correct.chars().next().unwrap_or('A') as u8 - b'A' + 1) % 4;
                        vec![((b'A' + pos) as char).to_string()]
                    } else {
                        vec![correct]
                    }
                }
                QuestionKind::TrueFalse => q
                    .correct
                    .iter()
                    .enumerate()
                    .map(|(j, want)| {
                        if wrong && j == i % 4 {
                            if want == "Đ" {
                                "S".to_string()
                            } else {
                                "Đ".to_string()
                            }
                        } else {
                            want.clone()
                        }
                    })
                    .collect(),
                QuestionKind::Short => {
                    if wrong {
                        vec!["không nhớ".to_string()]
                    } else {
                        let want = q.correct.first().cloned().unwrap_or_default();
                        vec![want.split('|').next().unwrap_or("").trim().to_string()]
                    }
                }
                QuestionKind::Essay => match details.iter().find(|d| d.question_id == q.id) {
                    Some(d) if d.file_name.is_some() => {
                        vec![format!("FILE:{}", d.file_name.clone().unwrap())]
                    }
                    Some(d) => vec![d.answer.clone()],
                    None => vec![String::new()],
                },
            };
            Answer {
                question_id: q.id,
                values,
            }
        })
        .collect()
}

impl ServerApp {
    fn new() -> Self {
        let demo = std::env::var("TN_DEMO").map(|v| v == "1").unwrap_or(false);
        let (log_tx, log_rx) = mpsc::channel::<String>();
        // Nạp kết quả đã lưu bền từ phiên trước vào bảng (demo dùng dữ liệu mẫu).
        let mut shared = Shared {
            results: if demo { Vec::new() } else { load_results() },
            ..Default::default()
        };
        // Bài đã nộp từ lần chạy trước vẫn khóa (không nộp lại sau restart).
        for r in &shared.results {
            shared.submitted.insert(
                stt_key(&r.stt),
                if r.submission_id.is_empty() {
                    "loaded".into()
                } else {
                    r.submission_id.clone()
                },
            );
        }
        for r in &shared.results {
            shared.students.insert(
                stt_key(&r.stt),
                Student {
                    stt: r.stt.clone(),
                    name: r.name.clone(),
                    class: r.class.clone(),
                    ip: String::new(),
                    conn_id: 0,
                    last_seen: Instant::now(),
                    connected: false,
                    status: "📥 Đã nộp bài".into(),
                    score: Some(r.score.clone()),
                    essay_pending: essay_pending(&r.essay_details),
                },
            );
        }
        let n = shared.results.len();
        // Ngân hàng đề: TN_BANK_DIR ghi đè (chụp demo bằng thư mục mẫu,
        // không ghi config); demo không đọc config thật của giáo viên;
        // còn lại nhớ thư mục đã chọn trong config.json và quét lại ngay.
        let bank_dir = std::env::var_os("TN_BANK_DIR")
            .map(PathBuf::from)
            .filter(|d| !d.as_os_str().is_empty())
            .or_else(|| if demo { None } else { load_bank_dir_config() });
        let bank_tree = bank_dir.as_ref().map(|d| Rc::new(bank::scan_bank_dir(d)));
        let mut app = Self {
            room_code: String::new(),
            duration_min: 45,
            grace_secs: 60,
            exam: None,
            exam_path: String::new(),
            room_open: false,
            exam_started: false,
            shared: Arc::new(Mutex::new(shared)),
            log_tx,
            log_rx,
            logs: Vec::new(),
            tab: Tab::Room,
            editor: empty_exam(),
            editor_selected: None,
            editor_messages: Vec::new(),
            editor_valid: None,
            draft_last_json: String::new(),
            draft_saved_at: None,
            draft_last_check: Instant::now(),
            demo,
            demo_exam_idx: 1,
            selected_student: None,
            detail_scores: HashMap::new(),
            editor_heights: HashMap::new(),
            expanded_editor: None,
            bank_dir,
            bank_tree,
            editor_file_name: None,
            editor_bank_path: None,
            bank_picker: None,
            save_bank_dialog: None,
            demo_open_bank_menu: demo
                && std::env::var("TN_DEMO_BANK_MENU")
                    .map(|v| v == "1")
                    .unwrap_or(false),
            view_student: None,
            grade_dialog: None,
            clean_data_dialog: None,
            confirm_clean_students: false,
            end_session_dialog: None,
            exported_excel: false,
            listener_room_code: None,
        };
        if let (Some(dir), Some(tree)) = (&app.bank_dir, &app.bank_tree) {
            if dir.is_dir() {
                app.log(format!(
                    "🗂 Ngân hàng đề: {} ({} file .docx)",
                    dir.display(),
                    tree.count_files()
                ));
            } else {
                app.log(format!(
                    "⚠️ Thư mục ngân hàng đề không còn tồn tại: {} — mở menu Ngân hàng đề để đổi thư mục.",
                    dir.display()
                ));
            }
        }
        if n > 0 {
            app.log(format!("📂 Đã nạp {n} kết quả từ results.json"));
        }
        if demo {
            app.setup_demo();
            if std::env::var("TN_DEMO_TAB")
                .map(|v| v == "editor")
                .unwrap_or(false)
            {
                app.tab = Tab::Editor;
            }
            // TN_DEMO_SELECT=<chỉ số câu 0-based>: chọn sẵn câu để chụp demo.
            if let Some(i) = std::env::var("TN_DEMO_SELECT")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&i| i < app.editor.questions.len())
            {
                app.editor_selected = Some(i);
            }
            if std::env::var("TN_DEMO_EXPAND")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                if let Some(i) = app.editor_selected {
                    app.expanded_editor = Some(ExpandTarget::QuestionText(i));
                }
            }
            // TN_DEMO_BANK_PICKER=1: mở sẵn bảng chọn ngân hàng để chụp demo
            // (kèm TN_BANK_DIR=<thư mục mẫu>; TN_DEMO_TAB=editor nếu muốn
            // bảng chọn thuộc tab Soạn đề).
            if std::env::var("TN_DEMO_BANK_PICKER")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                let root = app
                    .bank_tree
                    .as_ref()
                    .map(|t| (**t).clone())
                    .unwrap_or(BankNode {
                        name: "Ngân hàng đề".into(),
                        path: PathBuf::new(),
                        children: Some(Vec::new()),
                    });
                app.bank_picker = Some(BankPicker {
                    target: if app.tab == Tab::Editor {
                        BankTarget::Editor
                    } else {
                        BankTarget::Room
                    },
                    root,
                    search: std::env::var("TN_DEMO_BANK_SEARCH").unwrap_or_default(),
                    selected: None,
                });
            }
            // TN_DEMO_GRADE=1 / TN_DEMO_VIEW=1 / TN_DEMO_CLEAN=1 /
            // TN_DEMO_END=1: mở sẵn bảng chấm / Xem bài / hộp thoại dọn dữ
            // liệu / Kết thúc buổi thi của STT 1 để chụp demo.
            if std::env::var("TN_DEMO_GRADE")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                app.open_grade_dialog(&stt_key("1"));
            }
            if std::env::var("TN_DEMO_VIEW")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                app.view_student = Some(stt_key("1"));
            }
            if std::env::var("TN_DEMO_CLEAN")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                app.open_clean_data_dialog();
            }
            if std::env::var("TN_DEMO_END")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                app.end_session_dialog = Some(EndSessionDialog {
                    clean_students: true,
                });
            }
        } else if let Some(mut draft) = load_draft() {
            if !draft.questions.is_empty() {
                for q in &mut draft.questions {
                    normalize_question(q);
                }
                let count = draft.questions.len();
                app.editor_selected = Some(0);
                app.editor = draft;
                app.editor_messages = vec![format!("Đã khôi phục bản nháp đề ({count} câu).")];
                app.log(format!("📝 Đã khôi phục bản nháp đề ({count} câu)"));
            }
        }
        // Ghi nhớ trạng thái hiện tại để tự lưu chỉ ghi khi có thay đổi thật.
        app.draft_last_json = serde_json::to_string(&app.editor).unwrap_or_default();
        app
    }

    /// Dữ liệu mẫu khi TN_DEMO=1: 30 học sinh lớp 10A1 + 4 đề Tin học mẫu,
    /// chỉ để xem giao diện và test tính năng.
    fn setup_demo(&mut self) {
        let names = [
            "Nguyễn Văn An",
            "Trần Thị Bích Ngọc",
            "Lê Hoàng Nam",
            "Phạm Thu Hằng",
            "Hoàng Minh Tuấn",
            "Vũ Khánh Linh",
            "Đặng Quốc Bảo",
            "Bùi Ngọc Mai",
            "Đỗ Thanh Tùng",
            "Hồ Phương Anh",
            "Ngô Đức Huy",
            "Dương Thảo Vy",
            "Lý Gia Bảo",
            "Trịnh Mỹ Duyên",
            "Phan Văn Đức",
            "Đinh Quang Huy",
            "Mai Thanh Trúc",
            "Chu Văn Khánh",
            "Tạ Ngọc Anh",
            "Lương Đức Long",
            "Võ Thị Kim Chi",
            "Huỳnh Tấn Phát",
            "Nguyễn Ngọc Trâm",
            "Trần Quốc Việt",
            "Lê Thị Hồng Nhung",
            "Phạm Đức Anh",
            "Hoàng Thảo Nguyên",
            "Vũ Minh Khang",
            "Đặng Thu Trang",
            "Bùi Văn Nam",
        ];
        // (phần 1, phần 2, phần 3) cho 18 học sinh đã nộp; điểm tối đa mỗi phần là 2.
        let scores = [
            (2.0, 2.0, 2.0),
            (1.75, 1.75, 1.5),
            (1.5, 1.5, 2.0),
            (1.75, 1.25, 1.5),
            (1.25, 1.5, 1.0),
            (1.5, 1.0, 1.5),
            (1.0, 1.25, 1.0),
            (1.25, 0.75, 1.5),
            (0.75, 1.0, 0.5),
            (1.75, 2.0, 1.5),
            (1.5, 1.25, 1.75),
            (1.25, 1.0, 1.25),
            (2.0, 1.5, 1.5),
            (1.0, 0.75, 1.0),
            (1.5, 1.75, 1.25),
            (0.75, 0.5, 0.75),
            (1.25, 1.5, 1.5),
            (1.0, 1.0, 0.75),
        ];
        let mut sh = self.shared.lock().unwrap();
        for (i, name) in names.iter().enumerate() {
            let stt = format!("{}", i + 1);
            // 18 đã nộp (STT 1–18), 8 đang làm (19–26), 4 mất kết nối (27–30).
            let (status, connected, score) = if i < 18 {
                let (p1, p2, p3) = scores[i];
                (
                    "📥 Đã nộp bài",
                    true,
                    Some(Score {
                        part1: p1,
                        part2: p2,
                        part3: p3,
                        essay: 0.0,
                        total: p1 + p2 + p3,
                    }),
                )
            } else if i < 26 {
                ("✍️ Đang làm bài", true, None)
            } else {
                ("⚪ Mất kết nối", false, None)
            };
            if let Some(sc) = &score {
                sh.results.push(ResultRecord {
                    stt: stt.clone(),
                    name: name.to_string(),
                    class: "10A1".into(),
                    score: sc.clone(),
                    answers: Vec::new(),
                    submitted_at_unix: now_unix(),
                    submission_id: String::new(),
                    essay_details: Vec::new(),
                });
            }
            sh.students.insert(
                stt_key(&stt),
                Student {
                    stt,
                    name: name.to_string(),
                    class: "10A1".into(),
                    ip: format!("192.168.1.{}", 101 + i),
                    conn_id: (i + 1) as u64,
                    last_seen: Instant::now(),
                    connected,
                    status: status.into(),
                    score,
                    essay_pending: false,
                },
            );
        }
        // Đề mẫu đã gửi + bắt đầu nên phòng tự khóa như luồng thật.
        sh.room_locked = true;
        drop(sh);
        self.room_code = "PhongTH".into();
        self.room_open = true;
        self.exam_started = true;
        self.selected_student = Some(stt_key("1"));
        self.log("🏫 Đã mở phòng PhongTH (demo).".into());
        self.log("🟢 30 học sinh lớp 10A1 đã vào phòng.".into());
        // Mặc định nạp Đề 2 · Python để thấy ngay bộ test báo lỗi.
        self.apply_demo_exam(1);
        self.log("🚀 Đã gửi đề + bắt đầu cho 30 máy (45 phút).".into());
        self.log("🔒 Phòng đã tự khóa sau khi gửi đề: không nhận thêm học sinh mới.".into());
        self.log(
            "📥 18 học sinh đã nộp bài (9 chờ chấm tự luận), 8 đang làm, 4 mất kết nối.".into(),
        );
    }

    /// Nạp một đề mẫu demo vào editor + phòng thi, đồng thời cập nhật bài
    /// tự luận mẫu của học sinh đã nộp cho khớp loại tự luận của đề đó.
    fn apply_demo_exam(&mut self, idx: usize) {
        let idx = idx.min(3);
        self.demo_exam_idx = idx;
        let exam = demo_exams()[idx].clone();
        self.editor_selected = exam.questions.len().checked_sub(1);
        self.editor = exam.clone();
        self.editor_messages = vec![format!(
            "Đề mẫu demo: {} ({} câu). Chọn câu ở danh sách để xem/sửa.",
            DEMO_EXAM_LABELS[idx],
            exam.questions.len()
        )];
        self.editor_valid = None;
        self.exam = Some(exam);
        self.editor_file_name = Some(format!("Đề mẫu demo – {}", DEMO_EXAM_LABELS[idx]));
        self.editor_bank_path = None;
        self.exam_path = format!("(đề mẫu Tin học – {})", DEMO_EXAM_LABELS[idx]);
        self.detail_scores.clear();
        {
            let mut sh = self.shared.lock().unwrap();
            let mut updates = Vec::new();
            let exam = self.exam.clone().unwrap();
            let key: BTreeMap<usize, Question> =
                exam.questions.iter().map(|q| (q.id, q.clone())).collect();
            for rec in &mut sh.results {
                let i = rec.stt.parse::<usize>().unwrap_or(1).saturating_sub(1);
                let details = demo_essay_details(idx, i);
                rec.answers = demo_answers(&exam, &details, i);
                // Điểm từng phần chấm lại từ đáp án mẫu để Xem bài khớp bảng.
                rec.score = score(&key, &rec.answers);
                rec.essay_details = details;
                recompute_essay(rec);
                let pending = essay_pending(&rec.essay_details);
                let sc = rec.score.clone();
                updates.push((stt_key(&rec.stt), sc, pending));
            }
            for (key, sc, pending) in updates {
                if let Some(s) = sh.students.get_mut(&key) {
                    s.score = Some(sc);
                    s.essay_pending = pending;
                }
            }
        }
        self.log(format!(
            "📄 Demo: đã nạp {} — 16 câu (Phần 1: 8, Phần 2: 2, Phần 3: 4, Phần 4: 2 tự luận).",
            DEMO_EXAM_LABELS[idx]
        ));
    }

    /// Thanh chọn 4 đề mẫu Tin học, chỉ hiện khi TN_DEMO=1.
    fn demo_bar_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;
            ui.add_sized(
                egui::vec2(190.0, CONTROL_H),
                egui::Label::new(
                    egui::RichText::new("ĐỀ MẪU TIN HỌC (DEMO)")
                        .size(12.5)
                        .strong()
                        .color(MUTED),
                ),
            );
            let btn_w = ((ui.available_width() - 36.0) / 4.0).floor();
            for (i, label) in DEMO_EXAM_LABELS.iter().enumerate() {
                let clicked = if i == self.demo_exam_idx {
                    teal_button_enabled_sized(ui, true, btn_w, label).clicked()
                } else {
                    secondary_button_sized(ui, btn_w, label).clicked()
                };
                if clicked && i != self.demo_exam_idx {
                    self.apply_demo_exam(i);
                }
            }
        });
    }

    /// Kiểm tra tối đa mỗi ~1 giây; chỉ ghi bản nháp khi nội dung đã đổi.
    fn autosave_draft(&mut self, force: bool) {
        if self.demo {
            return;
        }
        if !force && self.draft_last_check.elapsed() < Duration::from_secs(1) {
            return;
        }
        self.draft_last_check = Instant::now();
        let Ok(json) = serde_json::to_string(&self.editor) else {
            return;
        };
        if !force && json == self.draft_last_json {
            return;
        }
        match save_draft_json(&json) {
            Ok(()) => {
                self.draft_last_json = json;
                self.draft_saved_at = Some(clock_hms_vn());
            }
            Err(e) => self.log(format!("❌ Không tự lưu được bản nháp đề: {e}")),
        }
    }

    fn log(&mut self, msg: String) {
        self.logs.push(msg);
        if self.logs.len() > 500 {
            self.logs.drain(..self.logs.len() - 500);
        }
    }

    // ------------------------------------------------------ ngân hàng đề

    /// Tên thư mục ngân hàng để hiện cạnh nút (chưa chọn thì nhắc chọn).
    fn bank_folder_name(&self) -> String {
        match &self.bank_dir {
            Some(dir) => dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| dir.display().to_string()),
            None => "chưa chọn thư mục".to_string(),
        }
    }

    /// Quét lại cây ngân hàng từ thư mục đã chọn.
    fn refresh_bank(&mut self) {
        self.bank_tree = self
            .bank_dir
            .as_ref()
            .map(|d| Rc::new(bank::scan_bank_dir(d)));
    }

    /// Mở hộp thoại chọn thư mục ngân hàng, quét cây và nhớ vào config.json
    /// (demo chỉ đổi trong phiên, không ghi config thật). Trả true nếu đã chọn.
    fn choose_bank_folder(&mut self) -> bool {
        let mut dialog = rfd::FileDialog::new().set_title("Chọn thư mục ngân hàng đề");
        if let Some(dir) = &self.bank_dir {
            if dir.is_dir() {
                dialog = dialog.set_directory(dir);
            }
        }
        let Some(dir) = dialog.pick_folder() else {
            return false;
        };
        self.bank_dir = Some(dir.clone());
        // Đề đang mở thuộc ngân hàng cũ thì Lưu đề hỏi tên để lưu vào
        // ngân hàng mới, không ghi đè sang thư mục cũ.
        if let Some(path) = &self.editor_bank_path {
            if !path.starts_with(&dir) {
                self.editor_bank_path = None;
            }
        }
        self.refresh_bank();
        let count = self
            .bank_tree
            .as_ref()
            .map(|t| t.count_files())
            .unwrap_or(0);
        self.log(format!(
            "🗂 Ngân hàng đề: {} ({count} file .docx)",
            dir.display()
        ));
        if !self.demo {
            if let Err(e) = save_bank_dir_config(&dir) {
                self.log(format!(
                    "⚠️ Không nhớ được thư mục ngân hàng cho lần sau: {e}"
                ));
            }
        }
        true
    }

    /// Ghi nhận file đề vừa nạp vào editor: hiện tên đề đang mở, và nếu file
    /// nằm trong ngân hàng thì Lưu đề sẽ ghi đè đúng file đó.
    fn note_editor_opened(&mut self, path: &Path) {
        self.editor_file_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        self.editor_bank_path = self
            .bank_dir
            .as_ref()
            .filter(|dir| path.starts_with(dir))
            .map(|_| path.to_path_buf());
    }

    /// Chọn một file trong ngân hàng: từ thẻ Đề thi thì nạp cho phòng thi
    /// (kèm số câu từng phần + cảnh báo, đồng thời nạp vào editor như luồng
    /// chọn file hiện có); từ tab Soạn đề thì chỉ mở vào editor để sửa.
    fn open_bank_exam(&mut self, path: &Path, target: BankTarget) {
        let exam = match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| parse_exam_docx(&b))
        {
            Ok(exam) => exam,
            Err(e) => {
                self.log(format!("❌ Không đọc được đề {}: {e}", path.display()));
                if target == BankTarget::Editor {
                    self.editor_valid = Some(false);
                    self.editor_messages =
                        vec![format!("❌ Không mở được đề {}: {e}", path.display())];
                }
                return;
            }
        };
        let counts = part_counts(&exam);
        let summary = format!(
            "{} câu (Phần 1: {}, Phần 2: {}, Phần 3: {}, Phần 4: {}), {} cảnh báo",
            exam.questions.len(),
            counts[0],
            counts[1],
            counts[2],
            counts[3],
            exam.warnings.len()
        );
        match target {
            BankTarget::Room => {
                self.log(format!("📄 Đã đọc đề từ ngân hàng: {summary}"));
                for w in &exam.warnings {
                    self.log(format!("⚠️ {w}"));
                }
                self.load_into_editor(exam.clone());
                self.note_editor_opened(path);
                self.exam = Some(exam);
                self.exam_path = path.display().to_string();
            }
            BankTarget::Editor => {
                self.load_into_editor(exam);
                self.note_editor_opened(path);
                self.editor_messages.insert(
                    0,
                    format!("📥 Đã mở đề từ ngân hàng: {} — {summary}", path.display()),
                );
                self.log(format!(
                    "📥 Soạn đề: đã mở đề từ ngân hàng {} ({summary})",
                    path.display()
                ));
            }
        }
    }

    fn handle_bank_action(&mut self, action: BankAction, target: BankTarget) {
        match action {
            BankAction::ChooseFolder => {
                self.choose_bank_folder();
            }
            BankAction::Refresh => {
                self.refresh_bank();
                let count = self
                    .bank_tree
                    .as_ref()
                    .map(|t| t.count_files())
                    .unwrap_or(0);
                self.log(format!("🔄 Đã làm mới ngân hàng đề ({count} file .docx)."));
            }
            BankAction::OpenFile(path) => self.open_bank_exam(&path, target),
            BankAction::OpenPicker(root) => {
                self.bank_picker = Some(BankPicker {
                    target,
                    root,
                    search: String::new(),
                    selected: None,
                });
            }
        }
    }

    /// Nút "Ngân hàng đề" sổ menu cây thư mục (submenu egui). Dùng chung ở
    /// thẻ Đề thi và tab Soạn đề, chỉ khác đích nạp đề (`target`).
    fn bank_menu_ui(&mut self, ui: &mut egui::Ui, target: BankTarget, width: f32) {
        let mut action: Option<BankAction> = None;
        let bar_id = ui.id();
        let tree = self.bank_tree.clone();
        let has_bank = self.bank_dir.is_some();
        let bank_missing = self.bank_dir.as_ref().map(|d| !d.is_dir()).unwrap_or(false);
        // Chừa khoảng trống cuối chữ cho mũi tên sổ vẽ tay (font không có ▾).
        let button = egui::Button::new("Ngân hàng đề      ")
            .fill(CARD)
            .stroke(egui::Stroke::new(1.0_f32, BORDER))
            .rounding(8.0)
            .min_size(egui::vec2(width, CONTROL_H));
        let inner = egui::menu::menu_custom_button(ui, button, |ui| {
            ui.spacing_mut().interact_size.y = 30.0;
            ui.spacing_mut().button_padding = egui::vec2(8.0, 4.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            if !has_bank {
                if ui.button("Chọn thư mục ngân hàng…").clicked() {
                    action = Some(BankAction::ChooseFolder);
                    ui.close_menu();
                }
                return;
            }
            match &tree {
                Some(root) if !root.children().is_empty() => {
                    if bank::needs_picker(root, 0) {
                        if ui.button("Mở bảng chọn…").clicked() {
                            action = Some(BankAction::OpenPicker((**root).clone()));
                            ui.close_menu();
                        }
                    } else {
                        for child in root.children() {
                            bank_menu_item(ui, child, 1, &mut action);
                        }
                    }
                }
                _ => {
                    let note = if bank_missing {
                        "(Thư mục ngân hàng không còn tồn tại)"
                    } else {
                        "(Chưa có file .docx nào trong thư mục này)"
                    };
                    ui.add_enabled(false, egui::Button::new(note));
                }
            }
            ui.separator();
            if ui.button("Đổi thư mục…").clicked() {
                action = Some(BankAction::ChooseFolder);
                ui.close_menu();
            }
            if ui.button("Làm mới").clicked() {
                action = Some(BankAction::Refresh);
                ui.close_menu();
            }
        });
        // Mũi tên sổ xuống ở mép phải nút.
        let rect = inner.response.rect;
        let c = egui::pos2(rect.right() - 16.0, rect.center().y);
        ui.painter().add(egui::Shape::convex_polygon(
            vec![
                egui::pos2(c.x - 5.0, c.y - 3.0),
                egui::pos2(c.x + 5.0, c.y - 3.0),
                egui::pos2(c.x, c.y + 4.0),
            ],
            TEXT,
            egui::Stroke::NONE,
        ));
        if self.demo_open_bank_menu {
            // TN_DEMO_BANK_MENU=1: tự sổ menu để chụp demo không cần bấm chuột.
            self.demo_open_bank_menu = false;
            let pos = rect.left_bottom() + egui::vec2(0.0, 2.0);
            let mut state = egui::menu::BarState::load(ui.ctx(), bar_id);
            **state = Some(egui::menu::MenuRoot::new(pos, inner.response.id));
            state.store(ui.ctx(), bar_id);
        }
        if let Some(action) = action {
            self.handle_bank_action(action, target);
        }
    }

    /// Bảng chọn ngân hàng lớn trong app: cây đầy đủ + tìm theo tên,
    /// bấm chọn rồi "Mở đề đã chọn", hoặc bấm đúp file để nạp ngay.
    fn bank_picker_ui(&mut self, ctx: &egui::Context) {
        let Some(picker) = self.bank_picker.take() else {
            return;
        };
        let BankPicker {
            target,
            root,
            mut search,
            mut selected,
        } = picker;
        let searching = !search.trim().is_empty();
        let filtered = searching.then(|| {
            let children: Vec<BankNode> = root
                .children()
                .iter()
                .filter_map(|c| bank::filter_bank_tree(c, &search))
                .collect();
            BankNode {
                name: root.name.clone(),
                path: root.path.clone(),
                children: Some(children),
            }
        });
        let tree = filtered.as_ref().unwrap_or(&root);
        let mut open = true;
        let mut chosen: Option<PathBuf> = None;
        let mut cancelled = false;
        egui::Window::new("Ngân hàng đề — chọn đề")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(egui::vec2(760.0, 580.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new(root.path.display().to_string())
                        .size(12.5)
                        .color(MUTED),
                );
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        fixed_label(ui, 96.0, "Tìm theo tên:");
                        let w = ui.available_width();
                        ui.add_sized(
                            egui::vec2(w, CONTROL_H),
                            egui::TextEdit::singleline(&mut search)
                                .margin(egui::vec2(10.0, 9.0))
                                .hint_text("Tên đề hoặc thư mục, ví dụ: Python"),
                        );
                    },
                );
                ui.add_space(4.0);
                let tree_h = (ui.available_height() - 52.0).max(180.0);
                egui::ScrollArea::vertical()
                    .id_salt("bank_picker_tree")
                    .max_height(tree_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if tree.children().is_empty() {
                            ui.label(
                                egui::RichText::new(if searching {
                                    "Không tìm thấy đề nào khớp tên đã nhập."
                                } else {
                                    "Thư mục này chưa có file .docx nào."
                                })
                                .color(MUTED),
                            );
                        } else if let Some(path) =
                            bank_picker_tree_ui(ui, tree, 0, searching, &mut selected)
                        {
                            chosen = Some(path);
                        }
                    });
                ui.horizontal(|ui| {
                    ui.spacing_mut().interact_size.y = CONTROL_H;
                    ui.label(
                        egui::RichText::new("Bấm đúp file để mở ngay.")
                            .size(12.5)
                            .color(MUTED),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if primary_button_enabled_sized(
                            ui,
                            selected.is_some(),
                            170.0,
                            "Mở đề đã chọn",
                        )
                        .clicked()
                        {
                            chosen = selected.clone();
                        }
                        if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                            cancelled = true;
                        }
                    });
                });
            });
        if let Some(path) = chosen {
            self.open_bank_exam(&path, target);
        } else if open && !cancelled {
            self.bank_picker = Some(BankPicker {
                target,
                root,
                search,
                selected,
            });
        }
    }

    /// Nút "Lưu đề": ghi .docx vào ngân hàng. Đề mở từ ngân hàng ghi đè
    /// đúng file đó; đề mới mở hộp thoại hỏi tên; chưa chọn thư mục ngân
    /// hàng thì nhắc và mở chọn thư mục trước. Demo không ghi file thật.
    fn editor_save_to_bank(&mut self) {
        if self.demo {
            self.editor_messages =
                vec!["Demo: không ghi file thật vào ngân hàng. Bỏ TN_DEMO để lưu đề.".into()];
            self.log("💾 Demo: Lưu đề không ghi file thật.".into());
            return;
        }
        let bank_ready = self.bank_dir.as_ref().map(|d| d.is_dir()).unwrap_or(false);
        if !bank_ready {
            self.editor_messages =
                vec!["Chưa chọn thư mục ngân hàng đề — hãy chọn thư mục trước khi Lưu đề.".into()];
            self.log("⚠️ Lưu đề: chưa chọn thư mục ngân hàng, mở chọn thư mục.".into());
            if !self.choose_bank_folder() {
                return;
            }
        }
        if let Some(path) = self.editor_bank_path.clone() {
            if let Err(e) = self.write_editor_to_bank(&path) {
                self.editor_valid = Some(false);
                self.editor_messages = vec![format!("❌ Không lưu được đề: {e}")];
            }
            return;
        }
        let default_name = self
            .editor_file_name
            .as_deref()
            .and_then(|n| Path::new(n).file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "DeThi".to_string());
        self.save_bank_dialog = Some(SaveBankDialog {
            name: default_name,
            confirm_overwrite: None,
            error: None,
        });
    }

    /// Ghi editor thành .docx tại `path` (nguyên tử: file tạm + rename),
    /// rồi làm mới cây ngân hàng và cập nhật tên đề đang mở.
    fn write_editor_to_bank(&mut self, path: &Path) -> Result<(), String> {
        if self.demo {
            return Err("Demo không ghi file thật.".into());
        }
        let bytes = export_docx(&self.editor)?;
        let parent = path
            .parent()
            .ok_or_else(|| "Đường dẫn lưu đề không hợp lệ.".to_string())?;
        if !parent.is_dir() {
            return Err(format!("Thư mục {} không còn tồn tại.", parent.display()));
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "DeThi.docx".to_string());
        let tmp = parent.join(format!(".{file_name}.tn-tmp"));
        let write = std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, path));
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        self.editor_bank_path = Some(path.to_path_buf());
        self.editor_file_name = Some(file_name);
        self.refresh_bank();
        self.editor_messages = vec![format!("✅ Đã lưu đề vào ngân hàng: {}", path.display())];
        self.log(format!("💾 Đã lưu đề vào ngân hàng: {}", path.display()));
        Ok(())
    }

    /// Hộp thoại nhập tên khi Lưu đề mới; trùng tên hỏi Ghi đè/Đổi tên.
    fn save_bank_dialog_ui(&mut self, ctx: &egui::Context) {
        enum SaveAction {
            Save,
            Overwrite(PathBuf),
            Rename,
            Cancel,
        }
        let Some(mut dialog) = self.save_bank_dialog.take() else {
            return;
        };
        let bank_dir = self.bank_dir.clone();
        let mut open = true;
        let mut action: Option<SaveAction> = None;
        egui::Window::new("Lưu đề vào ngân hàng")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_size(egui::vec2(540.0, 230.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                match &dialog.confirm_overwrite {
                    None => {
                        ui.label(
                            egui::RichText::new(format!(
                                "Lưu vào thư mục ngân hàng: {}",
                                bank_dir
                                    .as_ref()
                                    .map(|d| d.display().to_string())
                                    .unwrap_or_default()
                            ))
                            .size(12.5)
                            .color(MUTED),
                        );
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), CONTROL_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.spacing_mut().interact_size.y = CONTROL_H;
                                fixed_label(ui, 84.0, "Tên đề:");
                                let w = (ui.available_width() - 52.0).max(80.0);
                                let resp = ui.add_sized(
                                    egui::vec2(w, CONTROL_H),
                                    egui::TextEdit::singleline(&mut dialog.name)
                                        .margin(egui::vec2(10.0, 9.0))
                                        .hint_text("Ví dụ: De Tin hoc 10 - Python"),
                                );
                                fixed_label(ui, 44.0, ".docx");
                                if resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    action = Some(SaveAction::Save);
                                }
                            },
                        );
                        if let Some(error) = &dialog.error {
                            ui.colored_label(
                                egui::Color32::from_rgb(0xDC, 0x26, 0x26),
                                error,
                            );
                        }
                        ui.horizontal(|ui| {
                            ui.spacing_mut().interact_size.y = CONTROL_H;
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    if primary_button_enabled_sized(ui, true, 130.0, "Lưu đề")
                                        .clicked()
                                    {
                                        action = Some(SaveAction::Save);
                                    }
                                    if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                                        action = Some(SaveAction::Cancel);
                                    }
                                },
                            );
                        });
                    }
                    Some(path) => {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        ui.label(format!(
                            "Trong ngân hàng đã có file \"{name}\". Ghi đè file cũ hay đổi tên đề mới?"
                        ));
                        if let Some(error) = &dialog.error {
                            ui.colored_label(
                                egui::Color32::from_rgb(0xDC, 0x26, 0x26),
                                error,
                            );
                        }
                        ui.horizontal(|ui| {
                            ui.spacing_mut().interact_size.y = CONTROL_H;
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    if primary_button_enabled_sized(ui, true, 130.0, "Ghi đè")
                                        .clicked()
                                    {
                                        action = Some(SaveAction::Overwrite(path.clone()));
                                    }
                                    if secondary_button_sized(ui, 130.0, "Đổi tên").clicked() {
                                        action = Some(SaveAction::Rename);
                                    }
                                    if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                                        action = Some(SaveAction::Cancel);
                                    }
                                },
                            );
                        });
                    }
                }
            });
        let keep = match action {
            None => open,
            Some(SaveAction::Cancel) => false,
            Some(SaveAction::Rename) => {
                dialog.confirm_overwrite = None;
                dialog.error = None;
                true
            }
            Some(SaveAction::Save) => {
                match (bank_dir.as_ref(), bank::bank_file_name(&dialog.name)) {
                    (None, _) => {
                        dialog.error = Some("Chưa chọn thư mục ngân hàng đề.".into());
                        true
                    }
                    (_, Err(e)) => {
                        dialog.error = Some(e);
                        true
                    }
                    (Some(dir), Ok(file_name)) => {
                        if let Some(existing) = existing_bank_file(dir, &file_name) {
                            dialog.confirm_overwrite = Some(existing);
                            dialog.error = None;
                            true
                        } else {
                            match self.write_editor_to_bank(&dir.join(&file_name)) {
                                Ok(()) => false,
                                Err(e) => {
                                    dialog.error = Some(e);
                                    true
                                }
                            }
                        }
                    }
                }
            }
            Some(SaveAction::Overwrite(path)) => match self.write_editor_to_bank(&path) {
                Ok(()) => false,
                Err(e) => {
                    dialog.confirm_overwrite = None;
                    dialog.error = Some(e);
                    true
                }
            },
        };
        if keep {
            self.save_bank_dialog = Some(dialog);
        }
    }

    /// Bảng chọn + hộp thoại lưu đề, vẽ trên cả hai tab.
    fn bank_dialogs_ui(&mut self, ctx: &egui::Context) {
        self.bank_picker_ui(ctx);
        self.save_bank_dialog_ui(ctx);
    }

    fn pick_exam(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Đề Word", &["docx"])
            .pick_file()
        else {
            return;
        };
        self.exam_path = path.display().to_string();
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| parse_exam_docx(&b))
        {
            Ok(exam) => {
                let counts = part_counts(&exam);
                self.log(format!(
                    "📄 Đã đọc đề: {} câu (Phần 1: {}, Phần 2: {}, Phần 3: {}, Phần 4: {}), {} cảnh báo",
                    exam.questions.len(),
                    counts[0],
                    counts[1],
                    counts[2],
                    counts[3],
                    exam.warnings.len()
                ));
                for w in &exam.warnings {
                    self.log(format!("⚠️ {w}"));
                }
                self.load_into_editor(exam.clone());
                self.note_editor_opened(&path);
                self.exam = Some(exam);
            }
            Err(e) => {
                self.exam = None;
                self.log(format!("❌ Không đọc được đề: {e}"));
            }
        }
    }

    fn open_room(&mut self) {
        let code = self.room_code.trim().to_string();
        if code.is_empty() {
            self.log("⚠️ Hãy nhập mã phòng trước khi mở phòng.".into());
            return;
        }
        // Luồng nghe mạng không dừng được: sau Kết thúc buổi thi, mở lại
        // cùng mã phòng thì dùng tiếp luồng cũ; đổi mã phòng cần khởi
        // động lại TN-Server (luồng cũ vẫn nghe theo mã cũ).
        if let Some(listening) = &self.listener_room_code {
            if *listening != code {
                self.log(format!(
                    "⚠️ Máy chủ đang nghe theo mã phòng cũ \"{listening}\". Hãy khởi động lại TN-Server để đổi mã phòng thành \"{code}\"."
                ));
                return;
            }
            {
                let mut sh = self.shared.lock().unwrap();
                sh.room_locked = false;
                sh.session_ended = false;
                sh.review_keys.clear();
                sh.collect_at_unix = None;
                sh.current_exam = None;
            }
            self.room_open = true;
            self.log("🏫 Đã mở lại phòng cho buổi mới. Học sinh nhập cùng mã phòng để vào.".into());
            return;
        }
        let key = room_key(&code);
        {
            let log = self.log_tx.clone();
            std::thread::spawn(move || discovery_thread(key, log));
        }
        {
            let (shared, log) = (Arc::clone(&self.shared), self.log_tx.clone());
            let next_conn = Arc::new(AtomicU64::new(1));
            std::thread::spawn(move || tcp_thread(key, shared, log, next_conn));
        }
        self.listener_room_code = Some(code);
        {
            let mut sh = self.shared.lock().unwrap();
            sh.room_locked = false;
            sh.session_ended = false;
            sh.review_keys.clear();
        }
        self.room_open = true;
        self.log("🏫 Đã mở phòng. Học sinh nhập cùng mã phòng để vào.".into());
    }

    /// Khóa/mở khóa phòng thủ công: khóa thì không nhận học sinh mới
    /// (STT lạ bị từ chối), học sinh đã vào vẫn kết nối lại được.
    fn set_room_locked(&mut self, locked: bool) {
        self.shared.lock().unwrap().room_locked = locked;
        if locked {
            self.log("🔒 Đã khóa phòng: không nhận thêm học sinh mới. Học sinh đã vào vẫn kết nối lại được.".into());
        } else {
            self.log("🔓 Đã mở khóa phòng: học sinh vào muộn có thể vào phòng.".into());
        }
    }

    fn send_exam(&mut self) {
        let Some(exam) = self.exam.clone() else {
            self.log("⚠️ Chưa chọn file đề.".into());
            return;
        };
        if !self.room_open {
            self.log("⚠️ Chưa mở phòng.".into());
            return;
        }
        if self.duration_min == 0 {
            self.log("⚠️ Thời gian làm bài phải lớn hơn 0 phút.".into());
            return;
        }
        let duration_secs = self.duration_min * 60;
        let start_at = now_unix();
        {
            let mut sh = self.shared.lock().unwrap();
            sh.grace_secs = self.grace_secs;
            sh.current_exam = Some(exam.clone());
            sh.exam_start_unix = start_at;
            sh.exam_duration_secs = duration_secs;
            sh.answer_password = exam.answer_password.clone();
            sh.session_ended = false;
            sh.review_keys.clear();
            sh.collect_at_unix = None;
            sh.submitted.clear();
            sh.reopened.clear();
        }
        let mut sent = 0usize;
        let mut skipped = 0usize;
        {
            let mut sh = self.shared.lock().unwrap();
            let targets: Vec<(String, u64)> = sh
                .students
                .iter()
                .map(|(k, s)| (k.clone(), s.conn_id))
                .collect();
            for (skey, conn_id) in targets {
                let online = sh.students.get(&skey).map(|s| s.online()).unwrap_or(false);
                let sender = sh.senders.get(&conn_id).cloned();
                if !online || sender.is_none() {
                    skipped += 1;
                    continue;
                }
                // Seed ngẫu nhiên riêng từng máy: mỗi học sinh một mã đề.
                let seed: u64 = rand::random();
                let (questions, key) = make_paper(&exam, seed);
                sh.keys.insert(skey.clone(), key);
                sh.papers.insert(
                    skey.clone(),
                    SentPaper {
                        questions: questions.clone(),
                        duration_secs,
                        start_at_unix: start_at,
                    },
                );
                if let Some(s) = sh.students.get_mut(&skey) {
                    if s.score.is_none() {
                        s.status = "🚀 Đang làm bài".into();
                    }
                }
                if sender
                    .unwrap()
                    .send(ServerMsg::Exam {
                        questions,
                        duration_secs,
                        start_at_unix: start_at,
                    })
                    .is_ok()
                {
                    sent += 1;
                } else {
                    skipped += 1;
                }
            }
        }
        self.exam_started = sent > 0;
        self.log(format!(
            "🚀 Đã gửi đề + bắt đầu cho {sent} máy ({} phút), bỏ qua {skipped} máy offline.",
            self.duration_min
        ));
        // Bắt đầu thi là tự khóa phòng, chống người ngoài tự nhập mã phòng
        // vào thêm; giáo viên mở khóa thủ công khi có học sinh vào muộn.
        self.set_room_locked(true);
    }

    /// Giáo viên mở lại bài cho học sinh đã chọn nộp lại; ghi nhật ký
    /// kiểm toán và báo xuống máy học sinh.
    fn reopen_selected_student(&mut self) {
        let Some(skey) = self.selected_student.clone() else {
            self.log("⚠️ Hãy chọn học sinh trong bảng trước khi mở lại bài.".into());
            return;
        };
        let (label, sender) = {
            let mut sh = self.shared.lock().unwrap();
            let Some(student) = sh.students.get(&skey).cloned() else {
                drop(sh);
                self.log("⚠️ Không tìm thấy học sinh đã chọn.".into());
                return;
            };
            if !sh.submitted.contains_key(&skey) && student.score.is_none() {
                let msg = format!(
                    "⚠️ {} - {} chưa nộp bài, không cần mở lại.",
                    student.stt, student.name
                );
                drop(sh);
                self.log(msg);
                return;
            }
            sh.submitted.remove(&skey);
            sh.reopened.insert(skey.clone());
            let sender = sh.senders.get(&student.conn_id).cloned();
            if let Some(st) = sh.students.get_mut(&skey) {
                st.score = None;
                st.essay_pending = false;
                st.status = "✍️ Đã mở lại bài".into();
            }
            (format!("{} - {}", student.stt, student.name), sender)
        };
        if let Some(sender) = sender {
            let _ = sender.send(ServerMsg::Reopened);
        }
        append_audit(&format!("reopen student={label}"));
        self.log(format!(
            "🔓 Đã mở lại bài cho {label} nộp lại (đã ghi nhật ký)."
        ));
    }

    fn collect_now(&mut self) {
        let mut sent = 0usize;
        {
            let mut sh = self.shared.lock().unwrap();
            sh.grace_secs = self.grace_secs;
            if sh.collect_at_unix.is_none() {
                sh.collect_at_unix = Some(now_unix());
            }
            let targets: Vec<(String, u64)> = sh
                .students
                .iter()
                .filter(|(_, s)| s.online() && s.score.is_none())
                .map(|(k, s)| (k.clone(), s.conn_id))
                .collect();
            for (skey, conn_id) in targets {
                if let Some(sender) = sh.senders.get(&conn_id).cloned() {
                    if sender.send(ServerMsg::CollectNow).is_ok() {
                        sent += 1;
                        if let Some(s) = sh.students.get_mut(&skey) {
                            s.status = "🔴 Đã thu bài (chờ nộp)".into();
                        }
                    }
                }
            }
        }
        self.log(format!("🔴 Đã gửi lệnh thu bài tới {sent} máy."));
    }

    /// Gửi lệnh dọn file rác (ServerMsg::CleanTemp) tới mọi máy học sinh
    /// đang online: client chỉ xóa autosave.json + *.tmp trong thư mục dữ
    /// liệu của chính app rồi ACK ClientMsg::Cleaned; server đếm ACK và
    /// ghi nhật ký từng máy (xem handle_client). Trả về số máy đã gửi
    /// được lệnh (cũng là số máy đang chờ phản hồi lúc mới gửi).
    /// Giao diện (nút bấm) gọi hàm này; trạng thái đợt dọn lấy bằng
    /// clean_temp_status(). Gọi lại sẽ bắt đầu một đợt dọn mới.
    /// Demo: chỉ mô phỏng (mọi máy online coi như đã phản hồi), không gửi lệnh thật.
    fn clean_student_temp_files(&mut self) -> usize {
        if self.demo {
            let online = {
                let mut sh = self.shared.lock().unwrap();
                let online = sh.students.values().filter(|s| s.online()).count();
                sh.clean_sent = online;
                sh.clean_acked = online;
                sh.clean_pending.clear();
                online
            };
            self.log(format!(
                "🧹 Demo: mô phỏng dọn file tạm trên {online} máy online, đã phản hồi {online}/{online} máy (không gửi lệnh thật)."
            ));
            return online;
        }
        let mut sent = 0usize;
        let mut skipped = 0usize;
        {
            let mut sh = self.shared.lock().unwrap();
            sh.clean_sent = 0;
            sh.clean_acked = 0;
            sh.clean_pending.clear();
            // Mỗi kết nối chỉ gửi một lần kể cả khi có dòng trùng conn_id.
            let mut targets: Vec<u64> = Vec::new();
            let mut seen: HashSet<u64> = HashSet::new();
            for s in sh.students.values() {
                if s.online() {
                    if seen.insert(s.conn_id) {
                        targets.push(s.conn_id);
                    }
                } else {
                    skipped += 1;
                }
            }
            for conn_id in targets {
                match sh.senders.get(&conn_id) {
                    Some(sender) if sender.send(ServerMsg::CleanTemp).is_ok() => {
                        sent += 1;
                        sh.clean_pending.insert(conn_id);
                    }
                    _ => skipped += 1,
                }
            }
            sh.clean_sent = sent;
        }
        self.log(format!(
            "🧹 Đã gửi lệnh dọn file tạm tới {sent} máy online, đang chờ phản hồi {sent} máy (bỏ qua {skipped} máy offline/không gửi được)."
        ));
        sent
    }

    /// Trạng thái đợt dọn file rác gần nhất: đã gửi / đã ACK / còn chờ.
    /// Chưa từng gửi lệnh thì cả ba đều 0.
    fn clean_temp_status(&self) -> CleanTempStatus {
        let sh = self.shared.lock().unwrap();
        CleanTempStatus {
            sent: sh.clean_sent,
            acked: sh.clean_acked,
            pending: sh.clean_pending.len(),
        }
    }

    // ---------------------------------------------------------- soạn đề

    fn load_into_editor(&mut self, mut exam: Exam) {
        for q in &mut exam.questions {
            normalize_question(q);
        }
        self.editor_selected = if exam.questions.is_empty() {
            None
        } else {
            Some(0)
        };
        self.editor_file_name = None;
        self.editor_bank_path = None;
        self.editor_messages = exam.warnings.iter().map(|w| format!("⚠️ {w}")).collect();
        self.editor_valid = None;
        self.editor = exam;
    }

    fn editor_import_docx(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Đề Word", &["docx"])
            .pick_file()
        else {
            return;
        };
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| parse_exam_docx(&b))
        {
            Ok(exam) => {
                let n = exam.questions.len();
                let warnings = exam.warnings.clone();
                self.load_into_editor(exam);
                self.note_editor_opened(&path);
                self.editor_messages
                    .insert(0, format!("📥 Đã nhập {} câu từ {}", n, path.display()));
                if warnings.is_empty() {
                    self.editor_messages
                        .push("Không có cảnh báo cú pháp.".into());
                }
                self.log(format!("📥 Soạn đề: đã nhập {n} câu từ {}", path.display()));
            }
            Err(e) => {
                self.editor_valid = Some(false);
                self.editor_messages = vec![
                    format!("❌ Không nhập được file Word: {e}"),
                    "Kiểm tra lại cú pháp: [PHẦN] 1-4, [BÀI], Câu 1., gạch chân chữ cái đáp án đúng, ĐA: cho phần 3.".into(),
                ];
                self.log(format!("❌ Soạn đề: nhập Word lỗi: {e}"));
            }
        }
    }

    fn editor_export_docx(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Đề Word", &["docx"])
            .set_file_name("DeThi.docx")
            .save_file()
        else {
            return;
        };
        match export_docx(&self.editor)
            .and_then(|bytes| std::fs::write(&path, bytes).map_err(|e| e.to_string()))
        {
            Ok(()) => {
                self.note_editor_opened(&path);
                self.refresh_bank();
                self.editor_messages = vec![format!("✅ Đã xuất file Word: {}", path.display())];
                self.log(format!("📤 Soạn đề: đã xuất {}", path.display()));
            }
            Err(e) => {
                self.editor_valid = Some(false);
                self.editor_messages = vec![format!("❌ Không xuất được file Word: {e}")];
            }
        }
    }

    fn editor_validate(&mut self) -> bool {
        let errors = validate_exam(&self.editor);
        if errors.is_empty() {
            let m = max_scores(&self.editor);
            self.editor_valid = Some(true);
            self.editor_messages = vec![format!(
                "✅ Đề hợp lệ: {} câu. Tổng điểm tối đa — Phần 1: {:.2} | Phần 2: {:.2} | Phần 3: {:.2} | Phần 4: {:.2} | Tổng: {:.2}",
                self.editor.questions.len(), m[0], m[1], m[2], m[3], m[0] + m[1] + m[2] + m[3]
            )];
            true
        } else {
            self.editor_valid = Some(false);
            self.editor_messages = errors.iter().map(|e| format!("❌ {e}")).collect();
            false
        }
    }

    fn editor_use_for_room(&mut self) {
        if !self.editor_validate() {
            self.log(
                "⚠️ Đề soạn chưa hợp lệ, chưa dùng cho phòng thi. Xem danh sách lỗi ở tab Soạn đề."
                    .into(),
            );
            return;
        }
        let mut exam = self.editor.clone();
        for (i, q) in exam.questions.iter_mut().enumerate() {
            q.id = i + 1;
        }
        exam.warnings.clear();
        self.exam = Some(exam);
        self.exam_path = match &self.editor_bank_path {
            Some(path) => path.display().to_string(),
            None => "(đề soạn trong phần mềm)".into(),
        };
        self.tab = Tab::Room;
        self.log("✅ Đã dùng đề vừa soạn cho phòng thi.".into());
    }

    fn editor_add_question(&mut self, part: u8) {
        // Bài/section lấy theo câu đang chọn nếu cùng phần, không thì "Bài 1".
        let section = self
            .editor_selected
            .and_then(|i| self.editor.questions.get(i))
            .filter(|q| q.part == part)
            .map(|q| q.section.clone())
            .unwrap_or_else(|| "Bài 1".to_string());
        // Điểm lấy theo câu cùng phần đã có để nhất quán khi xuất Word.
        let mut q = new_question(part, &section);
        if let Some(other) = self.editor.questions.iter().find(|o| o.part == part) {
            q.points = other.points;
            if !other.part_points.is_empty() {
                q.part_points = other.part_points.clone();
            }
            q.short_mode = other.short_mode;
            q.essay_kind = other.essay_kind;
            if other.essay_points > 0.0 {
                q.essay_points = other.essay_points;
            }
        }
        let at = self
            .editor_selected
            .map(|i| (i + 1).min(self.editor.questions.len()))
            .unwrap_or(self.editor.questions.len());
        self.editor.questions.insert(at, q);
        self.editor_selected = Some(at);
        self.editor_valid = None;
    }

    fn editor_ui(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing = egui::vec2(12.0, 8.0);
        let full_w = ui.available_width();
        card_sized(ui, full_w, 0.0, |ui| {
            section_title(ui, "SOẠN ĐỀ");
            // Hàng 1: các nút soạn đề + ô Mật khẩu xem đáp án cùng một hàng
            // thẳng CONTROL_H, khoảng cách đều 8px, ô mật khẩu lấp đầy phần
            // còn lại tới mép phải thẻ (cân xứng với hàng ngân hàng bên dưới).
            {
                let labels = [
                    "Đề mới",
                    "Nhập file Word",
                    "Xuất file Word",
                    "Kiểm tra đề",
                    "Lưu đề",
                    "Dùng đề này cho phòng thi",
                ];
                let row_w = ui.available_width();
                let gap = 8.0;
                let password_label = "Mật khẩu xem đáp án:";
                let password_label_w = text_width(ui, password_label).ceil();
                let mut widths: Vec<f32> = labels
                    .iter()
                    .map(|t| text_width(ui, t).ceil() + 22.0)
                    .collect();
                // 6 nút + nhãn + ô mật khẩu = 7 khoảng cách; ô mật khẩu tối
                // thiểu 110px, cửa sổ hẹp thì thu các nút theo cùng tỉ lệ.
                let buttons_w: f32 = widths.iter().sum();
                let password_w = row_w - buttons_w - password_label_w - gap * 7.0;
                let password_w = if password_w < 110.0 {
                    let scale = ((row_w - password_label_w - gap * 7.0 - 110.0) / buttons_w)
                        .clamp(0.6, 1.0);
                    for w in &mut widths {
                        *w = (*w * scale).floor();
                    }
                    (row_w - widths.iter().sum::<f32>() - password_label_w - gap * 7.0).max(60.0)
                } else {
                    password_w
                };
                ui.allocate_ui_with_layout(
                    egui::vec2(row_w, CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        ui.spacing_mut().button_padding = egui::vec2(11.0, 8.0);
                        if secondary_button_sized(ui, widths[0], labels[0]).clicked() {
                            self.editor = empty_exam();
                            self.editor_selected = None;
                            self.editor_file_name = None;
                            self.editor_bank_path = None;
                            self.editor_messages =
                                vec!["Đã tạo đề trống. Bấm Thêm câu theo từng phần.".into()];
                            self.editor_valid = None;
                            // Ghi đè bản nháp bằng đề trống để không khôi phục lại đề cũ.
                            self.autosave_draft(true);
                        }
                        if secondary_button_sized(ui, widths[1], labels[1]).clicked() {
                            self.editor_import_docx();
                        }
                        if secondary_button_sized(ui, widths[2], labels[2]).clicked() {
                            self.editor_export_docx();
                        }
                        if secondary_button_sized(ui, widths[3], labels[3]).clicked() {
                            self.editor_validate();
                        }
                        if secondary_button_sized(ui, widths[4], labels[4]).clicked() {
                            self.editor_save_to_bank();
                        }
                        if primary_button_enabled_sized(ui, true, widths[5], labels[5]).clicked() {
                            self.editor_use_for_room();
                        }
                        fixed_label(ui, password_label_w, password_label);
                        ui.add_sized(
                            egui::vec2(password_w, CONTROL_H),
                            egui::TextEdit::singleline(&mut self.editor.answer_password)
                                .margin(egui::vec2(10.0, 9.0))
                                .hint_text("Để trống nếu không dùng"),
                        );
                    },
                );
            }
            // Hàng 2: nút Ngân hàng đề + tên thư mục ngân hàng + tên đề đang mở,
            // chip tổng số câu chốt mép phải; mọi mục cao CONTROL_H, cách đều 8px.
            {
                let row_w = ui.available_width();
                let gap = 8.0;
                let bank_btn_w = 168.0;
                let c = part_counts(&self.editor);
                let chip = format!(
                    "Tổng {} câu — P1: {} | P2: {} | P3: {} | P4: {}",
                    self.editor.questions.len(),
                    c[0],
                    c[1],
                    c[2],
                    c[3]
                );
                let chip_w = text_width(ui, &chip).ceil() + 28.0;
                let labels_w = (row_w - bank_btn_w - chip_w - gap * 3.0).max(120.0);
                let folder_w = (labels_w * 0.42).floor();
                let exam_w = labels_w - folder_w;
                let folder_name = self.bank_folder_name();
                let folder_hover = self
                    .bank_dir
                    .as_ref()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| "Bấm Ngân hàng đề để chọn thư mục".to_string());
                let exam_name = self
                    .editor_file_name
                    .clone()
                    .unwrap_or_else(|| "(chưa đặt tên)".to_string());
                let exam_hover = self
                    .editor_bank_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| exam_name.clone());
                ui.allocate_ui_with_layout(
                    egui::vec2(row_w, CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        self.bank_menu_ui(ui, BankTarget::Editor, bank_btn_w);
                        truncated_label(
                            ui,
                            folder_w,
                            label_job(&[("Thư mục ngân hàng: ", MUTED), (&folder_name, TEXT)]),
                            &folder_hover,
                        );
                        truncated_label(
                            ui,
                            exam_w,
                            label_job(&[("Đề đang mở: ", MUTED), (&exam_name, TEXT)]),
                            &exam_hover,
                        );
                        egui::Frame::none()
                            .fill(SOFT)
                            .rounding(999.0)
                            .inner_margin(egui::Margin::symmetric(14.0, 0.0))
                            .show(ui, |ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(chip_w - 28.0, CONTROL_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            egui::RichText::new(&chip)
                                                .size(13.0)
                                                .strong()
                                                .color(INDIGO_DARK),
                                        );
                                    },
                                );
                            });
                    },
                );
            }
            form_row(ui, "Thêm câu:", |ui| {
                let btn_w = ((ui.available_width() - 36.0) / 4.0).floor();
                for part in 1..=4u8 {
                    let name = match part {
                        1 => "Phần 1 (trắc nghiệm)",
                        2 => "Phần 2 (Đúng/Sai)",
                        3 => "Phần 3 (trả lời ngắn)",
                        _ => "Phần 4 (tự luận)",
                    };
                    if secondary_button_sized(ui, btn_w, &format!("+ {name}")).clicked() {
                        self.editor_add_question(part);
                    }
                }
            });
            ui.label(
                egui::RichText::new(match &self.draft_saved_at {
                    Some(at) => format!(
                        "Bản nháp tự lưu lúc {at} · Bấm Lưu đề để lưu vào ngân hàng (.docx)"
                    ),
                    None => "Bản nháp tự lưu khi soạn · Bấm Lưu đề để lưu vào ngân hàng (.docx)"
                        .to_string(),
                })
                .size(12.5)
                .color(MUTED),
            );
            if !self.editor_messages.is_empty() {
                let color = match self.editor_valid {
                    Some(true) => TEAL,
                    Some(false) => egui::Color32::from_rgb(0xDC, 0x26, 0x26),
                    None => egui::Color32::from_rgb(0xB4, 0x53, 0x09),
                };
                egui::ScrollArea::vertical()
                    .id_salt("editor_messages")
                    .max_height(110.0)
                    .show(ui, |ui| {
                        for m in &self.editor_messages {
                            ui.colored_label(color, m);
                        }
                    });
            }
        });
        ui.add_space(12.0);

        // Thao tác trên câu đang chọn (xử lý sau khi vẽ danh sách/form).
        let mut action: Option<&str> = None;
        let total_w = ui.available_width();
        let col_h = ui.available_height().max(380.0);
        let left_w = ((total_w - 12.0) * 0.38).floor();
        let right_w = total_w - 12.0 - left_w;
        ui.horizontal_top(|ui| {
          ui.allocate_ui_with_layout(egui::vec2(left_w, col_h),
              egui::Layout::top_down(egui::Align::Min), |ui| {
            card_sized(ui, left_w, col_h, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "DANH SÁCH");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icon_button(ui, "x", "Xóa câu đang chọn").clicked() { action = Some("del"); }
                    if icon_button(ui, "dup", "Nhân bản câu đang chọn").clicked() { action = Some("dup"); }
                    if icon_button(ui, "down", "Đưa câu xuống").clicked() { action = Some("down"); }
                    if icon_button(ui, "up", "Đưa câu lên").clicked() { action = Some("up"); }
                    if icon_button(ui, "+", "Thêm câu cùng phần").clicked() { action = Some("add_same"); }
                });
            });
            egui::ScrollArea::vertical()
                .id_salt("editor_list")
                .max_height((col_h - 118.0).max(120.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.editor.questions.is_empty() {
                        ui.label(egui::RichText::new("Chưa có câu nào.\nBấm Thêm câu theo từng phần, hoặc Nhập file Word có sẵn.").color(MUTED));
                    }
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for i in 0..self.editor.questions.len() {
                        let q = &self.editor.questions[i];
                        let excerpt: String = q.text.chars().take(64).collect();
                        let excerpt = if excerpt.trim().is_empty() {
                            "(chưa nhập nội dung)"
                        } else {
                            excerpt.trim()
                        };
                        let selected = self.editor_selected == Some(i);
                        if question_row(ui, i, q.part, excerpt, selected) {
                            self.editor_selected = Some(i);
                        }
                    }
                });
            });
          });

          // ---- Phải: form sửa câu đang chọn
          ui.allocate_ui_with_layout(egui::vec2(right_w, col_h),
              egui::Layout::top_down(egui::Align::Min), |ui| {
            card_sized(ui, right_w, col_h, |ui| {
            section_title(ui, "SỬA CÂU HỎI");
            let Some(sel) = self.editor_selected.filter(|&i| i < self.editor.questions.len()) else {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| {
                    ui.label(egui::RichText::new("Chưa chọn câu hỏi").size(16.0).strong().color(TEXT));
                    ui.label(egui::RichText::new("Chọn một câu ở danh sách bên trái để sửa, hoặc thêm câu mới.").color(MUTED));
                });
                return;
            };
            egui::ScrollArea::vertical()
                .id_salt("editor_form")
                .max_height((col_h - 72.0).max(120.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Lấy các giá trị phụ trước khi mượn mut câu hỏi.
                    let (part0, section0) = {
                        let q = &self.editor.questions[sel];
                        (q.part, q.section.clone())
                    };
                    let pick_key = format!("{part0}::{section0}");
                    let mut pick_n = self.editor.pick.get(&pick_key).copied().unwrap_or(0);

                    let mut heights = std::mem::take(&mut self.editor_heights);
                    let mut expanded = self.expanded_editor.take();
                    let q = &mut self.editor.questions[sel];
                    // Một dòng giãn hết chiều ngang form: 3 cụm chia đều
                    // (Tên bài | Loại/Chế độ/Điểm | Chọn ngẫu nhiên),
                    // mỗi cụm nhãn cố định + điều khiển lấp đầy phần còn lại.
                    {
                        let row_w = ui.available_width() - 10.0;
                        let gap = 16.0;
                        let col_w = ((row_w - gap * 2.0) / 3.0).floor();
                        let col3_w = row_w - col_w * 2.0 - gap * 2.0;
                        ui.allocate_ui_with_layout(
                            egui::vec2(row_w, CONTROL_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                ui.spacing_mut().interact_size.y = CONTROL_H;
                                // Cụm 1: Tên bài
                                ui.allocate_ui_with_layout(
                                    egui::vec2(col_w, CONTROL_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        fixed_label(ui, 56.0, "Tên bài:");
                                        let w = (col_w - 64.0).max(60.0);
                                        ui.add_sized(egui::vec2(w, CONTROL_H),
                                            egui::TextEdit::singleline(&mut q.section)
                                                .margin(egui::vec2(10.0, 9.0)));
                                    },
                                );
                                // Cụm 2: Loại tự luận / Chế độ chấm / Điểm / Loại câu
                                ui.allocate_ui_with_layout(
                                    egui::vec2(col_w, CONTROL_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        let w = (col_w - 100.0).max(60.0);
                                        match q.kind {
                                            QuestionKind::Essay => {
                                                fixed_label(ui, 92.0, "Loại tự luận:");
                                                egui::ComboBox::from_id_salt("editor_essay_kind")
                                                    .width(w)
                                                    .selected_text(essay_kind_label(q.essay_kind))
                                                    .show_ui(ui, |ui| {
                                                        for kind in [EssayKind::Text, EssayKind::Python,
                                                                     EssayKind::Cpp, EssayKind::Html,
                                                                     EssayKind::WordFile, EssayKind::ExcelFile,
                                                                     EssayKind::PowerPointFile] {
                                                            ui.selectable_value(&mut q.essay_kind, kind,
                                                                essay_kind_label(kind));
                                                        }
                                                    });
                                            }
                                            QuestionKind::Short => {
                                                fixed_label(ui, 92.0, "Chế độ chấm:");
                                                egui::ComboBox::from_id_salt("editor_short_mode")
                                                    .width(w)
                                                    .selected_text(match q.short_mode {
                                                        ShortMode::Flexible => "Linh hoạt",
                                                        ShortMode::Strict => "Nghiêm ngặt",
                                                    })
                                                    .show_ui(ui, |ui| {
                                                        ui.selectable_value(&mut q.short_mode,
                                                            ShortMode::Flexible, "Linh hoạt");
                                                        ui.selectable_value(&mut q.short_mode,
                                                            ShortMode::Strict, "Nghiêm ngặt");
                                                    });
                                            }
                                            QuestionKind::Single => {
                                                fixed_label(ui, 92.0, "Điểm mỗi câu:");
                                                ui.add_sized(egui::vec2(w, CONTROL_H),
                                                    egui::DragValue::new(&mut q.points)
                                                        .range(0.0..=10.0).speed(0.05));
                                            }
                                            QuestionKind::TrueFalse => {
                                                fixed_label(ui, 92.0, "Loại câu:");
                                                fixed_label(ui, w, "Phần 2 · Đúng/Sai");
                                            }
                                        }
                                    },
                                );
                                // Cụm 3: Chọn ngẫu nhiên (chạm mép phải form)
                                ui.allocate_ui_with_layout(
                                    egui::vec2(col3_w, CONTROL_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        fixed_label(ui, 112.0, "Chọn ngẫu nhiên:");
                                        if col3_w >= 252.0 {
                                            let w = col3_w - 112.0 - 8.0 - 100.0 - 8.0;
                                            ui.add_sized(egui::vec2(w, CONTROL_H),
                                                egui::DragValue::new(&mut pick_n).range(0..=200));
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(100.0, CONTROL_H),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.label(egui::RichText::new("câu · 0 = tất cả")
                                                        .size(12.5).color(MUTED));
                                                },
                                            );
                                        } else {
                                            // Form hẹp: hậu tố vào trong ô để không tràn.
                                            let w = (col3_w - 120.0).max(52.0);
                                            ui.add_sized(egui::vec2(w, CONTROL_H),
                                                egui::DragValue::new(&mut pick_n)
                                                    .range(0..=200).suffix(" câu"))
                                                .on_hover_text("Số câu chọn ngẫu nhiên từ bài này; 0 = lấy tất cả");
                                        }
                                    },
                                );
                            },
                        );
                    }
                    // Nội dung câu hỏi Phần 1-4: đều kéo giãn + bung toàn màn hình.
                    resizable_editor(ui, &mut heights, &mut expanded,
                        &format!("qtext-{sel}"), "Nội dung câu hỏi:",
                        &mut q.text,
                        if matches!(q.part, 1 | 2) { 88.0 } else { 110.0 },
                        false,
                        ExpandTarget::QuestionText(sel));
                    match q.kind {
                        QuestionKind::Single => {
                            let mut correct = q.correct.first().cloned().unwrap_or_else(|| "A".into());
                            for (i, choice) in q.choices.iter_mut().enumerate().take(4) {
                                let letter = ((b'A' + i as u8) as char).to_string();
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(52.0, CONTROL_H),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.radio_value(&mut correct, letter.clone(), format!("{letter}."));
                                        },
                                    );
                                    let w = ui.available_width();
                                    resizable_inline_editor(ui, &mut heights, &mut expanded,
                                        &format!("choice-{sel}-{i}"), choice, w,
                                        &format!("Lựa chọn {letter}"),
                                        ExpandTarget::ChoiceText(sel, i));
                                });
                            }
                            ui.label("Chọn nút tròn ở đáp án đúng.");
                            q.correct = vec![correct];
                        }
                        QuestionKind::TrueFalse => {
                            form_row(ui, "Thang điểm ý đúng:", |ui| {
                                let w = ((ui.available_width() - 36.0) / 4.0).floor().min(110.0);
                                for point in q.part_points.iter_mut().take(4) {
                                    ui.add_sized(egui::vec2(w, CONTROL_H),
                                        egui::DragValue::new(point)
                                            .range(0.0..=10.0)
                                            .speed(0.05));
                                }
                            });
                            ui.label(egui::RichText::new("Điểm khi đúng lần lượt 1, 2, 3, 4 ý.")
                                .size(12.5).color(MUTED));
                            ui.label(egui::RichText::new(
                                "Tích chọn nếu ý Đúng, bỏ tích là Sai.")
                                .size(12.5).color(MUTED));
                            for i in 0..4 {
                                let letter = (b'A' + i as u8) as char;
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(24.0, CONTROL_H),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            let mut is_true = q.correct[i] == "Đ";
                                            if ui.checkbox(&mut is_true, "").changed() {
                                                q.correct[i] = if is_true { "Đ".into() } else { "S".into() };
                                            }
                                        },
                                    );
                                    fixed_label(ui, 76.0, &format!("Trả lời {letter}:"));
                                    let w = ui.available_width();
                                    resizable_inline_editor(ui, &mut heights, &mut expanded,
                                        &format!("choice-{sel}-{i}"), &mut q.choices[i], w,
                                        &format!("Ý {letter}"),
                                        ExpandTarget::ChoiceText(sel, i));
                                });
                            }
                        }
                        QuestionKind::Short => {
                            form_row(ui, "Điểm mỗi câu (Phần 3):", |ui| {
                                ui.add_sized(egui::vec2(90.0, CONTROL_H),
                                    egui::DragValue::new(&mut q.points).range(0.0..=10.0).speed(0.05));
                            });
                            ui.label(egui::RichText::new(match q.short_mode {
                                ShortMode::Flexible =>
                                    "Linh hoạt: bỏ khoảng trắng thừa, không phân biệt hoa thường, phẩy/chấm thập phân và dung sai số (42 = 42.0), nhận nhiều đáp án cách nhau dấu |.",
                                ShortMode::Strict =>
                                    "Nghiêm ngặt: so khớp tuyệt đối như bản cũ (42.0 khác 42), chỉ một đáp án duy nhất.",
                            }).size(12.5).color(MUTED));
                            form_row(ui, "Đáp án (ĐA:):", |ui| {
                                if q.correct.is_empty() { q.correct.push(String::new()); }
                                let w = ui.available_width();
                                ui.add_sized(egui::vec2(w, CONTROL_H),
                                    egui::TextEdit::singleline(&mut q.correct[0])
                                        .margin(egui::vec2(10.0, 9.0))
                                        .hint_text(match q.short_mode {
                                            ShortMode::Flexible =>
                                                "Nhiều đáp án cách nhau dấu |, ví dụ: goes | went",
                                            ShortMode::Strict =>
                                                "Một đáp án duy nhất, ví dụ: 42",
                                        }));
                            });
                        }
                        QuestionKind::Essay => {
                            form_row(ui, "Điểm tự luận:", |ui| {
                                ui.add_sized(egui::vec2(90.0, CONTROL_H),
                                    egui::DragValue::new(&mut q.essay_points)
                                        .range(0.0..=20.0).speed(0.25));
                                ui.label(egui::RichText::new("điểm tối đa của câu này")
                                    .size(12.5).color(MUTED));
                            });
                            match q.essay_kind {
                                EssayKind::Text => {
                                    ui.label(egui::RichText::new(
                                        "Học sinh trình bày văn bản; giáo viên xem bài và nhập điểm ở bảng chấm (bấm Chờ chấm trong bảng học sinh).")
                                        .size(12.5).color(MUTED));
                                }
                                EssayKind::Html => {
                                    ui.label(egui::RichText::new(
                                        "Học sinh viết mã HTML; giáo viên xem mã ở bảng chấm (bấm Chờ chấm trong bảng học sinh) và nhập điểm.")
                                        .size(12.5).color(MUTED));
                                }
                                EssayKind::WordFile | EssayKind::ExcelFile
                                | EssayKind::PowerPointFile => {
                                    ui.label(egui::RichText::new(
                                        "Học sinh nộp file; Server lưu vào thư mục bai-nop theo STT, giáo viên mở file xem và nhập điểm ở bảng chấm (bấm Chờ chấm trong bảng học sinh).")
                                        .size(12.5).color(MUTED));
                                }
                                EssayKind::Python | EssayKind::Cpp => {
                                    ui.label(egui::RichText::new(
                                        "Bộ test chạy chương trình với dữ liệu vào (stdin), so kết quả in ra với mong đợi và chỉ ra lỗi ở đâu; điểm gợi ý theo tỉ lệ test qua chỉ để tham khảo, giáo viên tự cho điểm.")
                                        .size(12.5).color(MUTED));
                                    section_title(ui, "BỘ TEST");
                                    let mut remove_test: Option<usize> = None;
                                    for (ti, tc) in q.tests.iter_mut().enumerate() {
                                        ui.horizontal_top(|ui| {
                                            fixed_label(ui, 64.0, &format!("Test {}", ti + 1));
                                            let col_w = ((ui.available_width() - 110.0) / 2.0).max(90.0);
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(col_w, 120.0),
                                                egui::Layout::top_down(egui::Align::Min), |ui| {
                                                resizable_editor(ui, &mut heights, &mut expanded,
                                                    &format!("test-in-{sel}-{ti}"), "Dữ liệu vào",
                                                    &mut tc.input, 64.0, true,
                                                    ExpandTarget::TestInput(sel, ti));
                                            });
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(col_w, 120.0),
                                                egui::Layout::top_down(egui::Align::Min), |ui| {
                                                resizable_editor(ui, &mut heights, &mut expanded,
                                                    &format!("test-out-{sel}-{ti}"), "Kết quả mong đợi",
                                                    &mut tc.expected, 64.0, true,
                                                    ExpandTarget::TestExpected(sel, ti));
                                            });
                                            if secondary_button(ui, "Xóa test").clicked() {
                                                remove_test = Some(ti);
                                            }
                                        });
                                    }
                                    if let Some(ti) = remove_test {
                                        q.tests.remove(ti);
                                    }
                                    if secondary_button(ui, "+ Thêm test").clicked() {
                                        q.tests.push(TestCase::default());
                                    }
                                    if q.tests.is_empty() {
                                        ui.label(egui::RichText::new(
                                            "Chưa có test nào: câu này sẽ chờ giáo viên chấm tay.")
                                            .size(12.5).color(MUTED));
                                    }
                                }
                            }
                        }
                    }
                    // Ghi lại pick theo section hiện tại (sau khi sửa tên bài).
                    let key_now = format!("{}::{}", q.part, q.section);
                    let points_now = q.points;
                    let part_points_now = q.part_points.clone();
                    let part_now = q.part;
                    if pick_n == 0 {
                        self.editor.pick.remove(&pick_key);
                        if key_now != pick_key {
                            self.editor.pick.remove(&key_now);
                        }
                    } else {
                        if key_now != pick_key {
                            self.editor.pick.remove(&pick_key);
                        }
                        self.editor.pick.insert(key_now, pick_n);
                    }
                    // Điểm trong file Word là theo phần: đồng bộ cả phần.
                    for other in &mut self.editor.questions {
                        if other.part == part_now {
                            if matches!(part_now, 1 | 3) {
                                other.points = points_now;
                            }
                            if part_now == 2 {
                                other.part_points = part_points_now.clone();
                            }
                        }
                    }
                    self.editor_heights = heights;
                    self.expanded_editor = expanded;
                });
            });
          });
        });

        match action {
            Some("add_same") => {
                let part = self
                    .editor_selected
                    .and_then(|i| self.editor.questions.get(i))
                    .map(|q| q.part)
                    .unwrap_or(4);
                self.editor_add_question(part);
            }
            Some("up") => {
                if let Some(i) = self.editor_selected {
                    if i > 0 {
                        self.editor.questions.swap(i, i - 1);
                        self.editor_selected = Some(i - 1);
                    }
                }
            }
            Some("down") => {
                if let Some(i) = self.editor_selected {
                    if i + 1 < self.editor.questions.len() {
                        self.editor.questions.swap(i, i + 1);
                        self.editor_selected = Some(i + 1);
                    }
                }
            }
            Some("dup") => {
                if let Some(i) = self.editor_selected {
                    let q = self.editor.questions[i].clone();
                    self.editor.questions.insert(i + 1, q);
                    self.editor_selected = Some(i + 1);
                }
            }
            Some("del") => {
                if let Some(i) = self.editor_selected {
                    if i < self.editor.questions.len() {
                        self.editor.questions.remove(i);
                        self.editor_selected = if self.editor.questions.is_empty() {
                            None
                        } else {
                            Some(i.min(self.editor.questions.len() - 1))
                        };
                    }
                }
            }
            _ => {}
        }
        if action.is_some() {
            self.editor_valid = None;
        }
        let ctx = ui.ctx().clone();
        self.expanded_editor_ui(&ctx);
    }

    /// Cửa sổ soạn bung gần toàn màn hình cho ô nội dung/bộ test.
    fn expanded_editor_ui(&mut self, ctx: &egui::Context) {
        let Some(target) = self.expanded_editor else {
            return;
        };
        let (title, monospace) = match target {
            ExpandTarget::QuestionText(_) => ("Soạn nội dung câu hỏi".to_string(), false),
            ExpandTarget::ChoiceText(i, ci) => {
                let letter = (b'A' + ci.min(3) as u8) as char;
                let part = self.editor.questions.get(i).map(|q| q.part).unwrap_or(1);
                (
                    format!("Soạn {} {letter}", if part == 2 { "ý" } else { "lựa chọn" }),
                    false,
                )
            }
            ExpandTarget::TestInput(_, _) => ("Soạn dữ liệu vào của bộ test".to_string(), true),
            ExpandTarget::TestExpected(_, _) => {
                ("Soạn kết quả mong đợi của bộ test".to_string(), true)
            }
        };
        let screen = ctx.screen_rect();
        let mut open = true;
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(egui::vec2(screen.width() * 0.92, screen.height() * 0.88))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                let text: Option<&mut String> = match target {
                    ExpandTarget::QuestionText(i) => {
                        self.editor.questions.get_mut(i).map(|q| &mut q.text)
                    }
                    ExpandTarget::ChoiceText(i, ci) => self
                        .editor
                        .questions
                        .get_mut(i)
                        .and_then(|q| q.choices.get_mut(ci)),
                    ExpandTarget::TestInput(i, ti) => self
                        .editor
                        .questions
                        .get_mut(i)
                        .and_then(|q| q.tests.get_mut(ti))
                        .map(|tc| &mut tc.input),
                    ExpandTarget::TestExpected(i, ti) => self
                        .editor
                        .questions
                        .get_mut(i)
                        .and_then(|q| q.tests.get_mut(ti))
                        .map(|tc| &mut tc.expected),
                };
                match text {
                    Some(text) => {
                        let mut edit = egui::TextEdit::multiline(text).desired_width(f32::INFINITY);
                        if monospace {
                            edit = edit.font(egui::TextStyle::Monospace);
                        }
                        let h = (ui.available_height() - 52.0).max(160.0);
                        ui.add_sized(egui::vec2(ui.available_width(), h), edit);
                    }
                    None => {
                        ui.label("Câu hỏi không còn tồn tại.");
                    }
                }
                ui.horizontal(|ui| {
                    if primary_button(ui, "Đóng").clicked() {
                        self.expanded_editor = None;
                    }
                    ui.label(
                        egui::RichText::new("Nội dung sửa tại đây áp dụng ngay vào form soạn đề.")
                            .size(12.5)
                            .color(MUTED),
                    );
                });
            });
        if !open {
            self.expanded_editor = None;
        }
    }

    /// Mở bảng chấm tự luận của một học sinh (bấm Chờ chấm/Đã chấm):
    /// chọn sẵn câu đầu tiên còn chờ chấm, xóa điểm đang nhập dở cũ.
    fn open_grade_dialog(&mut self, skey: &str) {
        self.detail_scores.retain(|(k, _), _| k != skey);
        let idx = {
            let sh = self.shared.lock().unwrap();
            sh.results
                .iter()
                .find(|r| stt_key(&r.stt) == skey)
                .and_then(|r| r.essay_details.iter().position(|d| d.awarded.is_none()))
                .unwrap_or(0)
        };
        self.selected_student = Some(skey.to_string());
        self.grade_dialog = Some(GradeDialog {
            skey: skey.to_string(),
            idx,
        });
    }

    /// Phần chung của bảng chấm/Xem bài: bài làm (văn bản/mã/file),
    /// kết quả bộ test từng test và điểm gợi ý tham khảo.
    fn essay_answer_ui(&mut self, ui: &mut egui::Ui, detail: &EssayDetail) {
        if let Some(err) = &detail.file_error {
            ui.colored_label(egui::Color32::from_rgb(0xDC, 0x26, 0x26), err);
        }
        if let (Some(fname), Some(fpath)) = (&detail.file_name, &detail.file_path) {
            ui.horizontal(|ui| {
                ui.label(format!("File nộp: {fname}"));
                if secondary_button(ui, "Mở file").clicked() {
                    if self.demo {
                        self.log(format!(
                            "📂 Demo: file nộp mẫu {fname} (không có file thật để mở)."
                        ));
                    } else {
                        match open_with_default_app(fpath) {
                            Ok(()) => self.log(format!("📂 Đã mở file nộp {fname}")),
                            Err(e) => self.log(format!("❌ Không mở được file {fname}: {e}")),
                        }
                    }
                }
                ui.label(egui::RichText::new(fpath).size(12.5).color(MUTED));
            });
        } else if !detail.answer.trim().is_empty() {
            egui::Frame::none()
                .fill(ROW_ALT)
                .stroke(egui::Stroke::new(1.0_f32, BORDER))
                .rounding(8.0)
                .inner_margin(egui::Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width() - 24.0);
                    let font = if detail.kind.is_code() || detail.kind == EssayKind::Html {
                        egui::TextStyle::Monospace
                    } else {
                        egui::TextStyle::Body
                    };
                    ui.label(egui::RichText::new(&detail.answer).text_style(font));
                });
        } else if detail.file_name.is_none() {
            ui.label(egui::RichText::new("Học sinh bỏ trống câu này.").color(MUTED));
        }
        if !detail.tests.is_empty() {
            let passed = detail.tests.iter().filter(|t| t.passed).count();
            ui.label(
                egui::RichText::new(format!(
                    "Bộ test: qua {}/{} test",
                    passed,
                    detail.tests.len()
                ))
                .strong()
                .color(if passed == detail.tests.len() {
                    TEAL
                } else {
                    egui::Color32::from_rgb(0xB4, 0x53, 0x09)
                }),
            );
            for (i, t) in detail.tests.iter().enumerate() {
                let (mark, color) = if t.passed {
                    ("Qua", TEAL)
                } else {
                    ("Rớt", egui::Color32::from_rgb(0xDC, 0x26, 0x26))
                };
                ui.label(
                    egui::RichText::new(format!(
                        "Test {}: {} · Vào: {:?} · Mong đợi: {:?} · Thực tế: {:?}",
                        i + 1,
                        mark,
                        t.input.trim(),
                        t.expected.trim(),
                        t.actual.trim()
                    ))
                    .size(13.0)
                    .color(color),
                );
                if let Some(err) = &t.error {
                    ui.label(
                        egui::RichText::new(err)
                            .size(12.5)
                            .color(egui::Color32::from_rgb(0xDC, 0x26, 0x26)),
                    );
                }
            }
        }
        if let Some(sug) = detail.suggested {
            ui.label(
                egui::RichText::new(format!(
                    "Điểm gợi ý theo bộ test: {sug:.2} / {:.2} — chỉ tham khảo, giáo viên tự quyết điểm chốt.",
                    detail.max_points
                ))
                .size(13.0)
                .color(MUTED),
            );
        }
    }

    /// Bảng chấm tự luận: chọn Câu 1, 2, 3… mỗi câu một bảng riêng,
    /// lưu điểm từng câu độc lập; còn câu chưa chấm thì bảng học sinh
    /// vẫn hiện "Chờ chấm".
    fn grade_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.grade_dialog.take() else {
            return;
        };
        let record = {
            let sh = self.shared.lock().unwrap();
            sh.results
                .iter()
                .find(|r| stt_key(&r.stt) == dialog.skey)
                .cloned()
        };
        let mut open = true;
        let mut close = false;
        egui::Window::new("Chấm tự luận")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(egui::vec2(820.0, 620.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                let Some(record) = &record else {
                    ui.label("Học sinh chưa nộp bài nên chưa có bài tự luận để chấm.");
                    if secondary_button(ui, "Đóng").clicked() {
                        close = true;
                    }
                    return;
                };
                ui.label(
                    egui::RichText::new(format!(
                        "STT {} · {} · Lớp {}",
                        record.stt, record.name, record.class
                    ))
                    .size(16.0)
                    .strong()
                    .color(TEXT),
                );
                if record.essay_details.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "Đề này không có câu tự luận, hoặc bài nộp từ phiên bản cũ chưa lưu chi tiết.",
                        )
                        .color(MUTED),
                    );
                    if secondary_button(ui, "Đóng").clicked() {
                        close = true;
                    }
                    return;
                }
                dialog.idx = dialog.idx.min(record.essay_details.len() - 1);
                // Ô chọn câu: mỗi câu một nút kèm trạng thái chấm.
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        fixed_label(ui, 96.0, "Chọn câu:");
                        for (k, d) in record.essay_details.iter().enumerate() {
                            let label = match d.awarded {
                                Some(v) => format!("Câu {} · Đã chấm {v:.2}", k + 1),
                                None => format!("Câu {} · Chờ chấm", k + 1),
                            };
                            let w = (text_width(ui, &label).ceil() + 28.0).max(120.0);
                            let clicked = if k == dialog.idx {
                                teal_button_enabled_sized(ui, true, w, &label).clicked()
                            } else {
                                secondary_button_sized(ui, w, &label).clicked()
                            };
                            if clicked {
                                dialog.idx = k;
                            }
                        }
                    },
                );
                let detail = record.essay_details[dialog.idx].clone();
                let pending_count =
                    record.essay_details.iter().filter(|d| d.awarded.is_none()).count();
                ui.label(
                    egui::RichText::new(format!(
                        "Câu {} · {} · tối đa {:.2} điểm{} · còn {pending_count} câu chờ chấm",
                        dialog.idx + 1,
                        essay_kind_label(detail.kind),
                        detail.max_points,
                        match detail.awarded {
                            Some(v) => format!(" · đã chấm {v:.2} (sửa lại được)"),
                            None => " · chờ chấm".to_string(),
                        }
                    ))
                    .strong()
                    .color(TEXT),
                );
                let body_h = (ui.available_height() - 96.0).max(160.0);
                egui::ScrollArea::vertical()
                    .id_salt("grade_body")
                    .max_height(body_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(&detail.text).color(MUTED));
                        self.essay_answer_ui(ui, &detail);
                    });
                ui.separator();
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        fixed_label(ui, 150.0, "Điểm câu này:");
                        let entry = self
                            .detail_scores
                            .entry((dialog.skey.clone(), detail.question_id))
                            .or_insert_with(|| {
                                detail.awarded.or(detail.suggested).unwrap_or(0.0)
                            });
                        ui.add_sized(
                            egui::vec2(90.0, CONTROL_H),
                            egui::DragValue::new(entry)
                                .range(0.0..=detail.max_points.max(0.0))
                                .speed(0.25),
                        );
                        ui.label(
                            egui::RichText::new(format!("/ {:.2} điểm", detail.max_points))
                                .size(12.5)
                                .color(MUTED),
                        );
                        if primary_button_enabled_sized(ui, true, 170.0, "Lưu điểm câu này")
                            .clicked()
                        {
                            if let Some(next) = self.save_one_detail_score(
                                &dialog.skey,
                                detail.question_id,
                            ) {
                                dialog.idx = next;
                            }
                        }
                        if secondary_button_sized(ui, 100.0, "Đóng").clicked() {
                            close = true;
                        }
                    },
                );
                ui.label(
                    egui::RichText::new(
                        "Chấm từng câu độc lập; tổng điểm và bảng điểm cập nhật ngay, điểm lưu bền vào results.json.",
                    )
                    .size(12.5)
                    .color(MUTED),
                );
            });
        if open && !close {
            self.grade_dialog = Some(dialog);
        }
    }

    /// Cửa sổ Xem bài (chỉ đọc): chọn học sinh, xem từng câu + đáp án
    /// đã chọn/viết + điểm từng phần. Chấm tự luận qua bảng chấm riêng.
    fn view_paper_ui(&mut self, ctx: &egui::Context) {
        let Some(mut skey) = self.view_student.take() else {
            return;
        };
        let (students, record, key) = {
            let sh = self.shared.lock().unwrap();
            (
                sorted_students(&sh),
                sh.results.iter().find(|r| stt_key(&r.stt) == skey).cloned(),
                sh.keys.get(&skey).cloned(),
            )
        };
        // Đề đã phát cho học sinh này trong phiên (đúng thứ tự xáo trộn
        // máy em ấy thấy); demo dùng đề mẫu; nạp từ results.json sau khi
        // mở lại app thì không còn đề đã phát, chỉ hiện đáp án đã lưu.
        let questions: Option<Vec<Question>> = match key {
            Some(key) => {
                let mut qs: Vec<Question> = key.into_values().collect();
                qs.sort_by_key(|q| q.id);
                Some(qs)
            }
            None if self.demo => self.exam.as_ref().map(|e| e.questions.clone()),
            None => None,
        };
        let mut open = true;
        let mut close = false;
        let mut open_grade = false;
        egui::Window::new("Xem bài thi (chỉ đọc)")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_size(egui::vec2(860.0, 640.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        fixed_label(ui, 96.0, "Học sinh:");
                        let current = students
                            .iter()
                            .find(|s| stt_key(&s.stt) == skey)
                            .map(|s| format!("STT {} · {} · Lớp {}", s.stt, s.name, s.class))
                            .unwrap_or_else(|| "(chưa chọn)".to_string());
                        egui::ComboBox::from_id_salt("view_student_pick")
                            .selected_text(current)
                            .width(340.0)
                            .show_ui(ui, |ui| {
                                for s in &students {
                                    let label = format!(
                                        "STT {} · {} · Lớp {}{}",
                                        s.stt,
                                        s.name,
                                        s.class,
                                        if s.score.is_some() { "" } else { " (chưa nộp)" }
                                    );
                                    if ui
                                        .selectable_label(stt_key(&s.stt) == skey, label)
                                        .clicked()
                                    {
                                        skey = stt_key(&s.stt);
                                    }
                                }
                            });
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                if secondary_button_sized(ui, 100.0, "Đóng").clicked() {
                                    close = true;
                                }
                                let has_essay = record
                                    .as_ref()
                                    .map(|r| !r.essay_details.is_empty())
                                    .unwrap_or(false);
                                if secondary_button_enabled_sized(
                                    ui,
                                    has_essay,
                                    150.0,
                                    "Chấm tự luận",
                                )
                                .clicked()
                                {
                                    open_grade = true;
                                }
                            },
                        );
                    },
                );
                let Some(record) = &record else {
                    ui.add_space(12.0);
                    ui.label(
                        egui::RichText::new(
                            "Học sinh này chưa nộp bài nên chưa có bài để xem.",
                        )
                        .color(MUTED),
                    );
                    return;
                };
                let sc = &record.score;
                let pending = essay_pending(&record.essay_details);
                ui.label(
                    egui::RichText::new(format!(
                        "Điểm TN {:.2} · Đ/S {:.2} · Ngắn {:.2} · TL {} · Tổng {:.2}{}",
                        sc.part1,
                        sc.part2,
                        sc.part3,
                        if pending {
                            "Chờ chấm".to_string()
                        } else {
                            format!("{:.2}", sc.essay)
                        },
                        sc.total,
                        if pending { " (chưa gồm câu tự luận chưa chấm)" } else { "" }
                    ))
                    .strong()
                    .color(TEXT),
                );
                if questions.is_none() {
                    ui.label(
                        egui::RichText::new(
                            "Bài nạp từ results.json: không còn đề đã phát trong phiên này nên chỉ hiện đáp án đã lưu theo số câu; nội dung câu tự luận vẫn hiện đầy đủ.",
                        )
                        .size(12.5)
                        .color(MUTED),
                    );
                }
                let answers: HashMap<usize, Vec<String>> = record
                    .answers
                    .iter()
                    .map(|a| (a.question_id, a.values.clone()))
                    .collect();
                let body_h = (ui.available_height() - 16.0).max(160.0);
                egui::ScrollArea::vertical()
                    .id_salt("view_paper_body")
                    .max_height(body_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| match &questions {
                        Some(qs) => {
                            for (n, q) in qs.iter().enumerate() {
                                self.view_question_ui(ui, n + 1, q, &answers, record);
                            }
                        }
                        None => {
                            let mut ids: Vec<usize> = answers.keys().copied().collect();
                            ids.sort_unstable();
                            for id in ids {
                                if record.essay_details.iter().any(|d| d.question_id == id) {
                                    continue;
                                }
                                ui.separator();
                                ui.label(
                                    egui::RichText::new(format!("Câu {id}"))
                                        .strong()
                                        .color(TEXT),
                                );
                                ui.label(format!(
                                    "Đáp án đã lưu: {}",
                                    answers[&id].join(" · ")
                                ));
                            }
                            for (k, detail) in record.essay_details.iter().enumerate() {
                                ui.separator();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Câu tự luận {} · {} · {}",
                                        k + 1,
                                        essay_kind_label(detail.kind),
                                        match detail.awarded {
                                            Some(v) => {
                                                format!("{v:.2} / {:.2} điểm", detail.max_points)
                                            }
                                            None => "Chờ chấm".to_string(),
                                        }
                                    ))
                                    .strong()
                                    .color(TEXT),
                                );
                                ui.label(egui::RichText::new(&detail.text).color(MUTED));
                                self.essay_answer_ui(ui, detail);
                            }
                        }
                    });
            });
        if open_grade {
            self.open_grade_dialog(&skey);
        }
        if open && !close {
            self.view_student = Some(skey);
        }
    }

    /// Một câu trong Xem bài: nội dung, đáp án học sinh chọn/viết,
    /// đáp án đúng (Phần 1–3) và điểm câu này.
    fn view_question_ui(
        &mut self,
        ui: &mut egui::Ui,
        number: usize,
        q: &Question,
        answers: &HashMap<usize, Vec<String>>,
        record: &ResultRecord,
    ) {
        let values: Vec<String> = answers.get(&q.id).cloned().unwrap_or_default();
        let detail = record.essay_details.iter().find(|d| d.question_id == q.id);
        let points_text = match q.kind {
            QuestionKind::Essay => match detail {
                Some(d) => match d.awarded {
                    Some(v) => format!("{v:.2} / {:.2} điểm", d.max_points),
                    None => format!("Chờ chấm (tối đa {:.2})", d.max_points),
                },
                None => "Chờ chấm".to_string(),
            },
            _ => {
                let key: BTreeMap<usize, Question> = [(q.id, q.clone())].into_iter().collect();
                let got = score(
                    &key,
                    &[Answer {
                        question_id: q.id,
                        values: values.clone(),
                    }],
                );
                let earned = got.part1 + got.part2 + got.part3;
                let max = match q.kind {
                    QuestionKind::TrueFalse => q.part_points.last().copied().unwrap_or(0.0),
                    _ => q.points,
                };
                format!("{earned:.2} / {max:.2} điểm")
            }
        };
        ui.separator();
        ui.label(
            egui::RichText::new(format!("Câu {number} · Phần {} · {points_text}", q.part))
                .strong()
                .color(TEXT),
        );
        ui.label(&q.text);
        match q.kind {
            QuestionKind::Single => {
                let chosen = values.first().cloned().unwrap_or_default();
                for (j, choice) in q.choices.iter().enumerate() {
                    let letter = ((b'A' + j as u8) as char).to_string();
                    let is_chosen = chosen == letter;
                    let is_correct = q.correct.first() == Some(&letter);
                    let mark = match (is_chosen, is_correct) {
                        (true, true) => " (học sinh chọn · đúng)",
                        (true, false) => " (học sinh chọn)",
                        (false, true) => " (đáp án đúng)",
                        (false, false) => "",
                    };
                    let mut text = egui::RichText::new(format!("{letter}. {choice}{mark}")).color(
                        if is_chosen {
                            if is_correct {
                                TEAL
                            } else {
                                egui::Color32::from_rgb(0xDC, 0x26, 0x26)
                            }
                        } else if is_correct {
                            TEAL
                        } else {
                            TEXT
                        },
                    );
                    if is_chosen || is_correct {
                        text = text.strong();
                    }
                    ui.label(text);
                }
                if chosen.is_empty() {
                    ui.label(egui::RichText::new("Học sinh bỏ trống câu này.").color(MUTED));
                }
            }
            QuestionKind::TrueFalse => {
                for (j, choice) in q.choices.iter().enumerate() {
                    let letter = ((b'A' + j as u8) as char).to_string();
                    let chosen = values.get(j).cloned().unwrap_or_default();
                    let want = q.correct.get(j).cloned().unwrap_or_default();
                    ui.label(
                        egui::RichText::new(format!(
                            "{letter}. {choice} — học sinh: {} · đáp án: {want}",
                            if chosen.is_empty() {
                                "(bỏ trống)"
                            } else {
                                &chosen
                            }
                        ))
                        .color(if chosen == want && !chosen.is_empty() {
                            TEAL
                        } else {
                            TEXT
                        }),
                    );
                }
            }
            QuestionKind::Short => {
                let chosen = values.first().cloned().unwrap_or_default();
                ui.label(format!(
                    "Học sinh viết: {}",
                    if chosen.trim().is_empty() {
                        "(bỏ trống)"
                    } else {
                        &chosen
                    }
                ));
                ui.label(
                    egui::RichText::new(format!(
                        "Đáp án đúng: {}",
                        q.correct.first().cloned().unwrap_or_default()
                    ))
                    .color(TEAL),
                );
            }
            QuestionKind::Essay => match detail {
                Some(detail) => {
                    let detail = detail.clone();
                    self.essay_answer_ui(ui, &detail);
                }
                None => {
                    let chosen = values.first().cloned().unwrap_or_default();
                    if chosen.trim().is_empty() {
                        ui.label(egui::RichText::new("Học sinh bỏ trống câu này.").color(MUTED));
                    } else {
                        ui.label(&chosen);
                    }
                }
            },
        }
    }

    /// Dòng trạng thái đợt dọn máy học sinh gần nhất (nếu đã gửi).
    fn clean_status_text(&self) -> Option<String> {
        let st = self.clean_temp_status();
        (st.sent > 0).then(|| {
            format!(
                "Dọn máy học sinh: đã gửi {} máy · đã phản hồi {} · còn chờ {}",
                st.sent, st.acked, st.pending
            )
        })
    }

    /// Hộp xác nhận Dọn máy học sinh: cảnh báo không dọn giữa lúc thi
    /// (client xóa autosave khôi phục bài làm dở).
    fn confirm_clean_students_ui(&mut self, ctx: &egui::Context) {
        if !self.confirm_clean_students {
            return;
        }
        let (online, not_submitted) = {
            let sh = self.shared.lock().unwrap();
            let online = sh.students.values().filter(|s| s.online()).count();
            let not_submitted = sh
                .students
                .values()
                .filter(|s| s.online() && s.score.is_none())
                .count();
            (online, not_submitted)
        };
        let mut open = true;
        let mut send = false;
        let mut cancel = false;
        egui::Window::new("Dọn máy học sinh")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_size(egui::vec2(560.0, 260.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label(format!(
                    "Gửi lệnh xóa file tạm (autosave + file .tmp của app) tới {online} máy học sinh đang online?"
                ));
                ui.label(
                    egui::RichText::new(
                        "Không nên dọn giữa lúc đang thi: lệnh xóa cả bản lưu khôi phục bài làm dở trên máy học sinh. Chỉ dọn sau khi đã thu bài/kết thúc buổi thi.",
                    )
                    .color(egui::Color32::from_rgb(0xB4, 0x53, 0x09)),
                );
                if self.exam_started && not_submitted > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "Đang trong buổi thi: còn {not_submitted} máy online chưa nộp bài."
                        ))
                        .strong()
                        .color(egui::Color32::from_rgb(0xDC, 0x26, 0x26)),
                    );
                }
                if let Some(text) = self.clean_status_text() {
                    ui.label(egui::RichText::new(text).size(12.5).color(MUTED));
                }
                ui.horizontal(|ui| {
                    ui.spacing_mut().interact_size.y = CONTROL_H;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if primary_button_enabled_sized(ui, online > 0, 170.0, "Gửi lệnh dọn")
                            .clicked()
                        {
                            send = true;
                        }
                        if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                            cancel = true;
                        }
                    });
                });
            });
        if send {
            self.clean_student_temp_files();
            self.confirm_clean_students = false;
        } else if cancel || !open {
            self.confirm_clean_students = false;
        }
    }

    /// Mở hộp thoại Xóa dữ liệu tạm, đo dung lượng từng loại lúc mở.
    /// Demo dùng số liệu mẫu, không đụng file thật.
    fn open_clean_data_dialog(&mut self) {
        if self.demo {
            self.clean_data_dialog = Some(CleanDataDialog {
                draft: false,
                results: false,
                tmp: true,
                draft_size: Some(12_400),
                results_size: Some(48_600),
                bai_nop_size: Some(2_400_000),
                tmp_files: vec![
                    PathBuf::from("(demo) results.json.tmp"),
                    PathBuf::from("(demo) de-nhap.json.tmp"),
                ],
                tmp_size: 8_192,
            });
            return;
        }
        let draft = draft_path();
        let results = results_path();
        let bai_nop = bai_nop_root();
        let tmp_files =
            collect_tmp_files(&[data_dir(), server_data_dir()], self.bank_dir.as_deref());
        let tmp_size = tmp_files.iter().map(|p| path_size(p)).sum();
        self.clean_data_dialog = Some(CleanDataDialog {
            draft: false,
            results: false,
            tmp: true,
            draft_size: draft.is_file().then(|| path_size(&draft)),
            results_size: results.is_file().then(|| path_size(&results)),
            bai_nop_size: bai_nop.is_dir().then(|| path_size(&bai_nop)),
            tmp_files,
            tmp_size,
        });
    }

    fn clean_data_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.clean_data_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut cancel = false;
        let mut do_delete = false;
        let mut open_clean_students = false;
        egui::Window::new("Xóa dữ liệu tạm")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_size(egui::vec2(640.0, 470.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                if self.demo {
                    ui.label(
                        egui::RichText::new(
                            "Demo: số liệu mẫu, bấm xóa chỉ mô phỏng và ghi nhật ký, không xóa file thật.",
                        )
                        .size(12.5)
                        .color(MUTED),
                    );
                }
                ui.label("Tích chọn loại dữ liệu muốn xóa. Thư mục ngân hàng đề không bao giờ bị đụng tới.");
                ui.add_space(4.0);
                // (a) Bản nháp đề
                ui.add_enabled_ui(dialog.draft_size.is_some(), |ui| {
                    ui.checkbox(
                        &mut dialog.draft,
                        format!(
                            "Bản nháp đề (de-nhap.json) — {}",
                            dialog.draft_size.map(format_bytes)
                                .unwrap_or_else(|| "chưa có file".into())
                        ),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        "Đề đang soạn trong tab Soạn đề vẫn giữ nguyên trên màn hình; bản nháp sẽ tự lưu lại khi soạn tiếp.",
                    )
                    .size(12.5)
                    .color(MUTED),
                );
                // (b) Kết quả + bài nộp (mặc định không tích)
                ui.add_enabled_ui(
                    dialog.results_size.is_some() || dialog.bai_nop_size.is_some(),
                    |ui| {
                        ui.checkbox(
                            &mut dialog.results,
                            format!(
                                "Kết quả + bài nộp (results.json {} + bai-nop/ {})",
                                dialog.results_size.map(format_bytes)
                                    .unwrap_or_else(|| "chưa có".into()),
                                dialog.bai_nop_size.map(format_bytes)
                                    .unwrap_or_else(|| "chưa có".into())
                            ),
                        );
                    },
                );
                ui.label(
                    egui::RichText::new(
                        "Cảnh báo: xóa là mất bảng điểm và file bài nộp trên máy giáo viên. Hãy xuất Excel trước nếu chưa xuất.",
                    )
                    .size(12.5)
                    .color(if dialog.results {
                        egui::Color32::from_rgb(0xDC, 0x26, 0x26)
                    } else {
                        MUTED
                    }),
                );
                // (c) File .tmp còn sót (tích sẵn)
                ui.add_enabled_ui(!dialog.tmp_files.is_empty(), |ui| {
                    ui.checkbox(
                        &mut dialog.tmp,
                        format!(
                            "File .tmp còn sót ({} file, {})",
                            dialog.tmp_files.len(),
                            format_bytes(dialog.tmp_size)
                        ),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        "Trong thư mục dữ liệu của app và cạnh file exe (file ghi dở khi app bị tắt đột ngột).",
                    )
                    .size(12.5)
                    .color(MUTED),
                );
                ui.separator();
                // Dọn máy học sinh tích hợp ngay trong hộp thoại này.
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), CONTROL_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        ui.spacing_mut().interact_size.y = CONTROL_H;
                        if secondary_button_sized(ui, 190.0, "Dọn máy học sinh…").clicked() {
                            open_clean_students = true;
                        }
                        if let Some(text) = self.clean_status_text() {
                            ui.label(egui::RichText::new(text).size(12.5).color(MUTED));
                        }
                    },
                );
                ui.separator();
                let any = dialog.draft || dialog.results || dialog.tmp;
                ui.horizontal(|ui| {
                    ui.spacing_mut().interact_size.y = CONTROL_H;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let resp = ui.add_enabled_ui(any, |ui| {
                            ui.add_sized(
                                egui::vec2(190.0, CONTROL_H),
                                egui::Button::new(
                                    egui::RichText::new("Xóa mục đã chọn")
                                        .color(egui::Color32::WHITE)
                                        .strong(),
                                )
                                .fill(egui::Color32::from_rgb(0xDC, 0x26, 0x26))
                                .rounding(8.0),
                            )
                        });
                        if resp.inner.clicked() {
                            do_delete = true;
                        }
                        if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                            cancel = true;
                        }
                    });
                });
            });
        if open_clean_students {
            self.confirm_clean_students = true;
        }
        if do_delete {
            self.do_clean_data(&dialog);
        } else if open && !cancel {
            self.clean_data_dialog = Some(dialog);
        }
    }

    /// Thực hiện xóa các mục đã tích trong hộp thoại Xóa dữ liệu tạm.
    /// Không bao giờ xóa gì nằm trong thư mục ngân hàng đề.
    fn do_clean_data(&mut self, dialog: &CleanDataDialog) {
        let mut chosen: Vec<&str> = Vec::new();
        if dialog.draft {
            chosen.push("bản nháp đề");
        }
        if dialog.results {
            chosen.push("kết quả + bài nộp");
        }
        if dialog.tmp {
            chosen.push("file .tmp");
        }
        if self.demo {
            self.log(format!(
                "🧹 Demo: mô phỏng xóa {} (không xóa file thật).",
                chosen.join(", ")
            ));
            return;
        }
        let bank_dir = self.bank_dir.clone();
        let in_bank = |path: &Path| {
            bank_dir
                .as_ref()
                .map(|bank| path.starts_with(bank))
                .unwrap_or(false)
        };
        let mut done: Vec<String> = Vec::new();
        if dialog.draft {
            let path = draft_path();
            if in_bank(&path) {
                self.log("⚠️ Bỏ qua bản nháp đề: nằm trong thư mục ngân hàng.".into());
            } else if path.is_file() {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        // Đề trên màn hình giữ nguyên; chỉ ghi lại nháp khi
                        // nội dung soạn đổi tiếp, tránh tự tạo lại ngay.
                        self.draft_saved_at = None;
                        self.draft_last_json =
                            serde_json::to_string(&self.editor).unwrap_or_default();
                        done.push("bản nháp đề".into());
                    }
                    Err(e) => self.log(format!("❌ Không xóa được bản nháp đề: {e}")),
                }
            }
        }
        if dialog.results {
            let results = results_path();
            let bai_nop = bai_nop_root();
            if in_bank(&results) || in_bank(&bai_nop) {
                self.log("⚠️ Bỏ qua kết quả/bài nộp: nằm trong thư mục ngân hàng.".into());
            } else {
                let mut ok = true;
                if results.is_file() {
                    if let Err(e) = std::fs::remove_file(&results) {
                        ok = false;
                        self.log(format!("❌ Không xóa được results.json: {e}"));
                    }
                }
                if bai_nop.is_dir() {
                    if let Err(e) = std::fs::remove_dir_all(&bai_nop) {
                        ok = false;
                        self.log(format!("❌ Không xóa được thư mục bai-nop: {e}"));
                    }
                }
                if ok {
                    let mut sh = self.shared.lock().unwrap();
                    sh.results.clear();
                    // Học sinh nạp từ results.json (chưa từng kết nối) rời
                    // bảng; máy đang kết nối giữ lại nhưng xóa điểm đã nộp.
                    sh.students.retain(|_, s| s.conn_id != 0);
                    for s in sh.students.values_mut() {
                        s.score = None;
                        s.essay_pending = false;
                        if clean_status(&s.status) == "Đã nộp bài" {
                            s.status = if s.online() {
                                "🟢 Sẵn sàng".into()
                            } else {
                                "⚪ Mất kết nối".into()
                            };
                        }
                    }
                    drop(sh);
                    self.exported_excel = false;
                    self.view_student = None;
                    self.grade_dialog = None;
                    self.detail_scores.clear();
                    done.push("kết quả + bài nộp (bảng học sinh đã cập nhật)".into());
                }
            }
        }
        if dialog.tmp {
            let mut removed = 0usize;
            for path in &dialog.tmp_files {
                if in_bank(path) {
                    continue;
                }
                if std::fs::remove_file(path).is_ok() {
                    removed += 1;
                }
            }
            done.push(format!("{removed} file .tmp"));
        }
        if done.is_empty() {
            self.log("🧹 Xóa dữ liệu tạm: không có mục nào được xóa.".into());
        } else {
            self.log(format!("🧹 Đã xóa dữ liệu tạm: {}.", done.join(", ")));
        }
    }

    /// Tóm tắt buổi thi cho hộp Kết thúc buổi thi:
    /// (tổng học sinh, đã nộp, còn chờ chấm, online).
    fn session_summary(&self) -> (usize, usize, usize, usize) {
        let sh = self.shared.lock().unwrap();
        (
            sh.students.len(),
            sh.students.values().filter(|s| s.score.is_some()).count(),
            sh.students.values().filter(|s| s.essay_pending).count(),
            sh.students.values().filter(|s| s.online()).count(),
        )
    }

    fn end_session_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.end_session_dialog.take() else {
            return;
        };
        let (total, submitted, pending, online) = self.session_summary();
        let mut open = true;
        let mut cancel = false;
        let mut confirm = false;
        egui::Window::new("Kết thúc buổi thi")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_size(egui::vec2(600.0, 380.0))
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label(format!("Tổng số học sinh: {total}"));
                ui.label(format!("Đã nộp bài: {submitted}/{total}"));
                ui.label(format!("Đang online: {online}"));
                if pending > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "Còn {pending} học sinh Chờ chấm tự luận — kết thúc bây giờ vẫn lưu trữ được, nhưng điểm tự luận chưa chốt."
                        ))
                        .strong()
                        .color(egui::Color32::from_rgb(0xB4, 0x53, 0x09)),
                    );
                } else {
                    ui.label("Không còn bài nào chờ chấm tự luận.");
                }
                if self.exported_excel {
                    ui.label("Đã xuất Excel bảng điểm trong phiên này.");
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Chưa xuất Excel bảng điểm trong phiên này — nên xuất Excel trước khi kết thúc.",
                        )
                        .strong()
                        .color(egui::Color32::from_rgb(0xB4, 0x53, 0x09)),
                    );
                }
                ui.separator();
                ui.label(
                    "Kết quả sẽ được lưu trữ vào thư mục luu-tru cạnh file exe (results-YYYYMMDD-HHMM.json, kèm bai-nop theo mốc), bảng học sinh và results.json hiện hành sẽ được xóa, phòng đóng/mở khóa về trạng thái ban đầu để sẵn sàng buổi mới.",
                );
                ui.checkbox(
                    &mut dialog.clean_students,
                    "Dọn file rác trên máy học sinh (autosave + file .tmp)",
                );
                if let Some(text) = self.clean_status_text() {
                    ui.label(egui::RichText::new(text).size(12.5).color(MUTED));
                }
                if self.demo {
                    ui.label(
                        egui::RichText::new(
                            "Demo: chỉ mô phỏng và ghi nhật ký, không lưu trữ/xóa file thật, bảng mẫu giữ nguyên.",
                        )
                        .size(12.5)
                        .color(MUTED),
                    );
                }
                ui.horizontal(|ui| {
                    ui.spacing_mut().interact_size.y = CONTROL_H;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if primary_button_enabled_sized(
                            ui,
                            true,
                            190.0,
                            "Kết thúc buổi thi",
                        )
                        .clicked()
                        {
                            confirm = true;
                        }
                        if secondary_button_sized(ui, 100.0, "Hủy").clicked() {
                            cancel = true;
                        }
                    });
                });
            });
        if confirm {
            if !self.do_end_session(dialog.clean_students) {
                // Lưu trữ lỗi: giữ hộp thoại để giáo viên xử lý rồi thử lại.
                self.end_session_dialog = Some(dialog);
            }
        } else if open && !cancel {
            self.end_session_dialog = Some(dialog);
        }
    }

    /// Kết thúc buổi thi: (tùy chọn) dọn máy học sinh, lưu trữ kết quả
    /// vào luu-tru/, xóa bảng + results.json hiện hành, đóng phòng và
    /// mở khóa về trạng thái ban đầu. Trả false nếu lưu trữ thất bại
    /// (không xóa gì thêm). Demo chỉ mô phỏng.
    fn do_end_session(&mut self, clean_students: bool) -> bool {
        let stamp = archive_stamp_from_unix(now_unix());
        let (archive_results, archive_bai_nop) = archive_paths(&server_data_dir(), &stamp);
        if self.demo {
            if clean_students {
                self.clean_student_temp_files();
            }
            self.log(format!(
                "🏁 Demo: mô phỏng kết thúc buổi thi — sẽ lưu trữ thành {} và {} (không ghi/xóa file thật, bảng mẫu giữ nguyên).",
                archive_results.display(),
                archive_bai_nop.display()
            ));
            return true;
        }
        if clean_students {
            self.clean_student_temp_files();
        }
        let archive_results = unique_archive_path(&archive_results);
        let archive_bai_nop = unique_archive_path(&archive_bai_nop);
        if let Some(dir) = archive_results.parent() {
            if let Err(e) = std::fs::create_dir_all(dir) {
                self.log(format!(
                    "❌ Không tạo được thư mục lưu trữ {}: {e}",
                    dir.display()
                ));
                return false;
            }
        }
        let records = self.shared.lock().unwrap().results.clone();
        let current_results = results_path();
        let archived = if !records.is_empty() {
            let data = serde_json::to_string_pretty(&records).unwrap_or_else(|_| "[]".into());
            std::fs::write(&archive_results, data).map(|()| true)
        } else if current_results.is_file() {
            std::fs::copy(&current_results, &archive_results).map(|_| true)
        } else {
            Ok(false)
        };
        match archived {
            Ok(true) => self.log(format!(
                "🗄 Đã lưu trữ kết quả buổi thi: {}",
                archive_results.display()
            )),
            Ok(false) => {
                self.log("🗄 Buổi thi không có kết quả nào để lưu trữ (chưa có bài nộp).".into())
            }
            Err(e) => {
                self.log(format!(
                    "❌ Không lưu trữ được kết quả: {e} — chưa kết thúc buổi thi."
                ));
                return false;
            }
        }
        // Đổi tên bai-nop theo cùng mốc lưu trữ nếu có.
        let bai_nop = bai_nop_root();
        if bai_nop.is_dir() {
            match std::fs::rename(&bai_nop, &archive_bai_nop) {
                Ok(()) => self.log(format!(
                    "🗄 Đã lưu trữ bài nộp kèm: {}",
                    archive_bai_nop.display()
                )),
                Err(e) => self.log(format!(
                    "⚠️ Không đổi tên được thư mục bài nộp {}: {e} — thư mục vẫn ở nguyên chỗ cũ.",
                    bai_nop.display()
                )),
            }
        }
        if current_results.is_file() {
            if let Err(e) = std::fs::remove_file(&current_results) {
                self.log(format!("⚠️ Không xóa được results.json hiện hành: {e}"));
            }
        }
        {
            let mut sh = self.shared.lock().unwrap();
            // Giữ key để học sinh xem đáp án bằng mật khẩu sau buổi thi;
            // bảng/kết quả hiện hành vẫn được xóa như trước.
            sh.review_keys = std::mem::take(&mut sh.keys);
            sh.session_ended = true;
            sh.current_exam = None;
            sh.collect_at_unix = None;
            sh.submitted.clear();
            sh.reopened.clear();
            sh.students.clear();
            sh.results.clear();
            sh.papers.clear();
            sh.room_locked = false;
        }
        self.selected_student = None;
        self.view_student = None;
        self.grade_dialog = None;
        self.detail_scores.clear();
        self.exported_excel = false;
        self.exam_started = false;
        self.room_open = false;
        self.log(
            "🏁 Đã kết thúc buổi thi: bảng học sinh đã xóa, phòng đã đóng và mở khóa, sẵn sàng buổi mới (bấm Mở phòng; đổi mã phòng cần khởi động lại TN-Server)."
                .into(),
        );
        true
    }

    /// Các cửa sổ/hộp thoại của mảng Xem bài/chấm/dọn/kết thúc buổi,
    /// vẽ trên tab Phòng thi (xác nhận dọn máy vẽ sau cùng để nổi trên).
    fn room_dialogs_ui(&mut self, ctx: &egui::Context) {
        self.view_paper_ui(ctx);
        self.grade_dialog_ui(ctx);
        self.clean_data_dialog_ui(ctx);
        self.end_session_dialog_ui(ctx);
        self.confirm_clean_students_ui(ctx);
    }

    fn export_excel(&mut self, blank_essay: bool) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Excel", &["xlsx"])
            .set_file_name(if blank_essay {
                "BangDiemDienTay.xlsx"
            } else {
                "KetQuaThi.xlsx"
            })
            .save_file()
        else {
            return;
        };
        let students = sorted_students(&self.shared.lock().unwrap());
        match write_excel(&path, &students, blank_essay) {
            Ok(()) => {
                if !blank_essay {
                    self.exported_excel = true;
                }
                self.log(format!(
                    "✅ Đã xuất Excel{}: {}",
                    if blank_essay {
                        " điền tay (cột Điểm TL để trống)"
                    } else {
                        ""
                    },
                    path.display()
                ))
            }
            Err(e) => self.log(format!("❌ Lỗi xuất Excel: {e}")),
        }
    }

    /// Lưu điểm MỘT câu tự luận giáo viên vừa nhập/sửa, các câu khác
    /// giữ nguyên trạng thái (chưa chấm vẫn chờ chấm). Cập nhật tổng +
    /// bảng học sinh và ghi bền results.json như luồng chấm cũ (demo
    /// không ghi file thật). Trả chỉ số câu chờ chấm tiếp theo để bảng
    /// chấm tự chuyển sang, None nếu đã chấm xong hết hoặc vừa sửa điểm.
    fn save_one_detail_score(&mut self, skey: &str, question_id: usize) -> Option<usize> {
        let value = *self.detail_scores.get(&(skey.to_string(), question_id))?;
        let (records, next_pending, label) = {
            let mut sh = self.shared.lock().unwrap();
            let rec = sh.results.iter_mut().find(|r| stt_key(&r.stt) == skey)?;
            let idx = rec
                .essay_details
                .iter()
                .position(|d| d.question_id == question_id)?;
            let was_pending = rec.essay_details[idx].awarded.is_none();
            let max = rec.essay_details[idx].max_points.max(0.0);
            let awarded = round2(value.clamp(0.0, max));
            rec.essay_details[idx].awarded = Some(awarded);
            recompute_essay(rec);
            let pending = essay_pending(&rec.essay_details);
            let next_pending = if was_pending {
                rec.essay_details.iter().position(|d| d.awarded.is_none())
            } else {
                None
            };
            let label = format!(
                "STT {} · {} · Câu {}: {awarded:.2}/{max:.2} điểm{}",
                rec.stt,
                rec.name,
                idx + 1,
                if pending {
                    " (còn câu chờ chấm)"
                } else {
                    " (đã chấm xong tự luận)"
                }
            );
            let sc = rec.score.clone();
            if let Some(s) = sh.students.get_mut(skey) {
                s.score = Some(sc);
                s.essay_pending = pending;
            }
            (sh.results.clone(), next_pending, label)
        };
        if self.demo {
            self.log(format!(
                "✅ Demo: đã cập nhật điểm tự luận {label} (không ghi results.json)."
            ));
            return next_pending;
        }
        match save_results(&records) {
            Ok(()) => self.log(format!("✅ Đã lưu điểm tự luận {label} vào results.json.")),
            Err(e) => self.log(format!("❌ Không ghi được results.json: {e}")),
        }
        next_pending
    }
}

/// Một mục trong menu ngân hàng ở cấp `depth`: file bấm chọn luôn; thư mục
/// sổ submenu, trừ thư mục sâu >4 cấp hoặc >30 mục con thành mục mở bảng
/// chọn lớn (xem bank::needs_picker).
fn bank_menu_item(
    ui: &mut egui::Ui,
    node: &BankNode,
    depth: usize,
    action: &mut Option<BankAction>,
) {
    if !node.is_dir() {
        if ui.button(&node.name).clicked() {
            *action = Some(BankAction::OpenFile(node.path.clone()));
            ui.close_menu();
        }
        return;
    }
    if bank::needs_picker(node, depth) {
        if ui
            .button(format!("{} — Mở bảng chọn…", node.name))
            .clicked()
        {
            *action = Some(BankAction::OpenPicker(node.clone()));
            ui.close_menu();
        }
        return;
    }
    ui.menu_button(&node.name, |ui| {
        ui.spacing_mut().interact_size.y = 30.0;
        ui.spacing_mut().button_padding = egui::vec2(8.0, 4.0);
        ui.spacing_mut().item_spacing.y = 2.0;
        for child in node.children() {
            bank_menu_item(ui, child, depth + 1, &mut *action);
        }
    });
}

/// Cây đầy đủ trong bảng chọn ngân hàng. Trả đường dẫn file bị bấm đúp.
fn bank_picker_tree_ui(
    ui: &mut egui::Ui,
    node: &BankNode,
    depth: usize,
    searching: bool,
    selected: &mut Option<PathBuf>,
) -> Option<PathBuf> {
    let mut chosen = None;
    for child in node.children() {
        if child.is_dir() {
            let mut header = egui::CollapsingHeader::new(&child.name)
                .id_salt(&child.path)
                .default_open(depth < 1);
            if searching {
                header = header.open(Some(true));
            }
            header.show(ui, |ui| {
                if let Some(path) = bank_picker_tree_ui(ui, child, depth + 1, searching, selected) {
                    chosen = Some(path);
                }
            });
        } else {
            let is_selected = selected.as_deref() == Some(child.path.as_path());
            let resp = ui.add_sized(
                egui::vec2(ui.available_width(), 28.0),
                egui::SelectableLabel::new(is_selected, &child.name),
            );
            if resp.clicked() || resp.double_clicked() {
                *selected = Some(child.path.clone());
            }
            if resp.double_clicked() {
                chosen = Some(child.path.clone());
            }
        }
    }
    chosen
}

/// File cùng tên (không phân biệt hoa thường) đã có trong thư mục ngân hàng,
/// để hỏi ghi đè/đổi tên kể cả trên hệ file phân biệt hoa thường.
fn existing_bank_file(dir: &Path, file_name: &str) -> Option<PathBuf> {
    let target = dir.join(file_name);
    if target.exists() {
        return Some(target);
    }
    let wanted = file_name.to_lowercase();
    std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        (name.to_lowercase() == wanted).then(|| entry.path())
    })
}

fn part_counts(exam: &Exam) -> [usize; 4] {
    let mut c = [0usize; 4];
    for q in &exam.questions {
        if (1..=4).contains(&q.part) {
            c[(q.part - 1) as usize] += 1;
        }
    }
    c
}

fn sorted_students(sh: &Shared) -> Vec<Student> {
    let mut v: Vec<Student> = sh.students.values().cloned().collect();
    v.sort_by(|a, b| {
        let na = a.stt.trim().parse::<i64>().unwrap_or(i64::MAX);
        let nb = b.stt.trim().parse::<i64>().unwrap_or(i64::MAX);
        na.cmp(&nb).then_with(|| a.stt.cmp(&b.stt))
    });
    v
}

fn write_excel(
    path: &std::path::Path,
    students: &[Student],
    blank_essay: bool,
) -> Result<(), String> {
    use rust_xlsxwriter::{Format, Workbook};
    let mut wb = Workbook::new();
    let ws = wb.add_worksheet();
    ws.set_name("Kết quả").map_err(|e| e.to_string())?;
    let bold = Format::new().set_bold();
    let headers = [
        "STT",
        "Họ tên",
        "Lớp",
        "Điểm TN",
        "Điểm Đ/S",
        "Điểm Ngắn",
        "Điểm TL",
        "Tổng",
    ];
    let widths = [8.0, 32.0, 12.0, 12.0, 12.0, 12.0, 12.0, 12.0];
    for (col, (h, w)) in headers.iter().zip(widths.iter()).enumerate() {
        ws.write_string_with_format(0, col as u16, *h, &bold)
            .map_err(|e| e.to_string())?;
        ws.set_column_width(col as u16, *w)
            .map_err(|e| e.to_string())?;
    }
    for (i, s) in students.iter().enumerate() {
        let row = (i + 1) as u32;
        // STT ghi dạng số khi parse được, điểm luôn là ô số.
        match s.stt.trim().parse::<f64>() {
            Ok(n) => ws.write_number(row, 0, n).map_err(|e| e.to_string())?,
            Err(_) => ws.write_string(row, 0, &s.stt).map_err(|e| e.to_string())?,
        };
        ws.write_string(row, 1, &s.name)
            .map_err(|e| e.to_string())?;
        ws.write_string(row, 2, &s.class)
            .map_err(|e| e.to_string())?;
        if let Some(sc) = &s.score {
            ws.write_number(row, 3, sc.part1)
                .map_err(|e| e.to_string())?;
            ws.write_number(row, 4, sc.part2)
                .map_err(|e| e.to_string())?;
            ws.write_number(row, 5, sc.part3)
                .map_err(|e| e.to_string())?;
            if blank_essay || s.essay_pending {
                // Cột Điểm TL (G) để trống cho giáo viên điền tay / chưa chấm;
                // Tổng (H) là công thức tự cộng khi điền.
                ws.write_formula(
                    row,
                    7,
                    format!("=SUM(D{}:F{})+G{}", row + 1, row + 1, row + 1).as_str(),
                )
                .map_err(|e| e.to_string())?;
            } else {
                ws.write_number(row, 6, sc.essay)
                    .map_err(|e| e.to_string())?;
                ws.write_number(row, 7, sc.total)
                    .map_err(|e| e.to_string())?;
            }
        } else if blank_essay {
            ws.write_formula(
                row,
                7,
                format!("=SUM(D{}:F{})+G{}", row + 1, row + 1, row + 1).as_str(),
            )
            .map_err(|e| e.to_string())?;
        }
    }
    wb.save(path).map_err(|e| e.to_string())
}

impl eframe::App for ServerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.log_rx.try_recv() {
            self.log(msg);
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        self.autosave_draft(false);
        if self.demo {
            // Giữ học sinh mẫu online, tránh timeout làm rớt trạng thái khi xem demo.
            if let Ok(mut sh) = self.shared.lock() {
                for s in sh.students.values_mut() {
                    if s.connected {
                        s.last_seen = Instant::now();
                    }
                }
            }
        }

        // ---- Header trắng: tiêu đề + tab pill
        egui::TopBottomPanel::top("header")
            .frame(
                egui::Frame::none()
                    .fill(CARD)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER))
                    .inner_margin(egui::Margin::symmetric(20.0, 14.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("Trắc nghiệm LAN")
                                .size(22.0)
                                .strong()
                                .color(TEXT),
                        );
                        ui.label(egui::RichText::new("Máy Giáo viên").size(12.5).color(MUTED));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if pill_tab(ui, self.tab == Tab::Editor, "Soạn đề").clicked() {
                            self.tab = Tab::Editor;
                        }
                        if pill_tab(ui, self.tab == Tab::Room, "Phòng thi").clicked() {
                            self.tab = Tab::Room;
                        }
                    });
                });
            });

        if self.demo {
            egui::TopBottomPanel::top("demo_bar")
                .frame(
                    egui::Frame::none()
                        .fill(SOFT)
                        .stroke(egui::Stroke::new(1.0_f32, BORDER))
                        .inner_margin(egui::Margin::symmetric(16.0, 8.0)),
                )
                .show(ctx, |ui| self.demo_bar_ui(ui));
        }

        if self.tab == Tab::Editor {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::none()
                        .fill(BG)
                        .inner_margin(egui::Margin::same(16.0)),
                )
                .show(ctx, |ui| self.editor_ui(ui));
            self.bank_dialogs_ui(ctx);
            return;
        }

        // ---- Nhật ký dưới cùng
        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(150.0)
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin {
                left: 16.0,
                right: 16.0,
                top: 0.0,
                bottom: 16.0,
            }))
            .show(ctx, |ui| {
                let w = ui.available_width();
                let h = ui.available_height();
                card_sized(ui, w, h, |ui| {
                    section_title(ui, "NHẬT KÝ");
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .max_height((h - 64.0).max(40.0))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            if self.logs.is_empty() {
                                ui.label(
                                    egui::RichText::new("Chưa có hoạt động nào.")
                                        .size(12.5)
                                        .color(MUTED),
                                );
                            }
                            for line in &self.logs {
                                ui.label(egui::RichText::new(line).size(12.5).color(MUTED));
                            }
                        });
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(egui::Margin::same(16.0)))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(12.0, 8.0);
                egui::ScrollArea::vertical().id_salt("room_scroll").show(ui, |ui| {
                    // ---- Thẻ PHÒNG THI + ĐỀ THI: bằng chiều rộng và chiều cao
                    let total_w = ui.available_width() - 16.0;
                    let half_w = ((total_w - 12.0) / 2.0).floor();
                    ui.horizontal_top(|ui| {
                      ui.allocate_ui_with_layout(egui::vec2(half_w, 256.0),
                          egui::Layout::top_down(egui::Align::Min), |ui| {
                        card_sized(ui, half_w, 256.0, |ui| {
                            section_title(ui, "PHÒNG THI");
                            form_row(ui, "Mã phòng", |ui| {
                                let input_w = (ui.available_width() - 132.0).max(90.0);
                                ui.add_enabled_ui(!self.room_open, |ui| {
                                    ui.add_sized(egui::vec2(input_w, CONTROL_H),
                                        egui::TextEdit::singleline(&mut self.room_code)
                                            .margin(egui::vec2(10.0, 9.0))
                                            .hint_text("Ví dụ: PhongTH"));
                                });
                                if primary_button_enabled_sized(ui, !self.room_open, 120.0, "Mở phòng").clicked() {
                                    self.open_room();
                                }
                            });
                            if self.room_open {
                                let locked = self.shared.lock().unwrap().room_locked;
                                ui.allocate_ui_with_layout(
                                    egui::vec2(ui.available_width(), CONTROL_H),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        let (dot, text) = if locked {
                                            (egui::Color32::from_rgb(0xDC, 0x26, 0x26),
                                             "Đã khóa — không nhận học sinh mới")
                                        } else {
                                            (TEAL, "Phòng đang mở — nhận học sinh mới")
                                        };
                                        // Chấm màu vẽ tay: font không có glyph ●.
                                        let (dot_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(10.0, CONTROL_H), egui::Sense::hover());
                                        ui.painter().circle_filled(dot_rect.center(), 5.0, dot);
                                        ui.label(egui::RichText::new(text)
                                            .size(12.5).strong().color(TEXT));
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let label = if locked {
                                                    "Mở khóa phòng"
                                                } else {
                                                    "Khóa phòng"
                                                };
                                                if secondary_button_sized(ui, 140.0, label).clicked() {
                                                    self.set_room_locked(!locked);
                                                }
                                            });
                                    });
                                ui.label(egui::RichText::new(
                                    "Học sinh đã vào rớt mạng vẫn vào lại được; mở khóa khi có em vào muộn.")
                                    .size(12.5).color(MUTED));
                            } else {
                                ui.label(egui::RichText::new("Đặt mã phòng rồi bấm Mở phòng. Học sinh nhập cùng mã này.")
                                    .size(12.5).color(MUTED));
                                // Giữ nhịp hàng với trạng thái khóa phòng ở trên.
                                ui.add_space(CONTROL_H - 18.0);
                            }
                            // Hàng cuối thẻ: dọn dữ liệu/máy học sinh và
                            // kết thúc buổi thi, ba nút chia đều chiều ngang.
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), CONTROL_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.spacing_mut().interact_size.y = CONTROL_H;
                                    let btn_w = ((ui.available_width() - 16.0) / 3.0).floor();
                                    if secondary_button_sized(ui, btn_w, "Xóa dữ liệu tạm").clicked() {
                                        self.open_clean_data_dialog();
                                    }
                                    if secondary_button_sized(ui, btn_w, "Dọn máy học sinh").clicked() {
                                        self.confirm_clean_students = true;
                                    }
                                    if secondary_button_sized(ui, ui.available_width(), "Kết thúc buổi thi").clicked() {
                                        self.end_session_dialog = Some(
                                            EndSessionDialog { clean_students: true });
                                    }
                                },
                            );
                            if let Some(text) = self.clean_status_text() {
                                ui.label(egui::RichText::new(text).size(12.5).color(MUTED));
                            }
                        });
                      });
                      ui.allocate_ui_with_layout(egui::vec2(total_w - 12.0 - half_w, 256.0),
                          egui::Layout::top_down(egui::Align::Min), |ui| {
                        card_sized(ui, total_w - 12.0 - half_w, 256.0, |ui| {
                            section_title(ui, "ĐỀ THI");
                            // Ngân hàng đề (chọn để thi) + chọn file ngoài ngân
                            // hàng: hai nút chia đều chiều ngang thẻ, cao bằng nhau.
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), CONTROL_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.spacing_mut().interact_size.y = CONTROL_H;
                                    let btn_w = ((ui.available_width() - 8.0) / 2.0).floor();
                                    self.bank_menu_ui(ui, BankTarget::Room, btn_w);
                                    if secondary_button_sized(
                                        ui,
                                        ui.available_width(),
                                        "Chọn file đề (.docx)",
                                    )
                                    .clicked()
                                    {
                                        self.pick_exam();
                                    }
                                },
                            );
                            // Đường dẫn đề đang chọn: một dòng cố định, dài thì
                            // cắt "…" (rê chuột xem đầy đủ) để thẻ không nhảy cao.
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), 18.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    let path_text = if self.exam_path.is_empty() {
                                        "Chưa chọn đề".to_string()
                                    } else {
                                        self.exam_path.clone()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(&path_text)
                                                .size(12.5)
                                                .color(MUTED),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(path_text);
                                },
                            );
                            match &self.exam {
                                Some(exam) => {
                                    let c = part_counts(exam);
                                    ui.label(egui::RichText::new(format!(
                                        "{} câu — Trắc nghiệm {} · Đúng/Sai {} · Trả lời ngắn {} · Tự luận {}",
                                        exam.questions.len(), c[0], c[1], c[2], c[3]))
                                        .size(12.5).color(MUTED));
                                    if !exam.warnings.is_empty() {
                                        egui::ScrollArea::vertical().id_salt("exam_warnings")
                                            .max_height(34.0).show(ui, |ui| {
                                                for w in &exam.warnings {
                                                    ui.colored_label(egui::Color32::from_rgb(0xB4, 0x53, 0x09),
                                                        egui::RichText::new(w).size(12.5));
                                                }
                                            });
                                    }
                                }
                                None => {
                                    ui.label(egui::RichText::new("Chưa có đề. Chọn từ Ngân hàng đề, chọn file Word hoặc soạn ở tab Soạn đề.")
                                        .size(12.5).color(MUTED));
                                }
                            }
                            form_row(ui, "Thời gian (phút)", |ui| {
                                ui.add_sized(egui::vec2(90.0, CONTROL_H),
                                    egui::DragValue::new(&mut self.duration_min).range(1..=600));
                                ui.label(egui::RichText::new("phút làm bài")
                                    .size(12.5).color(MUTED));
                            });
                            form_row(ui, "Ân hạn nộp (giây)", |ui| {
                                ui.add_sized(egui::vec2(90.0, CONTROL_H),
                                    egui::DragValue::new(&mut self.grace_secs).range(0..=600));
                                ui.label(egui::RichText::new("giây sau hạn/thu bài, Server kiểm tra")
                                    .size(12.5).color(MUTED));
                            });
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                let btn_w = ((ui.available_width() - 36.0) / 4.0).floor();
                                if teal_button_enabled_sized(ui, self.room_open && self.exam.is_some(),
                                    btn_w, "Gửi đề + Bắt đầu").clicked() {
                                    self.send_exam();
                                }
                                if secondary_button_enabled_sized(ui, self.exam_started,
                                    btn_w, "Thu bài").clicked() {
                                    self.collect_now();
                                }
                                if secondary_button_sized(ui, btn_w, "Xuất Excel").clicked() {
                                    self.export_excel(false);
                                }
                                if secondary_button_sized(ui, btn_w, "Excel điền tay").clicked() {
                                    self.export_excel(true);
                                }
                            });
                        });
                      });
                    });
                    ui.add_space(12.0);

                    // ---- Thống kê: 3 thẻ chia đều full chiều ngang
                    let students = sorted_students(&self.shared.lock().unwrap());
                    let online = students.iter().filter(|s| s.online()).count();
                    let submitted = students.iter().filter(|s| s.score.is_some()).count();
                    let total_w = ui.available_width() - 16.0;
                    let stat_w = ((total_w - 24.0) / 3.0).floor();
                    ui.horizontal_top(|ui| {
                        stat_card(ui, stat_w, "Tổng số máy", students.len(), INDIGO);
                        stat_card(ui, stat_w, "Đang online", online, TEAL);
                        stat_card(ui, total_w - 24.0 - 2.0 * stat_w, "Đã nộp bài", submitted,
                            egui::Color32::from_rgb(0xD9, 0x77, 0x06));
                    });
                    ui.add_space(12.0);
                    let total_w = ui.available_width() - 16.0;
                    // Chi tiết tự luận theo học sinh để cột Điểm TL hiện
                    // Chờ chấm / điểm · Đã chấm và bấm mở bảng chấm.
                    let essay_map: HashMap<String, Vec<EssayDetail>> = {
                        let sh = self.shared.lock().unwrap();
                        sh.results.iter()
                            .map(|r| (stt_key(&r.stt), r.essay_details.clone()))
                            .collect()
                    };
                    card_sized(ui, total_w, (students.len() as f32 * 38.0 + 132.0).clamp(256.0, 1256.0), |ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), CONTROL_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.spacing_mut().interact_size.y = CONTROL_H;
                                ui.label(egui::RichText::new(
                                    "HỌC SINH — bấm Chờ chấm/Đã chấm ở cột Điểm TL để chấm tự luận")
                                    .size(12.5).strong().color(MUTED));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if secondary_button_sized(ui, 130.0, "Mở lại bài").clicked() {
                                            self.reopen_selected_student();
                                        }
                                        if secondary_button_sized(ui, 130.0, "Xem bài").clicked() {
                                            let target = self.selected_student.clone()
                                                .filter(|k| students.iter()
                                                    .any(|s| stt_key(&s.stt) == *k))
                                                .or_else(|| students.iter()
                                                    .find(|s| s.score.is_some())
                                                    .map(|s| stt_key(&s.stt)))
                                                .or_else(|| students.first()
                                                    .map(|s| stt_key(&s.stt)));
                                            self.view_student = target;
                                        }
                                    });
                            },
                        );
                        if students.is_empty() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(28.0);
                                ui.label(egui::RichText::new("Chưa có học sinh nào vào phòng")
                                    .size(16.0).strong().color(TEXT));
                                ui.label(egui::RichText::new(
                                    "Mở phòng rồi hướng dẫn học sinh mở TN-Client, nhập mã phòng và bấm Sẵn sàng.")
                                    .color(MUTED));
                                ui.add_space(28.0);
                            });
                        } else {
                            egui::ScrollArea::vertical().id_salt("students_scroll")
                                .auto_shrink([false, false]).show(ui, |ui| {
                                // Cột cố định theo tỉ lệ chiều ngang thẻ:
                                // STT | Họ tên | Lớp | IP | Trạng thái | 4 cột điểm căn phải.
                                let w = ui.available_width();
                                let cols = [0.045, 0.19, 0.055, 0.105, 0.15, 0.075, 0.075, 0.085, 0.135, 0.085];
                                let mut xs = Vec::with_capacity(cols.len());
                                let mut x = ui.cursor().left();
                                for c in cols { xs.push(x); x += w * c; }
                                let widths: Vec<f32> = cols.iter().map(|c| w * c).collect();
                                let header_font = egui::FontId::proportional(14.5);
                                let body_font = egui::FontId::proportional(14.5);
                                let row_h = 30.0;
                                // Hàng tiêu đề
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(w, row_h), egui::Sense::hover());
                                let painter = ui.painter();
                                painter.rect_filled(rect, 6.0, SOFT);
                                let headers = ["STT", "Họ tên", "Lớp", "IP", "Trạng thái",
                                               "Điểm TN", "Điểm Đ/S", "Điểm Ngắn", "Điểm TL", "Tổng"];
                                let aligns = [1u8, 0, 1, 0, 0, 2, 2, 2, 2, 2];
                                for i in 0..10 {
                                    table_cell(painter, xs[i], widths[i], rect.center().y,
                                        aligns[i], headers[i], header_font.clone(), INDIGO_DARK);
                                }
                                for (row, s) in students.iter().enumerate() {
                                    let (rect, resp) = ui.allocate_exact_size(
                                        egui::vec2(w, row_h), egui::Sense::click());
                                    if resp.clicked() {
                                        self.selected_student = Some(stt_key(&s.stt));
                                    }
                                    let painter = ui.painter();
                                    if self.selected_student.as_deref() == Some(stt_key(&s.stt).as_str()) {
                                        painter.rect_filled(rect, 6.0, SOFT);
                                    } else if row % 2 == 1 {
                                        painter.rect_filled(rect, 6.0, ROW_ALT);
                                    }
                                    let y = rect.center().y;
                                    table_cell(painter, xs[0], widths[0], y, 1, &s.stt,
                                        body_font.clone(), TEXT);
                                    table_cell(painter, xs[1], widths[1], y, 0, &s.name,
                                        body_font.clone(), TEXT);
                                    table_cell(painter, xs[2], widths[2], y, 1, &s.class,
                                        body_font.clone(), TEXT);
                                    // IP trống khi nạp từ results.json: hiện "—" gọn.
                                    let ip_text = if s.ip.trim().is_empty() { "—" } else { &s.ip };
                                    table_cell(painter, xs[3], widths[3], y, 0, ip_text,
                                        body_font.clone(), MUTED);
                                    let dot_color = if s.score.is_some() { TEAL }
                                        else if s.online() { egui::Color32::from_rgb(0x16, 0xA3, 0x4A) }
                                        else { egui::Color32::from_rgb(0xD1, 0xD5, 0xDB) };
                                    painter.circle_filled(
                                        egui::pos2(xs[4] + 12.0, y), 4.0, dot_color);
                                    table_cell(painter, xs[4] + 16.0, widths[4] - 16.0, y, 0,
                                        clean_status(&s.status), body_font.clone(), TEXT);
                                    match &s.score {
                                        Some(sc) => {
                                            let vals = [sc.part1, sc.part2, sc.part3, sc.essay, sc.total];
                                            for i in 0..5 {
                                                if i == 3 {
                                                    // Cột Điểm TL bấm được khi đề có tự luận:
                                                    // Chờ chấm (còn câu chưa chấm) hoặc
                                                    // "1.75 · Đã chấm" để sửa lại điểm.
                                                    let details = essay_map
                                                        .get(&stt_key(&s.stt))
                                                        .cloned()
                                                        .unwrap_or_default();
                                                    if details.is_empty() {
                                                        table_cell(painter, xs[8], widths[8], y, 2,
                                                            &format!("{:.2}", vals[3]),
                                                            body_font.clone(), TEXT);
                                                    } else {
                                                        let label = essay_cell_label(&details);
                                                        let pending = essay_pending(&details);
                                                        let color = if pending {
                                                            egui::Color32::from_rgb(0xB4, 0x53, 0x09)
                                                        } else { TEAL };
                                                        let cell_rect = egui::Rect::from_min_size(
                                                            egui::pos2(xs[8], rect.top()),
                                                            egui::vec2(widths[8], row_h));
                                                        let cell_resp = ui.interact(
                                                            cell_rect,
                                                            ui.id().with(("essay_cell", &s.stt)),
                                                            egui::Sense::click(),
                                                        ).on_hover_cursor(egui::CursorIcon::PointingHand);
                                                        let graded = details.iter()
                                                            .filter(|d| d.awarded.is_some()).count();
                                                        let cell_resp = cell_resp.on_hover_text(format!(
                                                            "Đã chấm {graded}/{} câu tự luận. Bấm để {} điểm từng câu.",
                                                            details.len(),
                                                            if pending { "chấm" } else { "xem/sửa" }));
                                                        table_cell(painter, xs[8], widths[8], y, 2,
                                                            &label, body_font.clone(), color);
                                                        if cell_resp.hovered() {
                                                            let tw = text_width(ui, &label);
                                                            painter.line_segment(
                                                                [egui::pos2(xs[8] + widths[8] - 8.0 - tw, y + 10.0),
                                                                 egui::pos2(xs[8] + widths[8] - 8.0, y + 10.0)],
                                                                egui::Stroke::new(1.2_f32, color));
                                                        }
                                                        if cell_resp.clicked() {
                                                            self.open_grade_dialog(&stt_key(&s.stt));
                                                        }
                                                    }
                                                } else {
                                                    table_cell(painter, xs[5 + i], widths[5 + i], y, 2,
                                                        &format!("{:.2}", vals[i]),
                                                        body_font.clone(),
                                                        if i == 4 { INDIGO_DARK } else { TEXT });
                                                }
                                            }
                                        }
                                        None => {
                                            for i in 0..5 {
                                                table_cell(painter, xs[5 + i], widths[5 + i], y, 2,
                                                    "—", body_font.clone(), MUTED);
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    });

                });
            });
        self.bank_dialogs_ui(ctx);
        self.room_dialogs_ui(ctx);
    }
}

fn main() -> eframe::Result<()> {
    let win_size: [f32; 2] = std::env::var("TN_DEMO_SIZE")
        .ok()
        .and_then(|v| {
            let (w, h) = v.split_once('x')?;
            Some([w.parse().ok()?, h.parse().ok()?])
        })
        .unwrap_or([1100.0, 720.0]);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(win_size)
            .with_title("TN-Server — Máy Giáo viên"),
        ..Default::default()
    };
    eframe::run_native(
        "TN-Server",
        options,
        Box::new(|cc| {
            install_vietnamese_font(&cc.egui_ctx);
            install_theme(&cc.egui_ctx);
            Ok(Box::new(ServerApp::new()))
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
mod lock_tests {
    use super::{
        admission, archive_paths, archive_stamp_from_unix, essay_cell_label, format_bytes,
        is_tmp_file_name, normalize_name, unique_archive_path, EssayDetail,
    };
    use std::path::{Path, PathBuf};
    use tn_core::EssayKind;

    #[test]
    fn normalize_name_ignores_case_and_extra_spaces() {
        assert_eq!(normalize_name("  Nguyễn   Văn An "), "nguyễn văn an");
    }

    #[test]
    fn open_room_admits_everyone() {
        assert!(admission(false, None, "Ai Đó").is_ok());
        assert!(admission(false, Some("Nguyễn Văn An"), "Người Khác").is_ok());
    }

    #[test]
    fn locked_room_rejects_new_stt_and_wrong_name() {
        assert_eq!(admission(true, None, "Người Lạ"), Err(true));
        assert_eq!(
            admission(true, Some("Nguyễn Văn An"), "Trần Văn B"),
            Err(false)
        );
        // Cùng học sinh kết nối lại: khác hoa thường/khoảng trắng vẫn qua.
        assert!(admission(true, Some("Nguyễn Văn An"), " nguyễn  văn an ").is_ok());
    }

    #[test]
    fn archive_stamp_uses_vietnam_time() {
        // 2026-12-26 06:26 UTC = 13:26 giờ Việt Nam.
        assert_eq!(archive_stamp_from_unix(1_798_266_396), "20261226-1326");
        // Qua nửa đêm giờ Việt Nam: 2026-12-26 17:05 UTC = 27/12 00:05 VN.
        assert_eq!(
            archive_stamp_from_unix(1_798_266_396 + 10 * 3600 + 39 * 60),
            "20261227-0005"
        );
        // Năm nhuận: 2024-02-29 03:00 UTC = 10:00 VN.
        assert_eq!(archive_stamp_from_unix(1_709_175_600), "20240229-1000");
    }

    #[test]
    fn archive_paths_live_in_luu_tru_under_data_dir() {
        let (results, bai_nop) = archive_paths(Path::new("/tmp/tn"), "20261226-1326");
        assert_eq!(
            results,
            PathBuf::from("/tmp/tn/luu-tru/results-20261226-1326.json")
        );
        assert_eq!(
            bai_nop,
            PathBuf::from("/tmp/tn/luu-tru/bai-nop-20261226-1326")
        );
    }

    #[test]
    fn unique_archive_path_avoids_overwriting() {
        let dir = std::env::temp_dir().join(format!("tn-archive-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("results-20261226-1326.json");
        assert_eq!(unique_archive_path(&path), path);
        std::fs::write(&path, "[]").unwrap();
        assert_eq!(
            unique_archive_path(&path),
            dir.join("results-20261226-1326-2.json")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn detail(awarded: Option<f64>) -> EssayDetail {
        EssayDetail {
            question_id: 1,
            text: String::new(),
            kind: EssayKind::Text,
            answer: String::new(),
            max_points: 1.0,
            awarded,
            suggested: None,
            tests: Vec::new(),
            file_name: None,
            file_path: None,
            file_error: None,
            file_sha256: None,
            file_size: None,
        }
    }

    #[test]
    fn essay_cell_label_pending_until_all_graded() {
        assert_eq!(essay_cell_label(&[]), "");
        assert_eq!(essay_cell_label(&[detail(None)]), "Chờ chấm");
        // Chấm một phần vẫn Chờ chấm.
        assert_eq!(
            essay_cell_label(&[detail(None), detail(Some(0.75))]),
            "Chờ chấm"
        );
        assert_eq!(
            essay_cell_label(&[detail(Some(1.0)), detail(Some(0.75))]),
            "1.75 · Đã chấm"
        );
    }

    #[test]
    fn migration_copies_legacy_data_without_deleting_it() {
        let base = std::env::temp_dir().join(format!("tn-migrate-test-{}", std::process::id()));
        let legacy = base.join("legacy");
        let dest = base.join("dest");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(legacy.join("bai-nop/1")).unwrap();
        std::fs::write(legacy.join("results.json"), "[1]").unwrap();
        std::fs::write(legacy.join("bai-nop/1/bai.docx"), b"PK").unwrap();
        super::migrate_legacy_from(&legacy, &dest);
        assert_eq!(
            std::fs::read_to_string(dest.join("results.json")).unwrap(),
            "[1]"
        );
        assert!(dest.join("bai-nop/1/bai.docx").is_file());
        assert!(
            legacy.join("results.json").is_file(),
            "không xóa dữ liệu cũ"
        );
        // Chạy lại không ghi đè dữ liệu mới hơn ở đích.
        std::fs::write(dest.join("results.json"), "[2]").unwrap();
        super::migrate_legacy_from(&legacy, &dest);
        assert_eq!(
            std::fs::read_to_string(dest.join("results.json")).unwrap(),
            "[2]"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn format_bytes_and_tmp_names() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(12_400), "12.1 KB");
        assert_eq!(format_bytes(2_400_000), "2.3 MB");
        assert!(is_tmp_file_name("results.json.tmp"));
        assert!(is_tmp_file_name("DE-NHAP.JSON.TMP"));
        assert!(!is_tmp_file_name("results.json"));
    }
}
