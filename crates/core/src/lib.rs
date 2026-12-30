//! TracnghiemLAN 2 core: exam model, .docx parser, scoring, wire protocol.
//!
//! Security design (vs. the legacy VB.NET version):
//! - Answers never leave the server: clients receive questions only.
//! - The room code is a shared secret; it is never sent on the wire.
//!   Discovery uses an HMAC proof; every TCP frame is encrypted and
//!   authenticated with ChaCha20-Poly1305 (protocol v2), with
//!   per-session keys, random nonces and monotonic counters against replay.
//! - Student code is only run inside a Linux bubblewrap sandbox; without
//!   a sandbox it is refused, never run with the teacher's privileges.
//! - No file names from the network are ever used as filesystem paths.

#![allow(clippy::items_after_test_module)]

use hmac::{Hmac, Mac};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

pub const TCP_PORT: u16 = 9410;
pub const UDP_PORT: u16 = 9411;
/// 40 MiB: đủ cho file Word/Excel nộp bài tối đa 20 MB mã hóa base64 (~27 MB).
pub const MAX_FRAME: usize = 40 * 1024 * 1024;
/// Frame trước xác thực (Hello/Welcome) phải nhỏ: chống cấp phát lớn từ LAN.
pub const MAX_PREAUTH_FRAME: usize = 16 * 1024;
pub const PROTOCOL_VERSION: u32 = 2;

// ---------------------------------------------------------------- model

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuestionKind {
    Single,    // Phần 1
    TrueFalse, // Phần 2
    Short,     // Phần 3
    Essay,     // Phần 4
}

/// Cách chấm trả lời ngắn (Phần 3), giáo viên chọn khi soạn đề.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ShortMode {
    /// Linh hoạt (mặc định): nhiều đáp án cách nhau `|`, bỏ khoảng trắng
    /// thừa, không phân biệt hoa thường, phẩy/chấm thập phân, dung sai số,
    /// bỏ dấu câu cuối.
    #[default]
    Flexible,
    /// Nghiêm ngặt: cách chấm cũ, so khớp tuyệt đối sau chuẩn hóa cơ bản.
    Strict,
}

/// Loại câu tự luận (Phần 4), giáo viên chọn khi soạn đề.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum EssayKind {
    /// Trình bày văn bản, giáo viên (hoặc AI hỗ trợ) chấm.
    #[default]
    Text,
    /// Viết mã Python, chấm bằng bộ test.
    Python,
    /// Viết mã C++, chấm bằng bộ test.
    Cpp,
    /// Viết HTML, giáo viên xem và chấm.
    Html,
    /// Nộp file Word, giáo viên mở xem và chấm vào bảng điểm.
    WordFile,
    /// Nộp file Excel, giáo viên mở xem và chấm vào bảng điểm.
    ExcelFile,
    PowerPointFile,
}

impl EssayKind {
    pub fn is_code(self) -> bool {
        matches!(self, EssayKind::Python | EssayKind::Cpp)
    }
    pub fn is_file(self) -> bool {
        matches!(
            self,
            EssayKind::WordFile | EssayKind::ExcelFile | EssayKind::PowerPointFile
        )
    }
}

/// Một ca kiểm thử cho câu lập trình: cho `input` qua stdin,
/// kết quả in ra phải khớp `expected` (so linh hoạt).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestCase {
    pub input: String,
    pub expected: String,
}

/// Kết quả chạy một ca kiểm thử; `error` chỉ rõ chỗ sai cho giáo viên.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestResult {
    pub passed: bool,
    pub input: String,
    pub expected: String,
    pub actual: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Question {
    pub id: usize,
    pub part: u8,
    pub section: String,
    pub kind: QuestionKind,
    pub text: String,
    pub choices: Vec<String>,
    /// Server-side only. Never serialized to clients (see PublicQuestion).
    pub correct: Vec<String>,
    pub points: f64,
    /// Phần 2 threshold scores: index = number of correct statements - 1.
    pub part_points: Vec<f64>,
    /// Phần 3: chế độ chấm linh hoạt/nghiêm ngặt.
    #[serde(default)]
    pub short_mode: ShortMode,
    /// Phần 4: loại tự luận (văn bản/Python/C++/HTML/file Word/file Excel).
    #[serde(default)]
    pub essay_kind: EssayKind,
    /// Phần 4 lập trình: bộ test, server-side only, không gửi xuống Client.
    #[serde(default)]
    pub tests: Vec<TestCase>,
    /// Phần 4: điểm tối đa của câu tự luận.
    #[serde(default)]
    pub essay_points: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Exam {
    pub questions: Vec<Question>,
    pub answer_password: String,
    /// (part, section) -> number of questions to pick per student.
    pub pick: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
}

/// What a student receives: no answers, no password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicQuestion {
    pub id: usize,
    pub part: u8,
    pub kind: QuestionKind,
    pub text: String,
    pub choices: Vec<String>,
    pub points: f64,
    /// Phần 4: loại tự luận để Client hiển thị trình soạn mã / nộp file.
    /// Không kèm bộ test hay đáp án.
    #[serde(default)]
    pub essay_kind: EssayKind,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Answer {
    pub question_id: usize,
    /// Single: ["B"]; TrueFalse: ["Đ","S","Đ","S"]; Short/Essay: [text].
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Score {
    pub part1: f64,
    pub part2: f64,
    pub part3: f64,
    /// Điểm tự luận (Phần 4), 0 cho tới khi chấm bằng bộ test/giáo viên.
    #[serde(default)]
    pub essay: f64,
    pub total: f64,
}

// ---------------------------------------------------------------- docx

struct Para {
    text: String,
    /// char index -> underlined
    underlined: Vec<bool>,
}

pub const MAX_DOCX_BYTES: usize = 32 * 1024 * 1024;
const MAX_DOCX_ENTRIES: usize = 2_000;
const MAX_DOCX_UNCOMPRESSED: u64 = 128 * 1024 * 1024;
const MAX_DOCUMENT_XML: u64 = 16 * 1024 * 1024;

fn read_docx_paragraphs(bytes: &[u8]) -> Result<Vec<Para>, String> {
    if bytes.len() > MAX_DOCX_BYTES {
        return Err("File đề .docx vượt quá 32 MB.".into());
    }
    let mut zip = zip::ZipArchive::new(io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    if zip.len() > MAX_DOCX_ENTRIES {
        return Err("File đề .docx có quá nhiều thành phần (nghi zip bomb).".into());
    }
    let mut total_uncompressed: u64 = 0;
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|e| e.to_string())?;
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > MAX_DOCX_UNCOMPRESSED {
            return Err("File đề .docx giải nén quá lớn (nghi zip bomb).".into());
        }
        // Tỉ lệ nén cực đoan trên entry lớn là dấu hiệu zip bomb.
        if entry.size() > 1024 * 1024
            && entry.compressed_size() > 0
            && entry.size() / entry.compressed_size().max(1) > 200
        {
            return Err("File đề .docx có tỉ lệ nén bất thường (nghi zip bomb).".into());
        }
    }
    let mut entry = zip
        .by_name("word/document.xml")
        .map_err(|_| "Không phải file .docx hợp lệ (thiếu word/document.xml)".to_string())?;
    if entry.size() > MAX_DOCUMENT_XML {
        return Err("Nội dung đề (document.xml) vượt quá 16 MB.".into());
    }
    let mut xml = String::new();
    entry
        .by_ref()
        .take(MAX_DOCUMENT_XML + 1)
        .read_to_string(&mut xml)
        .map_err(|e| e.to_string())?;
    if xml.len() as u64 > MAX_DOCUMENT_XML {
        return Err("Nội dung đề (document.xml) vượt quá 16 MB.".into());
    }
    parse_document_xml(&xml)
}

/// Kiểm tra file Office nộp bài: đúng đuôi theo loại câu và đúng cấu trúc
/// gói OOXML (không chỉ đổi tên .exe thành .docx). Trả đuôi chuẩn nếu hợp lệ.
pub fn validate_office_file(
    kind: EssayKind,
    file_name: &str,
    data: &[u8],
) -> Result<&'static str, String> {
    let (want_ext, marker): (&'static str, &str) = match kind {
        EssayKind::WordFile => ("docx", "word/document.xml"),
        EssayKind::ExcelFile => ("xlsx", "xl/workbook.xml"),
        EssayKind::PowerPointFile => ("pptx", "ppt/presentation.xml"),
        _ => return Err("Loại câu này không nhận file Office.".into()),
    };
    let ext = std::path::Path::new(file_name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext != want_ext {
        return Err(format!("Chỉ nhận file .{want_ext} cho câu này."));
    }
    if data.len() < 4 || &data[..2] != b"PK" {
        return Err("File nộp không phải gói Office hợp lệ.".into());
    }
    let mut zip = zip::ZipArchive::new(io::Cursor::new(data))
        .map_err(|_| "File nộp không phải gói Office hợp lệ.".to_string())?;
    if zip.len() > MAX_DOCX_ENTRIES {
        return Err("File nộp có quá nhiều thành phần (nghi zip bomb).".into());
    }
    let mut total: u64 = 0;
    let mut has_content_types = false;
    let mut has_marker = false;
    for i in 0..zip.len() {
        let entry = zip.by_index(i).map_err(|e| e.to_string())?;
        total = total.saturating_add(entry.size());
        if total > MAX_DOCX_UNCOMPRESSED {
            return Err("File nộp giải nén quá lớn (nghi zip bomb).".into());
        }
        match entry.name() {
            "[Content_Types].xml" => has_content_types = true,
            n if n == marker => has_marker = true,
            _ => {}
        }
    }
    if !has_content_types || !has_marker {
        return Err(format!("File .{want_ext} thiếu cấu trúc Office chuẩn."));
    }
    Ok(want_ext)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn parse_document_xml(xml: &str) -> Result<Vec<Para>, String> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut paras = Vec::new();
    let mut cur: Option<Para> = None;
    let mut in_run = false;
    let mut run_underline = false;
    let mut in_text = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"w:p" => {
                    cur = Some(Para {
                        text: String::new(),
                        underlined: Vec::new(),
                    })
                }
                b"w:r" => {
                    in_run = true;
                    run_underline = false;
                }
                b"w:u" if in_run => {
                    let val = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.as_ref() == b"w:val")
                        .map(|a| String::from_utf8_lossy(&a.value).into_owned());
                    run_underline = val.as_deref() != Some("none");
                }
                b"w:t" => in_text = true,
                b"w:tab" => {
                    if let Some(p) = &mut cur {
                        p.text.push('\t');
                        p.underlined.push(run_underline);
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(e)) => {
                if e.name().as_ref() == b"w:u" && in_run {
                    let val = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.as_ref() == b"w:val")
                        .map(|a| String::from_utf8_lossy(&a.value).into_owned());
                    run_underline = val.as_deref() != Some("none");
                }
            }
            Ok(Event::Text(e)) => {
                if in_text {
                    if let Some(p) = &mut cur {
                        let s = e.unescape().unwrap_or_default();
                        for ch in s.chars() {
                            p.text.push(ch);
                            p.underlined.push(run_underline);
                        }
                    }
                }
            }
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"w:p" => {
                    if let Some(p) = cur.take() {
                        paras.push(p);
                    }
                }
                b"w:r" => in_run = false,
                b"w:t" => in_text = false,
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("Lỗi đọc XML trong file đề: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(paras)
}

fn first_number(s: &str) -> Option<f64> {
    all_numbers(s).into_iter().next()
}
fn all_numbers(s: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit() || ch == '.' || ch == ',' {
            cur.push(if ch == ',' { '.' } else { ch });
        } else {
            if cur.chars().any(|c| c.is_ascii_digit()) {
                if let Ok(v) = cur.trim_matches('.').parse::<f64>() {
                    out.push(v);
                }
            }
            cur.clear();
        }
    }
    out
}

/// Parse an exam .docx in the legacy syntax:
/// `[PHẦN] n`, `Số điểm mỗi câu đúng: x` / `Số điểm mỗi ý đúng: a b c d`,
/// `[BÀI] name: N câu`, `Câu 1.`, choices `A.`..`D.` (correct = underlined
/// letter), statements `a)`..`d)` (underlined = Đúng), `ĐA: ...`,
/// `[MẬT KHẨU] ...`.
pub fn parse_exam_docx(bytes: &[u8]) -> Result<Exam, String> {
    let paras = read_docx_paragraphs(bytes)?;
    let mut exam = Exam {
        questions: Vec::new(),
        answer_password: String::new(),
        pick: BTreeMap::new(),
        warnings: Vec::new(),
    };
    let mut part: u8 = 0;
    let mut section = String::new();
    let mut points_each = 0.0f64;
    let mut part_points: Vec<f64> = Vec::new();
    let mut cur: Option<Question> = None;

    let flush = |cur: &mut Option<Question>, exam: &mut Exam| {
        if let Some(q) = cur.take() {
            exam.questions.push(q);
        }
    };

    if paras.len() > 20_000 {
        return Err("Đề có quá nhiều đoạn văn (giới hạn 20.000).".into());
    }
    for para in &paras {
        let raw = para.text.trim().to_string();
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_lowercase();

        if lower.starts_with("[phần]") {
            flush(&mut cur, &mut exam);
            part = all_numbers(&raw).first().map(|v| *v as u8).unwrap_or(0);
            points_each = 0.0;
            part_points.clear();
            section.clear();
            continue;
        }
        if lower.starts_with("[mật khẩu]") {
            exam.answer_password = raw["[MẬT KHẨU]".len()..].trim().to_string();
            continue;
        }
        if lower.starts_with("số điểm mỗi ý đúng") {
            part_points = all_numbers(&raw);
            continue;
        }
        if lower.starts_with("số điểm mỗi câu đúng") || lower.starts_with("số điểm mỗi")
        {
            points_each = first_number(&raw).unwrap_or(0.0);
            continue;
        }
        if lower.starts_with("[bài]") {
            flush(&mut cur, &mut exam);
            section = raw["[BÀI]".len()..].trim().to_string();
            // "Bài 1 – Biết: 2 câu" -> pick 2
            if let Some(pos) = lower.rfind("câu") {
                let before = &raw[..pos];
                if let Some(n) = all_numbers(before).last() {
                    exam.pick.insert(format!("{part}::{section}"), *n as usize);
                }
            }
            continue;
        }
        // Câu n. / Câu n: / Câu n) / Câu n-
        if is_question_start(&raw) {
            flush(&mut cur, &mut exam);
            let kind = match part {
                1 => QuestionKind::Single,
                2 => QuestionKind::TrueFalse,
                3 => QuestionKind::Short,
                _ => QuestionKind::Essay,
            };
            if part == 0 {
                exam.warnings
                    .push(format!("Câu hỏi nằm ngoài [PHẦN]: {}", truncate(&raw, 60)));
            }
            cur = Some(Question {
                id: 0,
                part,
                section: section.clone(),
                kind,
                text: strip_question_prefix(&raw),
                choices: Vec::new(),
                correct: Vec::new(),
                points: points_each,
                part_points: part_points.clone(),
                short_mode: ShortMode::default(),
                essay_kind: EssayKind::default(),
                tests: Vec::new(),
                essay_points: 0.0,
            });
            continue;
        }
        if let Some(q) = &mut cur {
            // Chú thích máy đọc được do export_docx ghi; parser cũ chỉ coi
            // là dòng nội dung, không phá cấu trúc đề.
            if lower.starts_with("[chế độ]") {
                let v = lower.strip_prefix("[chế độ]").unwrap_or("").trim();
                q.short_mode = if v.starts_with("nghiêm") || v.starts_with("strict") {
                    ShortMode::Strict
                } else {
                    ShortMode::Flexible
                };
                continue;
            }
            if lower.starts_with("[ngôn ngữ]") {
                let v = lower.strip_prefix("[ngôn ngữ]").unwrap_or("").trim();
                q.essay_kind = match v {
                    v if v.starts_with("python") => EssayKind::Python,
                    v if v.starts_with("c++") || v.starts_with("cpp") => EssayKind::Cpp,
                    v if v.starts_with("html") => EssayKind::Html,
                    v if v.starts_with("word") => EssayKind::WordFile,
                    v if v.starts_with("excel") => EssayKind::ExcelFile,
                    v if v.starts_with("powerpoint") || v.starts_with("ppt") => {
                        EssayKind::PowerPointFile
                    }
                    _ => EssayKind::Text,
                };
                continue;
            }
            if lower.starts_with("[điểm tự luận]") {
                q.essay_points = first_number(&raw).unwrap_or(0.0);
                continue;
            }
            if lower.starts_with("[test]") {
                let rest = raw["[TEST]".len()..].trim();
                if let Some((inp, exp)) = rest.split_once("=>") {
                    q.tests.push(TestCase {
                        input: unescape_test(inp.trim()),
                        expected: unescape_test(exp.trim()),
                    });
                }
                continue;
            }
            if q.kind == QuestionKind::Short && lower.starts_with("đa:") {
                q.correct = vec![raw[raw.find(':').unwrap() + 1..].trim().to_string()];
                continue;
            }
            if matches!(q.kind, QuestionKind::Single | QuestionKind::TrueFalse) {
                if let Some((letter, rest)) = choice_prefix(&raw) {
                    let underlined = first_non_space_underlined(para);
                    q.choices.push(rest.trim().to_string());
                    match q.kind {
                        QuestionKind::Single => {
                            if underlined {
                                q.correct = vec![letter.to_uppercase().to_string()];
                            }
                        }
                        _ => q
                            .correct
                            .push(if underlined { "Đ".into() } else { "S".into() }),
                    }
                    continue;
                }
            }
            // continuation line
            if !q.text.is_empty() {
                q.text.push('\n');
            }
            q.text.push_str(&raw);
        }
    }
    flush(&mut cur, &mut exam);
    if exam.questions.len() > 2_000 {
        return Err("Đề có quá nhiều câu hỏi (giới hạn 2.000).".into());
    }
    for (i, q) in exam.questions.iter_mut().enumerate() {
        q.id = i + 1;
    }
    if exam.questions.is_empty() {
        return Err("Không tìm thấy câu hỏi nào. Đề phải dùng cú pháp [PHẦN] 1..4, [BÀI], Câu 1., gạch chân đáp án đúng, ĐA: cho trả lời ngắn.".into());
    }
    // validation warnings
    for q in &exam.questions {
        match q.kind {
            QuestionKind::Single => {
                if q.choices.len() != 4 {
                    exam.warnings.push(format!(
                        "Phần 1 câu {}: có {} lựa chọn (cần 4)",
                        q.id,
                        q.choices.len()
                    ));
                }
                if q.correct.is_empty() {
                    exam.warnings.push(format!(
                        "Phần 1 câu {}: chưa gạch chân chữ cái đáp án đúng",
                        q.id
                    ));
                }
            }
            QuestionKind::TrueFalse => {
                if q.choices.len() != 4 {
                    exam.warnings.push(format!(
                        "Phần 2 câu {}: có {} ý (cần 4)",
                        q.id,
                        q.choices.len()
                    ));
                }
                if q.part_points.is_empty() {
                    exam.warnings.push(format!(
                        "Phần 2 câu {}: thiếu dòng 'Số điểm mỗi ý đúng'",
                        q.id
                    ));
                }
            }
            QuestionKind::Short => {
                if q.correct.is_empty() || q.correct[0].is_empty() {
                    exam.warnings
                        .push(format!("Phần 3 câu {}: thiếu dòng ĐA:", q.id));
                }
            }
            QuestionKind::Essay => {}
        }
    }
    Ok(exam)
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

fn is_question_start(s: &str) -> bool {
    let t = s.trim_start();
    let Some(rest) = t.strip_prefix("Câu").or_else(|| t.strip_prefix("câu")) else {
        return false;
    };
    let rest = rest.trim_start();
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    matches!(rest[digits..].chars().next(), Some('.' | ':' | ')' | '-'))
}

fn strip_question_prefix(s: &str) -> String {
    let t = s.trim_start();
    if let Some(pos) = t.find(['.', ':', ')', '-']) {
        // only strip if the prefix really is "Câu n"
        let head = &t[..pos];
        if head.to_lowercase().starts_with("câu") {
            return t[pos + 1..].trim().to_string();
        }
    }
    s.to_string()
}

fn choice_prefix(s: &str) -> Option<(char, &str)> {
    let t = s.trim_start();
    let mut chars = t.chars();
    let letter = chars.next()?;
    if !matches!(letter, 'A'..='D' | 'a'..='d') {
        return None;
    }
    let sep = chars.next()?;
    if !matches!(sep, '.' | ')' | ':') {
        return None;
    }
    Some((letter, &t[letter.len_utf8() + sep.len_utf8()..]))
}

fn first_non_space_underlined(para: &Para) -> bool {
    for (i, ch) in para.text.chars().enumerate() {
        if !ch.is_whitespace() {
            return para.underlined.get(i).copied().unwrap_or(false);
        }
    }
    false
}

// ---------------------------------------------------------------- shuffle / pick

/// Build one student's paper: pick per (part, section), shuffle questions
/// within each part and shuffle choices, remapping the correct letter.
/// Returns (public questions, answer key by public id).
pub fn make_paper(exam: &Exam, seed: u64) -> (Vec<PublicQuestion>, BTreeMap<usize, Question>) {
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let mut groups: BTreeMap<String, Vec<Question>> = BTreeMap::new();
    for q in &exam.questions {
        groups
            .entry(format!("{}::{}", q.part, q.section))
            .or_default()
            .push(q.clone());
    }
    let mut picked: Vec<Question> = Vec::new();
    for (key, mut qs) in groups {
        qs.shuffle(&mut rng);
        let n = exam
            .pick
            .get(&key)
            .copied()
            .unwrap_or(qs.len())
            .min(qs.len());
        picked.extend(qs.into_iter().take(n));
    }
    // shuffle within each part, keep parts in order
    let mut ordered: Vec<Question> = Vec::new();
    for part in 1..=4u8 {
        let mut qs: Vec<Question> = picked.iter().filter(|q| q.part == part).cloned().collect();
        qs.shuffle(&mut rng);
        ordered.extend(qs);
    }
    let mut public = Vec::new();
    let mut key = BTreeMap::new();
    for (i, mut q) in ordered.into_iter().enumerate() {
        let pid = i + 1;
        if matches!(q.kind, QuestionKind::Single | QuestionKind::TrueFalse) && q.choices.len() > 1 {
            let mut idx: Vec<usize> = (0..q.choices.len()).collect();
            idx.shuffle(&mut rng);
            let old_choices = q.choices.clone();
            let old_correct = q.correct.clone();
            q.choices = idx.iter().map(|&j| old_choices[j].clone()).collect();
            q.correct = match q.kind {
                QuestionKind::Single => {
                    let old_letter = old_correct.first().cloned().unwrap_or_default();
                    let old_pos =
                        (old_letter.chars().next().unwrap_or('A') as usize) - ('A' as usize);
                    let new_pos = idx.iter().position(|&j| j == old_pos).unwrap_or(0);
                    vec![((b'A' + new_pos as u8) as char).to_string()]
                }
                _ => idx
                    .iter()
                    .map(|&j| old_correct.get(j).cloned().unwrap_or_else(|| "S".into()))
                    .collect(),
            };
        }
        public.push(PublicQuestion {
            id: pid,
            part: q.part,
            kind: q.kind,
            text: q.text.clone(),
            choices: q.choices.clone(),
            points: if q.kind == QuestionKind::TrueFalse {
                q.part_points.last().copied().unwrap_or(0.0)
            } else if q.kind == QuestionKind::Essay && q.essay_points > 0.0 {
                q.essay_points
            } else {
                q.points
            },
            essay_kind: q.essay_kind,
        });
        q.id = pid;
        key.insert(pid, q);
    }
    (public, key)
}

// ---------------------------------------------------------------- scoring

pub fn normalize_short(s: &str) -> String {
    s.trim()
        .replace(',', ".")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

/// Chuẩn hóa/kiểm tra đáp án học sinh gửi lên trước khi chấm/lưu.
/// Từ chối câu trùng, câu không thuộc đề, định dạng sai và chuỗi quá dài,
/// để client sửa đổi không thể cộng điểm nhiều lần hoặc làm phình bộ nhớ.
pub fn sanitize_answers(
    key: &BTreeMap<usize, Question>,
    answers: &[Answer],
) -> Result<Vec<Answer>, String> {
    if answers.len() > key.len().max(1) {
        return Err("Số đáp án vượt quá số câu trong đề.".into());
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(answers.len());
    for a in answers {
        let Some(q) = key.get(&a.question_id) else {
            return Err(format!(
                "Đáp án cho câu {} không thuộc đề đã phát.",
                a.question_id
            ));
        };
        if !seen.insert(a.question_id) {
            return Err(format!("Đáp án câu {} bị gửi trùng.", a.question_id));
        }
        let max_values = match q.kind {
            QuestionKind::TrueFalse => 4,
            _ => 1,
        };
        if a.values.len() > max_values {
            return Err(format!(
                "Đáp án câu {} có quá nhiều giá trị.",
                a.question_id
            ));
        }
        let max_len = match q.kind {
            QuestionKind::Single | QuestionKind::TrueFalse => 8,
            QuestionKind::Short => 500,
            QuestionKind::Essay => 28 * 1024 * 1024,
        };
        if a.values.iter().any(|v| v.len() > max_len) {
            return Err(format!("Đáp án câu {} quá dài.", a.question_id));
        }
        match q.kind {
            QuestionKind::Single => {
                if let Some(v) = a.values.first() {
                    let v = v.trim().to_uppercase();
                    if !v.is_empty() && !matches!(v.as_str(), "A" | "B" | "C" | "D") {
                        return Err(format!(
                            "Đáp án câu {} phải là A, B, C hoặc D.",
                            a.question_id
                        ));
                    }
                }
            }
            QuestionKind::TrueFalse => {
                for v in &a.values {
                    let v = v.trim().to_uppercase();
                    if !v.is_empty() && v != "Đ" && v != "S" {
                        return Err(format!("Đáp án câu {} phải là Đ hoặc S.", a.question_id));
                    }
                }
            }
            _ => {}
        }
        out.push(a.clone());
    }
    Ok(out)
}

/// Hạn nộp phía Server: start + duration + grace; thu bài sớm (collect_at)
/// rút ngắn hạn thành collect_at + grace. Giáo viên mở lại (reopened)
/// bỏ qua hạn nhưng vẫn phải đã phát đề.
pub fn submission_deadline(
    start_at_unix: u64,
    duration_secs: u64,
    grace_secs: u64,
    collect_at_unix: Option<u64>,
) -> u64 {
    let normal = start_at_unix
        .saturating_add(duration_secs)
        .saturating_add(grace_secs);
    match collect_at_unix {
        Some(c) => normal.min(c.saturating_add(grace_secs)),
        None => normal,
    }
}

pub fn score(key: &BTreeMap<usize, Question>, answers: &[Answer]) -> Score {
    let mut sc = Score::default();
    let mut seen = std::collections::HashSet::new();
    for a in answers {
        if !seen.insert(a.question_id) {
            continue;
        }
        let Some(q) = key.get(&a.question_id) else {
            continue;
        };
        let pts = match q.kind {
            QuestionKind::Single => {
                let got = a
                    .values
                    .first()
                    .map(|s| s.trim().to_uppercase())
                    .unwrap_or_default();
                if !got.is_empty() && Some(&got) == q.correct.first() {
                    q.points
                } else {
                    0.0
                }
            }
            QuestionKind::TrueFalse => {
                let mut n = 0usize;
                for (i, want) in q.correct.iter().enumerate() {
                    if a.values.get(i).map(|s| s.trim().to_uppercase()).as_deref()
                        == Some(want.as_str())
                    {
                        n += 1;
                    }
                }
                if n == 0 {
                    0.0
                } else {
                    q.part_points.get(n - 1).copied().unwrap_or(0.0)
                }
            }
            QuestionKind::Short => {
                let got = a.values.first().cloned().unwrap_or_default();
                let want = q.correct.first().cloned().unwrap_or_default();
                if short_answer_matches(q.short_mode, &got, &want) {
                    q.points
                } else {
                    0.0
                }
            }
            QuestionKind::Essay => 0.0,
        };
        match q.part {
            1 => sc.part1 += pts,
            2 => sc.part2 += pts,
            3 => sc.part3 += pts,
            _ => {}
        }
    }
    sc.total = round2(sc.part1 + sc.part2 + sc.part3 + sc.essay);
    sc.part1 = round2(sc.part1);
    sc.part2 = round2(sc.part2);
    sc.part3 = round2(sc.part3);
    sc.essay = round2(sc.essay);
    sc
}

// ---------------------------------------------------------------- crypto / protocol

/// Khóa phòng suy bằng PBKDF2-HMAC-SHA256 (50.000 vòng) để việc dò mã
/// phòng ngắn từ gói tin bắt được tốn kém hơn SHA256 một vòng.
pub fn room_key(room_code: &str) -> [u8; 32] {
    let password = room_code.trim().as_bytes();
    let salt = b"TN3|room-code";
    let mut out = [0u8; 32];
    // PBKDF2 block 1 (đủ 32 byte = đúng một block HMAC-SHA256).
    let mut msg = salt.to_vec();
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &msg);
    out.copy_from_slice(&u);
    for _ in 1..50_000 {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    hex(&mac.finalize().into_bytes())
}

pub fn verify_hmac(key: &[u8], msg: &[u8], expected_hex: &str) -> bool {
    let got = hmac_hex(key, msg);
    // constant-time-ish compare
    got.len() == expected_hex.len()
        && got
            .bytes()
            .zip(expected_hex.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_hex(n: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    hex(&buf)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnswerKeyItem {
    pub question_id: usize,
    pub part: u8,
    pub correct: Vec<String>,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("Dữ liệu base64 không hợp lệ.".into()),
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("Dữ liệu base64 không hợp lệ.".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 2 {
            return Err("Dữ liệu base64 không hợp lệ.".into());
        }
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' { 0 } else { val(c)? };
            n |= v << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        stt: String,
        name: String,
        class: String,
    },
    Submit {
        #[serde(default)]
        submission_id: String,
        answers: Vec<Answer>,
    },
    /// Xin xem đáp án: Server chỉ trả sau khi giáo viên kết thúc buổi thi
    /// và mật khẩu khớp [MẬT KHẨU] trong đề.
    RequestAnswers {
        password: String,
    },
    Ping,
    /// ACK sau khi client dọn file tạm theo lệnh CleanTemp của server:
    /// `removed` là số file đã xóa trong thư mục dữ liệu của chính app.
    Cleaned {
        #[serde(default)]
        removed: usize,
    },
    /// Message từ client bản mới hơn mà server này chưa biết: bỏ qua frame
    /// (sau khi đã kiểm HMAC/chống replay), KHÔNG ngắt kết nối, để
    /// client/server cũ-mới vẫn nói chuyện được với nhau.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Welcome {
        session: String,
    },
    Exam {
        questions: Vec<PublicQuestion>,
        duration_secs: u64,
        start_at_unix: u64,
    },
    CollectNow,
    Result {
        score: Score,
    },
    Answers {
        items: Vec<AnswerKeyItem>,
    },
    /// Giáo viên mở lại bài cho học sinh này nộp lại.
    Reopened,
    Error {
        message: String,
    },
    Pong,
    /// Lệnh dọn file rác trên máy học sinh: client chỉ xóa autosave.json
    /// và *.tmp trong thư mục dữ liệu của chính app, rồi ACK bằng
    /// ClientMsg::Cleaned. Client cũ không biết lệnh này sẽ bỏ qua frame.
    CleanTemp,
    /// Message từ server bản mới hơn mà client này chưa biết: bỏ qua frame
    /// (sau khi đã kiểm HMAC/chống replay), KHÔNG ngắt kết nối.
    #[serde(other)]
    Unknown,
}

/// One encrypted+authenticated frame (protocol v2): ChaCha20-Poly1305
/// over the JSON payload, random 12-byte nonce prepended to the
/// ciphertext, counter bound as associated data. `payload` on the wire
/// is base64(nonce || ciphertext) — never plaintext. `mac` is kept for
/// struct compatibility and left empty (AEAD tag is inside ciphertext).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Frame {
    #[serde(default)]
    pub v: u32,
    pub counter: u64,
    pub payload: String,
    #[serde(default)]
    pub mac: String,
}

pub fn seal(key: &[u8], counter: u64, payload: &str) -> Frame {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use rand::RngCore;
    let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key[..32.min(key.len())])
        .expect("32-byte key");
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = counter.to_be_bytes();
    let ct = cipher
        .encrypt(
            chacha20poly1305::Nonce::from_slice(&nonce),
            Payload {
                msg: payload.as_bytes(),
                aad: &aad,
            },
        )
        .expect("encrypt frame");
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&ct);
    Frame {
        v: PROTOCOL_VERSION,
        counter,
        payload: base64_encode(&blob),
        mac: String::new(),
    }
}

pub fn open(key: &[u8], frame: &Frame, last_counter: u64) -> Option<String> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    if frame.v != PROTOCOL_VERSION {
        return None;
    }
    if frame.counter <= last_counter {
        return None;
    } // replay
    let blob = base64_decode(&frame.payload).ok()?;
    if blob.len() <= 12 + 16 {
        return None;
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher =
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(&key[..32.min(key.len())]).ok()?;
    let aad = frame.counter.to_be_bytes();
    let pt = cipher
        .decrypt(
            chacha20poly1305::Nonce::from_slice(nonce),
            Payload { msg: ct, aad: &aad },
        )
        .ok()?;
    String::from_utf8(pt).ok()
}

pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let data = serde_json::to_vec(frame).unwrap();
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(&data)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    read_frame_limited(r, MAX_FRAME)
}

pub fn read_frame_limited<R: Read>(r: &mut R, max_len: usize) -> io::Result<Frame> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut data = vec![0u8; n];
    r.read_exact(&mut data)?;
    serde_json::from_slice(&data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Discovery datagram (UDP broadcast). The room code itself never travels;
/// only an HMAC proof over a fresh nonce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discover {
    pub nonce: String,
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverReply {
    pub tcp_port: u16,
    pub proof: String,
}

pub fn discover_proof(key: &[u8], nonce: &str) -> String {
    hmac_hex(key, format!("discover|{nonce}").as_bytes())
}
pub fn discover_reply_proof(key: &[u8], nonce: &str) -> String {
    hmac_hex(key, format!("server|{nonce}").as_bytes())
}

/// Session key derived after handshake.
pub fn session_key(room_key: &[u8; 32], session: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(room_key);
    h.update(b"|session|");
    h.update(session.as_bytes());
    h.finalize().into()
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_exam() -> Exam {
        let q = |id: usize,
                 part: u8,
                 kind: QuestionKind,
                 text: &str,
                 choices: Vec<&str>,
                 correct: Vec<&str>| Question {
            id,
            part,
            section: "Bài 1".into(),
            kind,
            text: text.into(),
            choices: choices.into_iter().map(|c| c.into()).collect(),
            correct: correct.into_iter().map(|c| c.into()).collect(),
            points: 0.25,
            part_points: vec![0.1, 0.25, 0.5, 1.0],
            short_mode: ShortMode::default(),
            essay_kind: EssayKind::default(),
            tests: Vec::new(),
            essay_points: 0.0,
        };
        Exam {
            questions: vec![
                q(
                    1,
                    1,
                    QuestionKind::Single,
                    "1 + 1 bằng mấy?",
                    vec!["1", "2", "3", "4"],
                    vec!["B"],
                ),
                q(
                    2,
                    2,
                    QuestionKind::TrueFalse,
                    "Xét tính đúng sai.",
                    vec!["Ý a", "Ý b", "Ý c", "Ý d"],
                    vec!["Đ", "S", "Đ", "S"],
                ),
                q(3, 3, QuestionKind::Short, "Tính 6 × 7.", vec![], vec!["42"]),
                q(
                    4,
                    3,
                    QuestionKind::Short,
                    "Thủ đô Việt Nam?",
                    vec![],
                    vec!["Hà Nội"],
                ),
                q(
                    5,
                    4,
                    QuestionKind::Essay,
                    "Trình bày thuật toán sắp xếp.",
                    vec![],
                    vec![],
                ),
            ],
            answer_password: "12034".into(),
            pick: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    fn sample_docx() -> Vec<u8> {
        // Fixture sinh ngay trong test bằng export_docx theo cú pháp cũ,
        // không phụ thuộc file đề mẫu ngoài repo.
        export_docx(&sample_exam()).expect("export sample")
    }

    #[test]
    fn parse_sample() {
        let bytes = sample_docx();
        let exam = parse_exam_docx(&bytes).expect("parse");
        assert_eq!(exam.questions.len(), 5);
        assert_eq!(exam.answer_password, "12034");
        let (public, key) = make_paper(&exam, 42);
        assert_eq!(public.len(), 5);
        let answers: Vec<Answer> = key
            .values()
            .map(|q| Answer {
                question_id: q.id,
                values: q.correct.clone(),
            })
            .collect();
        let sc = score(&key, &answers);
        assert!(sc.total > 0.0, "score {sc:?}");
    }

    #[test]
    fn export_roundtrip() {
        let bytes = sample_docx();
        let exam = parse_exam_docx(&bytes).expect("parse");
        assert!(
            validate_exam(&exam).is_empty(),
            "{:?}",
            validate_exam(&exam)
        );
        let exported = export_docx(&exam).expect("export");
        let again = parse_exam_docx(&exported).expect("reparse");
        assert_eq!(again.questions.len(), exam.questions.len());
        assert_eq!(again.answer_password, exam.answer_password);
        for (a, b) in exam.questions.iter().zip(again.questions.iter()) {
            assert_eq!(a.correct, b.correct, "câu {}", a.id);
            assert_eq!(a.choices.len(), b.choices.len());
        }
    }

    #[test]
    fn duplicate_answers_do_not_double_score() {
        let exam = sample_exam();
        let (_public, key) = make_paper(&exam, 7);
        let one: Vec<Answer> = key
            .values()
            .map(|q| Answer {
                question_id: q.id,
                values: q.correct.clone(),
            })
            .collect();
        let mut many = one.clone();
        for _ in 0..9 {
            many.extend(one.iter().cloned());
        }
        assert_eq!(score(&key, &one).total, score(&key, &many).total);
        assert!(sanitize_answers(&key, &many).is_err());
        let unknown = vec![Answer {
            question_id: 9999,
            values: vec!["A".into()],
        }];
        assert!(sanitize_answers(&key, &unknown).is_err());
        assert!(sanitize_answers(&key, &one).is_ok());
    }

    #[test]
    fn office_file_validation_rejects_fakes() {
        let docx = sample_docx();
        assert_eq!(
            validate_office_file(EssayKind::WordFile, "bai.docx", &docx).unwrap(),
            "docx"
        );
        assert!(validate_office_file(EssayKind::WordFile, "bai.exe", &docx).is_err());
        assert!(validate_office_file(EssayKind::WordFile, "bai.docx", b"MZ fake exe").is_err());
        assert!(validate_office_file(EssayKind::ExcelFile, "bai.xlsx", &docx).is_err());
        assert!(validate_office_file(EssayKind::WordFile, "../../bai.docx", &docx).is_ok());
    }

    #[test]
    fn submission_deadline_rules() {
        assert_eq!(submission_deadline(1000, 2700, 60, None), 3760);
        assert_eq!(submission_deadline(1000, 2700, 60, Some(2000)), 2060);
        assert_eq!(submission_deadline(1000, 2700, 60, Some(9999)), 3760);
    }

    #[test]
    fn frame_is_encrypted_not_plaintext() {
        let key = room_key("PhongTH");
        let f = seal(&key, 1, "{\"type\":\"hello\",\"name\":\"Nguyen Van An\"}");
        assert!(!f.payload.contains("Nguyen"));
        assert!(!f.payload.contains("hello"));
        assert_eq!(
            open(&key, &f, 0).unwrap(),
            "{\"type\":\"hello\",\"name\":\"Nguyen Van An\"}"
        );
    }

    #[test]
    fn frame_replay_rejected() {
        let key = room_key("PhongTH");
        let f = seal(&key, 1, "hello");
        assert!(open(&key, &f, 0).is_some());
        assert!(open(&key, &f, 1).is_none());
        let bad = seal(&room_key("sai"), 2, "hello");
        assert!(open(&key, &bad, 1).is_none());
    }

    #[test]
    fn clean_temp_messages_roundtrip_and_unknown_skipped() {
        // Lệnh dọn file rác + ACK: serialize đúng dạng tag snake_case.
        let cmd = serde_json::to_string(&ServerMsg::CleanTemp).unwrap();
        assert_eq!(cmd, r#"{"type":"clean_temp"}"#);
        assert!(matches!(
            serde_json::from_str::<ServerMsg>(&cmd),
            Ok(ServerMsg::CleanTemp)
        ));
        let ack = serde_json::to_string(&ClientMsg::Cleaned { removed: 3 }).unwrap();
        assert_eq!(ack, r#"{"type":"cleaned","removed":3}"#);
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(&ack),
            Ok(ClientMsg::Cleaned { removed: 3 })
        ));
        // ACK thiếu trường removed vẫn đọc được (mặc định 0).
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(r#"{"type":"cleaned"}"#),
            Ok(ClientMsg::Cleaned { removed: 0 })
        ));
        // Message lạ từ bản mới hơn -> Unknown để phía nhận bỏ qua frame,
        // không ngắt kết nối (tương thích cũ-mới cả hai chiều).
        assert!(matches!(
            serde_json::from_str::<ServerMsg>(r#"{"type":"lenh_tuong_lai","x":1}"#),
            Ok(ServerMsg::Unknown)
        ));
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(r#"{"type":"bao_cao_tuong_lai"}"#),
            Ok(ClientMsg::Unknown)
        ));
        // Message cũ vẫn đọc như cũ.
        assert!(matches!(
            serde_json::from_str::<ClientMsg>(r#"{"type":"ping"}"#),
            Ok(ClientMsg::Ping)
        ));
        assert!(matches!(
            serde_json::from_str::<ServerMsg>(r#"{"type":"collect_now"}"#),
            Ok(ServerMsg::CollectNow)
        ));
    }

    fn q_short(mode: ShortMode, want: &str) -> Question {
        Question {
            id: 1,
            part: 3,
            section: String::new(),
            kind: QuestionKind::Short,
            text: "x".into(),
            choices: vec![],
            correct: vec![want.into()],
            points: 0.5,
            part_points: vec![],
            short_mode: mode,
            essay_kind: EssayKind::Text,
            tests: vec![],
            essay_points: 0.0,
        }
    }

    #[test]
    fn short_strict_vs_flexible() {
        // Strict: cách cũ, 42.0 != 42, một đáp án duy nhất
        assert!(short_answer_matches(ShortMode::Strict, " 1,5 ", "1.5"));
        assert!(!short_answer_matches(ShortMode::Strict, "42.0", "42"));
        assert!(!short_answer_matches(
            ShortMode::Strict,
            "went",
            "goes | went"
        ));
        // Flexible: dung sai số, nhiều đáp án, hoa thường, dấu câu cuối
        assert!(short_answer_matches(ShortMode::Flexible, "42.0", "42"));
        assert!(short_answer_matches(ShortMode::Flexible, "42,00", "42"));
        assert!(short_answer_matches(
            ShortMode::Flexible,
            "Went.",
            "goes | went"
        ));
        assert!(short_answer_matches(
            ShortMode::Flexible,
            "tong  =  15.0",
            "Tong = 15"
        ));
        assert!(!short_answer_matches(ShortMode::Flexible, "43", "42"));
        assert!(!short_answer_matches(ShortMode::Flexible, "", "42"));
        // score() tôn trọng chế độ
        let mut key = BTreeMap::new();
        key.insert(1, q_short(ShortMode::Flexible, "goes | went"));
        let sc = score(
            &key,
            &[Answer {
                question_id: 1,
                values: vec!["WENT".into()],
            }],
        );
        assert_eq!(sc.part3, 0.5);
    }

    #[test]
    fn run_tests_python() {
        if !sandbox_available() || find_program(&["python3"]).is_none() {
            // Không sandbox thì phải từ chối chạy, không chạy trực tiếp.
            let mut q = q_short(ShortMode::Flexible, "");
            q.part = 4;
            q.kind = QuestionKind::Essay;
            q.essay_kind = EssayKind::Python;
            q.tests = vec![TestCase {
                input: "".into(),
                expected: "1".into(),
            }];
            let r = run_tests(
                &q,
                "print(1)
",
            );
            assert!(r.iter().all(|t| !t.passed));
            return;
        }
        let mut q = q_short(ShortMode::Flexible, "");
        q.part = 4;
        q.kind = QuestionKind::Essay;
        q.essay_kind = EssayKind::Python;
        q.essay_points = 2.0;
        q.tests = vec![
            TestCase {
                input: "3 4\n".into(),
                expected: "7".into(),
            },
            TestCase {
                input: "10 20\n".into(),
                expected: "30".into(),
            },
        ];
        let ok = run_tests(&q, "a,b=map(int,input().split())\nprint(a+b)\n");
        assert!(ok.iter().all(|r| r.passed), "{ok:?}");
        assert_eq!(essay_test_score(&q, &ok), 2.0);
        // sai kết quả
        let wrong = run_tests(&q, "print(0)\n");
        assert!(wrong.iter().all(|r| !r.passed && r.error.is_some()));
        // sai cú pháp: error chỉ chỗ sai
        let syntax = run_tests(&q, "if True print(1)\n");
        assert!(syntax.iter().all(|r| !r.passed));
        assert!(
            syntax[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("SyntaxError"),
            "{syntax:?}"
        );
        // loại không phải mã: không chạy test
        q.essay_kind = EssayKind::WordFile;
        assert!(run_tests(&q, "x").is_empty());
    }

    #[test]
    fn sandbox_blocks_host_access_and_network() {
        if !sandbox_available() || find_program(&["python3"]).is_none() {
            return;
        }
        let mut q = q_short(ShortMode::Flexible, "");
        q.part = 4;
        q.kind = QuestionKind::Essay;
        q.essay_kind = EssayKind::Python;
        q.essay_points = 1.0;
        q.tests = vec![TestCase {
            input: "".into(),
            expected: "BLOCKED".into(),
        }];
        // Đọc file hệ thống ngoài sandbox + kết nối mạng đều phải thất bại.
        let code = "import socket\n\
            ok = True\n\
            try:\n    open('/etc/passwd').read()\n    ok = False\nexcept Exception:\n    pass\n\
            try:\n    socket.create_connection(('1.1.1.1', 80), timeout=2)\n    ok = False\nexcept Exception:\n    pass\n\
            print('BLOCKED' if ok else 'LEAKED')\n";
        let r = run_tests(&q, code);
        assert!(r.iter().all(|t| t.passed), "{r:?}");
        // Vòng lặp vô hạn bị timeout, không treo test suite.
        let r = run_tests(&q, "while True:\n    pass\n");
        assert!(r.iter().all(|t| !t.passed));
    }

    #[test]
    fn docx_annotations_roundtrip() {
        let mut short = q_short(ShortMode::Strict, "42");
        short.section = "Bài 1".into();
        let mut essay = q_short(ShortMode::Flexible, "");
        essay.id = 2;
        essay.part = 4;
        essay.kind = QuestionKind::Essay;
        essay.section = "Bài 1".into();
        essay.text = "Viết chương trình tính tổng".into();
        essay.essay_kind = EssayKind::Python;
        essay.essay_points = 2.0;
        essay.tests = vec![TestCase {
            input: "3 4".into(),
            expected: "7".into(),
        }];
        let exam = Exam {
            questions: vec![short, essay],
            answer_password: String::new(),
            pick: BTreeMap::new(),
            warnings: vec![],
        };
        let bytes = export_docx(&exam).expect("export");
        let again = parse_exam_docx(&bytes).expect("reparse");
        assert_eq!(again.questions[0].short_mode, ShortMode::Strict);
        assert_eq!(again.questions[1].essay_kind, EssayKind::Python);
        assert_eq!(again.questions[1].essay_points, 2.0);
        assert_eq!(again.questions[1].tests.len(), 1);
        assert_eq!(again.questions[1].tests[0].input, "3 4");
        assert_eq!(again.questions[1].tests[0].expected, "7");
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_short(" 1,5 "), normalize_short("1.5"));
        assert_ne!(normalize_short("1.0"), normalize_short("1"));
    }
}

// ---------------------------------------------------------------- validate / export

/// Validate an exam (from the editor or imported .docx). Returns a list of
/// human-readable problems in Vietnamese; empty = valid.
pub fn validate_exam(exam: &Exam) -> Vec<String> {
    let mut errs = Vec::new();
    if exam.questions.is_empty() {
        errs.push("Đề chưa có câu hỏi nào.".to_string());
        return errs;
    }
    for (i, q) in exam.questions.iter().enumerate() {
        let label = format!("Phần {} câu {}", q.part, i + 1);
        if !(1..=4).contains(&q.part) {
            errs.push(format!("{label}: phần phải từ 1 đến 4."));
        }
        if q.text.trim().is_empty() {
            errs.push(format!("{label}: nội dung câu hỏi trống."));
        }
        match q.kind {
            QuestionKind::Single => {
                if q.choices.len() != 4 {
                    errs.push(format!(
                        "{label}: cần đúng 4 lựa chọn A-D, hiện có {}.",
                        q.choices.len()
                    ));
                }
                if q.choices.iter().any(|c| c.trim().is_empty()) {
                    errs.push(format!("{label}: có lựa chọn trống."));
                }
                match q.correct.first().map(|s| s.as_str()) {
                    Some("A" | "B" | "C" | "D") => {}
                    _ => errs.push(format!("{label}: chưa chọn đáp án đúng (A-D).")),
                }
                if q.points <= 0.0 {
                    errs.push(format!("{label}: điểm mỗi câu phải lớn hơn 0."));
                }
            }
            QuestionKind::TrueFalse => {
                if q.choices.len() != 4 {
                    errs.push(format!(
                        "{label}: cần đúng 4 ý a-d, hiện có {}.",
                        q.choices.len()
                    ));
                }
                if q.correct.len() != 4 || q.correct.iter().any(|c| c != "Đ" && c != "S") {
                    errs.push(format!("{label}: chưa đánh dấu Đúng/Sai đủ 4 ý."));
                }
                if q.part_points.is_empty() || q.part_points.iter().any(|p| *p <= 0.0) {
                    errs.push(format!("{label}: thang điểm mỗi ý đúng chưa hợp lệ."));
                }
            }
            QuestionKind::Short => {
                if q.correct
                    .first()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    errs.push(format!("{label}: chưa nhập đáp án trả lời ngắn (ĐA:)."));
                }
                if q.points <= 0.0 {
                    errs.push(format!("{label}: điểm mỗi câu phải lớn hơn 0."));
                }
            }
            QuestionKind::Essay => {}
        }
    }
    for (key, n) in &exam.pick {
        let available = exam
            .questions
            .iter()
            .filter(|q| format!("{}::{}", q.part, q.section) == *key)
            .count();
        if *n > available {
            errs.push(format!(
                "Bài '{key}': chọn {n} câu nhưng chỉ có {available} câu."
            ));
        }
    }
    errs
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn para_xml(text: &str, underline_first: bool) -> String {
    if underline_first && !text.is_empty() {
        let mut chars = text.chars();
        let first = chars.next().unwrap();
        let rest: String = chars.collect();
        format!(
            "<w:p><w:r><w:rPr><w:u w:val=\"single\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
            xml_escape(&first.to_string()), xml_escape(&rest)
        )
    } else {
        format!(
            "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
            xml_escape(text)
        )
    }
}

/// Export an exam to .docx in the legacy syntax, so it can be re-imported
/// here or opened/edited in Word. Correct answers are underlined letters.
pub fn export_docx(exam: &Exam) -> Result<Vec<u8>, String> {
    let mut body = String::new();
    let mut cur_part = 0u8;
    let mut cur_section = String::new();
    let mut qnum = 0usize;
    // group order: part, then section as first seen
    let mut questions: Vec<&Question> = exam.questions.iter().collect();
    questions.sort_by_key(|q| q.part);
    for q in questions {
        if q.part != cur_part {
            cur_part = q.part;
            cur_section.clear();
            qnum = 0;
            body.push_str(&para_xml(&format!("[PHẦN] {}", q.part), false));
            match q.kind {
                QuestionKind::TrueFalse => {
                    let pts: Vec<String> = q.part_points.iter().map(|p| fmt_num(*p)).collect();
                    body.push_str(&para_xml(
                        &format!("Số điểm mỗi ý đúng: {}", pts.join(" ")),
                        false,
                    ));
                }
                QuestionKind::Essay => {}
                _ => body.push_str(&para_xml(
                    &format!("Số điểm mỗi câu đúng: {}", fmt_num(q.points)),
                    false,
                )),
            }
        }
        if q.section != cur_section {
            cur_section = q.section.clone();
            let key = format!("{}::{}", q.part, q.section);
            let suffix = exam
                .pick
                .get(&key)
                .map(|n| format!(": {n} câu"))
                .unwrap_or_default();
            let name = if cur_section.is_empty() {
                "Bài 1".to_string()
            } else {
                cur_section.clone()
            };
            // section may already end with ": N câu" from import; avoid duplicating
            let line = if name.to_lowercase().contains("câu") && suffix.is_empty() {
                format!("[BÀI] {name}")
            } else {
                format!("[BÀI] {name}{suffix}")
            };
            body.push_str(&para_xml(&line, false));
        }
        qnum += 1;
        for (i, line) in q.text.lines().enumerate() {
            if i == 0 {
                body.push_str(&para_xml(&format!("Câu {qnum}. {line}"), false));
            } else {
                body.push_str(&para_xml(line, false));
            }
        }
        // Chú thích máy đọc được (chỉ ghi khi khác mặc định / có dữ liệu).
        if q.kind == QuestionKind::Short && q.short_mode == ShortMode::Strict {
            body.push_str(&para_xml("[CHẾ ĐỘ] nghiêm-ngặt", false));
        }
        if q.kind == QuestionKind::Essay {
            let lang = match q.essay_kind {
                EssayKind::Text => None,
                EssayKind::Python => Some("python"),
                EssayKind::Cpp => Some("c++"),
                EssayKind::Html => Some("html"),
                EssayKind::WordFile => Some("word"),
                EssayKind::ExcelFile => Some("excel"),
                EssayKind::PowerPointFile => Some("powerpoint"),
            };
            if let Some(lang) = lang {
                body.push_str(&para_xml(&format!("[NGÔN NGỮ] {lang}"), false));
            }
            if q.essay_points > 0.0 {
                body.push_str(&para_xml(
                    &format!("[ĐIỂM TỰ LUẬN] {}", fmt_num(q.essay_points)),
                    false,
                ));
            }
            for tc in &q.tests {
                body.push_str(&para_xml(
                    &format!(
                        "[TEST] {} => {}",
                        escape_test(&tc.input),
                        escape_test(&tc.expected)
                    ),
                    false,
                ));
            }
        }
        match q.kind {
            QuestionKind::Single => {
                for (i, choice) in q.choices.iter().enumerate() {
                    let letter = (b'A' + i as u8) as char;
                    let correct =
                        q.correct.first().map(|s| s.as_str()) == Some(&letter.to_string());
                    body.push_str(&para_xml(&format!("{letter}. {choice}"), correct));
                }
            }
            QuestionKind::TrueFalse => {
                for (i, choice) in q.choices.iter().enumerate() {
                    let letter = (b'a' + i as u8) as char;
                    let correct = q.correct.get(i).map(|s| s.as_str()) == Some("Đ");
                    body.push_str(&para_xml(&format!("{letter}) {choice}"), correct));
                }
            }
            QuestionKind::Short => {
                let ans = q.correct.first().cloned().unwrap_or_default();
                body.push_str(&para_xml(&format!("ĐA: {ans}"), false));
            }
            QuestionKind::Essay => {}
        }
    }
    if !exam.answer_password.is_empty() {
        body.push_str(&para_xml(
            &format!("[MẬT KHẨU] {}", exam.answer_password),
            false,
        ));
    }
    let document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>{body}</w:body></w:document>"
    );
    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>";
    let mut out = io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut out);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in [
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", rels),
            ("word/document.xml", document.as_str()),
        ] {
            zip.start_file(name, opts).map_err(|e| e.to_string())?;
            zip.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;
    }
    Ok(out.into_inner())
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

// ---------------------------------------------------------------- short flexible

fn parse_number_token(s: &str) -> Option<f64> {
    let t = s.trim().trim_end_matches(['.', ',', ';', ':', '!', '?']);
    if t.is_empty() || !t.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    // chỉ nhận dạng số thuần: dấu, chữ số, một dấu thập phân phẩy/chấm
    let norm = t.replace(',', ".");
    if norm.chars().filter(|c| *c == '.').count() > 1 {
        return None;
    }
    if !norm
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+'))
    {
        return None;
    }
    norm.parse::<f64>().ok()
}

fn flexible_tokens(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split_whitespace()
        .map(|tok| tok.trim_end_matches(['.', '!', '?', ';', ':']).to_string())
        .filter(|tok| !tok.is_empty())
        .collect()
}

fn flexible_eq(got: &str, want: &str) -> bool {
    // số thuần: dung sai (42 = 42.0 = 42,00)
    if let (Some(a), Some(b)) = (
        parse_number_token(got.trim()),
        parse_number_token(want.trim()),
    ) {
        return (a - b).abs() <= 1e-9 * (1.0 + b.abs());
    }
    let gt = flexible_tokens(got);
    let wt = flexible_tokens(want);
    if gt.len() != wt.len() {
        return false;
    }
    gt.iter().zip(wt.iter()).all(
        |(g, w)| match (parse_number_token(g), parse_number_token(w)) {
            (Some(a), Some(b)) => (a - b).abs() <= 1e-9 * (1.0 + b.abs()),
            _ => g == w,
        },
    )
}

/// Đáp án trả lời ngắn có khớp không, theo chế độ giáo viên chọn.
/// Flexible: `want_spec` có thể khai nhiều phương án cách nhau `|`.
pub fn short_answer_matches(mode: ShortMode, got: &str, want_spec: &str) -> bool {
    if got.trim().is_empty() || want_spec.trim().is_empty() {
        return false;
    }
    match mode {
        ShortMode::Strict => normalize_short(got) == normalize_short(want_spec),
        ShortMode::Flexible => want_spec.split('|').any(|alt| flexible_eq(got, alt.trim())),
    }
}

/// So kết quả chạy chương trình với kết quả mong đợi, linh hoạt:
/// bỏ khoảng trắng/dòng trống thừa, dung sai số từng token.
pub fn output_matches(actual: &str, expected: &str) -> bool {
    flexible_eq(actual, expected)
}

fn escape_test(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "")
}
fn unescape_test(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------- run tests

const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const MAX_OUTPUT: usize = 64 * 1024;

fn find_program(candidates: &[&str]) -> Option<String> {
    // Chỉ tìm file thực thi trong PATH, không chạy thử chương trình lạ.
    let path_var = std::env::var_os("PATH")?;
    for cand in candidates {
        if cand.contains('/') {
            if std::path::Path::new(cand).is_file() {
                return Some(cand.to_string());
            }
            continue;
        }
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Sandbox có sẵn không: Linux + bubblewrap. Không có thì từ chối chạy
/// code học sinh thay vì chạy với quyền giáo viên.
pub fn sandbox_available() -> bool {
    cfg!(target_os = "linux") && find_program(&["bwrap"]).is_some()
}

fn shorten_error(stderr: &str, dir: &std::path::Path) -> String {
    let cleaned = stderr
        .replace(&dir.to_string_lossy().to_string(), "")
        .replace("/work/", "");
    let lines: Vec<&str> = cleaned
        .lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.trim().is_empty())
        .collect();
    let tail = if lines.len() > 6 {
        &lines[lines.len() - 6..]
    } else {
        &lines[..]
    };
    let mut s = tail.join("\n");
    if s.chars().count() > 800 {
        s = s.chars().take(800).collect::<String>() + "…";
    }
    if s.is_empty() {
        "Chương trình kết thúc bất thường.".to_string()
    } else {
        s
    }
}

struct RunOutcome {
    stdout: String,
    stderr: String,
    timed_out: bool,
    success: bool,
}

/// Chạy một lệnh BÊN TRONG bubblewrap: namespace riêng (không mạng),
/// hệ thống chỉ đọc, chỉ thư mục bài làm ghi được tại /work, môi trường
/// sạch, giới hạn CPU/RAM/file/process bằng prlimit nếu có.
/// `argv` là đường dẫn trong sandbox, ví dụ ["/usr/bin/python3", "/work/bai_lam.py"].
fn run_sandboxed(
    argv: &[String],
    dir: &std::path::Path,
    stdin_data: &str,
    timeout: std::time::Duration,
    cpu_secs: u64,
    mem_mb: u64,
) -> RunOutcome {
    use std::process::{Command, Stdio};
    let Some(bwrap) = find_program(&["bwrap"]) else {
        return RunOutcome {
            stdout: String::new(),
            timed_out: false,
            success: false,
            stderr: "Chưa có sandbox (bubblewrap) trên máy này; không chạy code học sinh.".into(),
        };
    };
    let mut cmd = Command::new(&bwrap);
    cmd.args([
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--tmpfs",
        "/tmp",
        "--dev",
        "/dev",
    ]);
    for sys in [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/alternatives",
    ] {
        if std::path::Path::new(sys).exists() {
            cmd.args(["--ro-bind", sys, sys]);
        }
    }
    // ld.so.cache để chương trình biên dịch tìm thư viện động.
    if std::path::Path::new("/etc/ld.so.cache").exists() {
        cmd.args(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"]);
    }
    cmd.arg("--bind").arg(dir).arg("/work");
    cmd.args(["--chdir", "/work", "--"]);
    if let Some(prlimit) = find_program(&["prlimit"]) {
        // prlimit nằm trong /usr/bin nên dùng được trong sandbox.
        let _ = prlimit;
        cmd.args([
            "/usr/bin/prlimit",
            &format!("--cpu={cpu_secs}"),
            &format!("--as={}", mem_mb * 1024 * 1024),
            "--fsize=67108864",
            "--nproc=128",
            "--nofile=128",
            "--",
        ]);
    }
    cmd.args(argv);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return RunOutcome {
                stdout: String::new(),
                timed_out: false,
                success: false,
                stderr: format!("Không khởi động được sandbox: {e}"),
            }
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let data = stdin_data.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(data.as_bytes());
        });
    }
    fn read_capped<T: Read + Send + 'static>(pipe: Option<T>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match p.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < MAX_OUTPUT {
                                buf.extend_from_slice(&chunk[..n.min(MAX_OUTPUT - buf.len())]);
                            }
                        }
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    }
    let out_thread = read_capped(child.stdout.take());
    let err_thread = read_capped(child.stderr.take());
    let start = std::time::Instant::now();
    let (success, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.success(), false),
            Ok(None) => {
                if start.elapsed() > timeout {
                    // Giết bubblewrap: PID namespace sụp, mọi tiến trình con chết theo.
                    let _ = child.kill();
                    let _ = child.wait();
                    break (false, true);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => break (false, false),
        }
    };
    RunOutcome {
        stdout: out_thread.join().unwrap_or_default(),
        stderr: err_thread.join().unwrap_or_default(),
        timed_out,
        success,
    }
}

/// Giới hạn số bài chạy test đồng thời trên máy giáo viên.
struct RunGate;
static RUNNING: (std::sync::Mutex<usize>, std::sync::Condvar) =
    (std::sync::Mutex::new(0), std::sync::Condvar::new());
const MAX_CONCURRENT_RUNS: usize = 2;
impl RunGate {
    fn acquire() -> Self {
        let (lock, cvar) = &RUNNING;
        let mut n = lock.lock().unwrap();
        while *n >= MAX_CONCURRENT_RUNS {
            n = cvar.wait(n).unwrap();
        }
        *n += 1;
        RunGate
    }
}
impl Drop for RunGate {
    fn drop(&mut self) {
        let (lock, cvar) = &RUNNING;
        *lock.lock().unwrap() -= 1;
        cvar.notify_one();
    }
}

/// Chạy bộ test của câu lập trình (Python/C++) trong sandbox bubblewrap.
/// Không có sandbox (Windows/macOS hoặc Linux thiếu bubblewrap) thì mọi
/// test đều failed kèm lý do — tuyệt đối không chạy trực tiếp.
/// Timeout 3 giây/test, output giới hạn, tối đa 2 bài chạy đồng thời.
pub fn run_tests(question: &Question, code: &str) -> Vec<TestResult> {
    if !question.essay_kind.is_code() || question.tests.is_empty() {
        return Vec::new();
    }
    let fail_all = |msg: String| -> Vec<TestResult> {
        question
            .tests
            .iter()
            .map(|tc| TestResult {
                passed: false,
                input: tc.input.clone(),
                expected: tc.expected.clone(),
                actual: String::new(),
                error: Some(msg.clone()),
            })
            .collect()
    };
    if code.len() > 256 * 1024 {
        return fail_all("Bài làm code vượt quá 256 KB.".into());
    }
    if !sandbox_available() {
        return fail_all(
            "Chưa có sandbox an toàn trên máy giáo viên (cần Linux + bubblewrap); \
             bài chưa được chạy tự động, giáo viên tự xem và cho điểm."
                .into(),
        );
    }
    let _gate = RunGate::acquire();
    let dir =
        std::env::temp_dir().join(format!("tn-test-{}-{}", std::process::id(), random_hex(6)));
    if std::fs::create_dir_all(&dir).is_err() {
        return fail_all("Không tạo được thư mục tạm để chạy bài.".into());
    }
    let result = run_tests_in(question, code, &dir, &fail_all);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn run_tests_in(
    question: &Question,
    code: &str,
    dir: &std::path::Path,
    fail_all: &dyn Fn(String) -> Vec<TestResult>,
) -> Vec<TestResult> {
    let argv: Vec<String> = match question.essay_kind {
        EssayKind::Python => {
            if find_program(&["python3"]).is_none() {
                return fail_all("Máy giáo viên chưa cài Python (python3).".into());
            }
            if std::fs::write(dir.join("bai_lam.py"), code).is_err() {
                return fail_all("Không ghi được file bài làm tạm.".into());
            }
            vec!["/usr/bin/python3".into(), "/work/bai_lam.py".into()]
        }
        EssayKind::Cpp => {
            if find_program(&["g++", "c++"]).is_none() {
                return fail_all("Máy giáo viên chưa cài trình biên dịch C++ (g++).".into());
            }
            if std::fs::write(dir.join("bai_lam.cpp"), code).is_err() {
                return fail_all("Không ghi được file bài làm tạm.".into());
            }
            let compile = run_sandboxed(
                &[
                    "/usr/bin/g++".into(),
                    "-std=c++17".into(),
                    "-O2".into(),
                    "/work/bai_lam.cpp".into(),
                    "-o".into(),
                    "/work/bai_lam".into(),
                ],
                dir,
                "",
                std::time::Duration::from_secs(15),
                15,
                1024,
            );
            if compile.timed_out {
                return fail_all("Biên dịch quá lâu (quá 15 giây).".into());
            }
            if !compile.success {
                return fail_all(format!(
                    "Lỗi biên dịch:\n{}",
                    shorten_error(&compile.stderr, dir)
                ));
            }
            vec!["/work/bai_lam".into()]
        }
        _ => return Vec::new(),
    };
    question
        .tests
        .iter()
        .map(|tc| {
            let run = run_sandboxed(&argv, dir, &tc.input, TEST_TIMEOUT, 3, 512);
            if run.timed_out {
                return TestResult {
                    passed: false,
                    input: tc.input.clone(),
                    expected: tc.expected.clone(),
                    actual: run.stdout.trim().to_string(),
                    error: Some("Chạy quá 3 giây (có thể vòng lặp vô hạn).".into()),
                };
            }
            if !run.success {
                return TestResult {
                    passed: false,
                    input: tc.input.clone(),
                    expected: tc.expected.clone(),
                    actual: run.stdout.trim().to_string(),
                    error: Some(shorten_error(&run.stderr, dir)),
                };
            }
            let passed = output_matches(&run.stdout, &tc.expected);
            TestResult {
                passed,
                input: tc.input.clone(),
                expected: tc.expected.clone(),
                actual: run.stdout.trim().to_string(),
                error: if passed {
                    None
                } else {
                    Some(format!(
                        "Kết quả chưa khớp. Mong đợi: {:?}, bài làm in ra: {:?}",
                        tc.expected.trim(),
                        run.stdout.trim()
                    ))
                },
            }
        })
        .collect()
}

/// Điểm tự luận lập trình theo tỉ lệ test qua, trên `essay_points`.
pub fn essay_test_score(question: &Question, results: &[TestResult]) -> f64 {
    if results.is_empty() || question.essay_points <= 0.0 {
        return 0.0;
    }
    let passed = results.iter().filter(|r| r.passed).count() as f64;
    round2(question.essay_points * passed / results.len() as f64)
}
