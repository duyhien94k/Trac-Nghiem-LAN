//! Ngân hàng đề: quét cây thư mục chứa file .docx.
//!
//! Logic lọc cây ([`build_bank_tree`], [`needs_picker`], [`filter_bank_tree`])
//! là hàm thuần trên cây thô [`RawEntry`] để unit test không cần đĩa thật;
//! [`scan_bank_dir`] chỉ đọc thư mục thành cây thô rồi giao cho hàm thuần.
//!
//! Quy tắc hiển thị menu (mục 6–7 đã chốt):
//! - Chỉ hiện file `.docx` (không phân biệt hoa thường), bỏ file tạm Word
//!   `~$*`, bỏ thư mục không có `.docx` ở bất kỳ cấp con nào.
//! - Menu sổ tối đa [`MAX_MENU_DEPTH`] cấp thư mục: thư mục ở cấp đó, hoặc
//!   thư mục có hơn [`MAX_MENU_ITEMS`] mục con, thành mục "Mở bảng chọn…"
//!   mở bảng chọn lớn thay vì sổ submenu tiếp.

use std::path::{Path, PathBuf};

/// Số cấp thư mục tối đa sổ trong menu; thư mục ở cấp này mở bảng chọn.
pub const MAX_MENU_DEPTH: usize = 4;
/// Số mục con tối đa của một thư mục còn sổ submenu được.
pub const MAX_MENU_ITEMS: usize = 30;
/// Chặn quét đệ quy quá sâu (thư mục lồng bất thường / liên kết vòng).
const MAX_SCAN_DEPTH: usize = 64;

/// Một nút trong cây ngân hàng đã lọc: `children = None` là file .docx,
/// `Some(..)` là thư mục (luôn có ít nhất một file .docx ở cấp con nào đó,
/// trừ nút gốc có thể rỗng).
#[derive(Clone, Debug, PartialEq)]
pub struct BankNode {
    pub name: String,
    pub path: PathBuf,
    pub children: Option<Vec<BankNode>>,
}

impl BankNode {
    pub fn is_dir(&self) -> bool {
        self.children.is_some()
    }

    pub fn children(&self) -> &[BankNode] {
        self.children.as_deref().unwrap_or(&[])
    }

    /// Tổng số file .docx trong cây con (kể cả chính nút nếu là file).
    pub fn count_files(&self) -> usize {
        match &self.children {
            None => 1,
            Some(children) => children.iter().map(BankNode::count_files).sum(),
        }
    }
}

/// Cây thô chưa lọc (mọi file/thư mục đọc được), đầu vào của hàm thuần.
#[derive(Clone, Debug)]
pub struct RawEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub children: Vec<RawEntry>,
}

/// File có phải đề .docx hiện được trong ngân hàng không:
/// đuôi .docx (hoa thường đều được), không phải file tạm Word `~$*`.
pub fn is_bank_docx(name: &str) -> bool {
    if name.starts_with("~$") {
        return false;
    }
    Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().eq_ignore_ascii_case("docx"))
        .unwrap_or(false)
}

fn sort_nodes(nodes: &mut [BankNode]) {
    // Thư mục trước, file sau; trong mỗi nhóm xếp theo tên không phân biệt
    // hoa thường để menu ổn định giữa các lần quét.
    nodes.sort_by(|a, b| {
        b.is_dir()
            .cmp(&a.is_dir())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Lọc cây thô thành cây ngân hàng. Trả `None` cho file không phải .docx,
/// file tạm `~$*` và thư mục không chứa .docx nào ở mọi cấp con.
pub fn build_bank_tree(raw: RawEntry) -> Option<BankNode> {
    if !raw.is_dir {
        return is_bank_docx(&raw.name).then_some(BankNode {
            name: raw.name,
            path: raw.path,
            children: None,
        });
    }
    let mut children: Vec<BankNode> = raw
        .children
        .into_iter()
        .filter_map(build_bank_tree)
        .collect();
    if children.is_empty() {
        return None;
    }
    sort_nodes(&mut children);
    Some(BankNode {
        name: raw.name,
        path: raw.path,
        children: Some(children),
    })
}

/// Như [`build_bank_tree`] nhưng nút gốc luôn tồn tại (kể cả khi thư mục
/// ngân hàng rỗng/chưa có .docx) để giao diện còn hiện tên thư mục + menu.
pub fn build_bank_root(raw: RawEntry) -> BankNode {
    let name = raw.name.clone();
    let path = raw.path.clone();
    build_bank_tree(raw).unwrap_or(BankNode {
        name,
        path,
        children: Some(Vec::new()),
    })
}

/// Thư mục ở cấp menu `depth` (cấp 1 = mục trong menu gốc, nút gốc là 0)
/// có phải mở bảng chọn lớn thay vì sổ submenu không: sâu tới cấp tối đa
/// hoặc có quá nhiều mục con. File không bao giờ cần bảng chọn.
pub fn needs_picker(node: &BankNode, depth: usize) -> bool {
    node.is_dir()
        && (depth >= MAX_MENU_DEPTH || node.children().len() > MAX_MENU_ITEMS)
}

/// Lọc cây theo tên (không phân biệt hoa thường) cho ô tìm trong bảng chọn:
/// file khớp tên thì giữ; thư mục khớp tên thì giữ cả cây con; thư mục
/// không khớp chỉ giữ khi còn con khớp. Truy vấn rỗng giữ nguyên cây.
pub fn filter_bank_tree(node: &BankNode, query: &str) -> Option<BankNode> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return Some(node.clone());
    }
    filter_bank_tree_lower(node, &query)
}

fn filter_bank_tree_lower(node: &BankNode, query_lower: &str) -> Option<BankNode> {
    if node.name.to_lowercase().contains(query_lower) {
        return Some(node.clone());
    }
    let children = node.children.as_ref()?;
    let kept: Vec<BankNode> = children
        .iter()
        .filter_map(|c| filter_bank_tree_lower(c, query_lower))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(BankNode {
            name: node.name.clone(),
            path: node.path.clone(),
            children: Some(kept),
        })
    }
}

/// Đọc một thư mục thành cây thô. Thư mục không đọc được bị bỏ qua (coi như
/// rỗng); không đi vào thư mục liên kết tượng trưng (symlink/junction) để
/// tránh vòng lặp vô hạn — file .docx là symlink vẫn hiện.
fn read_raw_dir(path: &Path, depth: usize) -> RawEntry {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut children = Vec::new();
    if depth < MAX_SCAN_DEPTH {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                let child_path = entry.path();
                let child_name = entry.file_name().to_string_lossy().into_owned();
                if file_type.is_dir() {
                    children.push(read_raw_dir(&child_path, depth + 1));
                } else {
                    // File thường hoặc symlink tới file/thư mục: chỉ ghi nhận
                    // như file; build_bank_tree sẽ lọc theo đuôi .docx.
                    children.push(RawEntry {
                        name: child_name,
                        path: child_path,
                        is_dir: false,
                        children: Vec::new(),
                    });
                }
            }
        }
    }
    RawEntry {
        name,
        path: path.to_path_buf(),
        is_dir: true,
        children,
    }
}

/// Quét thư mục ngân hàng thành cây đã lọc. Thư mục không tồn tại/không đọc
/// được cho cây gốc rỗng (không panic) để giao diện báo và cho đổi thư mục.
pub fn scan_bank_dir(root: &Path) -> BankNode {
    build_bank_root(read_raw_dir(root, 0))
}

// ------------------------------------------------------------- config.json

/// Khóa lưu thư mục ngân hàng trong config.json của thư mục dữ liệu.
pub const CONFIG_BANK_DIR_KEY: &str = "bank_dir";

/// Đọc thư mục ngân hàng từ nội dung config.json (None nếu chưa có/không hợp lệ).
pub fn bank_dir_from_config(json: &str) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let dir = value.get(CONFIG_BANK_DIR_KEY)?.as_str()?.trim();
    (!dir.is_empty()).then(|| PathBuf::from(dir))
}

/// Gộp thư mục ngân hàng vào nội dung config.json sẵn có, giữ nguyên mọi
/// khóa khác. Nội dung cũ hỏng/không phải object thì báo lỗi để nơi gọi
/// KHÔNG ghi đè mất dữ liệu khác; chưa có file (None/rỗng) thì tạo mới.
pub fn merge_bank_dir_config(existing: Option<&str>, dir: &Path) -> Result<String, String> {
    let mut root = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => serde_json::Map::new(),
        Some(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(serde_json::Value::Object(map)) => map,
            Ok(_) => {
                return Err(
                    "config.json không phải object JSON, không ghi đè để tránh mất dữ liệu."
                        .into(),
                )
            }
            Err(e) => {
                return Err(format!(
                    "config.json đang hỏng ({e}), không ghi đè để tránh mất dữ liệu."
                ))
            }
        },
    };
    root.insert(
        CONFIG_BANK_DIR_KEY.to_string(),
        serde_json::Value::String(dir.display().to_string()),
    );
    serde_json::to_string_pretty(&serde_json::Value::Object(root))
        .map_err(|e| format!("Không tạo được nội dung config.json: {e}"))
}

// ------------------------------------------------------------ tên file lưu

/// Chuẩn hóa tên giáo viên nhập khi "Lưu đề" thành tên file .docx:
/// tự thêm đuôi .docx (nhập sẵn đuôi cũng không bị lặp), chặn ký tự không
/// dùng được trong tên file và tên bắt đầu `~$` (sẽ bị ẩn khỏi ngân hàng).
pub fn bank_file_name(input: &str) -> Result<String, String> {
    let mut stem = input.trim();
    if stem.len() > 5 {
        if let Some(suffix) = stem.get(stem.len() - 5..) {
            if suffix.eq_ignore_ascii_case(".docx") {
                stem = stem[..stem.len() - 5].trim_end();
            }
        }
    }
    if stem.is_empty() || stem == "." || stem == ".." {
        return Err("Hãy nhập tên đề.".into());
    }
    if stem.starts_with("~$") {
        return Err("Tên đề không được bắt đầu bằng ~$ (Word dùng cho file tạm).".into());
    }
    if let Some(c) = stem
        .chars()
        .find(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(format!("Tên đề không được chứa ký tự '{c}'."));
    }
    Ok(format!("{stem}.docx"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> RawEntry {
        RawEntry {
            name: name.into(),
            path: PathBuf::from(name),
            is_dir: false,
            children: Vec::new(),
        }
    }

    fn dir(name: &str, children: Vec<RawEntry>) -> RawEntry {
        RawEntry {
            name: name.into(),
            path: PathBuf::from(name),
            is_dir: true,
            children,
        }
    }

    fn names(node: &BankNode) -> Vec<&str> {
        node.children().iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn only_docx_files_are_kept() {
        let root = build_bank_root(dir(
            "NganHang",
            vec![
                file("De1.docx"),
                file("De2.DOCX"),
                file("De3.doc"),
                file("ghi-chu.txt"),
                file("bang-diem.xlsx"),
                file("khong-duoi"),
            ],
        ));
        assert_eq!(names(&root), ["De1.docx", "De2.DOCX"]);
        assert_eq!(root.count_files(), 2);
    }

    #[test]
    fn word_temp_files_are_skipped() {
        let root = build_bank_root(dir(
            "NganHang",
            vec![file("~$De1.docx"), file("De1.docx")],
        ));
        assert_eq!(names(&root), ["De1.docx"]);
        assert!(!is_bank_docx("~$De1.docx"));
    }

    #[test]
    fn empty_folders_are_pruned_at_every_level() {
        let root = build_bank_root(dir(
            "NganHang",
            vec![
                dir("Trong", vec![]),
                dir("ChiCoTxt", vec![file("a.txt"), dir("Con", vec![file("b.txt")])]),
                dir(
                    "CoDe",
                    vec![dir("TrongCon", vec![]), file("De.docx")],
                ),
            ],
        ));
        assert_eq!(names(&root), ["CoDe"]);
        assert_eq!(names(&root.children()[0]), ["De.docx"]);
    }

    #[test]
    fn empty_bank_root_still_exists() {
        let root = build_bank_root(dir("NganHang", vec![file("a.txt")]));
        assert!(root.is_dir());
        assert!(root.children().is_empty());
        assert_eq!(root.count_files(), 0);
    }

    #[test]
    fn folders_sort_before_files_by_name() {
        let root = build_bank_root(dir(
            "NganHang",
            vec![
                file("b.docx"),
                dir("Zeta", vec![file("x.docx")]),
                file("A.docx"),
                dir("alpha", vec![file("y.docx")]),
            ],
        ));
        assert_eq!(names(&root), ["alpha", "Zeta", "A.docx", "b.docx"]);
    }

    /// Cây lồng sâu: gốc > Cap1 > Cap2 > Cap3 > Cap4 > Cap5 > De.docx.
    fn deep_tree() -> BankNode {
        build_bank_root(dir(
            "NganHang",
            vec![dir(
                "Cap1",
                vec![dir(
                    "Cap2",
                    vec![dir(
                        "Cap3",
                        vec![dir(
                            "Cap4",
                            vec![dir("Cap5", vec![file("DeSau.docx")])],
                        )],
                    )],
                )],
            )],
        ))
    }

    #[test]
    fn folder_deeper_than_four_levels_needs_picker() {
        let root = deep_tree();
        // Cấp menu: Cap1=1, Cap2=2, Cap3=3 còn sổ submenu;
        // Cap4=4 (file của nó sẽ là cấp menu 5) phải mở bảng chọn.
        let mut node = &root.children()[0];
        for depth in 1..MAX_MENU_DEPTH {
            assert!(!needs_picker(node, depth), "{} ở cấp {depth}", node.name);
            node = &node.children()[0];
        }
        assert_eq!(node.name, "Cap4");
        assert!(needs_picker(node, MAX_MENU_DEPTH));
        // Bảng chọn vẫn thấy đủ cây sâu bên trong Cap4.
        assert_eq!(node.count_files(), 1);
        assert_eq!(node.children()[0].name, "Cap5");
    }

    #[test]
    fn folder_with_more_than_30_items_needs_picker() {
        let many: Vec<RawEntry> = (1..=31).map(|i| file(&format!("De{i:02}.docx"))).collect();
        let root = build_bank_root(dir("NganHang", vec![dir("NhieuDe", many)]));
        let folder = &root.children()[0];
        assert_eq!(folder.children().len(), 31);
        assert!(needs_picker(folder, 1));

        let thirty: Vec<RawEntry> = (1..=30).map(|i| file(&format!("De{i:02}.docx"))).collect();
        let root = build_bank_root(dir("NganHang", vec![dir("VuaDu", thirty)]));
        assert!(!needs_picker(&root.children()[0], 1));

        // Gốc có >30 mục cũng cần bảng chọn; file thì không bao giờ.
        let many: Vec<RawEntry> = (1..=31).map(|i| file(&format!("De{i:02}.docx"))).collect();
        let root = build_bank_root(dir("NganHang", many));
        assert!(needs_picker(&root, 0));
        assert!(!needs_picker(&root.children()[0], 99));
    }

    #[test]
    fn filter_by_name_keeps_ancestors() {
        let root = build_bank_root(dir(
            "NganHang",
            vec![
                dir(
                    "TinHoc10",
                    vec![file("DePython.docx"), file("DeHTML.docx")],
                ),
                dir("TinHoc11", vec![file("DeExcel.docx")]),
            ],
        ));
        let filtered = filter_bank_tree(&root, "python").unwrap();
        assert_eq!(names(&filtered), ["TinHoc10"]);
        assert_eq!(names(&filtered.children()[0]), ["DePython.docx"]);
        // Khớp tên thư mục: giữ cả cây con của nó.
        let filtered = filter_bank_tree(&root, "TINHOC11").unwrap();
        assert_eq!(names(&filtered), ["TinHoc11"]);
        assert_eq!(filtered.count_files(), 1);
        // Không khớp gì / truy vấn rỗng.
        assert!(filter_bank_tree(&root.children()[0], "khong-co").is_none());
        assert_eq!(filter_bank_tree(&root, "  ").unwrap(), root);
    }

    #[test]
    fn config_merge_preserves_other_keys() {
        let merged = merge_bank_dir_config(
            Some(r#"{"theme":"sang","bank_dir":"/cu"}"#),
            Path::new("/moi/NganHang"),
        )
        .unwrap();
        assert_eq!(bank_dir_from_config(&merged), Some(PathBuf::from("/moi/NganHang")));
        assert!(merged.contains("\"theme\": \"sang\""));
        // Chưa có file: tạo mới; file hỏng/không phải object: không ghi đè.
        let created = merge_bank_dir_config(None, Path::new("/a")).unwrap();
        assert_eq!(bank_dir_from_config(&created), Some(PathBuf::from("/a")));
        assert!(merge_bank_dir_config(Some("{hong"), Path::new("/a")).is_err());
        assert!(merge_bank_dir_config(Some("[1,2]"), Path::new("/a")).is_err());
        assert_eq!(bank_dir_from_config("{}"), None);
        assert_eq!(bank_dir_from_config("khong phai json"), None);
    }

    #[test]
    fn bank_file_name_normalizes_and_validates() {
        assert_eq!(bank_file_name("  De Tin 10 ").unwrap(), "De Tin 10.docx");
        assert_eq!(bank_file_name("De.docx").unwrap(), "De.docx");
        assert_eq!(bank_file_name("De.DOCX").unwrap(), "De.docx");
        assert!(bank_file_name("").is_err());
        assert!(bank_file_name("~$De").is_err());
        assert!(bank_file_name("a/b").is_err());
        assert!(bank_file_name("a:b").is_err());
    }
}
