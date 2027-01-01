//! Read-only projections of Git patches and review anchors.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::derived::{DerivedFileConfig, DerivedRuleKind};
pub use crate::syntax::{SyntaxToken, TokenKind, tokenize_line};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffMode {
    Unified,
    Split,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum WhitespaceMode {
    #[default]
    Preserve,
    IgnoreAll,
    IgnoreChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineSpan {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKind {
    Text,
    Image { mime: String },
    Binary,
}

pub fn classify_file_kind(path: &str, is_binary: bool) -> FileKind {
    let extension = path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'));
    let mime = match extension
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => Some("image/png"),
        Some("jpg" | "jpeg") => Some("image/jpeg"),
        Some("gif") => Some("image/gif"),
        Some("webp") => Some("image/webp"),
        Some("bmp") => Some("image/bmp"),
        Some("avif") => Some("image/avif"),
        _ => None,
    };
    match mime {
        Some(mime) => FileKind::Image { mime: mime.into() },
        None if is_binary => FileKind::Binary,
        None => FileKind::Text,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileChangeKind {
    Added,
    Deleted,
    Modified,
    Renamed { from: String, similarity: u8 },
    Copied { from: String, similarity: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
    MovedFrom { group_id: u32 },
    MovedTo { group_id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub text: String,
    pub no_newline_at_eof: bool,
    pub tokens: Vec<SyntaxToken>,
    pub spans: Vec<InlineSpan>,
}

impl DiffLineKind {
    fn direction(self) -> Option<bool> {
        match self {
            Self::Context => None,
            Self::Added | Self::MovedTo { .. } => Some(true),
            Self::Removed | Self::MovedFrom { .. } => Some(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub header: String,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitRow {
    pub left: Option<DiffLine>,
    pub right: Option<DiffLine>,
}

pub fn to_split_rows(hunk: &DiffHunk) -> Vec<SplitRow> {
    let max_line_bytes = DiffLimits::default().max_line_bytes;
    let mut rows = Vec::new();
    for block in hunk
        .lines
        .chunk_by(|a, b| a.kind.direction().is_some() && b.kind.direction().is_some())
    {
        if block[0].kind == DiffLineKind::Context {
            let line = &block[0];
            rows.push(SplitRow {
                left: Some(line.clone()),
                right: Some(line.clone()),
            });
            continue;
        }
        let mut left = block.iter().filter(|l| l.kind.direction() == Some(false));
        let mut right = block.iter().filter(|l| l.kind.direction() == Some(true));
        loop {
            let (mut left, mut right) = (left.next().cloned(), right.next().cloned());
            if left.is_none() && right.is_none() {
                break;
            }
            if let (Some(l), Some(r)) = (&mut left, &mut right)
                && l.spans.is_empty()
                && r.spans.is_empty()
                && l.text != r.text
            {
                let (left_spans, right_spans) =
                    compute_intraline_spans(&l.text, &r.text, max_line_bytes);
                l.spans = left_spans;
                r.spans = right_spans;
            }
            rows.push(SplitRow { left, right });
        }
    }
    rows
}

const MAX_INTRALINE_WORDS: usize = 256;
const MAX_INTRALINE_DP_CELLS: usize = 16_384;

/// Compute bounded word-level intraline edit spans for a paired removed (`old`) and added (`new`) line.
/// Returns UTF-8 byte ranges for `(old_spans, new_spans)`. Skips lines exceeding `max_line_bytes`.
pub fn compute_intraline_spans(
    old: &str,
    new: &str,
    max_line_bytes: usize,
) -> (Vec<InlineSpan>, Vec<InlineSpan>) {
    if old == new || old.len() > max_line_bytes || new.len() > max_line_bytes {
        return (Vec::new(), Vec::new());
    }
    if old.is_empty() {
        return (
            Vec::new(),
            alloc::vec![InlineSpan {
                start: 0,
                end: new.len()
            }],
        );
    }
    if new.is_empty() {
        return (
            alloc::vec![InlineSpan {
                start: 0,
                end: old.len()
            }],
            Vec::new(),
        );
    }

    let old_words = split_words(old);
    let new_words = split_words(new);

    let mut prefix = 0;
    let min_len = old_words.len().min(new_words.len());
    while prefix < min_len
        && old[old_words[prefix].0..old_words[prefix].1]
            == new[new_words[prefix].0..new_words[prefix].1]
    {
        prefix += 1;
    }

    let mut suffix = 0;
    while suffix + prefix < min_len {
        let oi = old_words.len() - 1 - suffix;
        let ni = new_words.len() - 1 - suffix;
        if old[old_words[oi].0..old_words[oi].1] == new[new_words[ni].0..new_words[ni].1] {
            suffix += 1;
        } else {
            break;
        }
    }

    let old_mid = &old_words[prefix..old_words.len() - suffix];
    let new_mid = &new_words[prefix..new_words.len() - suffix];

    if old_mid.is_empty() && new_mid.is_empty() {
        return (Vec::new(), Vec::new());
    }

    // Bound DP table size to prevent quadratic slowdowns on minified/long lines.
    if old_mid.len() > MAX_INTRALINE_WORDS
        || new_mid.len() > MAX_INTRALINE_WORDS
        || old_mid.len().saturating_mul(new_mid.len()) > MAX_INTRALINE_DP_CELLS
    {
        let old_spans = match (old_mid.first(), old_mid.last()) {
            (Some(&(start, _)), Some(&(_, end))) => alloc::vec![InlineSpan { start, end }],
            _ => Vec::new(),
        };
        let new_spans = match (new_mid.first(), new_mid.last()) {
            (Some(&(start, _)), Some(&(_, end))) => alloc::vec![InlineSpan { start, end }],
            _ => Vec::new(),
        };
        return (old_spans, new_spans);
    }

    let m = old_mid.len();
    let n = new_mid.len();
    let cols = n + 1;
    let mut dp = alloc::vec![0u16; (m + 1) * cols];
    for i in (0..m).rev() {
        let ow = &old[old_mid[i].0..old_mid[i].1];
        for j in (0..n).rev() {
            let nw = &new[new_mid[j].0..new_mid[j].1];
            dp[i * cols + j] = if ow == nw {
                dp[(i + 1) * cols + (j + 1)].saturating_add(1)
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut old_matched = alloc::vec![false; m];
    let mut new_matched = alloc::vec![false; n];
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if old[old_mid[i].0..old_mid[i].1] == new[new_mid[j].0..new_mid[j].1] {
            old_matched[i] = true;
            new_matched[j] = true;
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }

    (
        coalesce_unmatched_spans(old_mid, &old_matched),
        coalesce_unmatched_spans(new_mid, &new_matched),
    )
}

fn split_words(text: &str) -> Vec<(usize, usize)> {
    let mut words = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        let mut end = start + ch.len_utf8();
        if ch.is_alphanumeric() || ch == '_' {
            while let Some(&(next_idx, next_ch)) = chars.peek() {
                if next_ch.is_alphanumeric() || next_ch == '_' {
                    end = next_idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
        } else if ch.is_whitespace() {
            while let Some(&(next_idx, next_ch)) = chars.peek() {
                if next_ch.is_whitespace() {
                    end = next_idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
        }
        words.push((start, end));
    }
    words
}

fn coalesce_unmatched_spans(words: &[(usize, usize)], matched: &[bool]) -> Vec<InlineSpan> {
    let mut spans: Vec<InlineSpan> = Vec::new();
    for (&(start, end), &is_matched) in words.iter().zip(matched) {
        if is_matched {
            continue;
        }
        if let Some(last) = spans.last_mut()
            && last.end == start
        {
            last.end = end;
        } else {
            spans.push(InlineSpan { start, end });
        }
    }
    spans
}

fn compute_hunk_intraline_spans(
    hunk: &mut DiffHunk,
    truncated_lines: &[bool],
    max_line_bytes: usize,
) {
    let mut index = 0;
    while index < hunk.lines.len() {
        if hunk.lines[index].kind.direction().is_none() {
            index += 1;
            continue;
        }
        let start = index;
        while index < hunk.lines.len() && hunk.lines[index].kind.direction().is_some() {
            index += 1;
        }
        let mut removed = Vec::new();
        let mut added = Vec::new();
        for (i, line) in hunk.lines.iter().enumerate().take(index).skip(start) {
            match line.kind.direction() {
                Some(false) => removed.push(i),
                Some(true) => added.push(i),
                None => {}
            }
        }
        for (&r_idx, &a_idx) in removed.iter().zip(added.iter()) {
            if truncated_lines.get(r_idx).copied().unwrap_or(false)
                || truncated_lines.get(a_idx).copied().unwrap_or(false)
            {
                continue;
            }
            let (left_spans, right_spans) = compute_intraline_spans(
                &hunk.lines[r_idx].text,
                &hunk.lines[a_idx].text,
                max_line_bytes,
            );
            hunk.lines[r_idx].spans = left_spans;
            hunk.lines[a_idx].spans = right_spans;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageBlob {
    pub mime: String,
    pub byte_size: usize,
    pub data_base64: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffLimits {
    pub max_file_bytes: usize,
    pub max_lines_per_file: usize,
    pub max_line_bytes: usize,
    pub max_image_bytes: usize,
}

impl Default for DiffLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 * 1024 * 1024,
            max_lines_per_file: 20_000,
            max_line_bytes: 4096,
            max_image_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    pub path: String,
    pub old_path: Option<String>,
    pub change_kind: FileChangeKind,
    pub file_kind: FileKind,
    pub derived_rule: Option<DerivedRuleKind>,
    pub collapsed_by_default: bool,
    pub additions: usize,
    pub deletions: usize,
    pub hunks: Vec<DiffHunk>,
    pub truncated: bool,
    pub truncation_reason: Option<String>,
    pub image_old: Option<ImageBlob>,
    pub image_new: Option<ImageBlob>,
    pub byte_size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDiff {
    pub base_rev: String,
    pub head_rev: String,
    pub compared_against_rev: Option<String>,
    pub trunk_changes_removed: bool,
    pub files: Vec<FileDiff>,
    pub total_files: usize,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub comments: Vec<RelocatedComment>,
}

pub fn parse_unified_diff(
    raw: &str,
    derived: &DerivedFileConfig,
    limits: &DiffLimits,
) -> Vec<FileDiff> {
    let mut files = Vec::new();
    let mut file: Option<PatchFile> = None;
    for raw_line in raw.split_inclusive('\n') {
        let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        if let Some(header) = line.strip_prefix("diff --git ") {
            if let Some(file) = file.take() {
                files.push(file.finish(derived, limits));
            }
            file = header_paths(header).map(|(old, new)| PatchFile::new(old, new));
        }
        if let Some(file) = &mut file {
            file.diff.byte_size += raw_line.len();
            if file.diff.byte_size > limits.max_file_bytes {
                file.truncate("file byte limit exceeded");
            }
            file.read_line(line, limits);
        }
    }
    if let Some(file) = file {
        files.push(file.finish(derived, limits));
    }
    files
}

struct PatchFile {
    diff: FileDiff,
    old: String,
    similarity: u8,
    binary: bool,
    line_count: usize,
    hunk: Option<HunkCursor>,
    truncated_lines: Vec<Vec<bool>>,
}

impl PatchFile {
    fn new(old: String, path: String) -> Self {
        Self {
            diff: FileDiff {
                path,
                old_path: None,
                change_kind: FileChangeKind::Modified,
                file_kind: FileKind::Text,
                derived_rule: None,
                collapsed_by_default: false,
                additions: 0,
                deletions: 0,
                hunks: Vec::new(),
                truncated: false,
                truncation_reason: None,
                image_old: None,
                image_new: None,
                byte_size: 0,
            },
            old,
            similarity: 0,
            binary: false,
            line_count: 0,
            hunk: None,
            truncated_lines: Vec::new(),
        }
    }

    fn finish(mut self, derived: &DerivedFileConfig, limits: &DiffLimits) -> FileDiff {
        self.diff.derived_rule = derived.rule_for(&self.diff.path).map(|rule| rule.kind);
        self.diff.collapsed_by_default = self.diff.derived_rule.is_some();
        self.diff.file_kind = classify_file_kind(&self.diff.path, self.binary);
        if self.diff.file_kind == FileKind::Text {
            for (hunk, truncated) in self.diff.hunks.iter_mut().zip(&self.truncated_lines) {
                for (line, &was_truncated) in hunk.lines.iter_mut().zip(truncated) {
                    if !was_truncated {
                        line.tokens =
                            tokenize_line(&self.diff.path, &line.text, limits.max_line_bytes);
                    }
                }
                compute_hunk_intraline_spans(hunk, truncated, limits.max_line_bytes);
            }
        }
        self.diff
    }

    fn truncate(&mut self, reason: &str) {
        self.diff.truncated = true;
        self.diff
            .truncation_reason
            .get_or_insert_with(|| reason.into());
    }

    fn read_line(&mut self, line: &str, limits: &DiffLimits) {
        if line.starts_with("@@ ") {
            self.hunk =
                parse_hunk_header(line).map(|(old_start, old_count, new_start, new_count)| {
                    let rendered = self.diff.byte_size <= limits.max_file_bytes
                        && self.line_count < limits.max_lines_per_file;
                    if rendered {
                        let header = line_prefix(line, limits.max_line_bytes);
                        if header.len() < line.len() {
                            self.truncate("line byte limit exceeded");
                        }
                        self.diff.hunks.push(DiffHunk {
                            old_start,
                            old_count,
                            new_start,
                            new_count,
                            header: header.into(),
                            lines: Vec::new(),
                        });
                        self.truncated_lines.push(Vec::new());
                    }
                    HunkCursor {
                        old_start,
                        old_left: old_count,
                        new_start,
                        new_left: new_count,
                        rendered,
                    }
                });
            return;
        }
        if let Some(hunk) = &mut self.hunk {
            if line == "\\ No newline at end of file" {
                if hunk.rendered
                    && let Some(previous) = self
                        .diff
                        .hunks
                        .last_mut()
                        .and_then(|hunk| hunk.lines.last_mut())
                {
                    previous.no_newline_at_eof = true;
                }
                return;
            }
            let Some((kind, old_line, new_line, content)) = hunk.take_line(line) else {
                return;
            };
            let rendered = hunk.rendered;
            self.line_count += 1;
            match kind {
                DiffLineKind::Added => self.diff.additions += 1,
                DiffLineKind::Removed => self.diff.deletions += 1,
                _ => {}
            }
            if self.line_count > limits.max_lines_per_file {
                self.truncate("file line limit exceeded");
            }
            if !rendered
                || self.line_count > limits.max_lines_per_file
                || self.diff.byte_size > limits.max_file_bytes
            {
                return;
            }
            let prefix = line_prefix(content, limits.max_line_bytes);
            let line_truncated = prefix.len() < content.len();
            if line_truncated {
                self.truncate("line byte limit exceeded");
            }
            if let Some(hunk) = self.diff.hunks.last_mut() {
                hunk.lines.push(DiffLine {
                    kind,
                    old_line,
                    new_line,
                    text: prefix.into(),
                    no_newline_at_eof: false,
                    tokens: Vec::new(),
                    spans: Vec::new(),
                });
                if let Some(flags) = self.truncated_lines.last_mut() {
                    flags.push(line_truncated);
                }
            }
            return;
        }
        if line.starts_with("new file mode ") {
            self.diff.change_kind = FileChangeKind::Added;
        } else if line.starts_with("deleted file mode ") {
            self.diff.change_kind = FileChangeKind::Deleted;
        } else if let Some(value) = line.strip_prefix("similarity index ") {
            self.similarity = value
                .strip_suffix('%')
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(path) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("copy from "))
        {
            self.old = decode_path(path);
        } else if let Some(path) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            self.diff.path = decode_path(path);
            self.diff.old_path = Some(self.old.clone());
            let from = self.old.clone();
            let similarity = self.similarity;
            self.diff.change_kind = if line.starts_with("rename ") {
                FileChangeKind::Renamed { from, similarity }
            } else {
                FileChangeKind::Copied { from, similarity }
            };
        } else if let Some(path) = line.strip_prefix("+++ ") {
            let path = decode_path(path.split('\t').next().unwrap_or(path));
            if let Some(path) = path.strip_prefix("b/") {
                self.diff.path = path.into();
            }
        } else if (line.starts_with("Binary files ") && line.ends_with(" differ"))
            || line == "GIT binary patch"
        {
            self.binary = true;
        }
    }
}

struct HunkCursor {
    old_start: u32,
    old_left: u32,
    new_start: u32,
    new_left: u32,
    rendered: bool,
}

impl HunkCursor {
    fn take_line<'a>(
        &mut self,
        line: &'a str,
    ) -> Option<(DiffLineKind, Option<u32>, Option<u32>, &'a str)> {
        let (kind, old, new) = match line.as_bytes().first() {
            None | Some(b' ') => (DiffLineKind::Context, true, true),
            Some(b'+') => (DiffLineKind::Added, false, true),
            Some(b'-') => (DiffLineKind::Removed, true, false),
            _ => return None,
        };
        if (old && self.old_left == 0) || (new && self.new_left == 0) {
            return None;
        }
        let old_line = old.then(|| {
            self.old_left -= 1;
            let line = self.old_start;
            self.old_start = self.old_start.saturating_add(1);
            line
        });
        let new_line = new.then(|| {
            self.new_left -= 1;
            let line = self.new_start;
            self.new_start = self.new_start.saturating_add(1);
            line
        });
        Some((kind, old_line, new_line, line.get(1..).unwrap_or("")))
    }
}

fn line_prefix(line: &str, max_bytes: usize) -> &str {
    &line[..line.floor_char_boundary(max_bytes.min(line.len()))]
}

fn parse_hunk_header(line: &str) -> Option<(u32, u32, u32, u32)> {
    let mut fields = line.split_ascii_whitespace();
    fields.next()?;
    let (old_start, old_count) = parse_range(fields.next()?.strip_prefix('-')?)?;
    let (new_start, new_count) = parse_range(fields.next()?.strip_prefix('+')?)?;
    (fields.next()? == "@@").then_some((old_start, old_count, new_start, new_count))
}

fn parse_range(range: &str) -> Option<(u32, u32)> {
    let (start, count) = range.split_once(',').unwrap_or((range, "1"));
    Some((start.parse().ok()?, count.parse().ok()?))
}

fn header_paths(header: &str) -> Option<(String, String)> {
    let (left, right) = if header.starts_with('"') {
        let mut escaped = false;
        let end = header.char_indices().skip(1).find_map(|(index, ch)| {
            let closing = !escaped && ch == '"';
            escaped = !escaped && ch == '\\';
            closing.then_some(index)
        })?;
        (&header[..=end], header[end + 1..].strip_prefix(' ')?)
    } else {
        let mut splits = header.match_indices(" b/").map(|(i, _)| i);
        let split = header
            .match_indices(" \"b/")
            .map(|(i, _)| i)
            .next()
            .or_else(|| {
                splits
                    .clone()
                    .find(|&i| header.get(2..i) == header.get(i + 3..))
            })
            .or_else(|| splits.next())?;
        (&header[..split], &header[split + 1..])
    };
    let old = decode_path(left);
    let new = decode_path(right);
    Some((
        old.strip_prefix("a/")?.into(),
        new.strip_prefix("b/")?.into(),
    ))
}

fn decode_path(path: &str) -> String {
    let Some(quoted) = path.strip_prefix('"').and_then(|p| p.strip_suffix('"')) else {
        return path.into();
    };
    let mut bytes = Vec::with_capacity(quoted.len());
    let mut chars = quoted.bytes();
    while let Some(byte) = chars.next() {
        if byte != b'\\' {
            bytes.push(byte);
            continue;
        }
        let Some(escaped) = chars.next() else { break };
        bytes.push(match escaped {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'0'..=b'3' => {
                let mut value = escaped - b'0';
                for digit in chars.by_ref().take(2) {
                    if !matches!(digit, b'0'..=b'7') {
                        return path.into();
                    }
                    value = value * 8 + (digit - b'0');
                }
                value
            }
            byte => byte,
        });
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[derive(Clone, Copy)]
struct EditRun {
    file: usize,
    hunk: usize,
    start: usize,
    direction: bool,
}

#[derive(Clone, Copy)]
struct MoveSeed {
    run: usize,
    start: usize,
    end: usize,
}

pub const DEFAULT_MIN_MOVE_LINES: usize = 3;

pub fn detect_moved_code(files: &mut [FileDiff], min_lines: usize) {
    let min_lines = min_lines.max(1);
    let mut runs = Vec::new();
    let mut content = Vec::new();
    for (file_index, file) in files.iter().enumerate().filter(|(_, f)| !f.truncated) {
        for (hunk_index, hunk) in file.hunks.iter().enumerate() {
            let mut start = 0;
            for block in hunk.lines.chunk_by(|a, b| a.kind == b.kind) {
                if let DiffLineKind::Added | DiffLineKind::Removed = block[0].kind {
                    runs.push(EditRun {
                        file: file_index,
                        hunk: hunk_index,
                        start,
                        direction: block[0].kind == DiffLineKind::Added,
                    });
                    content.push(
                        block
                            .iter()
                            .map(|line| line.text.trim())
                            .collect::<Vec<_>>(),
                    );
                }
                start += block.len();
            }
        }
    }
    let mut index = BTreeMap::<&[&str], [Option<MoveSeed>; 2]>::new();
    let mut repeated = BTreeMap::<&[&str], [bool; 2]>::new();
    for (run, lines) in content.iter().enumerate() {
        let nonempty: Vec<_> = lines
            .iter()
            .enumerate()
            .filter_map(|(i, text)| (!text.is_empty()).then_some(i))
            .collect();
        let side = usize::from(runs[run].direction);
        for window in nonempty.windows(min_lines) {
            let start = window[0];
            let end = window[window.len() - 1] + 1;
            let key = &lines[start..end];
            let seed = MoveSeed { run, start, end };
            let slot = &mut index.entry(key).or_default()[side];
            if slot.replace(seed).is_some() {
                repeated.entry(key).or_default()[side] = true;
            }
        }
    }
    let mut occupied: Vec<Vec<bool>> = content
        .iter()
        .map(|lines| alloc::vec![false; lines.len()])
        .collect();
    let mut moves = Vec::new();
    for (key, pair) in index {
        let [Some(mut from), Some(mut to)] = pair else {
            continue;
        };
        if repeated.contains_key(key) {
            continue;
        }
        let (left, right) = (&content[from.run], &content[to.run]);
        let (old_used, new_used) = (&occupied[from.run], &occupied[to.run]);
        if old_used[from.start..from.end].contains(&true)
            || new_used[to.start..to.end].contains(&true)
        {
            continue;
        }
        while from.start > 0
            && to.start > 0
            && left[from.start - 1] == right[to.start - 1]
            && !old_used[from.start - 1]
            && !new_used[to.start - 1]
        {
            from.start -= 1;
            to.start -= 1;
        }
        while from.end < left.len()
            && to.end < right.len()
            && left[from.end] == right[to.end]
            && !old_used[from.end]
            && !new_used[to.end]
        {
            from.end += 1;
            to.end += 1;
        }
        occupied[from.run][from.start..from.end].fill(true);
        occupied[to.run][to.start..to.end].fill(true);
        moves.push((from, to));
    }
    let first_group = files
        .iter()
        .flat_map(|f| &f.hunks)
        .flat_map(|h| &h.lines)
        .filter_map(|line| match line.kind {
            DiffLineKind::MovedFrom { group_id } | DiffLineKind::MovedTo { group_id } => {
                Some(group_id)
            }
            _ => None,
        })
        .max()
        .unwrap_or(0);
    for (offset, (from, to)) in (1..=u32::MAX).zip(moves) {
        let Some(group_id) = first_group.checked_add(offset) else {
            break;
        };
        for (seed, kind) in [
            (from, DiffLineKind::MovedFrom { group_id }),
            (to, DiffLineKind::MovedTo { group_id }),
        ] {
            let run = runs[seed.run];
            for line in &mut files[run.file].hunks[run.hunk].lines
                [run.start + seed.start..run.start + seed.end]
            {
                line.kind = kind;
            }
        }
    }
}

pub fn diff_since_last_review(
    old_patch: &[FileDiff],
    new_patch: &[FileDiff],
    old_rev: &str,
    new_rev: &str,
) -> ReviewDiff {
    let old_by_path: BTreeMap<_, _> = old_patch
        .iter()
        .enumerate()
        .map(|(i, file)| (file.path.as_str(), i))
        .collect();
    let old_renames: BTreeMap<_, _> = old_patch
        .iter()
        .enumerate()
        .filter_map(|(i, file)| match &file.change_kind {
            FileChangeKind::Renamed { from, .. } => Some((from.as_str(), i)),
            _ => None,
        })
        .collect();
    let mut previous = Vec::with_capacity(new_patch.len());
    let mut matched = alloc::vec![false; old_patch.len()];
    for file in new_patch {
        let index = old_by_path.get(file.path.as_str()).copied();
        previous.push(index);
        if let Some(index) = index {
            matched[index] = true;
        }
    }
    let mut files = Vec::new();
    for (file, prior) in new_patch.iter().zip(previous) {
        let prior = prior.or_else(|| {
            let FileChangeKind::Renamed { from, .. } = &file.change_kind else {
                return None;
            };
            let index = [
                old_renames.get(from.as_str()),
                old_by_path.get(from.as_str()),
            ]
            .into_iter()
            .flatten()
            .copied()
            .find(|&i| !matched[i])?;
            matched[index] = true;
            Some(index)
        });
        match prior {
            Some(index) => files.extend(review_file(&old_patch[index], file)),
            None => files.push(file.clone()),
        }
    }
    files.extend(
        old_patch
            .iter()
            .zip(matched)
            .filter(|(_, seen)| !seen)
            .map(|(file, _)| reverted_file(file)),
    );
    ReviewDiff {
        base_rev: old_rev.into(),
        head_rev: new_rev.into(),
        compared_against_rev: Some(old_rev.into()),
        trunk_changes_removed: true,
        total_files: files.len(),
        total_additions: files.iter().map(|file| file.additions).sum(),
        total_deletions: files.iter().map(|file| file.deletions).sum(),
        files,
        comments: Vec::new(),
    }
}

type HunkKey<'a> = (&'a str, Vec<(Option<bool>, &'a str, bool)>);

fn hunk_key(hunk: &DiffHunk, include_context: bool) -> HunkKey<'_> {
    (
        hunk.header.splitn(3, "@@").nth(2).unwrap_or("").trim(),
        hunk.lines
            .iter()
            .filter_map(|line| {
                let direction = line.kind.direction();
                (include_context || direction.is_some()).then_some((
                    direction,
                    line.text.as_str(),
                    line.no_newline_at_eof,
                ))
            })
            .collect(),
    )
}

fn unique_edits(hunks: &[DiffHunk]) -> BTreeMap<HunkKey<'_>, Option<usize>> {
    let mut edits = BTreeMap::new();
    for (index, hunk) in hunks.iter().enumerate() {
        let key = hunk_key(hunk, false);
        if !key.1.is_empty() {
            edits
                .entry(key)
                .and_modify(|index| *index = None)
                .or_insert(Some(index));
        }
    }
    edits
}

fn same_unscoped_location(old: &DiffHunk, new: &DiffHunk) -> bool {
    let location = |hunk: &DiffHunk| {
        hunk.lines
            .iter()
            .find(|line| line.kind.direction().is_some())
            .map(|line| (line.old_line, line.new_line))
    };
    if location(old) == location(new) {
        return true;
    }
    let context_edge = |hunk: &DiffHunk, before: bool| {
        if before {
            hunk.lines
                .iter()
                .position(|line| line.kind.direction().is_some())?
                .checked_sub(1)
        } else {
            hunk.lines
                .iter()
                .rposition(|line| line.kind.direction().is_some())?
                .checked_add(1)
        }
    };
    [true, false].into_iter().any(|before| {
        match (
            context_edge(old, before).and_then(|i| old.lines.get(i)),
            context_edge(new, before).and_then(|i| new.lines.get(i)),
        ) {
            (Some(a), Some(b)) => !a.text.trim().is_empty() && a.text == b.text,
            _ => false,
        }
    })
}

fn same_change_kind(old: &FileDiff, new: &FileDiff) -> bool {
    match (&old.change_kind, &new.change_kind) {
        (FileChangeKind::Renamed { from: a, .. }, FileChangeKind::Renamed { from: b, .. })
        | (FileChangeKind::Copied { from: a, .. }, FileChangeKind::Copied { from: b, .. }) => {
            a == b
        }
        (a, b) => a == b,
    }
}

fn review_file(old: &FileDiff, new: &FileDiff) -> Option<FileDiff> {
    let mut diff = new.clone();
    let renamed = old.path != new.path && matches!(new.change_kind, FileChangeKind::Renamed { .. });
    if renamed && let FileChangeKind::Renamed { similarity, .. } = new.change_kind {
        diff.old_path = Some(old.path.clone());
        diff.change_kind = FileChangeKind::Renamed {
            from: old.path.clone(),
            similarity,
        };
    }
    if old.truncated
        || new.truncated
        || old.file_kind != FileKind::Text
        || new.file_kind != FileKind::Text
        || !same_change_kind(old, new)
    {
        return Some(diff);
    }
    if old.hunks.is_empty() && new.hunks.is_empty() {
        return (renamed || matches!(new.change_kind, FileChangeKind::Modified)).then_some(diff);
    }
    let mut prior = BTreeMap::new();
    let mut old_matched = alloc::vec![false; old.hunks.len()];
    let mut new_matched = alloc::vec![false; new.hunks.len()];
    for (index, hunk) in old.hunks.iter().enumerate() {
        prior
            .entry(hunk_key(hunk, true))
            .or_insert_with(alloc::collections::VecDeque::new)
            .push_back(index);
    }
    for (hunk, matched) in new.hunks.iter().zip(&mut new_matched) {
        if let Some(index) = prior
            .get_mut(&hunk_key(hunk, true))
            .and_then(alloc::collections::VecDeque::pop_front)
        {
            old_matched[index] = true;
            *matched = true;
        }
    }
    let old_edits = unique_edits(&old.hunks);
    for (key, index) in unique_edits(&new.hunks) {
        let (Some(new_index), Some(&Some(old_index))) = (index, old_edits.get(&key)) else {
            continue;
        };
        if !old_matched[old_index]
            && !new_matched[new_index]
            && (!key.0.is_empty()
                || same_unscoped_location(&old.hunks[old_index], &new.hunks[new_index]))
        {
            old_matched[old_index] = true;
            new_matched[new_index] = true;
        }
    }
    let mut hunks: Vec<_> = old
        .hunks
        .iter()
        .zip(old_matched)
        .filter(|(_, matched)| !matched)
        .map(|(hunk, _)| invert_hunk(hunk))
        .collect();
    hunks.extend(
        new.hunks
            .iter()
            .zip(new_matched)
            .filter(|(_, matched)| !matched)
            .map(|(hunk, _)| hunk.clone()),
    );
    if hunks.is_empty() && !renamed {
        return None;
    }
    diff.hunks = hunks;
    diff.additions = diff
        .hunks
        .iter()
        .flat_map(|h| &h.lines)
        .filter(|line| line.kind.direction() == Some(true))
        .count();
    diff.deletions = diff
        .hunks
        .iter()
        .flat_map(|h| &h.lines)
        .filter(|line| line.kind.direction() == Some(false))
        .count();
    Some(diff)
}

fn reverted_file(old: &FileDiff) -> FileDiff {
    let mut reverted = old.clone();
    reverted.change_kind = match &old.change_kind {
        FileChangeKind::Added | FileChangeKind::Copied { .. } => FileChangeKind::Deleted,
        FileChangeKind::Deleted => FileChangeKind::Added,
        FileChangeKind::Modified => FileChangeKind::Modified,
        FileChangeKind::Renamed { from, similarity } => {
            reverted.path.clone_from(from);
            reverted.old_path = Some(old.path.clone());
            FileChangeKind::Renamed {
                from: old.path.clone(),
                similarity: *similarity,
            }
        }
    };
    core::mem::swap(&mut reverted.additions, &mut reverted.deletions);
    core::mem::swap(&mut reverted.image_old, &mut reverted.image_new);
    reverted.hunks = old.hunks.iter().map(invert_hunk).collect();
    reverted
}

fn invert_hunk(hunk: &DiffHunk) -> DiffHunk {
    let mut hunk = hunk.clone();
    core::mem::swap(&mut hunk.old_start, &mut hunk.new_start);
    core::mem::swap(&mut hunk.old_count, &mut hunk.new_count);
    hunk.header = alloc::format!(
        "@@ -{},{} +{},{} @@",
        hunk.old_start,
        hunk.old_count,
        hunk.new_start,
        hunk.new_count
    );
    for line in &mut hunk.lines {
        core::mem::swap(&mut line.old_line, &mut line.new_line);
        line.kind = match line.kind.direction() {
            Some(true) => DiffLineKind::Removed,
            Some(false) => DiffLineKind::Added,
            None => DiffLineKind::Context,
        };
    }
    for block in hunk
        .lines
        .chunk_by_mut(|a, b| a.kind.direction().is_some() && b.kind.direction().is_some())
    {
        block.sort_by_key(|line| line.kind.direction());
    }
    hunk
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentSide {
    Old,
    New,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentAnchor {
    pub id: String,
    pub author: String,
    pub body: String,
    pub path: String,
    pub revision: String,
    pub line: u32,
    pub side: CommentSide,
    pub context_before: Vec<String>,
    pub target_line: String,
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommentPlacement {
    Current {
        path: String,
        line: u32,
        side: CommentSide,
    },
    Outdated {
        original_path: String,
        original_revision: String,
        original_line: u32,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocatedComment {
    pub id: String,
    pub author: String,
    pub body: String,
    pub placement: CommentPlacement,
}

pub fn relocate_comments(
    anchors: &[CommentAnchor],
    new_files: &[FileDiff],
    new_file_contents: &BTreeMap<String, Vec<String>>,
) -> Vec<RelocatedComment> {
    let renames: BTreeMap<_, _> = new_files
        .iter()
        .filter_map(|file| {
            let FileChangeKind::Renamed { from, .. } = &file.change_kind else {
                return None;
            };
            Some((from.as_str(), file.path.as_str()))
        })
        .collect();
    let deleted: alloc::collections::BTreeSet<_> = new_files
        .iter()
        .filter(|file| file.change_kind == FileChangeKind::Deleted)
        .map(|file| file.path.as_str())
        .collect();
    anchors
        .iter()
        .map(|anchor| {
            let path = renames
                .get(anchor.path.as_str())
                .copied()
                .unwrap_or(&anchor.path);
            let placement = new_file_contents
                .get(path)
                .filter(|_| !deleted.contains(path))
                .ok_or("file deleted or unavailable")
                .and_then(|lines| find_anchor(anchor, lines))
                .map_or_else(
                    |reason| CommentPlacement::Outdated {
                        original_path: anchor.path.clone(),
                        original_revision: anchor.revision.clone(),
                        original_line: anchor.line,
                        reason: reason.into(),
                    },
                    |line| CommentPlacement::Current {
                        path: path.into(),
                        line,
                        side: anchor.side,
                    },
                );
            RelocatedComment {
                id: anchor.id.clone(),
                author: anchor.author.clone(),
                body: anchor.body.clone(),
                placement,
            }
        })
        .collect()
}

fn find_anchor(anchor: &CommentAnchor, lines: &[String]) -> Result<u32, &'static str> {
    let before = anchor.context_before.len();
    let after = anchor.context_after.len();
    let mut matches = lines
        .windows(before + 1 + after)
        .enumerate()
        .filter(|(_, window)| {
            window[before] == anchor.target_line
                && window[..before] == anchor.context_before
                && window[before + 1..] == anchor.context_after
        });
    let Some((start, _)) = matches.next() else {
        return Err("target line or surrounding context changed");
    };
    if matches.next().is_some() {
        return Err("ambiguous match across multiple lines");
    }
    u32::try_from(start + before + 1).map_err(|_| "line number out of range")
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{format, vec};
    use core::fmt::Write;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::derived::DerivedFileRule;

    fn parse(patch: &str) -> Vec<FileDiff> {
        parse_unified_diff(patch, &DerivedFileConfig::default(), &DiffLimits::default())
    }

    #[test]
    fn parses_unified_lines_and_pairs_split_changes() {
        let files = parse(concat!(
            "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -8,5 +18,4 @@ fn f()\n",
            " first\n--- old\n-old2\n+++ new\n next\n last\n",
            "\\ No newline at end of file\n"
        ));
        let file = &files[0];
        assert_eq!((file.additions, file.deletions), (1, 2));
        let hunk = &file.hunks[0];
        assert_eq!(
            (
                hunk.old_start,
                hunk.new_start,
                hunk.old_count,
                hunk.new_count
            ),
            (8, 18, 5, 4)
        );
        assert_eq!(hunk.header, "@@ -8,5 +18,4 @@ fn f()");
        assert_eq!(
            hunk.lines
                .iter()
                .map(|l| (l.old_line, l.new_line, l.text.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (Some(8), Some(18), "first"),
                (Some(9), None, "-- old"),
                (Some(10), None, "old2"),
                (None, Some(19), "++ new"),
                (Some(11), Some(20), "next"),
                (Some(12), Some(21), "last"),
            ]
        );
        let rows = to_split_rows(hunk);
        assert_eq!(
            (rows[1].left.as_ref(), rows[1].right.as_ref()),
            (Some(&hunk.lines[1]), Some(&hunk.lines[3]))
        );
        assert_eq!(
            (rows[2].left.as_ref(), rows[2].right.as_ref()),
            (Some(&hunk.lines[2]), None)
        );
        assert_eq!(rows[3].left, rows[3].right);
        assert_eq!(rows.len(), 5);
    }

    #[test]
    fn handles_empty_and_malformed_patch() {
        assert!(parse("").is_empty());
        assert!(parse("diff --git broken\n").is_empty());
        let files =
            parse("diff --git a/f b/f\n@@ -bad +7 @@\n+no\n@@ -6 +9 @@\n-a\n+b\n+not declared\n");
        assert_eq!(files[0].hunks.len(), 1);
        assert_eq!(files[0].hunks[0].lines.len(), 2);
        assert!(
            to_split_rows(&DiffHunk {
                lines: Vec::new(),
                ..files[0].hunks[0].clone()
            })
            .is_empty()
        );
    }

    #[test]
    fn parses_path_metadata_and_classifies_only_raster_images() {
        let files = parse(concat!(
            "diff --git a/with b/spaces b/with b/spaces\nold mode 100644\nnew mode 100755\n",
            "diff --git \"a/old\\tname\" \"b/new\\303\\251.jpg\"\nsimilarity index 90%\n",
            "rename from \"old\\tname\"\nrename to \"new\\303\\251.jpg\"\n",
            "Binary files \"a/old\\tname\" and \"b/new\\303\\251.jpg\" differ\n",
            "diff --git a/picture.jpg b/picture.svg\nsimilarity index 100%\n",
            "copy from picture.jpg\ncopy to picture.svg\n",
            "diff --git a/data.zip b/data.zip\nnew file mode 100644\nBinary files /dev/null and b/data.zip differ\n",
            "diff --git a/old.txt b/old.txt\ndeleted file mode 100644\n"
        ));
        assert_eq!(files[0].path, "with b/spaces");
        assert_eq!(files[1].path, "newé.jpg");
        assert_eq!(files[1].old_path.as_deref(), Some("old\tname"));
        assert_eq!(
            files[1].change_kind,
            FileChangeKind::Renamed {
                from: "old\tname".into(),
                similarity: 90
            }
        );
        assert_eq!(
            files[1].file_kind,
            FileKind::Image {
                mime: "image/jpeg".into()
            }
        );
        assert_eq!(
            files[2].change_kind,
            FileChangeKind::Copied {
                from: "picture.jpg".into(),
                similarity: 100
            }
        );
        assert_eq!(files[2].file_kind, FileKind::Text);
        assert_eq!(files[3].change_kind, FileChangeKind::Added);
        assert_eq!(files[3].file_kind, FileKind::Binary);
        assert_eq!(files[4].change_kind, FileChangeKind::Deleted);
        for (extension, mime) in [
            ("PNG", "image/png"),
            ("gif", "image/gif"),
            ("webp", "image/webp"),
            ("bmp", "image/bmp"),
            ("avif", "image/avif"),
            ("jpeg", "image/jpeg"),
        ] {
            assert_eq!(
                classify_file_kind(&format!("pic.{extension}"), true),
                FileKind::Image { mime: mime.into() }
            );
        }
        assert_eq!(classify_file_kind("picture.svg", true), FileKind::Binary);
    }

    #[test]
    fn collapses_derived_paths_and_bounds_rendered_data() {
        let derived = DerivedFileConfig {
            files: vec![DerivedFileRule {
                path: "counts".into(),
                kind: DerivedRuleKind::AddDifferences,
            }],
        };
        let patch = "diff --git a/counts b/counts\n@@ -1 +1,2 @@ section name\n-ééé\n+123\n+456\n";
        let limits = DiffLimits {
            max_line_bytes: 3,
            ..DiffLimits::default()
        };
        let files = parse_unified_diff(patch, &derived, &limits);
        let file = &files[0];
        assert!(file.collapsed_by_default && file.truncated);
        assert_eq!(file.derived_rule, Some(DerivedRuleKind::AddDifferences));
        assert_eq!(file.hunks[0].lines[0].text, "é");
        assert_eq!(
            file.truncation_reason.as_deref(),
            Some("line byte limit exceeded")
        );

        let limits = DiffLimits {
            max_lines_per_file: 1,
            ..DiffLimits::default()
        };
        let files = parse_unified_diff(patch, &derived, &limits);
        assert_eq!(files[0].hunks[0].lines.len(), 1);
        assert_eq!(
            files[0].truncation_reason.as_deref(),
            Some("file line limit exceeded")
        );

        let max_file_bytes = patch.find("+123").unwrap();
        let limits = DiffLimits {
            max_file_bytes,
            ..DiffLimits::default()
        };
        let files = parse_unified_diff(patch, &derived, &limits);
        assert_eq!(files[0].hunks[0].lines.len(), 1);
        assert_eq!(
            files[0].truncation_reason.as_deref(),
            Some("file byte limit exceeded")
        );
        assert_eq!(
            (files[0].byte_size, files[0].additions, files[0].deletions),
            (patch.len(), 2, 1)
        );
    }

    #[test]
    fn finds_unique_moves_inside_larger_edit_runs_and_across_files() {
        let mut files = parse(concat!(
            "diff --git a/a b/a\n@@ -3,9 +9,6 @@\n",
            "-unrelated\n- a\n-\n-b\n-c\n-x\n-y\n-z\n mid\n",
            "+new\n+a\n+\n+b\n+c\n",
            "diff --git a/b b/b\n@@ -0,0 +1,3 @@\n+x\n+y\n+z\n"
        ));
        detect_moved_code(&mut files, DEFAULT_MIN_MOVE_LINES);
        let lines = &files[0].hunks[0].lines;
        assert_eq!(lines[0].kind, DiffLineKind::Removed);
        assert_eq!(lines[9].kind, DiffLineKind::Added);
        let DiffLineKind::MovedFrom { group_id } = lines[1].kind else {
            panic!("move not found")
        };
        assert!(
            lines[1..5]
                .iter()
                .all(|l| l.kind == DiffLineKind::MovedFrom { group_id })
        );
        assert!(
            lines[10..14]
                .iter()
                .all(|l| l.kind == DiffLineKind::MovedTo { group_id })
        );
        let DiffLineKind::MovedFrom { group_id: other } = lines[5].kind else {
            panic!("move not found")
        };
        assert_ne!(other, group_id);
        assert!(
            files[1].hunks[0]
                .lines
                .iter()
                .all(|l| l.kind == DiffLineKind::MovedTo { group_id: other })
        );
        assert_eq!(
            to_split_rows(&files[0].hunks[0])[1]
                .left
                .as_ref()
                .unwrap()
                .kind,
            DiffLineKind::MovedFrom { group_id }
        );
    }

    #[test]
    fn leaves_duplicate_and_blank_blocks_unmarked() {
        let mut files = parse(concat!(
            "diff --git a/a b/a\n@@ -1,7 +1,11 @@\n",
            "-a\n-b\n-c\n-\n-\n-\n between\n",
            "+a\n+b\n+c\n+\n+\n+\n gap\n+a\n+b\n+c\n"
        ));
        let before = files.clone();
        detect_moved_code(&mut files, DEFAULT_MIN_MOVE_LINES);
        assert_eq!(before, files);
        detect_moved_code(&mut [], DEFAULT_MIN_MOVE_LINES);
    }

    #[test]
    fn hides_rebased_hunks_and_reports_new_edits() {
        let old = parse("diff --git a/f b/f\n@@ -1,2 +1,2 @@\n same context\n-1\n+2\n");
        let rebased = "diff --git a/f b/f\n@@ -10,2 +12,2 @@\n same context\n-1\n+2\n";
        let review = diff_since_last_review(&old, &parse(rebased), "old", "rebased");
        assert_eq!(review.total_files, 0);
        assert_eq!(review.compared_against_rev.as_deref(), Some("old"));
        assert!(review.trunk_changes_removed);
        let edited = parse(&format!("{rebased}@@ -20 +22 @@\n-3\n+4\n"));
        let review = diff_since_last_review(&old, &edited, "old", "edited");
        assert_eq!(
            (
                review.total_files,
                review.total_additions,
                review.total_deletions
            ),
            (1, 1, 1)
        );
        assert_eq!(review.files[0].hunks, edited[0].hunks[1..]);
    }

    #[test]
    fn moving_the_same_edit_to_a_different_scope_shows_undo_and_new_edit() {
        let old =
            parse("diff --git a/f b/f\n@@ -1,2 +1,2 @@ first\n first context\n-before\n+after\n");
        let new = parse(
            "diff --git a/f b/f\n@@ -20,2 +20,2 @@ second\n second context\n-before\n+after\n",
        );
        let review = diff_since_last_review(&old, &new, "old", "new");
        let hunks = &review.files[0].hunks;
        assert_eq!(hunks.len(), 2);
        assert_eq!(hunks[0].lines[1].text, "after");
        assert_eq!(hunks[0].lines[1].kind, DiffLineKind::Removed);
        assert_eq!(hunks[1], new[0].hunks[0]);
    }

    #[test]
    fn partial_revert_inverts_only_the_missing_hunk() {
        const KEPT: &str = "diff --git a/f b/f\n@@ -1 +1 @@\n-old kept\n+new kept\n";
        let old = parse(&format!(
            "{KEPT}@@ -20 +20 @@\n-old reverted\n+new reverted\n"
        ));
        let review = diff_since_last_review(&old, &parse(KEPT), "old", "new");
        let hunks = &review.files[0].hunks;
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].lines[0].text, "new reverted");
        assert_eq!(hunks[0].lines[0].kind, DiffLineKind::Removed);
        assert_eq!(hunks[0].lines[1].text, "old reverted");
        assert_eq!(hunks[0].lines[1].kind, DiffLineKind::Added);
        assert_eq!((review.total_additions, review.total_deletions), (1, 1));
    }

    #[test]
    fn nearby_trunk_changes_do_not_reopen_the_kept_edit_in_a_partial_revert() {
        const HEADER: &str = "diff --git a/f b/f\n";
        let old = parse(&format!(
            "{HEADER}@@ -2,3 +2,3 @@\n old trunk context\n-before\n+after\n stable context\n@@ -20 +20 @@\n-original\n+reverted\n"
        ));
        let new = parse(&format!(
            "{HEADER}@@ -5,3 +5,3 @@\n new trunk context\n-before\n+after\n stable context\n"
        ));
        let review = diff_since_last_review(&old, &new, "old", "new");
        assert_eq!(review.files[0].hunks, [invert_hunk(&old[0].hunks[1])]);
        assert!(diff_since_last_review(&parse(&format!(
            "{HEADER}@@ -2,3 +2,3 @@\n old trunk context\n-before\n+after\n stable context\n"
        )), &new, "old", "new").files.is_empty());
    }

    #[test]
    fn does_not_pair_ambiguous_edits_or_edits_moved_between_unscoped_locations() {
        let old = parse("diff --git a/f b/f\n@@ -1,2 +1,2 @@\n alpha\n-before\n+after\n");
        let moved = parse("diff --git a/f b/f\n@@ -20,2 +20,2 @@\n beta\n-before\n+after\n");
        assert_eq!(
            diff_since_last_review(&old, &moved, "old", "new").files[0]
                .hunks
                .len(),
            2
        );
        let old = parse(
            "diff --git a/f b/f\n@@ -1,2 +1,2 @@ same scope\n alpha\n-before\n+after\n@@ -20,2 +20,2 @@ same scope\n beta\n-before\n+after\n",
        );
        let new = parse(
            "diff --git a/f b/f\n@@ -1,2 +1,2 @@ same scope\n alpha\n-before\n+after\n@@ -20,2 +20,2 @@ same scope\n gamma\n-before\n+after\n",
        );
        let review = diff_since_last_review(&old, &new, "old", "new");
        assert_eq!(
            review.files[0].hunks,
            [invert_hunk(&old[0].hunks[1]), new[0].hunks[1].clone()]
        );
    }

    #[test]
    fn retains_eof_newline_state_and_numbers_suppressed_blank_context() {
        let old = parse("diff --git a/f b/f\n@@ -1,2 +1,2 @@\n\n-old\n+new\n");
        let new = parse(
            "diff --git a/f b/f\n@@ -1,2 +1,2 @@\n\n-old\n+new\n\\ No newline at end of file\n",
        );
        let lines = &new[0].hunks[0].lines;
        assert_eq!(
            (lines[0].kind, lines[0].old_line, lines[0].new_line),
            (DiffLineKind::Context, Some(1), Some(1))
        );
        assert_eq!(lines[2].new_line, Some(2));
        assert!(lines[2].no_newline_at_eof);
        assert!(!lines[1].no_newline_at_eof);
        let review = diff_since_last_review(&old, &new, "old", "new");
        assert_eq!(review.files[0].hunks.len(), 2);
        assert!(review.files[0].hunks[1].lines[2].no_newline_at_eof);
    }

    #[test]
    fn follow_up_rename_reports_reviewed_destination_to_current_destination() {
        let rename = |path| {
            parse(&format!(
                "diff --git a/a b/{path}\nsimilarity index 100%\nrename from a\nrename to {path}\n"
            ))
        };
        let review = diff_since_last_review(&rename("b"), &rename("c"), "old", "new");
        assert_eq!(review.total_files, 1);
        assert_eq!(review.files[0].path, "c");
        assert_eq!(review.files[0].old_path.as_deref(), Some("b"));
        assert_eq!(
            review.files[0].change_kind,
            FileChangeKind::Renamed {
                from: "b".into(),
                similarity: 100
            }
        );
    }

    #[test]
    fn reports_reverts_renames_and_incomplete_patches_conservatively() {
        let old = parse("diff --git a/a b/a\nnew file mode 100644\n@@ -0,0 +1 @@\n+content\n");
        let review = diff_since_last_review(&old, &[], "old", "new");
        assert_eq!(review.files[0].change_kind, FileChangeKind::Deleted);
        assert_eq!(review.files[0].hunks[0].lines[0].old_line, Some(1));
        assert_eq!(
            review.files[0].hunks[0].lines[0].kind,
            DiffLineKind::Removed
        );
        let renamed =
            parse("diff --git a/a b/b\nsimilarity index 100%\nrename from a\nrename to b\n");
        assert_eq!(
            diff_since_last_review(&old, &renamed, "old", "new").files,
            renamed
        );
        assert!(
            diff_since_last_review(&renamed, &renamed, "old", "new")
                .files
                .is_empty()
        );
        let mut incomplete = old;
        incomplete[0].truncated = true;
        assert_eq!(
            diff_since_last_review(&incomplete, &incomplete, "old", "new").files,
            incomplete
        );
    }

    #[test]
    fn relocates_only_exact_unique_matches_across_rewrites() {
        let anchor = CommentAnchor {
            id: "1".into(),
            author: "Reviewer".into(),
            body: "Why?".into(),
            path: "original".into(),
            revision: "reviewed".into(),
            line: 2,
            side: CommentSide::New,
            context_before: vec!["before".into()],
            target_line: "target".into(),
            context_after: vec!["after".into()],
        };
        let renamed = parse(
            "diff --git a/original b/renamed\nsimilarity index 95%\nrename from original\nrename to renamed\n",
        );
        let deleted = parse("diff --git a/original b/original\ndeleted file mode 100644\n");
        type Rewrite<'a> = (&'a [FileDiff], &'a str, &'a [&'a str], Result<u32, &'a str>);
        let cases: &[Rewrite<'_>] = &[
            (
                &[],
                "original",
                &["trunk", "before", "target", "after"],
                Ok(3),
            ),
            (&renamed, "renamed", &["before", "target", "after"], Ok(2)),
            (
                &[],
                "original",
                &["before", "edited", "after"],
                Err("target line or surrounding context changed"),
            ),
            (
                &[],
                "original",
                &["before", "after"],
                Err("target line or surrounding context changed"),
            ),
            (
                &[],
                "original",
                &["before", "target", "changed"],
                Err("target line or surrounding context changed"),
            ),
            (
                &[],
                "original",
                &["before", "target", "after", "before", "target", "after"],
                Err("ambiguous match across multiple lines"),
            ),
            (&[], "different", &[], Err("file deleted or unavailable")),
            (
                &deleted,
                "original",
                &["before", "target", "after"],
                Err("file deleted or unavailable"),
            ),
        ];
        for &(files, path, lines, expected) in cases {
            let contents =
                BTreeMap::from([(path.into(), lines.iter().map(|&line| line.into()).collect())]);
            let comment = &relocate_comments(core::slice::from_ref(&anchor), files, &contents)[0];
            assert_eq!(
                (&comment.id, &comment.author, &comment.body),
                (&anchor.id, &anchor.author, &anchor.body)
            );
            assert_eq!(
                comment.placement,
                match expected {
                    Ok(line) => CommentPlacement::Current {
                        path: path.into(),
                        line,
                        side: anchor.side
                    },
                    Err(reason) => CommentPlacement::Outdated {
                        original_path: anchor.path.clone(),
                        original_revision: anchor.revision.clone(),
                        original_line: anchor.line,
                        reason: reason.into(),
                    },
                }
            );
        }
        assert!(relocate_comments(&[], &[], &BTreeMap::new()).is_empty());
    }

    #[test]
    fn parses_large_reviews_within_the_design_budget() {
        let mut many_files = String::new();
        for index in 0..500 {
            write!(
                many_files,
                "diff --git a/{index} b/{index}\n@@ -1 +1 @@\n-a\n+b\n"
            )
            .unwrap();
        }
        let mut many_lines = String::from("diff --git a/f b/f\n@@ -0,0 +1,10000 @@\n");
        for index in 0..10_000 {
            writeln!(many_lines, "+line {index}").unwrap();
        }
        let start = Instant::now();
        assert_eq!(parse(&many_files).len(), 500);
        assert_eq!(parse(&many_lines)[0].hunks[0].lines.len(), 10_000);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn computes_syntax_tokens_and_intraline_spans_respecting_limits_and_utf8() {
        let raw = "\
diff --git a/src/lib.rs b/src/lib.rs
@@ -1,2 +1,2 @@
-pub fn parse(raw: &str) -> Option<u32> {
+pub fn parse(patch_text: &str) -> Option<usize> {
     let msg = \"עברית\";
";
        let files = parse(raw);
        let lines = &files[0].hunks[0].lines;
        let removed = &lines[0];
        let added = &lines[1];
        assert!(!removed.tokens.is_empty());
        assert!(!added.tokens.is_empty());
        let removed_spans: Vec<&str> = removed
            .spans
            .iter()
            .map(|s| &removed.text[s.start..s.end])
            .collect();
        let added_spans: Vec<&str> = added
            .spans
            .iter()
            .map(|s| &added.text[s.start..s.end])
            .collect();
        assert_eq!(removed_spans, alloc::vec!["raw", "u32"]);
        assert_eq!(added_spans, alloc::vec!["patch_text", "usize"]);
        let rows = to_split_rows(&files[0].hunks[0]);
        assert_eq!(rows[0].left.as_ref().unwrap().spans, removed.spans);
        assert_eq!(rows[0].right.as_ref().unwrap().spans, added.spans);

        // Lines exceeding max_line_bytes are truncated and skip tokenization & intraline diffing.
        let limits = DiffLimits {
            max_line_bytes: 12,
            ..DiffLimits::default()
        };
        let limited = parse_unified_diff(raw, &DerivedFileConfig::default(), &limits);
        assert!(limited[0].truncated);
        assert!(limited[0].hunks[0].lines[0].tokens.is_empty());
        assert!(limited[0].hunks[0].lines[0].spans.is_empty());
        assert!(limited[0].hunks[0].lines[1].tokens.is_empty());
        assert!(limited[0].hunks[0].lines[1].spans.is_empty());
    }

    #[test]
    fn renders_ten_thousand_realistic_lines_without_truncation() {
        let mut patch = String::from("diff --git a/src/lib.rs b/src/lib.rs\n@@ -0,0 +1,10000 @@\n");
        for index in 0..10_000 {
            let line = format!(
                "+pub fn generated_handler_{index:05}(input: &str) -> usize {{ input.len().saturating_add({index:05}) }}"
            );
            debug_assert!((80..=120).contains(&line.len()));
            patch.push_str(&line);
            patch.push('\n');
        }
        assert!(patch.len() > 512 * 1024);
        assert!(patch.len() < DiffLimits::default().max_file_bytes);

        let start = Instant::now();
        let files = parse(&patch);
        let elapsed = start.elapsed();

        assert_eq!(files.len(), 1);
        let file = &files[0];
        assert!(!file.truncated);
        assert_eq!(file.truncation_reason, None);
        assert_eq!(file.additions, 10_000);
        assert_eq!(file.hunks.len(), 1);
        assert_eq!(file.hunks[0].lines.len(), 10_000);
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    }

    #[test]
    fn truncates_files_exceeding_default_max_file_bytes() {
        let line_count = 18_000;
        let mut patch = format!("diff --git a/gen.rs b/gen.rs\n@@ -0,0 +1,{line_count} @@\n");
        for index in 0..line_count {
            let line = format!(
                "+pub const GENERATED_RECORD_{index:05}: &str = \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\";"
            );
            debug_assert!((80..=120).contains(&line.len()));
            patch.push_str(&line);
            patch.push('\n');
        }
        assert!(patch.len() > DiffLimits::default().max_file_bytes);

        let files = parse(&patch);
        assert_eq!(files.len(), 1);
        let file = &files[0];
        assert_eq!(file.byte_size, patch.len());
        assert_eq!(file.additions, line_count);
        assert!(file.truncated);
        assert_eq!(
            file.truncation_reason.as_deref(),
            Some("file byte limit exceeded")
        );
        assert!(file.hunks[0].lines.len() < line_count);
    }
}
