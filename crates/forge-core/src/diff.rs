//! Read-only projections of Git patches and review anchors.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::derived::{DerivedFileConfig, DerivedRuleKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffMode {
    Unified,
    Split,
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
            let (left, right) = (left.next().cloned(), right.next().cloned());
            if left.is_none() && right.is_none() {
                break;
            }
            rows.push(SplitRow { left, right });
        }
    }
    rows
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
                files.push(file.finish(derived));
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
        files.push(file.finish(derived));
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
        }
    }

    fn finish(mut self, derived: &DerivedFileConfig) -> FileDiff {
        self.diff.derived_rule = derived.rule_for(&self.diff.path).map(|rule| rule.kind);
        self.diff.collapsed_by_default = self.diff.derived_rule.is_some();
        self.diff.file_kind = classify_file_kind(&self.diff.path, self.binary);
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
            if prefix.len() < content.len() {
                self.truncate("line byte limit exceeded");
            }
            if let Some(hunk) = self.diff.hunks.last_mut() {
                hunk.lines.push(DiffLine {
                    kind,
                    old_line,
                    new_line,
                    text: prefix.into(),
                    no_newline_at_eof: false,
                });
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPathChange {
    Renamed(String),
    Deleted,
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorFileStatus {
    Lines(Vec<String>),
    TooLarge,
}

fn path_changes_from_files(files: &[FileDiff]) -> BTreeMap<String, AnchorPathChange> {
    let mut path_changes = BTreeMap::new();
    for file in files {
        match &file.change_kind {
            FileChangeKind::Renamed { from, .. } => {
                path_changes.insert(from.clone(), AnchorPathChange::Renamed(file.path.clone()));
            }
            FileChangeKind::Deleted => {
                path_changes
                    .entry(file.path.clone())
                    .or_insert(AnchorPathChange::Deleted);
            }
            _ => {}
        }
    }
    for file in files {
        if let FileChangeKind::Renamed { from, .. } = &file.change_kind
            && from != &file.path
        {
            path_changes
                .entry(file.path.clone())
                .or_insert(AnchorPathChange::Replaced);
        }
    }
    path_changes
}

fn file_statuses_from_contents(
    contents: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, AnchorFileStatus> {
    contents
        .iter()
        .map(|(path, lines)| (path.clone(), AnchorFileStatus::Lines(lines.clone())))
        .collect()
}

pub fn relocate_comments(
    anchors: &[CommentAnchor],
    base_files: &[FileDiff],
    base_file_contents: &BTreeMap<String, Vec<String>>,
    head_files: &[FileDiff],
    head_file_contents: &BTreeMap<String, Vec<String>>,
) -> Vec<RelocatedComment> {
    let base_changes = path_changes_from_files(base_files);
    let base_statuses = file_statuses_from_contents(base_file_contents);
    let head_changes = path_changes_from_files(head_files);
    let head_statuses = file_statuses_from_contents(head_file_contents);
    anchors
        .iter()
        .map(|anchor| {
            let (path_changes, file_statuses) = match anchor.side {
                CommentSide::Old => (&base_changes, &base_statuses),
                CommentSide::New => (&head_changes, &head_statuses),
            };
            relocate_anchor(anchor, path_changes, file_statuses)
        })
        .collect()
}

pub fn relocate_comments_with_status(
    anchors: &[CommentAnchor],
    path_changes: &BTreeMap<String, AnchorPathChange>,
    file_statuses: &BTreeMap<String, AnchorFileStatus>,
) -> Vec<RelocatedComment> {
    anchors
        .iter()
        .map(|anchor| relocate_anchor(anchor, path_changes, file_statuses))
        .collect()
}

fn relocate_anchor(
    anchor: &CommentAnchor,
    path_changes: &BTreeMap<String, AnchorPathChange>,
    file_statuses: &BTreeMap<String, AnchorFileStatus>,
) -> RelocatedComment {
    let placement = match path_changes.get(&anchor.path) {
        Some(AnchorPathChange::Deleted) => Err("file deleted or unavailable"),
        Some(AnchorPathChange::Replaced) => Err("file replaced by an unrelated file"),
        Some(AnchorPathChange::Renamed(new_path)) => {
            relocate_at_path(anchor, new_path.as_str(), file_statuses)
        }
        None => relocate_at_path(anchor, anchor.path.as_str(), file_statuses),
    }
    .map_or_else(
        |reason| CommentPlacement::Outdated {
            original_path: anchor.path.clone(),
            original_revision: anchor.revision.clone(),
            original_line: anchor.line,
            reason: reason.into(),
        },
        |(path, line)| CommentPlacement::Current {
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
}

fn relocate_at_path<'a>(
    anchor: &CommentAnchor,
    path: &'a str,
    file_statuses: &BTreeMap<String, AnchorFileStatus>,
) -> Result<(&'a str, u32), &'static str> {
    match file_statuses.get(path) {
        Some(AnchorFileStatus::Lines(lines)) => find_anchor(anchor, lines).map(|line| (path, line)),
        Some(AnchorFileStatus::TooLarge) => Err("file exceeds maximum size limit"),
        None => Err("file deleted or unavailable"),
    }
}

fn normalize_line(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

fn lines_match(candidate: &[String], expected: &[String]) -> bool {
    candidate.len() == expected.len()
        && candidate
            .iter()
            .zip(expected)
            .all(|(a, b)| normalize_line(a) == normalize_line(b))
}

fn find_anchor(anchor: &CommentAnchor, lines: &[String]) -> Result<u32, &'static str> {
    let before = anchor.context_before.len();
    let after = anchor.context_after.len();
    if before == 0 && after == 0 && !(lines.len() == 1 && anchor.line == 1) {
        return Err("insufficient surrounding context");
    }
    let mut matches = lines
        .windows(before + 1 + after)
        .enumerate()
        .filter(|(_, window)| {
            normalize_line(&window[before]) == normalize_line(&anchor.target_line)
                && lines_match(&window[..before], &anchor.context_before)
                && lines_match(&window[before + 1..], &anchor.context_after)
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
            let comment = &relocate_comments(
                core::slice::from_ref(&anchor),
                &[],
                &BTreeMap::new(),
                files,
                &contents,
            )[0];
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
        assert!(relocate_comments(&[], &[], &BTreeMap::new(), &[], &BTreeMap::new()).is_empty());
    }

    #[test]
    fn relocates_old_and_new_side_anchors_independently() {
        let old_anchor = CommentAnchor {
            id: "old".into(),
            author: "Reviewer".into(),
            body: "Deleted line".into(),
            path: "original".into(),
            revision: "old-base".into(),
            line: 2,
            side: CommentSide::Old,
            context_before: vec!["before".into()],
            target_line: "target".into(),
            context_after: vec!["after".into()],
        };
        let new_anchor = CommentAnchor {
            id: "new".into(),
            author: "Reviewer".into(),
            body: "Added line".into(),
            path: "original".into(),
            revision: "old-head".into(),
            line: 2,
            side: CommentSide::New,
            context_before: vec!["before".into()],
            target_line: "target".into(),
            context_after: vec!["after".into()],
        };
        let base_renamed = parse(
            "diff --git a/original b/base-renamed\nsimilarity index 95%\nrename from original\nrename to base-renamed\n",
        );
        let head_renamed = parse(
            "diff --git a/original b/head-renamed\nsimilarity index 95%\nrename from original\nrename to head-renamed\n",
        );
        let deleted = parse("diff --git a/original b/original\ndeleted file mode 100644\n");

        // Old and New anchors resolve against their own side's renames and contents.
        let base_contents = BTreeMap::from([(
            "base-renamed".into(),
            vec![
                "base-1".into(),
                "before".into(),
                "target".into(),
                "after".into(),
            ],
        )]);
        let head_contents = BTreeMap::from([(
            "head-renamed".into(),
            vec![
                "head-1".into(),
                "head-2".into(),
                "head-3".into(),
                "before".into(),
                "target".into(),
                "after".into(),
            ],
        )]);
        let relocated = relocate_comments(
            &[old_anchor.clone(), new_anchor.clone()],
            &base_renamed,
            &base_contents,
            &head_renamed,
            &head_contents,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Current {
                path: "base-renamed".into(),
                line: 3,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            relocated[1].placement,
            CommentPlacement::Current {
                path: "head-renamed".into(),
                line: 5,
                side: CommentSide::New,
            }
        );

        // Head-side deletion does not invalidate Old-side anchors; base-side deletion does.
        let single_contents = BTreeMap::from([(
            "original".into(),
            vec!["before".into(), "target".into(), "after".into()],
        )]);
        let head_deleted_result = relocate_comments(
            &[old_anchor.clone(), new_anchor.clone()],
            &[],
            &single_contents,
            &deleted,
            &single_contents,
        );
        assert_eq!(
            head_deleted_result[0].placement,
            CommentPlacement::Current {
                path: "original".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            head_deleted_result[1].placement,
            CommentPlacement::Outdated {
                original_path: "original".into(),
                original_revision: "old-head".into(),
                original_line: 2,
                reason: "file deleted or unavailable".into(),
            }
        );

        let base_deleted_result = relocate_comments(
            &[old_anchor, new_anchor],
            &deleted,
            &single_contents,
            &[],
            &single_contents,
        );
        assert_eq!(
            base_deleted_result[0].placement,
            CommentPlacement::Outdated {
                original_path: "original".into(),
                original_revision: "old-base".into(),
                original_line: 2,
                reason: "file deleted or unavailable".into(),
            }
        );
        assert_eq!(
            base_deleted_result[1].placement,
            CommentPlacement::Current {
                path: "original".into(),
                line: 2,
                side: CommentSide::New,
            }
        );
    }

    #[test]
    fn rejects_empty_context_except_for_unchanged_single_line_files() {
        let mut anchor = CommentAnchor {
            id: "1".into(),
            author: "Reviewer".into(),
            body: "Check this".into(),
            path: "file.txt".into(),
            revision: "rev1".into(),
            line: 1,
            side: CommentSide::New,
            context_before: Vec::new(),
            target_line: "only line".into(),
            context_after: Vec::new(),
        };

        // Single-line unchanged file at line 1 is allowed.
        let single_line = BTreeMap::from([("file.txt".into(), vec!["only line".into()])]);
        let relocated = relocate_comments(
            core::slice::from_ref(&anchor),
            &[],
            &BTreeMap::new(),
            &[],
            &single_line,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Current {
                path: "file.txt".into(),
                line: 1,
                side: CommentSide::New,
            }
        );

        // Single-line file where the line changed is outdated.
        let single_changed = BTreeMap::from([("file.txt".into(), vec!["different line".into()])]);
        let relocated = relocate_comments(
            core::slice::from_ref(&anchor),
            &[],
            &BTreeMap::new(),
            &[],
            &single_changed,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Outdated {
                original_path: "file.txt".into(),
                original_revision: "rev1".into(),
                original_line: 1,
                reason: "target line or surrounding context changed".into(),
            }
        );

        // Multi-line file with empty context is rejected even if target_line is unique.
        let multi_line = BTreeMap::from([(
            "file.txt".into(),
            vec!["prefix".into(), "only line".into(), "suffix".into()],
        )]);
        let relocated = relocate_comments(
            core::slice::from_ref(&anchor),
            &[],
            &BTreeMap::new(),
            &[],
            &multi_line,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Outdated {
                original_path: "file.txt".into(),
                original_revision: "rev1".into(),
                original_line: 1,
                reason: "insufficient surrounding context".into(),
            }
        );

        // Single-line file with anchor.line != 1 and empty context is rejected.
        anchor.line = 2;
        let relocated = relocate_comments(
            core::slice::from_ref(&anchor),
            &[],
            &BTreeMap::new(),
            &[],
            &single_line,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Outdated {
                original_path: "file.txt".into(),
                original_revision: "rev1".into(),
                original_line: 2,
                reason: "insufficient surrounding context".into(),
            }
        );
    }

    #[test]
    fn normalizes_crlf_and_reports_size_limit_and_replacement_reasons() {
        let anchor = CommentAnchor {
            id: "1".into(),
            author: "Reviewer".into(),
            body: "CRLF check".into(),
            path: "file.txt".into(),
            revision: "rev1".into(),
            line: 2,
            side: CommentSide::New,
            context_before: vec!["before\r".into()],
            target_line: "target".into(),
            context_after: vec!["after".into()],
        };

        // CRLF lines in candidate match LF/CRLF anchor lines.
        let crlf_contents = BTreeMap::from([(
            "file.txt".into(),
            vec![
                "header\r".into(),
                "before\r".into(),
                "target\r".into(),
                "after\r".into(),
            ],
        )]);
        let relocated = relocate_comments(
            core::slice::from_ref(&anchor),
            &[],
            &BTreeMap::new(),
            &[],
            &crlf_contents,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Current {
                path: "file.txt".into(),
                line: 3,
                side: CommentSide::New,
            }
        );

        // Oversized file emits explicit size-limit reason.
        let oversized = BTreeMap::from([("file.txt".into(), AnchorFileStatus::TooLarge)]);
        let relocated = relocate_comments_with_status(
            core::slice::from_ref(&anchor),
            &BTreeMap::new(),
            &oversized,
        );
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Outdated {
                original_path: "file.txt".into(),
                original_revision: "rev1".into(),
                original_line: 2,
                reason: "file exceeds maximum size limit".into(),
            }
        );

        // Replaced file emits explicit replacement reason even when content matches.
        let replaced = BTreeMap::from([("file.txt".into(), AnchorPathChange::Replaced)]);
        let matching = BTreeMap::from([(
            "file.txt".into(),
            AnchorFileStatus::Lines(vec!["before".into(), "target".into(), "after".into()]),
        )]);
        let relocated =
            relocate_comments_with_status(core::slice::from_ref(&anchor), &replaced, &matching);
        assert_eq!(
            relocated[0].placement,
            CommentPlacement::Outdated {
                original_path: "file.txt".into(),
                original_revision: "rev1".into(),
                original_line: 2,
                reason: "file replaced by an unrelated file".into(),
            }
        );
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
