//! Pure, `#![no_std]` failure signatures, batch attribution, and incident rules (Design §5).

extern crate alloc;

use alloc::borrow::Cow;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::culprit::RepairOutcome;
use crate::trunk::CheckVerdict;

/// Reduced failure identity: `(check, kind, subject)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureSignature<'a> {
    pub check: &'a str,
    pub kind: &'a str,
    pub subject: Cow<'a, str>,
}

/// Owned failure signature `(check, kind, subject)` for persisted incident records.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnedFailureSignature {
    pub check: String,
    pub kind: String,
    pub subject: String,
}

impl OwnedFailureSignature {
    /// Construct an owned failure signature from a borrowed [`FailureSignature`].
    pub fn from_signature(signature: &FailureSignature<'_>) -> Self {
        Self {
            check: signature.check.to_string(),
            kind: signature.kind.to_string(),
            subject: signature.subject.as_ref().to_string(),
        }
    }

    /// Borrow this owned signature as a [`FailureSignature`].
    pub fn as_borrowed(&self) -> FailureSignature<'_> {
        FailureSignature {
            check: self.check.as_str(),
            kind: self.kind.as_str(),
            subject: Cow::Borrowed(self.subject.as_str()),
        }
    }
}

impl From<FailureSignature<'_>> for OwnedFailureSignature {
    fn from(signature: FailureSignature<'_>) -> Self {
        Self::from_signature(&signature)
    }
}

/// Deterministic incident identifier derived from a failure signature so that
/// Supremal opens at most one active incident per cause signature.
pub fn incident_id_for_signature(signature: &FailureSignature<'_>) -> String {
    format!(
        "inc:{}:{}:{}",
        signature.check, signature.kind, signature.subject
    )
}

/// Lifecycle state of an [`Incident`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentStatus {
    Open,
    Closed,
}

impl IncidentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

/// Metadata identifying the first bad trunk landing for an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBadLanding {
    pub commit_sha: String,
    pub pr_number: Option<u64>,
    pub batch_number: Option<u64>,
    pub check_ran_in_batch: bool,
    pub skipped_check_jobs: usize,
}

/// Verified repair PR pinned to both the PR head SHA and the trunk tip SHA
/// against which the merged tree passed the failing check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairAttachment {
    pub pr_number: u64,
    pub pr_head_sha: String,
    pub trunk_tip_sha: String,
    pub verified_at_ms: u64,
}

/// Pure incident aggregate tracking cause, status, first bad landing,
/// revision-pinned repair attachment, and closing verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    pub id: String,
    pub signature: OwnedFailureSignature,
    pub status: IncidentStatus,
    pub opened_at_ms: u64,
    pub first_bad_landing: Option<FirstBadLanding>,
    pub repair: Option<RepairAttachment>,
    pub closing_verdict: Option<CheckVerdict>,
    pub closing_trunk_sha: Option<String>,
    pub closed_at_ms: Option<u64>,
}

impl Incident {
    /// Open a new incident for `signature`.
    pub fn open(
        signature: FailureSignature<'_>,
        opened_at_ms: u64,
        first_bad_landing: Option<FirstBadLanding>,
    ) -> Self {
        open_incident(signature, opened_at_ms, first_bad_landing)
    }

    /// Returns true while the incident is open.
    pub const fn is_open(&self) -> bool {
        matches!(self.status, IncidentStatus::Open)
    }

    /// Returns true only when this incident is open and has a verified repair
    /// pinned to the exact `(pr_number, pr_head_sha, trunk_tip_sha)` tuple.
    pub fn has_valid_repair_for(
        &self,
        pr_number: u64,
        pr_head_sha: &str,
        trunk_tip_sha: &str,
    ) -> bool {
        if !self.is_open() || pr_head_sha.is_empty() || trunk_tip_sha.is_empty() {
            return false;
        }
        let Some(repair) = &self.repair else {
            return false;
        };
        repair.pr_number == pr_number
            && repair.pr_head_sha == pr_head_sha
            && repair.trunk_tip_sha == trunk_tip_sha
    }
}

/// Open a new [`Incident`] for a failure signature.
pub fn open_incident(
    signature: FailureSignature<'_>,
    opened_at_ms: u64,
    first_bad_landing: Option<FirstBadLanding>,
) -> Incident {
    Incident {
        id: incident_id_for_signature(&signature),
        signature: OwnedFailureSignature::from_signature(&signature),
        status: IncidentStatus::Open,
        opened_at_ms,
        first_bad_landing,
        repair: None,
        closing_verdict: None,
        closing_trunk_sha: None,
        closed_at_ms: None,
    }
}

/// Attach a revision-pinned repair to an open incident only when the merged
/// tree explicitly passed the failing check (`CheckVerdict::Pass`).
///
/// Non-passing verdicts (`Fail`, `NotEvaluated`), closed incidents, or empty
/// revision SHAs leave the incident unchanged.
pub fn attach_repair(
    incident: &Incident,
    pr_number: u64,
    pr_head_sha: &str,
    trunk_tip_sha: &str,
    verdict: CheckVerdict,
    verified_at_ms: u64,
) -> Incident {
    let mut updated = incident.clone();
    if !updated.is_open()
        || !matches!(verdict, CheckVerdict::Pass)
        || pr_head_sha.is_empty()
        || trunk_tip_sha.is_empty()
    {
        return updated;
    }
    updated.repair = Some(RepairAttachment {
        pr_number,
        pr_head_sha: pr_head_sha.to_string(),
        trunk_tip_sha: trunk_tip_sha.to_string(),
        verified_at_ms,
    });
    updated
}

/// Attach a repair from a [`RepairOutcome`] produced by [`crate::culprit::find_repair`].
pub fn attach_repair_from_outcome(
    incident: &Incident,
    outcome: RepairOutcome<&str>,
    trunk_tip_sha: &str,
    verified_at_ms: u64,
) -> Incident {
    match outcome {
        RepairOutcome::Found {
            pr_number,
            revision,
        } => attach_repair(
            incident,
            pr_number,
            revision,
            trunk_tip_sha,
            CheckVerdict::Pass,
            verified_at_ms,
        ),
        RepairOutcome::NoneFound { .. } => incident.clone(),
    }
}

/// Clear an attached repair if either the current trunk tip SHA or the repair
/// PR's current head SHA no longer matches the pinned revision.
pub fn invalidate_stale_repair(
    incident: &Incident,
    current_trunk_tip_sha: Option<&str>,
    current_pr_head_sha: Option<&str>,
) -> Incident {
    let mut updated = incident.clone();
    if let Some(repair) = &updated.repair {
        let trunk_moved = current_trunk_tip_sha.is_some_and(|sha| sha != repair.trunk_tip_sha);
        let pr_moved = current_pr_head_sha.is_some_and(|sha| sha != repair.pr_head_sha);
        if trunk_moved || pr_moved {
            updated.repair = None;
        }
    }
    updated
}

/// Clear an attached repair when the trunk tip advances to a different SHA.
pub fn invalidate_repair_on_trunk_move(incident: &Incident, new_trunk_tip_sha: &str) -> Incident {
    invalidate_stale_repair(incident, Some(new_trunk_tip_sha), None)
}

/// Clear an attached repair when the repairing PR's head SHA changes.
pub fn invalidate_repair_on_pr_update(
    incident: &Incident,
    pr_number: u64,
    new_pr_head_sha: &str,
) -> Incident {
    if incident
        .repair
        .as_ref()
        .is_some_and(|r| r.pr_number == pr_number)
    {
        invalidate_stale_repair(incident, None, Some(new_pr_head_sha))
    } else {
        incident.clone()
    }
}

/// Close an open incident only when [`should_close_incident`] returns true
/// (explicit [`CheckVerdict::Pass`] on a later trunk commit).
pub fn close_incident(
    incident: &Incident,
    later_trunk_verdict: CheckVerdict,
    trunk_sha: &str,
    closed_at_ms: u64,
) -> Incident {
    let mut updated = incident.clone();
    if updated.is_open() && should_close_incident(later_trunk_verdict) {
        updated.status = IncidentStatus::Closed;
        updated.closing_verdict = Some(later_trunk_verdict);
        updated.closing_trunk_sha = Some(trunk_sha.to_string());
        updated.closed_at_ms = Some(closed_at_ms);
        updated.repair = None;
    }
    updated
}

/// Cause attribution for a failed queue batch, in strict Design §5 precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribution {
    Infrastructure,
    Trunk,
    OneChange,
    Combination,
    Unknown,
}

/// Inputs used to attribute a failed batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributionInput {
    pub is_infrastructure: bool,
    pub reproduces_on_trunk: bool,
    /// Number of batch members that reproduce the failure when merged alone.
    pub failing_members_alone: usize,
    /// True when every member passes alone (and trunk passes alone).
    pub all_members_pass_alone: bool,
    /// Total number of members in the batch.
    pub member_count: usize,
    /// Historical fallback when Supremal cannot run the check:
    /// true when every finished batch with one candidate change fails and at
    /// least two batches without it do not.
    pub historical_single_culprit: bool,
}

/// Attribute a failed batch in strict Design §5 order:
/// Infrastructure -> Trunk -> OneChange -> Combination -> Unknown.
///
/// A change is never blamed for a failure that reproduces on the trunk alone.
pub const fn attribute_batch(input: &AttributionInput) -> Attribution {
    if input.is_infrastructure {
        return Attribution::Infrastructure;
    }
    if input.reproduces_on_trunk {
        return Attribution::Trunk;
    }
    if input.failing_members_alone == 1 || input.historical_single_culprit {
        return Attribution::OneChange;
    }
    if input.all_members_pass_alone && input.member_count >= 2 {
        return Attribution::Combination;
    }
    Attribution::Unknown
}

/// Configurable thresholds for opening a non-trunk incident from repeated batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentThresholds {
    pub repeated_count: usize,
    pub window_size: usize,
}

impl IncidentThresholds {
    pub const DEFAULT: Self = Self {
        repeated_count: 3,
        window_size: 10,
    };
}

/// Returns true when an incident should open for a signature.
pub const fn should_open_incident(
    trunk_broken: bool,
    recent_matching_batches: usize,
    common_change_present: bool,
    thresholds: IncidentThresholds,
) -> bool {
    trunk_broken || (recent_matching_batches >= thresholds.repeated_count && !common_change_present)
}

/// Returns true only when a later trunk commit explicitly passed the check.
/// Never closes an incident because a check was skipped or not evaluated.
pub const fn should_close_incident(later_trunk_verdict: CheckVerdict) -> bool {
    matches!(later_trunk_verdict, CheckVerdict::Pass)
}

/// Reduce a failure diagnostic to a stable `(check, kind, subject)` signature.
///
/// Supports file-size and visibility ratchets, Clippy, Rust compiler errors, cargo-nextest,
/// Python unittest, and a general fallback.
pub fn parse_failure_signature<'a>(check: &'a str, diagnostic: &'a str) -> FailureSignature<'a> {
    let diagnostic = diagnostic.trim();
    let first_line = diagnostic.lines().next().unwrap_or_default().trim_end();
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(parse_ratchet_signature)
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(parse_visibility_ratchet_signature)
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_rustc_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = parse_clippy_signature(check, diagnostic) {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_rust_syntax_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_nextest_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_python_unittest_signature(check, line))
    {
        return sig;
    }
    FailureSignature {
        check,
        kind: "error",
        subject: normalize_counts(first_line),
    }
}

const TEMP_PATH_MARKERS: [&str; 3] = ["/var/tmp/", "/_temp/", "/tmp/"];

fn normalize_counts(line: &str) -> Cow<'_, str> {
    match normalize_temp_paths(line) {
        Cow::Borrowed(s) => normalize_standalone_numbers(s),
        Cow::Owned(owned) => match normalize_standalone_numbers(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(normalized) => Cow::Owned(normalized),
        },
    }
}

fn normalize_temp_paths(line: &str) -> Cow<'_, str> {
    let mut normalized = String::new();
    let mut copied_until = 0;
    let mut scan_from = 0;

    while let Some((marker_offset, marker_len)) = find_next_temp_marker(&line[scan_from..]) {
        let after_marker = scan_from + marker_offset + marker_len;
        let tail = &line[after_marker..];
        let path_len = tail.find(is_path_delimiter).unwrap_or(tail.len());
        let path = &tail[..path_len];
        if let Some(last_slash) = path.rfind('/')
            && !path[..last_slash].is_empty()
        {
            normalized.push_str(&line[copied_until..after_marker]);
            normalized.push_str("<tmp>");
            copied_until = after_marker + last_slash;
        }
        scan_from = after_marker + path_len;
    }

    if copied_until == 0 {
        Cow::Borrowed(line)
    } else {
        normalized.push_str(&line[copied_until..]);
        Cow::Owned(normalized)
    }
}

fn find_next_temp_marker(text: &str) -> Option<(usize, usize)> {
    TEMP_PATH_MARKERS
        .into_iter()
        .filter_map(|marker| text.find(marker).map(|offset| (offset, marker.len())))
        .min_by_key(|&(offset, _)| offset)
}

fn is_path_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            ';' | ',' | '\'' | '"' | '`' | ')' | ']' | '}' | '>' | '<' | ':'
        )
}

fn normalize_standalone_numbers(line: &str) -> Cow<'_, str> {
    let mut normalized = String::new();
    let mut copied_until = 0;
    let mut chars = line.char_indices().peekable();
    let mut previous_is_word = false;
    while let Some((start, ch)) = chars.next() {
        if ch.is_ascii_digit() {
            while chars.peek().is_some_and(|(_, ch)| ch.is_ascii_digit()) {
                chars.next();
            }
            let end = chars.peek().map_or(line.len(), |&(index, _)| index);
            if !previous_is_word && !chars.peek().is_some_and(|&(_, ch)| is_word_char(ch)) {
                normalized.push_str(&line[copied_until..start]);
                normalized.push('#');
                copied_until = end;
            }
        }
        previous_is_word = is_word_char(ch);
    }
    if copied_until == 0 {
        Cow::Borrowed(line)
    } else {
        normalized.push_str(&line[copied_until..]);
        Cow::Owned(normalized)
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Parse ratchet diagnostics by path and by which side of the cap failed.
pub fn parse_ratchet_signature(line: &str) -> Option<FailureSignature<'_>> {
    let rest = line.strip_prefix("ERROR: ")?;
    let (path, diagnostic) = rest.split_once(": ")?;
    let kind = if diagnostic.contains("lines exceeds") {
        "over-baseline"
    } else if diagnostic.contains("allowlist cap ") && diagnostic.contains(" exceeds current ") {
        "cap-too-high"
    } else {
        return None;
    };
    Some(FailureSignature {
        check: "file-size-ratchet",
        kind,
        subject: path.trim().into(),
    })
}

/// Parse Rust compile error lines like `"error[E0425]: cannot find value..."`.
pub fn parse_rustc_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    let rest = line.strip_prefix("error[")?;
    let (code, _) = rest.split_once(']')?;
    Some(FailureSignature {
        check,
        kind: "compile-error",
        subject: code.trim().into(),
    })
}

fn parse_visibility_ratchet_signature(line: &str) -> Option<FailureSignature<'_>> {
    let (package, detail) = line.strip_prefix("ERROR: ")?.split_once(": ")?;
    let (count, cap) = detail.split_once(" unreferenced `pub` item(s) exceeds baseline cap of ")?;
    count.parse::<u64>().ok()?;
    cap.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(FailureSignature {
        check: "visibility-ratchet",
        kind: "over-baseline",
        subject: package.into(),
    })
}

fn parse_rust_syntax_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    let detail = line.strip_prefix("error: ")?;
    let is_syntax_error = [
        "expected one of ",
        "expected identifier, ",
        "expected expression, ",
        "expected item, ",
        "expected type, ",
        "expected pattern, ",
        "expected `",
        "mismatched closing delimiter:",
        "unexpected closing delimiter:",
        "this file contains an unclosed delimiter",
        "unknown start of token:",
    ]
    .iter()
    .any(|prefix| detail.starts_with(prefix));
    is_syntax_error.then(|| FailureSignature {
        check,
        kind: "compile-error",
        subject: detail.into(),
    })
}

/// Parse a Clippy lint ID in a diagnostic header or its continuation notes.
pub fn parse_clippy_signature<'a>(
    check: &'a str,
    diagnostic: &'a str,
) -> Option<FailureSignature<'a>> {
    let mut lines = diagnostic.trim().lines();
    let header = lines.next()?;
    let subject = clippy_lint_id(header).or_else(|| {
        header.strip_prefix("error:")?;
        lines
            .map(str::trim)
            .take_while(|line| {
                !line.is_empty()
                    && !line.starts_with("error:")
                    && !line.starts_with("error[")
                    && !line.starts_with("warning:")
            })
            .map(|line| line.strip_prefix('=').unwrap_or(line).trim_start())
            .filter(|line| line.starts_with("note:") || line.starts_with("-D "))
            .find_map(clippy_lint_id)
    })?;
    Some(FailureSignature {
        check,
        kind: "clippy",
        subject: subject.into(),
    })
}

fn clippy_lint_id(line: &str) -> Option<&str> {
    let prefix = "clippy::";
    let rest = &line[line.find(prefix)?..];
    let lint = &rest[prefix.len()..];
    let end = lint
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'))
        .unwrap_or(lint.len());
    (end != 0).then(|| &rest[..prefix.len() + end])
}

/// Parse cargo-nextest lines like `"FAIL [ 0.123s] ( 1/10) crate::mod test_name"`.
pub fn parse_nextest_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    let rest = line.strip_prefix("FAIL [")?;
    let (_, after_count) = rest.split_once(") ")?;
    Some(FailureSignature {
        check,
        kind: "nextest-fail",
        subject: after_count.trim().into(),
    })
}

/// Parse Python unittest failures, including subtests with a clipped parameter suffix.
pub fn parse_python_unittest_signature<'a>(
    check: &'a str,
    line: &'a str,
) -> Option<FailureSignature<'a>> {
    let subject = line.strip_prefix("FAIL: ")?.trim();
    let (name, remainder) = subject.split_once(" (")?;
    let (test_case, _) = remainder.split_once(')')?;
    if name.is_empty() || test_case.is_empty() {
        return None;
    }
    Some(FailureSignature {
        check,
        kind: "unittest-fail",
        subject: subject.into(),
    })
}

/// Extract deduplicated repository-relative failing file paths from all lines
/// of a diagnostic, preserving first-seen order.
///
/// Recognizes ratchet and guardrail `ERROR: <path>:` lines, rustc/Clippy
/// `--> <path>:<line>:<col>` locations, Python `File "<path>"` tracebacks,
/// and parenthesized `(<path>:<line>)` / `(<path>:<line>:<col>)` references.
/// Absolute runner paths, synthetic markers such as `<string>`, crate-only
/// headers, and non-path messages are ignored.
pub fn extract_failing_files(diagnostic: &str) -> Vec<Cow<'_, str>> {
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_line in diagnostic.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("ERROR: ")
            && let Some((candidate, _)) = rest.split_once(": ")
        {
            push_if_valid_path(candidate, &mut seen, &mut files);
        }

        if let Some(rest) = line.strip_prefix("--> ")
            && let Some(candidate) = rest.split_whitespace().next()
        {
            push_if_valid_path(candidate, &mut seen, &mut files);
        }

        extract_python_traceback_paths(line, &mut seen, &mut files);
        extract_parenthesized_paths(line, &mut seen, &mut files);
    }

    files
}

fn extract_python_traceback_paths<'a>(
    line: &'a str,
    seen: &mut BTreeSet<Cow<'a, str>>,
    files: &mut Vec<Cow<'a, str>>,
) {
    let mut rest = line;
    while let Some(idx) = rest.find("File \"") {
        let after_prefix = &rest[idx + "File \"".len()..];
        let Some(end) = after_prefix.find('"') else {
            break;
        };
        push_if_valid_path(&after_prefix[..end], seen, files);
        rest = &after_prefix[end + 1..];
    }
}

fn extract_parenthesized_paths<'a>(
    line: &'a str,
    seen: &mut BTreeSet<Cow<'a, str>>,
    files: &mut Vec<Cow<'a, str>>,
) {
    let mut rest = line;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        let candidate_span = &after_open[..close];
        let inner = candidate_span
            .rsplit_once('(')
            .map_or(candidate_span, |(_, tail)| tail)
            .trim();
        let (path_part, has_line_col) = strip_line_col(inner);
        if has_line_col {
            push_if_valid_path(path_part, seen, files);
        }
        rest = &after_open[close + 1..];
    }
}

fn push_if_valid_path<'a>(
    raw: &'a str,
    seen: &mut BTreeSet<Cow<'a, str>>,
    files: &mut Vec<Cow<'a, str>>,
) {
    if let Some(normalized) = normalize_repo_path(raw)
        && seen.insert(normalized.clone())
    {
        files.push(normalized);
    }
}

fn normalize_repo_path(raw: &str) -> Option<Cow<'_, str>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('<')
        || trimmed.ends_with('>')
        || trimmed.contains("://")
    {
        return None;
    }

    let (without_loc, _) = strip_line_col(trimmed);
    if without_loc.is_empty()
        || without_loc.starts_with('/')
        || without_loc.starts_with('\\')
        || without_loc.starts_with("~/")
        || has_windows_drive_prefix(without_loc)
    {
        return None;
    }

    let mut path = without_loc;
    while let Some(stripped) = path.strip_prefix("./") {
        path = stripped;
    }

    if !is_valid_repo_relative_path(path) {
        return None;
    }

    Some(Cow::Borrowed(path))
}

fn strip_line_col(input: &str) -> (&str, bool) {
    let mut current = input;
    let mut stripped_any = false;
    for _ in 0..2 {
        if let Some((prefix, suffix)) = current.rsplit_once(':')
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            current = prefix;
            stripped_any = true;
        } else {
            break;
        }
    }
    (current, stripped_any)
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_valid_repo_relative_path(path: &str) -> bool {
    if path.is_empty() || path.contains(':') {
        return false;
    }
    if path.chars().any(|ch| {
        ch.is_whitespace()
            || ch.is_control()
            || matches!(
                ch,
                '<' | '>'
                    | '"'
                    | '\''
                    | '`'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ';'
                    | ','
                    | '*'
                    | '?'
                    | '|'
                    | '\\'
            )
    }) {
        return false;
    }

    let mut has_separator = false;
    let mut last_segment = "";
    for (idx, segment) in path.split('/').enumerate() {
        if idx > 0 {
            has_separator = true;
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        last_segment = segment;
    }

    if !last_segment.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }

    has_separator || has_file_extension(last_segment)
}

fn has_file_extension(file_name: &str) -> bool {
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 16
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && ext.bytes().any(|b| b.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_unittest_subtest_when_only_its_parameters_are_clipped() {
        let subjects = [
            "test_macos_rust_scope_and_workflow_contract (scripts.automation.test_ci_scope_workflow_contracts.CiScopeWorkflowContractsTest.test_macos_rust_scope_and_workflow_contract) (target_os_macos_file='crates/pqvcs-cli-git/src/git/w",
            "test_automation_suite_referenced_non_rust_paths_classify_as_automation (scripts.automation.test_ci_scope_automation_runner.CiScopeAutomationRunnerTest.test_automation_suite_referenced_non_rust_paths_classify_as_automation) (",
            "test_paths (scripts.TestCases.test_paths) (path='crates/example')",
        ];
        for subject in subjects {
            let diagnostic = alloc::format!("FAIL: {subject}");
            let signature = parse_failure_signature("linux", &diagnostic);
            assert_eq!(signature.kind, "unittest-fail");
            assert_eq!(signature.subject, subject);
        }
        assert!(
            parse_python_unittest_signature("linux", "FAIL: test_paths (scripts.TestCases")
                .is_none()
        );
        assert!(
            parse_python_unittest_signature("linux", "FAILED: static guardrail unit tests")
                .is_none()
        );
    }

    #[test]
    fn same_ratchet_failure_with_different_line_counts_gives_one_signature() {
        let a = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        );
        let b = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 950 lines exceeds allowlist cap 900",
        );
        assert_eq!(a, b);
        assert_eq!(a.check, "file-size-ratchet");
        assert_eq!(a.kind, "over-baseline");
        assert_eq!(a.subject, "docs/prototypes/app.js");
    }

    #[test]
    fn ratchet_slack_and_oversize_have_distinct_signatures() {
        let oversize = "ERROR: src/main.rs: 920 lines exceeds allowlist cap 900";
        let slack = "ERROR: src/main.rs: allowlist cap 950 exceeds current 910 lines by 40 lines";
        let inline_slack = "ERROR: src/main.rs: inline_test_allowlist cap 500 exceeds current 350 lines by 150 lines";
        let over = parse_failure_signature("ratchet", oversize);
        let high = parse_failure_signature("ratchet", slack);
        assert_eq!(high.kind, "cap-too-high");
        assert_eq!(high.check, over.check);
        assert_eq!(high.subject, over.subject);
        assert_ne!(over, high);
        assert_eq!(parse_failure_signature("ratchet", inline_slack), high);
        assert!(parse_ratchet_signature("ERROR: src/main.rs: cannot read allowlist cap").is_none());
    }

    #[test]
    fn parses_rustc_clippy_nextest_unittest_and_fallback() {
        assert_eq!(
            parse_failure_signature("check (linux)", "error[E0425]: cannot find value `x`"),
            FailureSignature {
                check: "check (linux)",
                kind: "compile-error",
                subject: "E0425".into(),
            }
        );
        assert_eq!(
            parse_failure_signature(
                "check (linux)",
                "error: manual checked division (`-D clippy::manual-checked-ops`)"
            ),
            FailureSignature {
                check: "check (linux)",
                kind: "clippy",
                subject: "clippy::manual-checked-ops".into(),
            }
        );
        assert_eq!(
            parse_failure_signature(
                "check (linux)",
                "FAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example"
            ),
            FailureSignature {
                check: "check (linux)",
                kind: "nextest-fail",
                subject: "forge-core trunk::tests::example".into(),
            }
        );
        assert_eq!(
            parse_failure_signature("check (python)", "FAIL: test_replay (scripts.test_replay)"),
            FailureSignature {
                check: "check (python)",
                kind: "unittest-fail",
                subject: "test_replay (scripts.test_replay)".into(),
            }
        );
        assert_eq!(
            parse_failure_signature("other", "unexpected boom"),
            FailureSignature {
                check: "other",
                kind: "error",
                subject: "unexpected boom".into(),
            }
        );
    }

    #[test]
    fn multiline_clippy_diagnostics_use_the_lint_id_from_their_notes() {
        let header = "error: manual checked division";
        let diagnostic = "error: manual checked division\n  --> src/lib.rs:12:9\n   |\n   = note: `-D clippy::manual_checked_ops` implied by `-D warnings`";
        let sig = parse_failure_signature("clippy", diagnostic);
        assert_eq!(sig.kind, "clippy");
        assert_eq!(sig.subject, "clippy::manual_checked_ops");
        assert_eq!(
            sig,
            parse_failure_signature(
                "clippy",
                "error: different text\n  -D clippy::manual_checked_ops"
            )
        );
        let unrelated = "error: manual checked division\nerror: another error\n  = note: `-D clippy::other_lint`";
        assert_eq!(
            parse_failure_signature("clippy", unrelated),
            parse_failure_signature("clippy", header)
        );
        assert!(parse_clippy_signature("clippy", "note: -D clippy::").is_none());
    }

    #[test]
    fn fallback_normalizes_counts_without_losing_identifiers() {
        let signature = parse_failure_signature("other", "worker2: found 3 errors in 12 files");
        assert_eq!(signature.subject, "worker2: found # errors in # files");
        assert_eq!(
            signature,
            parse_failure_signature("other", "worker2: found 10 errors in 20 files")
        );
        assert_ne!(
            signature,
            parse_failure_signature("other", "worker3: found 3 errors in 12 files")
        );
        assert_eq!(parse_failure_signature("other", " \n ").subject, "");
        assert!(matches!(
            normalize_counts("unexpected boom"),
            Cow::Borrowed("unexpected boom")
        ));
    }

    #[test]
    fn multiline_recorded_batches_4650_and_4659_attribute_to_ratchet() {
        let batch_4650 = "\
ERROR: Found 1 Python import guardrail violation(s):
FAILED: python import hygiene check
ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds the 800-line limit (new oversized production file; split module or extract helpers)
File-size ratchet failed with 1 violation(s) across 1687 production files and 1498 test files.
FAILED: file-size ratchet
FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)
AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-C99DZY/python-imports.json; refusing to skip full-repo sys.path mutation check
FAILED: static guardrail unit tests";

        let batch_4659 = "\
ERROR: Found 1 Python import guardrail violation(s):
FAILED: python import hygiene check
ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds the 800-line limit (new oversized production file; split module or extract helpers)
File-size ratchet failed with 1 violation(s) across 1684 production files and 1495 test files.
FAILED: file-size ratchet
FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)
AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-algZti/python-imports.json; refusing to skip full-repo sys.path mutation check
FAILED: static guardrail unit tests";

        let sig_4650 = parse_failure_signature("check (linux static)", batch_4650);
        let sig_4659 = parse_failure_signature("check (linux static)", batch_4659);
        assert_eq!(
            sig_4650,
            FailureSignature {
                check: "file-size-ratchet",
                kind: "over-baseline",
                subject: "scripts/experiment-2/selftest-perf.sh".into(),
            }
        );
        assert_eq!(sig_4650, sig_4659);
    }

    #[test]
    fn non_first_line_structured_errors_respect_precedence_order() {
        let rustc_later = "Compiling forge-core v0.1.0\n  error[E0425]: cannot find value `x`\nFAIL: test_a (mod.Test)";
        assert_eq!(
            parse_failure_signature("check (linux)", rustc_later),
            FailureSignature {
                check: "check (linux)",
                kind: "compile-error",
                subject: "E0425".into(),
            }
        );

        let nextest_later = "Running tests\n  FAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example\nFAIL: test_a (mod.Test)";
        assert_eq!(
            parse_failure_signature("check (linux)", nextest_later),
            FailureSignature {
                check: "check (linux)",
                kind: "nextest-fail",
                subject: "forge-core trunk::tests::example".into(),
            }
        );

        let visibility_ratchet_later = "Running visibility check\n  ERROR: forge-core: 4 unreferenced `pub` item(s) exceeds baseline cap of 2\nerror[E0425]: cannot find value `x`";
        assert_eq!(
            parse_failure_signature("check (linux static)", visibility_ratchet_later),
            FailureSignature {
                check: "visibility-ratchet",
                kind: "over-baseline",
                subject: "forge-core".into(),
            }
        );

        let rust_syntax_later = "Compiling forge-core v0.1.0\n  error: expected `;`, found `}`\nFAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example";
        assert_eq!(
            parse_failure_signature("check (linux)", rust_syntax_later),
            FailureSignature {
                check: "check (linux)",
                kind: "compile-error",
                subject: "expected `;`, found `}`".into(),
            }
        );

        let unittest_later = "ERROR: Found 1 Python import guardrail violation(s):\n  FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)";
        assert_eq!(
            parse_failure_signature("check (linux static)", unittest_later),
            FailureSignature {
                check: "check (linux static)",
                kind: "unittest-fail",
                subject: "test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)".into(),
            }
        );
    }

    #[test]
    fn fallback_normalizes_runner_temp_paths_and_preserves_filenames() {
        let batches = [
            "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-07gInA/python-imports.json; refusing to skip full-repo sys.path mutation check",
            "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-ax8tzZ/python-imports.json; refusing to skip full-repo sys.path mutation check",
            "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-C99DZY/python-imports.json; refusing to skip full-repo sys.path mutation check",
            "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-algZti/python-imports.json; refusing to skip full-repo sys.path mutation check",
        ];
        let expected_subject = "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/<tmp>/python-imports.json; refusing to skip full-repo sys.path mutation check";
        let first = parse_failure_signature("check (linux static)", batches[0]);
        assert_eq!(first.kind, "error");
        assert_eq!(first.subject, expected_subject);
        for excerpt in &batches[1..] {
            assert_eq!(
                parse_failure_signature("check (linux static)", excerpt),
                first
            );
        }

        let other_file = parse_failure_signature(
            "check (linux static)",
            "AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-07gInA/other.json; refusing to skip full-repo sys.path mutation check",
        );
        assert_ne!(first, other_file);
        assert!(other_file.subject.contains("/_temp/<tmp>/other.json"));

        assert_eq!(
            parse_failure_signature(
                "other",
                "missing /tmp/run-abc123/report.json after 3 retries"
            )
            .subject,
            "missing /tmp/<tmp>/report.json after # retries"
        );
        assert_eq!(
            parse_failure_signature(
                "other",
                "copied /tmp/run-1/sub/a.json to /var/tmp/run-2/b.json"
            )
            .subject,
            "copied /tmp/<tmp>/a.json to /var/tmp/<tmp>/b.json"
        );
        assert_eq!(
            parse_failure_signature("other", "direct /tmp/python-imports.json").subject,
            "direct /tmp/python-imports.json"
        );
    }

    #[test]
    fn attribution_never_blames_change_for_trunk_or_infra_failure() {
        assert_eq!(
            attribute_batch(&AttributionInput {
                is_infrastructure: true,
                reproduces_on_trunk: true,
                failing_members_alone: 1,
                all_members_pass_alone: false,
                member_count: 2,
                historical_single_culprit: true,
            }),
            Attribution::Infrastructure
        );
        assert_eq!(
            attribute_batch(&AttributionInput {
                is_infrastructure: false,
                reproduces_on_trunk: true,
                failing_members_alone: 1,
                all_members_pass_alone: false,
                member_count: 2,
                historical_single_culprit: true,
            }),
            Attribution::Trunk
        );
        assert_eq!(
            attribute_batch(&AttributionInput {
                is_infrastructure: false,
                reproduces_on_trunk: false,
                failing_members_alone: 1,
                all_members_pass_alone: false,
                member_count: 2,
                historical_single_culprit: false,
            }),
            Attribution::OneChange
        );
        assert_eq!(
            attribute_batch(&AttributionInput {
                is_infrastructure: false,
                reproduces_on_trunk: false,
                failing_members_alone: 0,
                all_members_pass_alone: true,
                member_count: 2,
                historical_single_culprit: false,
            }),
            Attribution::Combination
        );
        assert_eq!(
            attribute_batch(&AttributionInput {
                is_infrastructure: false,
                reproduces_on_trunk: false,
                failing_members_alone: 0,
                all_members_pass_alone: false,
                member_count: 2,
                historical_single_culprit: false,
            }),
            Attribution::Unknown
        );
    }

    #[test]
    fn incident_opens_on_threshold_and_never_closes_on_skipped_check() {
        assert!(should_open_incident(
            true,
            0,
            false,
            IncidentThresholds::DEFAULT
        ));
        assert!(should_open_incident(
            false,
            3,
            false,
            IncidentThresholds::DEFAULT
        ));
        assert!(!should_open_incident(
            false,
            3,
            true,
            IncidentThresholds::DEFAULT
        ));
        assert!(!should_open_incident(
            false,
            2,
            false,
            IncidentThresholds::DEFAULT
        ));

        assert!(!should_close_incident(CheckVerdict::NotEvaluated));
        assert!(!should_close_incident(CheckVerdict::Fail));
        assert!(should_close_incident(CheckVerdict::Pass));
    }

    #[test]
    fn incident_aggregate_opens_one_id_per_signature_and_attaches_pinned_5092_repair() {
        use crate::culprit::{RepairCandidate, find_repair};

        let sig_a = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        );
        let sig_b = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 950 lines exceeds allowlist cap 900",
        );
        let landing = FirstBadLanding {
            commit_sha: "trunk-bad-1".into(),
            pr_number: Some(4568),
            batch_number: Some(4631),
            check_ran_in_batch: false,
            skipped_check_jobs: 2,
        };
        let inc_a = open_incident(sig_a, 1_000, Some(landing.clone()));
        let inc_b = open_incident(sig_b, 2_000, Some(landing));
        assert_eq!(inc_a.id, inc_b.id);
        assert!(inc_a.is_open());
        assert!(inc_a.repair.is_none());

        // Reject 17:38 when it fails or is not evaluated.
        let rejected_fail = attach_repair(
            &inc_a,
            5092,
            "sha-5092-1738",
            "trunk-bad-1",
            CheckVerdict::Fail,
            1_500,
        );
        assert!(rejected_fail.repair.is_none());
        let rejected_skipped = attach_repair(
            &inc_a,
            5092,
            "sha-5092-1738",
            "trunk-bad-1",
            CheckVerdict::NotEvaluated,
            1_600,
        );
        assert!(rejected_skipped.repair.is_none());

        // find_repair selects PR #5092 revision 17:41 and attaches pinned to trunk + PR head.
        let candidates = [
            RepairCandidate {
                pr_number: 5092,
                revision: "sha-5092-1741",
                touches_failing_file: true,
            },
            RepairCandidate {
                pr_number: 5092,
                revision: "sha-5092-1738",
                touches_failing_file: true,
            },
        ];
        let outcome = find_repair(&candidates, |c| {
            if c.revision == "sha-5092-1741" {
                CheckVerdict::Pass
            } else {
                CheckVerdict::Fail
            }
        });
        let attached = attach_repair_from_outcome(&inc_a, outcome, "trunk-bad-1", 2_000);
        assert_eq!(
            attached.repair,
            Some(RepairAttachment {
                pr_number: 5092,
                pr_head_sha: "sha-5092-1741".into(),
                trunk_tip_sha: "trunk-bad-1".into(),
                verified_at_ms: 2_000,
            })
        );
        assert!(attached.has_valid_repair_for(5092, "sha-5092-1741", "trunk-bad-1"));
        assert!(!attached.has_valid_repair_for(5092, "sha-5092-1738", "trunk-bad-1"));
        assert!(!attached.has_valid_repair_for(5092, "sha-5092-1741", "trunk-bad-2"));
    }

    #[test]
    fn incident_invalidates_repair_when_trunk_or_pr_head_moves_and_closes_only_on_pass() {
        let sig = parse_failure_signature("check", "ERROR: src/lib.rs: 920 lines exceeds cap 900");
        let inc = open_incident(sig, 1_000, None);
        let pinned = attach_repair(
            &inc,
            5092,
            "sha-5092-1741",
            "trunk-1",
            CheckVerdict::Pass,
            1_500,
        );
        assert!(pinned.repair.is_some());

        // Moving trunk tip clears repair.
        let trunk_moved = invalidate_repair_on_trunk_move(&pinned, "trunk-2");
        assert!(trunk_moved.repair.is_none());
        // Same trunk tip preserves repair.
        assert!(
            invalidate_repair_on_trunk_move(&pinned, "trunk-1")
                .repair
                .is_some()
        );

        // Moving PR head clears repair; unrelated PR move preserves repair.
        assert!(
            invalidate_repair_on_pr_update(&pinned, 9999, "other-sha")
                .repair
                .is_some()
        );
        let pr_moved = invalidate_repair_on_pr_update(&pinned, 5092, "sha-5092-1800");
        assert!(pr_moved.repair.is_none());

        // Skipped / failed trunk verdicts leave the incident open.
        let still_open_skip = close_incident(&pinned, CheckVerdict::NotEvaluated, "trunk-2", 3_000);
        assert!(still_open_skip.is_open());
        assert_eq!(still_open_skip.closing_verdict, None);

        let still_open_fail = close_incident(&pinned, CheckVerdict::Fail, "trunk-2", 3_100);
        assert!(still_open_fail.is_open());

        // Explicit Pass closes the incident and clears repair attachment.
        let closed = close_incident(&pinned, CheckVerdict::Pass, "trunk-3", 4_000);
        assert!(!closed.is_open());
        assert_eq!(closed.status, IncidentStatus::Closed);
        assert_eq!(closed.closing_verdict, Some(CheckVerdict::Pass));
        assert_eq!(closed.closing_trunk_sha.as_deref(), Some("trunk-3"));
        assert_eq!(closed.closed_at_ms, Some(4_000));
        assert!(closed.repair.is_none());

        // Cannot attach a repair to an already closed incident.
        let after_close = attach_repair(
            &closed,
            5092,
            "sha-5092-1741",
            "trunk-3",
            CheckVerdict::Pass,
            5_000,
        );
        assert!(after_close.repair.is_none());
    }

    #[test]
    fn extracts_single_and_multi_file_ratchet_paths() {
        let single = "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900";
        assert_eq!(
            extract_failing_files(single),
            alloc::vec![Cow::Borrowed("docs/prototypes/app.js")]
        );

        // Modeled on 14-file ratchet excerpts such as batches #3755 and #4319.
        let fourteen_files = "\
ERROR: crates/pqvcs-cli-agent/src/commands/agent/close.rs: 978 lines exceeds recorded production baseline of 963 lines (+15 lines)
ERROR: crates/pqvcs-cli-core/src/diagnostic/tests.rs: 964 lines exceeds recorded test baseline of 963 lines (+1 lines)
ERROR: crates/pqvcs-cli-core/src/error.rs: 817 lines exceeds recorded production baseline of 802 lines (+15 lines)
ERROR: crates/pqvcs-cli-core/src/keys.rs: 898 lines exceeds recorded production baseline of 896 lines (+2 lines)
ERROR: crates/pqvcs-cli-core/src/prefs.rs: 982 lines exceeds recorded production baseline of 970 lines (+12 lines)
ERROR: crates/pqvcs-cli-core/src/prefs/tests.rs: 964 lines exceeds recorded test baseline of 905 lines (+59 lines)
ERROR: crates/pqvcs-cli-engine/src/commands/diff_core/mod.rs: 881 lines exceeds recorded production baseline of 879 lines (+2 lines)
ERROR: crates/pqvcs-cli-engine/src/commands/diff_core/render.rs: 993 lines exceeds recorded production baseline of 883 lines (+110 lines)
ERROR: crates/pqvcs-cli/src/cli/tests.rs: 976 lines exceeds recorded test baseline of 959 lines (+17 lines)
ERROR: crates/pqvcs-cli/tests/integration/common_tests.rs: 817 lines exceeds recorded test baseline of 800 lines (+17 lines)
ERROR: crates/pqvcs-hosted-service/src/appliance/admin_api.rs: 925 lines exceeds recorded production baseline of 923 lines (+2 lines)
ERROR: crates/pqvcs-hosted-service/src/appliance/oidc.rs: 837 lines exceeds recorded production baseline of 832 lines (+5 lines)
ERROR: crates/pqvcs-hosted-service/src/appliance/scim_api.rs: 955 lines exceeds recorded production baseline of 900 lines (+55 lines)
ERROR: editors/vscode/test/scmWorkflows.test.ts: 1111 lines exceeds recorded test baseline of 926 lines (+185 lines)
File-size ratchet failed with 14 violation(s) across 1702 production files and 1509 test files.";

        let extracted = extract_failing_files(fourteen_files);
        assert_eq!(extracted.len(), 14);
        assert_eq!(
            extracted[0],
            "crates/pqvcs-cli-agent/src/commands/agent/close.rs"
        );
        assert_eq!(extracted[13], "editors/vscode/test/scmWorkflows.test.ts");
    }

    #[test]
    fn extracts_ratchet_lines_masked_by_rustc_or_python_guardrail_headers() {
        // Modeled on batches #3990, #4136, and #4192.
        let masked_by_rustc = "\
error[E0432]: unresolved import `super::paths::os_bytes`
error: could not compile `pqvcs-cli-wc` (lib) due to 1 previous error
FAILED: cargo clippy
ERROR: docs/prototypes/test_focus_manager.py: 1079 lines exceeds the 1000-line limit (new oversized test file; split test module)
ERROR: scripts/ci_scope_graph.py: 1032 lines exceeds the 1000-line limit (new oversized production file; split module or extract helpers)
File-size ratchet failed with 2 violation(s) across 1533 production files and 1376 test files.
FAILED: file-size ratchet";

        assert_eq!(
            extract_failing_files(masked_by_rustc),
            alloc::vec![
                Cow::Borrowed("docs/prototypes/test_focus_manager.py"),
                Cow::Borrowed("scripts/ci_scope_graph.py"),
            ]
        );

        // Modeled on batch #4630.
        let masked_by_python_guardrail = "\
ERROR: Found 1 Python import guardrail violation(s):
FAILED: python import hygiene check
ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds the 800-line limit (new oversized production file; split module or extract helpers)
File-size ratchet failed with 1 violation(s) across 1687 production files and 1498 test files.
FAILED: file-size ratchet
FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)
AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-ax8tzZ/python-imports.json; refusing to skip full-repo sys.path mutation check
FAILED: static guardrail unit tests";

        assert_eq!(
            extract_failing_files(masked_by_python_guardrail),
            alloc::vec![Cow::Borrowed("scripts/experiment-2/selftest-perf.sh")]
        );
    }

    #[test]
    fn extracts_clippy_and_rustc_arrow_locations() {
        let diagnostic = "\
error: manual checked division
  --> ./crates/forge-core/src/incident.rs:12:9
   |
   = note: `-D clippy::manual_checked_ops` implied by `-D warnings`
error[E0425]: cannot find value `x`
  --> crates/forge-core/src/culprit.rs:140:13
  --> /home/runner/work/_temp/generated.rs:1:1";

        assert_eq!(
            extract_failing_files(diagnostic),
            alloc::vec![
                Cow::Borrowed("crates/forge-core/src/incident.rs"),
                Cow::Borrowed("crates/forge-core/src/culprit.rs"),
            ]
        );
    }

    #[test]
    fn extracts_python_traceback_paths_and_rejects_absolute_or_synthetic() {
        let traceback = "\
Traceback (most recent call last):
  File \"/usr/lib/python3.12/unittest/case.py\", line 58, in testPartExecutor
    yield
  File \"<string>\", line 1, in <module>
  File \"/home/runner/work/_temp/run.py\", line 12, in main
  File \"./scripts/check-file-size-ratchet.py\", line 42, in check_tree
  File \"scripts/automation/test_file_size_ratchet.py\", line 88, in test_repo_tree
AssertionError: ratchet failed";

        assert_eq!(
            extract_failing_files(traceback),
            alloc::vec![
                Cow::Borrowed("scripts/check-file-size-ratchet.py"),
                Cow::Borrowed("scripts/automation/test_file_size_ratchet.py"),
            ]
        );
    }

    #[test]
    fn extracts_visibility_ratchet_parenthesized_samples_and_rejects_crate_headers() {
        // Modeled on batch #4219.
        let visibility = "\
ERROR: pqvcs-cli-core: 72 unreferenced `pub` item(s) exceeds baseline cap of 71 (+1; narrow new internal items to `pub(crate)`). Sample: enum CommandTokenizerMode (crates/pqvcs-cli-core/src/command_tokens.rs:23), fn tokenize_comma (./crates/pqvcs-cli-core/src/command_tokens.rs:45:9), fn other (crates/pqvcs-cli-core/src/other.rs:10)
FAILED: visibility ratchet";

        assert_eq!(
            extract_failing_files(visibility),
            alloc::vec![
                Cow::Borrowed("crates/pqvcs-cli-core/src/command_tokens.rs"),
                Cow::Borrowed("crates/pqvcs-cli-core/src/other.rs"),
            ]
        );
    }

    #[test]
    fn deduplicates_preserving_first_seen_order_across_formats() {
        let diagnostic = "\
  --> ./src/lib.rs:10:5
ERROR: src/main.rs: 920 lines exceeds allowlist cap 900
  File \"src/lib.rs\", line 44, in run
Sample: fn helper (src/main.rs:99)
  --> src/util.rs:3:1
  --> ././src/lib.rs:20:1";

        assert_eq!(
            extract_failing_files(diagnostic),
            alloc::vec![
                Cow::Borrowed("src/lib.rs"),
                Cow::Borrowed("src/main.rs"),
                Cow::Borrowed("src/util.rs"),
            ]
        );
    }

    #[test]
    fn returns_empty_for_non_path_headers_module_names_and_runner_temp_paths() {
        // Modeled on batch #4599.
        let batch_4599 = "\
ERROR: Found 1 Python import guardrail violation(s):
FAILED: python import hygiene check
FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)
AssertionError: False is not true : CI python-imports receipt missing at /home/runner/work/_temp/ord-ci-static-07gInA/python-imports.json; refusing to skip full-repo sys.path mutation check
FAILED: static guardrail unit tests";
        assert!(extract_failing_files(batch_4599).is_empty());

        let generic = "\
FAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example
error: could not compile `pqvcs-cli-wc` (lib) due to 1 previous error
unexpected boom";
        assert!(extract_failing_files(generic).is_empty());
        assert!(extract_failing_files("").is_empty());
    }
}
