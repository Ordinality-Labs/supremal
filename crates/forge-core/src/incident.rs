//! Pure, `#![no_std]` failure signatures, batch attribution, and incident rules (Design §5).

extern crate alloc;

use alloc::borrow::Cow;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::trunk::CheckVerdict;

/// Reduced failure identity: `(check, kind, subject)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureSignature<'a> {
    pub check: &'a str,
    pub kind: &'a str,
    pub subject: Cow<'a, str>,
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
/// Supports file-size and visibility ratchets, Clippy, Rust compiler and linker errors,
/// rustfmt diffs, cargo-nextest, `cargo test`, pytest, Python unittest, and a general fallback.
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
        .find_map(|line| parse_linker_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_rustfmt_signature(check, line))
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
        .find_map(|line| parse_cargo_test_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_pytest_signature(check, line))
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
    let normalized = normalize_temp_paths(line);
    let normalized = apply_normalizer(normalized, normalize_iso8601_timestamps);
    let normalized = apply_normalizer(normalized, normalize_runner_ids);
    apply_normalizer(normalized, normalize_standalone_numbers)
}

fn apply_normalizer<'a>(input: Cow<'a, str>, normalize: fn(&str) -> Cow<'_, str>) -> Cow<'a, str> {
    match input {
        Cow::Borrowed(s) => normalize(s),
        Cow::Owned(owned) => match normalize(&owned) {
            Cow::Borrowed(_) => Cow::Owned(owned),
            Cow::Owned(updated) => Cow::Owned(updated),
        },
    }
}

fn normalize_iso8601_timestamps(line: &str) -> Cow<'_, str> {
    let bytes = line.as_bytes();
    let mut normalized = String::new();
    let mut copied_until = 0;
    let mut i = 0;

    while i < bytes.len() {
        if let Some(end) = match_iso8601_timestamp(bytes, i) {
            normalized.push_str(&line[copied_until..i]);
            normalized.push_str("<timestamp>");
            copied_until = end;
            i = end;
        } else {
            i += 1;
        }
    }

    if copied_until == 0 {
        Cow::Borrowed(line)
    } else {
        normalized.push_str(&line[copied_until..]);
        Cow::Owned(normalized)
    }
}

fn match_iso8601_timestamp(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 19 > len {
        return None;
    }
    if start > 0 && bytes[start - 1].is_ascii_digit() {
        return None;
    }
    if !(bytes[start..start + 4].iter().all(u8::is_ascii_digit)
        && bytes[start + 4] == b'-'
        && bytes[start + 5..start + 7].iter().all(u8::is_ascii_digit)
        && bytes[start + 7] == b'-'
        && bytes[start + 8..start + 10].iter().all(u8::is_ascii_digit)
        && matches!(bytes[start + 10], b'T' | b't' | b' ')
        && bytes[start + 11..start + 13].iter().all(u8::is_ascii_digit)
        && bytes[start + 13] == b':'
        && bytes[start + 14..start + 16].iter().all(u8::is_ascii_digit)
        && bytes[start + 16] == b':'
        && bytes[start + 17..start + 19].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let mut end = start + 19;
    if end < len && bytes[end] == b'.' && end + 1 < len && bytes[end + 1].is_ascii_digit() {
        end += 1;
        while end < len && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    if end < len && matches!(bytes[end], b'Z' | b'z') {
        end += 1;
    } else if end + 5 <= len && matches!(bytes[end], b'+' | b'-') {
        if end + 6 <= len
            && bytes[end + 1..end + 3].iter().all(u8::is_ascii_digit)
            && bytes[end + 3] == b':'
            && bytes[end + 4..end + 6].iter().all(u8::is_ascii_digit)
        {
            end += 6;
        } else if bytes[end + 1..end + 5].iter().all(u8::is_ascii_digit) {
            end += 5;
        }
    }
    if end < len && bytes[end].is_ascii_alphanumeric() {
        return None;
    }
    Some(end)
}

fn normalize_runner_ids(line: &str) -> Cow<'_, str> {
    let normalized = normalize_labeled_runner_ids(line);
    apply_normalizer(normalized, normalize_runner_id_tokens)
}

fn normalize_labeled_runner_ids(line: &str) -> Cow<'_, str> {
    const PREFIXES: [&str; 9] = [
        "self-hosted runner ",
        "runner_id=",
        "runner_id:",
        "runner-id=",
        "runner-id:",
        "runner id=",
        "runner id:",
        "runner name=",
        "runner name:",
    ];
    let lower = line.to_ascii_lowercase();
    let mut normalized = String::new();
    let mut copied_until = 0;
    let mut scan_from = 0;

    while let Some((offset, prefix_len)) = PREFIXES
        .iter()
        .filter_map(|prefix| {
            lower[scan_from..]
                .find(prefix)
                .map(|pos| (pos, prefix.len()))
        })
        .min_by_key(|&(pos, _)| pos)
    {
        let mut value_start = scan_from + offset + prefix_len;
        let bytes = line.as_bytes();
        while value_start < bytes.len() && bytes[value_start] == b' ' {
            value_start += 1;
        }
        if value_start >= bytes.len() {
            break;
        }
        let (replace_start, replace_end) = if matches!(bytes[value_start], b'\'' | b'"') {
            let quote = bytes[value_start];
            let inner_start = value_start + 1;
            if let Some(rel_end) = line[inner_start..].find(quote as char) {
                (inner_start, inner_start + rel_end)
            } else {
                scan_from = inner_start;
                continue;
            }
        } else {
            let tail = &line[value_start..];
            let token_len = tail
                .find(|ch: char| {
                    ch.is_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '}' | '\'' | '"')
                })
                .unwrap_or(tail.len());
            (value_start, value_start + token_len)
        };
        if replace_end > replace_start {
            normalized.push_str(&line[copied_until..replace_start]);
            normalized.push_str("<runner>");
            copied_until = replace_end;
            scan_from = replace_end;
        } else {
            scan_from = value_start + 1;
        }
    }

    if copied_until == 0 {
        Cow::Borrowed(line)
    } else {
        normalized.push_str(&line[copied_until..]);
        Cow::Owned(normalized)
    }
}

fn normalize_runner_id_tokens(line: &str) -> Cow<'_, str> {
    let mut normalized = String::new();
    let mut copied_until = 0;
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if is_runner_token_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_runner_token_byte(bytes[i]) {
                i += 1;
            }
            let token = &line[start..i];
            if is_runner_id_token(token) {
                normalized.push_str(&line[copied_until..start]);
                normalized.push_str("<runner>");
                copied_until = i;
            }
        } else {
            i += 1;
        }
    }

    if copied_until == 0 {
        Cow::Borrowed(line)
    } else {
        normalized.push_str(&line[copied_until..]);
        Cow::Owned(normalized)
    }
}

fn is_runner_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

fn is_runner_id_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("fv-az")
        && let Some((a, b)) = rest.split_once('-')
        && !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|byte| byte.is_ascii_digit())
        && b.bytes().all(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("mac-") {
        let digits = rest.strip_suffix(".local").unwrap_or(rest);
        if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return true;
        }
    }
    if let Some(rest) = lower.strip_prefix("win-")
        && rest.len() >= 6
        && rest.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && rest.bytes().any(|byte| byte.is_ascii_digit())
    {
        return true;
    }
    for sep in ["runner-", "runner_"] {
        if let Some(pos) = lower.find(sep) {
            let valid_prefix = pos == 0 || matches!(lower.as_bytes()[pos - 1], b'-' | b'_');
            let suffix = &lower[pos + sep.len()..];
            if valid_prefix
                && !suffix.is_empty()
                && suffix.bytes().any(|byte| byte.is_ascii_digit())
            {
                return true;
            }
        }
    }
    false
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

/// Parse linker failure lines from rustc, GNU ld/lld, Apple ld, and MSVC link.exe.
pub fn parse_linker_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    if let Some(detail) = line.strip_prefix("error: ")
        && detail.starts_with("linking with ")
        && let Some((head, _)) = detail.split_once(" failed")
    {
        return Some(FailureSignature {
            check,
            kind: "linker-error",
            subject: alloc::format!("{head} failed").into(),
        });
    }
    if let Some(idx) = line.find("error LNK") {
        let rest = &line[idx + "error ".len()..];
        let code_end = rest
            .find(|ch: char| !ch.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let code = &rest[..code_end];
        if code.len() > 3 && code[3..].bytes().all(|b| b.is_ascii_digit()) {
            return Some(FailureSignature {
                check,
                kind: "linker-error",
                subject: code.into(),
            });
        }
    }
    for marker in [
        "undefined reference to ",
        "undefined symbol: ",
        "Undefined symbols for architecture ",
        "cannot find -l",
        "library not found for -l",
    ] {
        if let Some(idx) = line.find(marker) {
            return Some(FailureSignature {
                check,
                kind: "linker-error",
                subject: line[idx..].trim().into(),
            });
        }
    }
    None
}

/// Parse `cargo fmt --check` diff headers like `"Diff in crates/foo/src/lib.rs:42:"`.
pub fn parse_rustfmt_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    let rest = line.strip_prefix("Diff in ")?.trim().trim_end_matches(':');
    let path = if let Some((head, line_part)) = rest.rsplit_once(" at line ")
        && !line_part.is_empty()
        && line_part.bytes().all(|b| b.is_ascii_digit())
    {
        head
    } else if let Some((head, line_part)) = rest.rsplit_once(':')
        && !line_part.is_empty()
        && line_part.bytes().all(|b| b.is_ascii_digit())
    {
        head
    } else {
        rest
    }
    .trim();
    if path.is_empty() || !(path.ends_with(".rs") || path.contains('/') || path.contains('\\')) {
        return None;
    }
    Some(FailureSignature {
        check,
        kind: "rustfmt",
        subject: path.into(),
    })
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

/// Parse `cargo test` lines like `"test module::tests::case ... FAILED"`.
pub fn parse_cargo_test_signature<'a>(
    check: &'a str,
    line: &'a str,
) -> Option<FailureSignature<'a>> {
    let rest = line.strip_prefix("test ")?;
    let (name, status) = rest.split_once(" ... ")?;
    let status = status.trim();
    if status != "FAILED" && !status.starts_with("FAILED ") {
        return None;
    }
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some(FailureSignature {
        check,
        kind: "cargo-test-fail",
        subject: name.into(),
    })
}

/// Parse pytest failure/error lines in summary or verbose formats.
pub fn parse_pytest_signature<'a>(check: &'a str, line: &'a str) -> Option<FailureSignature<'a>> {
    let candidate = if let Some(rest) = line
        .strip_prefix("FAILED ")
        .or_else(|| line.strip_prefix("ERROR "))
    {
        rest.split(" - ").next()?.trim()
    } else if let Some((head, tail)) = line
        .split_once(" FAILED")
        .or_else(|| line.split_once(" ERROR"))
    {
        if !(tail.is_empty() || tail.starts_with(" [")) {
            return None;
        }
        head.trim()
    } else {
        return None;
    };
    let (file, test_part) = candidate.split_once("::")?;
    if file.is_empty()
        || test_part.is_empty()
        || file.chars().any(char::is_whitespace)
        || !file.ends_with(".py")
    {
        return None;
    }
    Some(FailureSignature {
        check,
        kind: "pytest-fail",
        subject: candidate.into(),
    })
}

/// Parse Python unittest failures and errors, including subtests with a clipped parameter suffix.
pub fn parse_python_unittest_signature<'a>(
    check: &'a str,
    line: &'a str,
) -> Option<FailureSignature<'a>> {
    let subject = line
        .strip_prefix("FAIL: ")
        .or_else(|| line.strip_prefix("ERROR: "))?
        .trim();
    let (name, remainder) = subject.split_once(" (")?;
    let (test_case, _) = remainder.split_once(')')?;
    if !is_python_dotted_ident(name) || !is_python_dotted_ident(test_case) {
        return None;
    }
    Some(FailureSignature {
        check,
        kind: "unittest-fail",
        subject: subject.into(),
    })
}

fn is_python_dotted_ident(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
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

    #[test]
    fn parses_cargo_test_pytest_unittest_error_rustfmt_and_linker_signatures() {
        assert_eq!(
            parse_failure_signature(
                "check (linux)",
                "test failure_class::tests::precedence ... FAILED"
            ),
            FailureSignature {
                check: "check (linux)",
                kind: "cargo-test-fail",
                subject: "failure_class::tests::precedence".into(),
            }
        );
        assert!(
            parse_cargo_test_signature(
                "check (linux)",
                "test result: FAILED. 10 passed; 1 failed; 0 ignored"
            )
            .is_none()
        );

        assert_eq!(
            parse_failure_signature(
                "check (python)",
                "ERROR: test_setup (scripts.test_ci.CiTest.test_setup)"
            ),
            FailureSignature {
                check: "check (python)",
                kind: "unittest-fail",
                subject: "test_setup (scripts.test_ci.CiTest.test_setup)".into(),
            }
        );
        assert!(
            parse_python_unittest_signature(
                "check (python)",
                "ERROR: Found 1 issue (non unittest details)"
            )
            .is_none()
        );
        // Ratchet ERROR: lines must still take precedence over unittest ERROR:.
        let ratchet_and_unittest = "\
ERROR: scripts/app.py: 912 lines exceeds allowlist cap 900
ERROR: test_setup (scripts.test_ci.CiTest.test_setup)";
        assert_eq!(
            parse_failure_signature("check (linux static)", ratchet_and_unittest),
            FailureSignature {
                check: "file-size-ratchet",
                kind: "over-baseline",
                subject: "scripts/app.py".into(),
            }
        );

        assert_eq!(
            parse_failure_signature(
                "check (pytest)",
                "FAILED tests/test_auth.py::TestAuth::test_login[case 1] - AssertionError: bad"
            ),
            FailureSignature {
                check: "check (pytest)",
                kind: "pytest-fail",
                subject: "tests/test_auth.py::TestAuth::test_login[case 1]".into(),
            }
        );
        assert_eq!(
            parse_failure_signature(
                "check (pytest)",
                "tests/test_auth.py::test_refresh FAILED [ 50%]"
            ),
            FailureSignature {
                check: "check (pytest)",
                kind: "pytest-fail",
                subject: "tests/test_auth.py::test_refresh".into(),
            }
        );
        assert!(
            parse_pytest_signature("check (pytest)", "FAILED: static guardrail unit tests")
                .is_none()
        );

        assert_eq!(
            parse_failure_signature("fmt", "Diff in crates/forge-core/src/incident.rs:42:"),
            FailureSignature {
                check: "fmt",
                kind: "rustfmt",
                subject: "crates/forge-core/src/incident.rs".into(),
            }
        );
        assert_eq!(
            parse_failure_signature(
                "fmt",
                "Diff in crates/forge-core/src/incident.rs at line 99:"
            ),
            FailureSignature {
                check: "fmt",
                kind: "rustfmt",
                subject: "crates/forge-core/src/incident.rs".into(),
            }
        );

        assert_eq!(
            parse_failure_signature("build", "error: linking with `cc` failed: exit status: 1"),
            FailureSignature {
                check: "build",
                kind: "linker-error",
                subject: "linking with `cc` failed".into(),
            }
        );
        assert_eq!(
            parse_failure_signature(
                "build",
                "foo.obj : error LNK2019: unresolved external symbol _bar"
            ),
            FailureSignature {
                check: "build",
                kind: "linker-error",
                subject: "LNK2019".into(),
            }
        );
        assert_eq!(
            parse_failure_signature("build", "main.o: undefined reference to `missing_fn'"),
            FailureSignature {
                check: "build",
                kind: "linker-error",
                subject: "undefined reference to `missing_fn'".into(),
            }
        );
    }

    #[test]
    fn fallback_normalizes_iso8601_timestamps_and_runner_ids() {
        let a = parse_failure_signature(
            "linux",
            "2026-12-28T14:22:05.1234567Z The self-hosted runner 'fv-az1234-567' lost communication with the server.",
        );
        let b = parse_failure_signature(
            "linux",
            "2026-12-28T15:01:09.9876543Z The self-hosted runner 'fv-az9876-321' lost communication with the server.",
        );
        assert_eq!(a, b);
        assert_eq!(
            a.subject,
            "<timestamp> The self-hosted runner '<runner>' lost communication with the server."
        );

        let mac_a = parse_failure_signature(
            "macos",
            "2026-12-28T14:22:05+00:00 Mac-1735398123456.local connection reset by peer",
        );
        let mac_b = parse_failure_signature(
            "macos",
            "2026-12-28T16:10:00-08:00 Mac-1735399999999.local connection reset by peer",
        );
        assert_eq!(mac_a, mac_b);
        assert_eq!(
            mac_a.subject,
            "<timestamp> <runner> connection reset by peer"
        );

        let gha_a =
            parse_failure_signature("linux", "gha-runner-04b2: HTTP 503 Service Unavailable");
        let gha_b =
            parse_failure_signature("linux", "gha-runner-99ff: HTTP 503 Service Unavailable");
        assert_eq!(gha_a, gha_b);
        assert_eq!(gha_a.subject, "<runner>: HTTP # Service Unavailable");

        let kv_a = parse_failure_signature("linux", "runner_id=abc123 lost communication");
        let kv_b = parse_failure_signature("linux", "runner_id=xyz987 lost communication");
        assert_eq!(kv_a, kv_b);
        assert_eq!(kv_a.subject, "runner_id=<runner> lost communication");
    }
}
