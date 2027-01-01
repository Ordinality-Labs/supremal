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
pub enum Attribution<'a> {
    Infrastructure,
    Trunk,
    OneChange { change_id: &'a str },
    Combination,
    Unknown,
}

/// Stable reason explaining how the attribution engine reached its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionReason {
    InfrastructurePatternMatched,
    TrunkSignatureMatched,
    IsolatedSingleCulprit,
    HistoricalSingleCulprit,
    CombinationAllMembersPassAlone,
    TrunkVerdictNotEvaluated,
    TrunkFailedWithUnmatchedSignature,
    IncompleteMemberVerdicts,
    MultipleMembersFailAlone,
    NoMatchingMemberFailure,
    InsufficientHistoricalEvidence,
    InsufficientBatchEvidence,
}

impl AttributionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InfrastructurePatternMatched => "infrastructure_pattern_matched",
            Self::TrunkSignatureMatched => "trunk_signature_matched",
            Self::IsolatedSingleCulprit => "isolated_single_culprit",
            Self::HistoricalSingleCulprit => "historical_single_culprit",
            Self::CombinationAllMembersPassAlone => "combination_all_members_pass_alone",
            Self::TrunkVerdictNotEvaluated => "trunk_verdict_not_evaluated",
            Self::TrunkFailedWithUnmatchedSignature => "trunk_failed_with_unmatched_signature",
            Self::IncompleteMemberVerdicts => "incomplete_member_verdicts",
            Self::MultipleMembersFailAlone => "multiple_members_fail_alone",
            Self::NoMatchingMemberFailure => "no_matching_member_failure",
            Self::InsufficientHistoricalEvidence => "insufficient_historical_evidence",
            Self::InsufficientBatchEvidence => "insufficient_batch_evidence",
        }
    }
}

/// Complete attribution outcome paired with the reason explaining how it was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributionDecision<'a> {
    pub attribution: Attribution<'a>,
    pub reason: AttributionReason,
}

/// Category of infrastructure failure detected in batch diagnostics (Design §5 rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfrastructureKind {
    RunnerLoss,
    NetworkFailure,
    QuotaExhausted,
    ResourceExhausted,
}

/// Isolated evaluation evidence for a single batch member merged onto trunk alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberVerdict<'a> {
    pub change_id: &'a str,
    pub verdict: CheckVerdict,
    /// Failure signatures observed when this member was evaluated alone.
    pub signatures: &'a [FailureSignature<'a>],
}

/// A queue batch record used for historical single-culprit inference (Design §5 rule 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalBatch<'a> {
    pub members: &'a [&'a str],
    pub signatures: &'a [FailureSignature<'a>],
    pub finished: bool,
}

/// Typed evidence inputs used to attribute a failed queue batch (Design §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionInput<'a> {
    /// Raw failure diagnostic lines or excerpts from the failed batch.
    pub diagnostics: &'a [&'a str],
    /// Parsed failure signatures observed in the failed batch.
    pub batch_signatures: &'a [FailureSignature<'a>],
    /// Change IDs of the members included in the failed batch.
    pub batch_members: &'a [&'a str],
    /// Verdict of the failing check on the trunk commit under the batch.
    pub trunk_verdict: CheckVerdict,
    /// Failure signatures observed on the trunk commit under the batch.
    pub trunk_signatures: &'a [FailureSignature<'a>],
    /// Isolated per-member evaluation results when Supremal can run the check.
    /// `None` means isolated evaluation is unavailable, enabling historical fallback.
    pub isolated_verdicts: Option<&'a [MemberVerdict<'a>]>,
    /// Batch history used for historical single-culprit inference only when
    /// `isolated_verdicts` is `None`.
    pub history: &'a [HistoricalBatch<'a>],
}

const RUNNER_LOSS_PATTERNS: [&str; 4] = [
    "runner lost",
    "lost communication with the runner",
    "the runner has received a shutdown signal",
    "runner died",
];

const NETWORK_FAILURE_PATTERNS: [&str; 7] = [
    "connection timed out",
    "connection reset",
    "connection refused",
    "could not resolve host",
    "network is unreachable",
    "temporary failure in name resolution",
    "tls handshake timeout",
];

const QUOTA_EXHAUSTED_PATTERNS: [&str; 5] = [
    "quota exceeded",
    "rate limit exceeded",
    "usage limit exceeded",
    "api rate limit",
    "spending limit",
];

const RESOURCE_EXHAUSTED_PATTERNS: [&str; 1] = ["no space left on device"];

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let ned = needle.as_bytes();
    if ned.is_empty() {
        return true;
    }
    if ned.len() > hay.len() {
        return false;
    }
    hay.windows(ned.len())
        .any(|window| window.eq_ignore_ascii_case(ned))
}

/// Detect known runner loss, network failure, quota exhaustion, or host resource
/// exhaustion patterns in batch diagnostics (Design §5 rule 1).
pub fn detect_infrastructure_failure(diagnostics: &[&str]) -> Option<InfrastructureKind> {
    for diagnostic in diagnostics {
        for line in diagnostic.lines() {
            if RUNNER_LOSS_PATTERNS
                .iter()
                .any(|pattern| contains_ascii_ignore_case(line, pattern))
            {
                return Some(InfrastructureKind::RunnerLoss);
            }
            if NETWORK_FAILURE_PATTERNS
                .iter()
                .any(|pattern| contains_ascii_ignore_case(line, pattern))
            {
                return Some(InfrastructureKind::NetworkFailure);
            }
            if QUOTA_EXHAUSTED_PATTERNS
                .iter()
                .any(|pattern| contains_ascii_ignore_case(line, pattern))
            {
                return Some(InfrastructureKind::QuotaExhausted);
            }
            if RESOURCE_EXHAUSTED_PATTERNS
                .iter()
                .any(|pattern| contains_ascii_ignore_case(line, pattern))
            {
                return Some(InfrastructureKind::ResourceExhausted);
            }
        }
    }
    None
}

/// Return `true` only when the trunk verdict is [`CheckVerdict::Fail`] and at least
/// one batch failure signature matches a failure signature observed on the trunk
/// (Design §5 rule 2).
pub fn matches_trunk_signature(
    trunk_verdict: CheckVerdict,
    trunk_signatures: &[FailureSignature<'_>],
    batch_signatures: &[FailureSignature<'_>],
) -> bool {
    trunk_verdict == CheckVerdict::Fail
        && batch_signatures.iter().any(|batch_sig| {
            trunk_signatures
                .iter()
                .any(|trunk_sig| trunk_sig == batch_sig)
        })
}

/// Evaluate per-member isolated check results against the batch's failure signatures
/// (Design §5 rules 3 and 4).
///
/// Missing or `CheckVerdict::NotEvaluated` verdicts for any batch member block
/// attribution and return `Attribution::Unknown`.
pub fn evaluate_isolated_members<'a>(
    batch_members: &[&'a str],
    batch_signatures: &[FailureSignature<'a>],
    isolated_verdicts: &[MemberVerdict<'a>],
) -> AttributionDecision<'a> {
    let mut distinct_members = Vec::new();
    let mut seen_members = BTreeSet::new();
    for &member in batch_members {
        if seen_members.insert(member) {
            distinct_members.push(member);
        }
    }

    if distinct_members.is_empty() {
        return AttributionDecision {
            attribution: Attribution::Unknown,
            reason: AttributionReason::InsufficientBatchEvidence,
        };
    }

    let mut failing_members: Vec<(&'a str, bool)> = Vec::new();
    for &member in &distinct_members {
        let mut saw_pass = false;
        let mut saw_fail = false;
        let mut saw_not_evaluated = false;
        let mut matches_batch_sig = false;

        for entry in isolated_verdicts
            .iter()
            .filter(|entry| entry.change_id == member)
        {
            match entry.verdict {
                CheckVerdict::Pass => saw_pass = true,
                CheckVerdict::Fail => {
                    saw_fail = true;
                    if entry.signatures.iter().any(|member_sig| {
                        batch_signatures
                            .iter()
                            .any(|batch_sig| batch_sig == member_sig)
                    }) {
                        matches_batch_sig = true;
                    }
                }
                CheckVerdict::NotEvaluated => saw_not_evaluated = true,
            }
        }

        if saw_not_evaluated || (!saw_pass && !saw_fail) || (saw_pass && saw_fail) {
            return AttributionDecision {
                attribution: Attribution::Unknown,
                reason: AttributionReason::IncompleteMemberVerdicts,
            };
        }

        if saw_fail {
            failing_members.push((member, matches_batch_sig));
        }
    }

    match failing_members.as_slice() {
        [] => {
            if distinct_members.len() >= 2 {
                AttributionDecision {
                    attribution: Attribution::Combination,
                    reason: AttributionReason::CombinationAllMembersPassAlone,
                }
            } else {
                AttributionDecision {
                    attribution: Attribution::Unknown,
                    reason: AttributionReason::InsufficientBatchEvidence,
                }
            }
        }
        [(change_id, true)] => AttributionDecision {
            attribution: Attribution::OneChange { change_id },
            reason: AttributionReason::IsolatedSingleCulprit,
        },
        [(_, false)] => AttributionDecision {
            attribution: Attribution::Unknown,
            reason: AttributionReason::NoMatchingMemberFailure,
        },
        _ => AttributionDecision {
            attribution: Attribution::Unknown,
            reason: AttributionReason::MultipleMembersFailAlone,
        },
    }
}

/// Infer a single historical culprit when isolated evaluation is unavailable
/// (Design §5 rule 3 fallback).
///
/// Considers only finished batches. A candidate change qualifies for a batch
/// signature only when:
/// - at least one finished batch contains the candidate and every finished batch
///   containing it shows the signature;
/// - zero finished batches without the candidate show the signature; and
/// - at least two finished batches without the candidate omit the signature.
///
/// Returns `Some(change_id)` only when a unique candidate change qualifies.
pub fn find_historical_culprit<'a>(
    batch_members: &[&'a str],
    batch_signatures: &[FailureSignature<'a>],
    history: &[HistoricalBatch<'a>],
) -> Option<&'a str> {
    if batch_members.is_empty() || batch_signatures.is_empty() {
        return None;
    }

    let mut distinct_members = Vec::new();
    let mut seen_members = BTreeSet::new();
    for &member in batch_members {
        if seen_members.insert(member) {
            distinct_members.push(member);
        }
    }

    let mut qualifying_culprit: Option<&'a str> = None;

    for &candidate in &distinct_members {
        let qualifies = batch_signatures.iter().any(|target_sig| {
            let mut with_candidate = 0_usize;
            let mut all_with_candidate_show_sig = true;
            let mut without_candidate_omitting_sig = 0_usize;
            let mut without_candidate_showing_sig = 0_usize;

            for batch in history.iter().filter(|batch| batch.finished) {
                let has_candidate = batch.members.contains(&candidate);
                let shows_sig = batch.signatures.iter().any(|sig| sig == target_sig);

                if has_candidate {
                    with_candidate += 1;
                    if !shows_sig {
                        all_with_candidate_show_sig = false;
                        break;
                    }
                } else if shows_sig {
                    without_candidate_showing_sig += 1;
                    break;
                } else {
                    without_candidate_omitting_sig += 1;
                }
            }

            with_candidate >= 1
                && all_with_candidate_show_sig
                && without_candidate_showing_sig == 0
                && without_candidate_omitting_sig >= 2
        });

        if qualifies {
            if qualifying_culprit.is_some() {
                return None;
            }
            qualifying_culprit = Some(candidate);
        }
    }

    qualifying_culprit
}

/// Attribute a failed batch in strict Design §5 order:
/// Infrastructure -> Trunk -> OneChange -> Combination -> Unknown.
///
/// A change is never blamed for a failure that reproduces on the trunk alone,
/// when the trunk verdict is missing or failing, when sibling verdicts are
/// incomplete, or when stale history conflicts with direct isolated results.
pub fn attribute_batch<'a>(input: &AttributionInput<'a>) -> AttributionDecision<'a> {
    if detect_infrastructure_failure(input.diagnostics).is_some() {
        return AttributionDecision {
            attribution: Attribution::Infrastructure,
            reason: AttributionReason::InfrastructurePatternMatched,
        };
    }

    if matches_trunk_signature(
        input.trunk_verdict,
        input.trunk_signatures,
        input.batch_signatures,
    ) {
        return AttributionDecision {
            attribution: Attribution::Trunk,
            reason: AttributionReason::TrunkSignatureMatched,
        };
    }

    match input.trunk_verdict {
        CheckVerdict::NotEvaluated => {
            return AttributionDecision {
                attribution: Attribution::Unknown,
                reason: AttributionReason::TrunkVerdictNotEvaluated,
            };
        }
        CheckVerdict::Fail => {
            return AttributionDecision {
                attribution: Attribution::Unknown,
                reason: AttributionReason::TrunkFailedWithUnmatchedSignature,
            };
        }
        CheckVerdict::Pass => {}
    }

    if let Some(isolated_verdicts) = input.isolated_verdicts {
        return evaluate_isolated_members(
            input.batch_members,
            input.batch_signatures,
            isolated_verdicts,
        );
    }

    if let Some(change_id) =
        find_historical_culprit(input.batch_members, input.batch_signatures, input.history)
    {
        return AttributionDecision {
            attribution: Attribution::OneChange { change_id },
            reason: AttributionReason::HistoricalSingleCulprit,
        };
    }

    AttributionDecision {
        attribution: Attribution::Unknown,
        reason: AttributionReason::InsufficientHistoricalEvidence,
    }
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
    fn attribution_enforces_strict_design_section_5_precedence() {
        let sig = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        );
        let batch_sigs = [sig.clone()];
        let trunk_sigs = [sig.clone()];
        let members = ["pr-101", "pr-102"];
        let one_culprit = [
            MemberVerdict {
                change_id: "pr-101",
                verdict: CheckVerdict::Fail,
                signatures: &batch_sigs,
            },
            MemberVerdict {
                change_id: "pr-102",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
        ];
        let all_pass = [
            MemberVerdict {
                change_id: "pr-101",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
            MemberVerdict {
                change_id: "pr-102",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
        ];

        // 1. Infrastructure beats Trunk, OneChange, and Combination.
        let infra = attribute_batch(&AttributionInput {
            diagnostics: &["Lost communication with the runner"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Fail,
            trunk_signatures: &trunk_sigs,
            isolated_verdicts: Some(&one_culprit),
            history: &[],
        });
        assert_eq!(infra.attribution, Attribution::Infrastructure);
        assert_eq!(
            infra.reason,
            AttributionReason::InfrastructurePatternMatched
        );

        // 2. Trunk beats OneChange when trunk verdict is Fail and signature matches.
        let trunk = attribute_batch(&AttributionInput {
            diagnostics: &["ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Fail,
            trunk_signatures: &trunk_sigs,
            isolated_verdicts: Some(&one_culprit),
            history: &[],
        });
        assert_eq!(trunk.attribution, Attribution::Trunk);
        assert_eq!(trunk.reason, AttributionReason::TrunkSignatureMatched);

        // 3. OneChange attaches the exact blamed change identity when trunk passes
        //    and all siblings explicitly pass alone.
        let one_change = attribute_batch(&AttributionInput {
            diagnostics: &["ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: Some(&one_culprit),
            history: &[],
        });
        assert_eq!(
            one_change.attribution,
            Attribution::OneChange {
                change_id: "pr-101"
            }
        );
        assert_eq!(one_change.reason, AttributionReason::IsolatedSingleCulprit);

        // 4. Combination requires trunk Pass, >= 2 members, and every member passing alone.
        let combination = attribute_batch(&AttributionInput {
            diagnostics: &["ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: Some(&all_pass),
            history: &[],
        });
        assert_eq!(combination.attribution, Attribution::Combination);
        assert_eq!(
            combination.reason,
            AttributionReason::CombinationAllMembersPassAlone
        );

        // 5. Unknown when no isolated or historical evidence identifies a cause.
        let unknown = attribute_batch(&AttributionInput {
            diagnostics: &["ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: None,
            history: &[],
        });
        assert_eq!(unknown.attribution, Attribution::Unknown);
        assert_eq!(
            unknown.reason,
            AttributionReason::InsufficientHistoricalEvidence
        );
    }

    #[test]
    fn false_blame_probe_cases_all_return_unknown() {
        let sig = parse_failure_signature("check (linux)", "error[E0425]: cannot find value `x`");
        let other_trunk_sig = parse_failure_signature(
            "check (linux static)",
            "ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds the 800-line limit",
        );
        let batch_sigs = [sig.clone()];
        let trunk_sigs = [other_trunk_sig];
        let members = ["pr-201", "pr-202"];
        let history = [
            HistoricalBatch {
                members: &["pr-201", "pr-203"],
                signatures: &batch_sigs,
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-204"],
                signatures: &[],
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-205"],
                signatures: &[],
                finished: true,
            },
        ];

        // Probe 1: NotEvaluated trunk verdict must never blame OneChange or Combination.
        let isolated_one = [
            MemberVerdict {
                change_id: "pr-201",
                verdict: CheckVerdict::Fail,
                signatures: &batch_sigs,
            },
            MemberVerdict {
                change_id: "pr-202",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
        ];
        let probe_trunk_unevaluated = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::NotEvaluated,
            trunk_signatures: &[],
            isolated_verdicts: Some(&isolated_one),
            history: &history,
        });
        assert_eq!(probe_trunk_unevaluated.attribution, Attribution::Unknown);
        assert_eq!(
            probe_trunk_unevaluated.reason,
            AttributionReason::TrunkVerdictNotEvaluated
        );

        let all_pass = [
            MemberVerdict {
                change_id: "pr-201",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
            MemberVerdict {
                change_id: "pr-202",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            },
        ];
        let probe_combination_trunk_unevaluated = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::NotEvaluated,
            trunk_signatures: &[],
            isolated_verdicts: Some(&all_pass),
            history: &[],
        });
        assert_eq!(
            probe_combination_trunk_unevaluated.attribution,
            Attribution::Unknown
        );
        assert_eq!(
            probe_combination_trunk_unevaluated.reason,
            AttributionReason::TrunkVerdictNotEvaluated
        );

        // Probe 2: NotEvaluated sibling member verdict must never blame the failing member.
        let sibling_unevaluated = [
            MemberVerdict {
                change_id: "pr-201",
                verdict: CheckVerdict::Fail,
                signatures: &batch_sigs,
            },
            MemberVerdict {
                change_id: "pr-202",
                verdict: CheckVerdict::NotEvaluated,
                signatures: &[],
            },
        ];
        let probe_sibling = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: Some(&sibling_unevaluated),
            history: &history,
        });
        assert_eq!(probe_sibling.attribution, Attribution::Unknown);
        assert_eq!(
            probe_sibling.reason,
            AttributionReason::IncompleteMemberVerdicts
        );

        // Probe 3: Stale historical culprit must never override direct isolated evaluation
        // when isolated verdicts exist (e.g., multiple members fail alone).
        let both_fail = [
            MemberVerdict {
                change_id: "pr-201",
                verdict: CheckVerdict::Fail,
                signatures: &batch_sigs,
            },
            MemberVerdict {
                change_id: "pr-202",
                verdict: CheckVerdict::Fail,
                signatures: &batch_sigs,
            },
        ];
        let probe_stale_history = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: Some(&both_fail),
            history: &history,
        });
        assert_eq!(probe_stale_history.attribution, Attribution::Unknown);
        assert_eq!(
            probe_stale_history.reason,
            AttributionReason::MultipleMembersFailAlone
        );

        // Probe 4: Trunk is Fail with an unrelated signature -> must neither misattribute
        // to Trunk nor blame OneChange/Combination; must return Unknown.
        let probe_trunk_unrelated = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: &batch_sigs,
            batch_members: &members,
            trunk_verdict: CheckVerdict::Fail,
            trunk_signatures: &trunk_sigs,
            isolated_verdicts: Some(&isolated_one),
            history: &history,
        });
        assert_eq!(probe_trunk_unrelated.attribution, Attribution::Unknown);
        assert_eq!(
            probe_trunk_unrelated.reason,
            AttributionReason::TrunkFailedWithUnmatchedSignature
        );
    }

    #[test]
    fn pure_evaluators_handle_infrastructure_trunk_isolated_and_history_rules() {
        // Infrastructure patterns (case-insensitive across runner, network, quota, disk).
        assert_eq!(
            detect_infrastructure_failure(&["FATAL: Runner Lost while running job"]),
            Some(InfrastructureKind::RunnerLoss)
        );
        assert_eq!(
            detect_infrastructure_failure(&["curl: (6) Could not resolve host: github.com"]),
            Some(InfrastructureKind::NetworkFailure)
        );
        assert_eq!(
            detect_infrastructure_failure(&["API rate limit exceeded for installation"]),
            Some(InfrastructureKind::QuotaExhausted)
        );
        assert_eq!(
            detect_infrastructure_failure(&["write error: No space left on device"]),
            Some(InfrastructureKind::ResourceExhausted)
        );
        assert_eq!(
            detect_infrastructure_failure(&["error[E0425]: cannot find value `x`"]),
            None
        );

        // Trunk signature matcher requires Fail verdict AND matching signature.
        let sig_a = parse_failure_signature("linux", "error[E0425]: cannot find value `x`");
        let sig_b = parse_failure_signature("linux", "error[E0308]: mismatched types");
        assert!(matches_trunk_signature(
            CheckVerdict::Fail,
            core::slice::from_ref(&sig_a),
            core::slice::from_ref(&sig_a),
        ));
        assert!(!matches_trunk_signature(
            CheckVerdict::Pass,
            core::slice::from_ref(&sig_a),
            core::slice::from_ref(&sig_a),
        ));
        assert!(!matches_trunk_signature(
            CheckVerdict::NotEvaluated,
            core::slice::from_ref(&sig_a),
            core::slice::from_ref(&sig_a),
        ));
        assert!(!matches_trunk_signature(
            CheckVerdict::Fail,
            core::slice::from_ref(&sig_b),
            core::slice::from_ref(&sig_a),
        ));

        // Isolated member evaluator rejects unmatched failing signature and single-member combination.
        let unmatched_fail = evaluate_isolated_members(
            &["pr-1", "pr-2"],
            core::slice::from_ref(&sig_a),
            &[
                MemberVerdict {
                    change_id: "pr-1",
                    verdict: CheckVerdict::Fail,
                    signatures: core::slice::from_ref(&sig_b),
                },
                MemberVerdict {
                    change_id: "pr-2",
                    verdict: CheckVerdict::Pass,
                    signatures: &[],
                },
            ],
        );
        assert_eq!(unmatched_fail.attribution, Attribution::Unknown);
        assert_eq!(
            unmatched_fail.reason,
            AttributionReason::NoMatchingMemberFailure
        );

        let single_member_pass = evaluate_isolated_members(
            &["pr-1"],
            core::slice::from_ref(&sig_a),
            &[MemberVerdict {
                change_id: "pr-1",
                verdict: CheckVerdict::Pass,
                signatures: &[],
            }],
        );
        assert_eq!(single_member_pass.attribution, Attribution::Unknown);
        assert_eq!(
            single_member_pass.reason,
            AttributionReason::InsufficientBatchEvidence
        );

        // Historical culprit fallback runs when isolated evaluation is unavailable.
        let valid_history = [
            HistoricalBatch {
                members: &["pr-1", "pr-2"],
                signatures: core::slice::from_ref(&sig_a),
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-1", "pr-3"],
                signatures: core::slice::from_ref(&sig_a),
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-2", "pr-4"],
                signatures: &[],
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-3", "pr-5"],
                signatures: &[],
                finished: true,
            },
            // Unfinished batch without signature must be ignored.
            HistoricalBatch {
                members: &["pr-1"],
                signatures: &[],
                finished: false,
            },
        ];
        let historical_decision = attribute_batch(&AttributionInput {
            diagnostics: &["error[E0425]: cannot find value `x`"],
            batch_signatures: core::slice::from_ref(&sig_a),
            batch_members: &["pr-1", "pr-2"],
            trunk_verdict: CheckVerdict::Pass,
            trunk_signatures: &[],
            isolated_verdicts: None,
            history: &valid_history,
        });
        assert_eq!(
            historical_decision.attribution,
            Attribution::OneChange { change_id: "pr-1" }
        );
        assert_eq!(
            historical_decision.reason,
            AttributionReason::HistoricalSingleCulprit
        );

        // Only one finished batch without the candidate -> insufficient history.
        assert_eq!(
            find_historical_culprit(
                &["pr-1", "pr-2"],
                core::slice::from_ref(&sig_a),
                &valid_history[..3],
            ),
            None
        );

        // Ambiguous co-occurring members -> must return None.
        let ambiguous_history = [
            HistoricalBatch {
                members: &["pr-1", "pr-2"],
                signatures: core::slice::from_ref(&sig_a),
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-3"],
                signatures: &[],
                finished: true,
            },
            HistoricalBatch {
                members: &["pr-4"],
                signatures: &[],
                finished: true,
            },
        ];
        assert_eq!(
            find_historical_culprit(
                &["pr-1", "pr-2"],
                core::slice::from_ref(&sig_a),
                &ambiguous_history,
            ),
            None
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
}
