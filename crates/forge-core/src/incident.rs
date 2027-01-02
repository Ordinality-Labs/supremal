//! Pure, `#![no_std]` failure signatures, batch attribution, and incident rules (Design §5).

extern crate alloc;

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::queue_control::{RecognizedRepair, TrunkIncident};
use crate::trunk::CheckVerdict;

/// Reduced failure identity: `(check, kind, subject)` with optional originating host check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureSignature<'a> {
    pub check: &'a str,
    /// Originating host CI check name when `check` is a rewritten logical sub-check
    /// (for example `"check (linux static)"` when `check` is `"file-size-ratchet"`).
    pub host_check: Option<&'a str>,
    pub kind: &'a str,
    pub subject: Cow<'a, str>,
}

impl<'a> FailureSignature<'a> {
    /// Returns the originating host CI check name, falling back to `self.check`.
    pub fn host_check(&self) -> &'a str {
        self.host_check.unwrap_or(self.check)
    }

    /// Returns `true` when two signatures share the same logical `(check, kind, subject)` identity.
    pub fn matches_logical(&self, other: &FailureSignature<'_>) -> bool {
        self.check == other.check
            && self.kind == other.kind
            && self.subject.as_ref() == other.subject.as_ref()
    }

    /// Returns `true` when `event_check` matches either the logical check name
    /// or the originating host check name.
    pub fn matches_check(&self, event_check: &str) -> bool {
        self.check == event_check || self.host_check == Some(event_check)
    }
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
                .any(|trunk_sig| trunk_sig.matches_logical(batch_sig))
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
                            .any(|batch_sig| batch_sig.matches_logical(member_sig))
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
                let shows_sig = batch
                    .signatures
                    .iter()
                    .any(|sig| sig.matches_logical(target_sig));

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

/// Owned reduced failure identity: `(check, kind, subject)` with optional originating host check.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnedFailureSignature {
    pub check: String,
    /// Originating host CI check name when `check` is a rewritten logical sub-check.
    pub host_check: Option<String>,
    pub kind: String,
    pub subject: String,
}

impl OwnedFailureSignature {
    pub fn new(
        check: impl Into<String>,
        kind: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            check: check.into(),
            host_check: None,
            kind: kind.into(),
            subject: subject.into(),
        }
    }

    pub fn with_host_check(mut self, host_check: impl Into<String>) -> Self {
        let host = host_check.into();
        self.host_check = (!host.trim().is_empty() && host != self.check).then_some(host);
        self
    }

    pub fn from_signature(signature: &FailureSignature<'_>) -> Self {
        Self {
            check: signature.check.into(),
            host_check: signature.host_check.map(Into::into),
            kind: signature.kind.into(),
            subject: signature.subject.as_ref().into(),
        }
    }

    pub fn as_borrowed(&self) -> FailureSignature<'_> {
        FailureSignature {
            check: self.check.as_str(),
            host_check: self.host_check.as_deref(),
            kind: self.kind.as_str(),
            subject: Cow::Borrowed(self.subject.as_str()),
        }
    }

    /// Returns the originating host CI check name, falling back to `self.check`.
    pub fn host_check(&self) -> &str {
        self.host_check.as_deref().unwrap_or(self.check.as_str())
    }

    /// Returns `true` when two signatures share the same logical `(check, kind, subject)` identity.
    pub fn matches_logical(&self, other: &Self) -> bool {
        self.check == other.check && self.kind == other.kind && self.subject == other.subject
    }

    /// Returns `true` when `event_check` matches either the logical check name
    /// or the originating host check name.
    pub fn matches_check(&self, event_check: &str) -> bool {
        self.check == event_check || self.host_check.as_deref() == Some(event_check)
    }
}

impl From<FailureSignature<'_>> for OwnedFailureSignature {
    fn from(signature: FailureSignature<'_>) -> Self {
        Self::from_signature(&signature)
    }
}

/// Root cause of an incident: either a whole check or a narrower reduced signature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IncidentCause {
    /// A trunk check failed without a narrower parsed signature.
    Check { check: String },
    /// A specific reduced failure signature `(check, kind, subject)`.
    Signature(OwnedFailureSignature),
}

impl IncidentCause {
    pub fn check(&self) -> &str {
        match self {
            Self::Check { check } => check.as_str(),
            Self::Signature(sig) => sig.check.as_str(),
        }
    }

    pub fn host_check(&self) -> &str {
        match self {
            Self::Check { check } => check.as_str(),
            Self::Signature(sig) => sig.host_check(),
        }
    }

    /// Returns `true` when `event_check` matches either the logical check name
    /// or the originating host check name for this cause.
    pub fn matches_check(&self, event_check: &str) -> bool {
        match self {
            Self::Check { check } => check == event_check,
            Self::Signature(sig) => sig.matches_check(event_check),
        }
    }

    /// Returns `true` when two causes have the same logical identity (ignoring host check metadata).
    pub fn matches_logical(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Check { check: a }, Self::Check { check: b }) => a == b,
            (Self::Signature(a), Self::Signature(b)) => a.matches_logical(b),
            _ => false,
        }
    }

    pub fn signature(&self) -> Option<&OwnedFailureSignature> {
        match self {
            Self::Check { .. } => None,
            Self::Signature(sig) => Some(sig),
        }
    }

    /// Canonical deterministic key for deduplication and occurrence-scoped IDs.
    pub fn key(&self) -> String {
        match self {
            Self::Check { check } => check.clone(),
            Self::Signature(sig) => format!("{}:{}:{}", sig.check, sig.kind, sig.subject),
        }
    }

    fn format_reason(&self, id: &str) -> String {
        let base = match self {
            Self::Check { check } if !check.trim().is_empty() => format!("{check} broken"),
            Self::Signature(sig) if !sig.check.trim().is_empty() => {
                if sig.subject.trim().is_empty() {
                    format!("{} ({})", sig.check, sig.kind)
                } else {
                    format!("{} ({}: {})", sig.check, sig.kind, sig.subject)
                }
            }
            _ => String::from("trunk incident"),
        };
        format!("{base} [{id}]")
    }
}

/// Confidence/severity state of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentSeverity {
    /// Opened from repeated batch failures without a common change; never pauses the queue.
    Suspected,
    /// Confirmed by a failing trunk verdict; eligible to pause the queue.
    Confirmed,
}

/// Metadata about the first bad trunk landing that introduced an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBadLanding {
    pub commit_seq: u64,
    pub commit_oid: String,
    pub landing_pr: Option<u64>,
    pub timestamp_ms: i64,
    pub failing_files: Vec<String>,
}

/// Open change recognized as repairing an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRepair {
    pub pull_request: u64,
    pub revision_oid: Option<String>,
    pub has_priority_label: bool,
    pub recognized_at_ms: i64,
}

impl IncidentRepair {
    pub const fn to_recognized_repair(&self) -> RecognizedRepair {
        RecognizedRepair {
            pull_request: self.pull_request,
            has_priority_label: self.has_priority_label,
        }
    }
}

/// Passing trunk verdict that closed an incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingVerdict {
    pub check: String,
    pub commit_seq: u64,
    pub commit_oid: String,
    pub landing_pr: Option<u64>,
    pub timestamp_ms: i64,
    pub verdict: CheckVerdict,
}

/// Occurrence-scoped incident record owned by `IncidentLedger` (Design §3 & §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    /// Occurrence-scoped Supremal identifier, e.g. `"inc:file-size-ratchet#1"`.
    pub id: String,
    /// 1-based occurrence counter for this cause.
    pub occurrence: u64,
    pub cause: IncidentCause,
    pub severity: IncidentSeverity,
    /// Non-empty human-readable reason projected into `TrunkIncident::Confirmed`.
    pub reason: String,
    pub opened_at_ms: i64,
    /// Trunk commit sequence at which this incident opened (or was confirmed).
    /// Closing requires a `CheckVerdict::Pass` on a commit strictly later than this.
    pub opened_commit_seq: Option<u64>,
    pub first_bad_landing: Option<FirstBadLanding>,
    pub repairing_change: Option<IncidentRepair>,
    pub closing_verdict: Option<ClosingVerdict>,
    /// Number of matching trunk/batch failure observations folded into this incident.
    pub observation_count: usize,
}

impl Incident {
    pub const fn is_open(&self) -> bool {
        self.closing_verdict.is_none()
    }

    pub const fn is_confirmed(&self) -> bool {
        matches!(self.severity, IncidentSeverity::Confirmed)
    }

    pub fn closed_at_ms(&self) -> Option<i64> {
        self.closing_verdict.as_ref().map(|v| v.timestamp_ms)
    }
}

/// Trunk check verdict event fed into `IncidentLedger`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkVerdictEvent {
    pub check: String,
    pub verdict: CheckVerdict,
    pub commit_seq: u64,
    pub commit_oid: String,
    pub landing_pr: Option<u64>,
    pub timestamp_ms: i64,
    /// Optional narrower failure signature parsed from the check diagnostic.
    pub signature: Option<OwnedFailureSignature>,
    /// Optional failing file paths extracted from the check diagnostic.
    pub failing_files: Vec<String>,
}

/// Queue batch outcome event fed into `IncidentLedger`'s sliding window.
///
/// Both passing and failing batches occupy slots in the bounded
/// `IncidentThresholds::window_size` window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchOutcomeEvent {
    pub batch_id: u64,
    pub members: Vec<u64>,
    pub timestamp_ms: i64,
    /// Failure signatures observed in this batch (empty when the batch did not fail).
    pub failure_signatures: Vec<OwnedFailureSignature>,
}

/// Target selector for attaching a recognized repair to open incident(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairTarget {
    IncidentId(String),
    Cause(IncidentCause),
    Check(String),
}

/// Event attaching a recognized repairing change to an open incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairRecognizedEvent {
    pub target: RepairTarget,
    pub repair: IncidentRepair,
}

/// Typed domain event accepted by `IncidentLedger::apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncidentEvent {
    TrunkVerdict(TrunkVerdictEvent),
    BatchOutcome(BatchOutcomeEvent),
    RepairRecognized(RepairRecognizedEvent),
}

/// State transition emitted by `IncidentLedger::apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncidentTransition {
    Opened {
        incident_id: String,
        cause: IncidentCause,
        severity: IncidentSeverity,
    },
    PromotedToConfirmed {
        incident_id: String,
        cause: IncidentCause,
    },
    Updated {
        incident_id: String,
        cause: IncidentCause,
    },
    RepairAttached {
        incident_id: String,
        pull_request: u64,
    },
    Closed {
        incident_id: String,
        cause: IncidentCause,
        commit_seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchWindowEntry {
    batch_id: u64,
    members: BTreeSet<u64>,
    signatures: BTreeSet<OwnedFailureSignature>,
}

/// Pure, `#![no_std]`, event-sourced incident ledger aggregate (Design §5 & §9).
///
/// Owns the bounded sliding batch window, multi-cause deduplication,
/// occurrence-scoped re-breakage IDs, monotonic check-scoped closing, and
/// `TrunkIncident` projection for `QueuePolicy::decide`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentLedger {
    thresholds: IncidentThresholds,
    incidents: Vec<Incident>,
    occurrences_by_cause: BTreeMap<String, u64>,
    recent_batches: VecDeque<BatchWindowEntry>,
    latest_trunk_commit_seq: Option<u64>,
}

impl Default for IncidentLedger {
    fn default() -> Self {
        Self::new(IncidentThresholds::DEFAULT)
    }
}

impl IncidentLedger {
    pub fn new(thresholds: IncidentThresholds) -> Self {
        Self {
            thresholds,
            incidents: Vec::new(),
            occurrences_by_cause: BTreeMap::new(),
            recent_batches: VecDeque::new(),
            latest_trunk_commit_seq: None,
        }
    }

    pub const fn thresholds(&self) -> IncidentThresholds {
        self.thresholds
    }

    pub fn incidents(&self) -> &[Incident] {
        &self.incidents
    }

    pub fn open_incidents(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.iter().filter(|incident| incident.is_open())
    }

    pub fn incident(&self, id: &str) -> Option<&Incident> {
        self.incidents.iter().find(|incident| incident.id == id)
    }

    pub fn recent_batches_len(&self) -> usize {
        self.recent_batches.len()
    }

    /// Apply a sequence of domain events deterministically, collecting all emitted transitions.
    pub fn apply_all<I>(&mut self, events: I) -> Vec<IncidentTransition>
    where
        I: IntoIterator<Item = IncidentEvent>,
    {
        let mut transitions = Vec::new();
        for event in events {
            transitions.extend(self.apply(event));
        }
        transitions
    }

    /// Apply a single domain event and return all emitted transitions.
    pub fn apply(&mut self, event: IncidentEvent) -> Vec<IncidentTransition> {
        match event {
            IncidentEvent::TrunkVerdict(verdict) => self.apply_trunk_verdict(verdict),
            IncidentEvent::BatchOutcome(batch) => self.apply_batch_outcome(batch),
            IncidentEvent::RepairRecognized(repair) => self.apply_repair_recognized(repair),
        }
    }

    /// Project the current active incidents into `TrunkIncident` for `QueuePolicy::decide`.
    ///
    /// Confirmed incidents take precedence over suspected ones. Suspected-only
    /// state yields `TrunkIncident::Suspected`, which never pauses the queue.
    pub fn trunk_incident(&self) -> TrunkIncident<'_> {
        let mut has_suspected = false;
        for incident in self.open_incidents() {
            match incident.severity {
                IncidentSeverity::Confirmed => {
                    return TrunkIncident::Confirmed {
                        reason: incident.reason.as_str(),
                    };
                }
                IncidentSeverity::Suspected => {
                    has_suspected = true;
                }
            }
        }
        if has_suspected {
            TrunkIncident::Suspected
        } else {
            TrunkIncident::Passing
        }
    }

    fn apply_trunk_verdict(&mut self, event: TrunkVerdictEvent) -> Vec<IncidentTransition> {
        self.latest_trunk_commit_seq = Some(
            self.latest_trunk_commit_seq
                .map_or(event.commit_seq, |prev| prev.max(event.commit_seq)),
        );

        match event.verdict {
            CheckVerdict::NotEvaluated => Vec::new(),
            CheckVerdict::Pass => self.apply_trunk_pass(event),
            CheckVerdict::Fail => self.apply_trunk_fail(event),
        }
    }

    fn apply_trunk_pass(&mut self, event: TrunkVerdictEvent) -> Vec<IncidentTransition> {
        if !should_close_incident(event.verdict) {
            return Vec::new();
        }
        let mut transitions = Vec::new();
        for incident in &mut self.incidents {
            if !incident.is_open() || !incident.cause.matches_check(&event.check) {
                continue;
            }
            let strictly_later = match incident.opened_commit_seq {
                Some(opened_seq) => event.commit_seq > opened_seq,
                None => true,
            };
            if !strictly_later {
                continue;
            }
            incident.closing_verdict = Some(ClosingVerdict {
                check: event.check.clone(),
                commit_seq: event.commit_seq,
                commit_oid: event.commit_oid.clone(),
                landing_pr: event.landing_pr,
                timestamp_ms: event.timestamp_ms,
                verdict: event.verdict,
            });
            transitions.push(IncidentTransition::Closed {
                incident_id: incident.id.clone(),
                cause: incident.cause.clone(),
                commit_seq: event.commit_seq,
            });
        }
        transitions
    }

    fn apply_trunk_fail(&mut self, event: TrunkVerdictEvent) -> Vec<IncidentTransition> {
        if !should_open_incident(true, 0, false, self.thresholds) {
            return Vec::new();
        }

        let landing = FirstBadLanding {
            commit_seq: event.commit_seq,
            commit_oid: event.commit_oid.clone(),
            landing_pr: event.landing_pr,
            timestamp_ms: event.timestamp_ms,
            failing_files: event.failing_files.clone(),
        };

        if let Some(mut sig) = event.signature {
            if sig.host_check.is_none()
                && !event.check.trim().is_empty()
                && event.check != sig.check
            {
                sig.host_check = Some(event.check);
            }
            let cause = IncidentCause::Signature(sig);
            return self.open_or_confirm_cause(cause, landing, event.timestamp_ms);
        }

        // Check-level trunk failure: promote any open Suspected incidents for this check first.
        let mut transitions = Vec::new();
        let mut matched_open = false;
        for incident in &mut self.incidents {
            if !incident.is_open() || !incident.cause.matches_check(&event.check) {
                continue;
            }
            matched_open = true;
            incident.observation_count = incident.observation_count.saturating_add(1);
            if incident.severity == IncidentSeverity::Suspected {
                incident.severity = IncidentSeverity::Confirmed;
                incident.opened_commit_seq = Some(
                    incident
                        .opened_commit_seq
                        .map_or(landing.commit_seq, |prev| prev.max(landing.commit_seq)),
                );
                if incident.first_bad_landing.is_none() {
                    incident.first_bad_landing = Some(landing.clone());
                }
                transitions.push(IncidentTransition::PromotedToConfirmed {
                    incident_id: incident.id.clone(),
                    cause: incident.cause.clone(),
                });
            } else {
                transitions.push(IncidentTransition::Updated {
                    incident_id: incident.id.clone(),
                    cause: incident.cause.clone(),
                });
            }
        }
        if matched_open {
            return transitions;
        }

        let cause = IncidentCause::Check { check: event.check };
        self.open_or_confirm_cause(cause, landing, event.timestamp_ms)
    }

    fn find_open_incident_for_cause_mut(&mut self, cause: &IncidentCause) -> Option<&mut Incident> {
        if let Some(index) = self
            .incidents
            .iter()
            .position(|incident| incident.is_open() && incident.cause.matches_logical(cause))
        {
            return self.incidents.get_mut(index);
        }

        if let IncidentCause::Signature(sig) = cause
            && let Some(index) = self.incidents.iter().position(|incident| {
                incident.is_open()
                    && matches!(
                        &incident.cause,
                        IncidentCause::Check { check } if sig.matches_check(check)
                    )
            })
        {
            return self.incidents.get_mut(index);
        }

        None
    }

    fn enrich_host_check(existing: &mut IncidentCause, incoming: &IncidentCause) {
        if let (IncidentCause::Signature(existing_sig), IncidentCause::Signature(incoming_sig)) =
            (existing, incoming)
            && existing_sig.host_check.is_none()
            && incoming_sig.host_check.is_some()
        {
            existing_sig.host_check = incoming_sig.host_check.clone();
        }
    }

    fn open_or_confirm_cause(
        &mut self,
        cause: IncidentCause,
        landing: FirstBadLanding,
        timestamp_ms: i64,
    ) -> Vec<IncidentTransition> {
        if let Some(existing) = self.find_open_incident_for_cause_mut(&cause) {
            Self::enrich_host_check(&mut existing.cause, &cause);
            existing.observation_count = existing.observation_count.saturating_add(1);
            if existing.severity == IncidentSeverity::Suspected {
                existing.severity = IncidentSeverity::Confirmed;
                existing.opened_commit_seq = Some(
                    existing
                        .opened_commit_seq
                        .map_or(landing.commit_seq, |prev| prev.max(landing.commit_seq)),
                );
                if existing.first_bad_landing.is_none() {
                    existing.first_bad_landing = Some(landing);
                }
                return alloc::vec![IncidentTransition::PromotedToConfirmed {
                    incident_id: existing.id.clone(),
                    cause: existing.cause.clone(),
                }];
            }
            return alloc::vec![IncidentTransition::Updated {
                incident_id: existing.id.clone(),
                cause: existing.cause.clone(),
            }];
        }

        let opened = self.push_new_incident(
            cause,
            IncidentSeverity::Confirmed,
            timestamp_ms,
            Some(landing.commit_seq),
            Some(landing),
        );
        alloc::vec![opened]
    }

    fn apply_batch_outcome(&mut self, event: BatchOutcomeEvent) -> Vec<IncidentTransition> {
        if self.thresholds.window_size == 0 {
            return Vec::new();
        }

        let members: BTreeSet<u64> = event.members.into_iter().collect();
        let signatures: BTreeSet<OwnedFailureSignature> =
            event.failure_signatures.into_iter().collect();

        self.recent_batches.push_back(BatchWindowEntry {
            batch_id: event.batch_id,
            members,
            signatures: signatures.clone(),
        });
        while self.recent_batches.len() > self.thresholds.window_size {
            self.recent_batches.pop_front();
        }

        let mut transitions = Vec::new();
        for sig in signatures {
            let (matching_count, common_change_present) = self.window_stats_for_signature(&sig);
            if !should_open_incident(
                false,
                matching_count,
                common_change_present,
                self.thresholds,
            ) {
                continue;
            }

            let cause = IncidentCause::Signature(sig);
            if let Some(existing) = self.find_open_incident_for_cause_mut(&cause) {
                Self::enrich_host_check(&mut existing.cause, &cause);
                existing.observation_count = existing.observation_count.saturating_add(1);
                transitions.push(IncidentTransition::Updated {
                    incident_id: existing.id.clone(),
                    cause: existing.cause.clone(),
                });
            } else {
                let opened = self.push_new_incident(
                    cause,
                    IncidentSeverity::Suspected,
                    event.timestamp_ms,
                    self.latest_trunk_commit_seq,
                    None,
                );
                transitions.push(opened);
            }
        }
        transitions
    }

    fn window_stats_for_signature(&self, sig: &OwnedFailureSignature) -> (usize, bool) {
        let mut matching_count = 0_usize;
        let mut common_members: Option<BTreeSet<u64>> = None;

        for entry in &self.recent_batches {
            if !entry
                .signatures
                .iter()
                .any(|item| item.matches_logical(sig))
            {
                continue;
            }
            matching_count += 1;
            match &mut common_members {
                None => {
                    common_members = Some(entry.members.clone());
                }
                Some(intersection) => {
                    intersection.retain(|member| entry.members.contains(member));
                }
            }
        }

        let common_change_present = common_members.is_some_and(|set| !set.is_empty());
        (matching_count, common_change_present)
    }

    fn apply_repair_recognized(&mut self, event: RepairRecognizedEvent) -> Vec<IncidentTransition> {
        let mut transitions = Vec::new();
        for incident in &mut self.incidents {
            if !incident.is_open() {
                continue;
            }
            let matches = match &event.target {
                RepairTarget::IncidentId(id) => incident.id == *id,
                RepairTarget::Cause(cause) => incident.cause.matches_logical(cause),
                RepairTarget::Check(check) => incident.cause.matches_check(check.as_str()),
            };
            if !matches {
                continue;
            }
            incident.repairing_change = Some(event.repair.clone());
            transitions.push(IncidentTransition::RepairAttached {
                incident_id: incident.id.clone(),
                pull_request: event.repair.pull_request,
            });
        }
        transitions
    }

    fn push_new_incident(
        &mut self,
        cause: IncidentCause,
        severity: IncidentSeverity,
        opened_at_ms: i64,
        opened_commit_seq: Option<u64>,
        first_bad_landing: Option<FirstBadLanding>,
    ) -> IncidentTransition {
        let cause_key = cause.key();
        let occurrence = self
            .occurrences_by_cause
            .entry(cause_key.clone())
            .and_modify(|count| *count += 1)
            .or_insert(1);
        let occurrence = *occurrence;
        let id = format!("inc:{cause_key}#{occurrence}");
        let reason = cause.format_reason(&id);
        let transition = IncidentTransition::Opened {
            incident_id: id.clone(),
            cause: cause.clone(),
            severity,
        };
        self.incidents.push(Incident {
            id,
            occurrence,
            cause,
            severity,
            reason,
            opened_at_ms,
            opened_commit_seq,
            first_bad_landing,
            repairing_change: None,
            closing_verdict: None,
            observation_count: 1,
        });
        transition
    }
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
        .find_map(|line| parse_ratchet_signature(check, line))
    {
        return sig;
    }
    if let Some(sig) = diagnostic
        .lines()
        .map(str::trim)
        .find_map(|line| parse_visibility_ratchet_signature(check, line))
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
        host_check: None,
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

fn normalized_host_check<'a>(logical_check: &str, host_check: &'a str) -> Option<&'a str> {
    (!host_check.trim().is_empty() && host_check != logical_check).then_some(host_check)
}

/// Parse ratchet diagnostics by path and by which side of the cap failed.
pub fn parse_ratchet_signature<'a>(
    host_check: &'a str,
    line: &'a str,
) -> Option<FailureSignature<'a>> {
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
        host_check: normalized_host_check("file-size-ratchet", host_check),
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
        host_check: None,
        kind: "compile-error",
        subject: code.trim().into(),
    })
}

fn parse_visibility_ratchet_signature<'a>(
    host_check: &'a str,
    line: &'a str,
) -> Option<FailureSignature<'a>> {
    let (package, detail) = line.strip_prefix("ERROR: ")?.split_once(": ")?;
    let (count, cap) = detail.split_once(" unreferenced `pub` item(s) exceeds baseline cap of ")?;
    count.parse::<u64>().ok()?;
    cap.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(FailureSignature {
        check: "visibility-ratchet",
        host_check: normalized_host_check("visibility-ratchet", host_check),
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
        host_check: None,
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
        host_check: None,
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
        host_check: None,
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
        host_check: None,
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
        assert!(
            parse_ratchet_signature("ratchet", "ERROR: src/main.rs: cannot read allowlist cap")
                .is_none()
        );
    }

    #[test]
    fn parses_rustc_clippy_nextest_unittest_and_fallback() {
        assert_eq!(
            parse_failure_signature("check (linux)", "error[E0425]: cannot find value `x`"),
            FailureSignature {
                check: "check (linux)",
                host_check: None,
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
                host_check: None,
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
                host_check: None,
                kind: "nextest-fail",
                subject: "forge-core trunk::tests::example".into(),
            }
        );
        assert_eq!(
            parse_failure_signature("check (python)", "FAIL: test_replay (scripts.test_replay)"),
            FailureSignature {
                check: "check (python)",
                host_check: None,
                kind: "unittest-fail",
                subject: "test_replay (scripts.test_replay)".into(),
            }
        );
        assert_eq!(
            parse_failure_signature("other", "unexpected boom"),
            FailureSignature {
                check: "other",
                host_check: None,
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
                host_check: Some("check (linux static)"),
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
                host_check: None,
                kind: "compile-error",
                subject: "E0425".into(),
            }
        );

        let nextest_later = "Running tests\n  FAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example\nFAIL: test_a (mod.Test)";
        assert_eq!(
            parse_failure_signature("check (linux)", nextest_later),
            FailureSignature {
                check: "check (linux)",
                host_check: None,
                kind: "nextest-fail",
                subject: "forge-core trunk::tests::example".into(),
            }
        );

        let visibility_ratchet_later = "Running visibility check\n  ERROR: forge-core: 4 unreferenced `pub` item(s) exceeds baseline cap of 2\nerror[E0425]: cannot find value `x`";
        assert_eq!(
            parse_failure_signature("check (linux static)", visibility_ratchet_later),
            FailureSignature {
                check: "visibility-ratchet",
                host_check: Some("check (linux static)"),
                kind: "over-baseline",
                subject: "forge-core".into(),
            }
        );

        let rust_syntax_later = "Compiling forge-core v0.1.0\n  error: expected `;`, found `}`\nFAIL [ 0.120s] ( 3/12) forge-core trunk::tests::example";
        assert_eq!(
            parse_failure_signature("check (linux)", rust_syntax_later),
            FailureSignature {
                check: "check (linux)",
                host_check: None,
                kind: "compile-error",
                subject: "expected `;`, found `}`".into(),
            }
        );

        let unittest_later = "ERROR: Found 1 Python import guardrail violation(s):\n  FAIL: test_repo_tree_has_zero_sys_path_mutations (scripts.test_check_python_imports.CheckPythonImportsTests.test_repo_tree_has_zero_sys_path_mutations)";
        assert_eq!(
            parse_failure_signature("check (linux static)", unittest_later),
            FailureSignature {
                check: "check (linux static)",
                host_check: None,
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

    fn ratchet_sig(path: &str) -> OwnedFailureSignature {
        OwnedFailureSignature::new("file-size-ratchet", "over-baseline", path)
    }

    fn trunk_event(
        check: &str,
        verdict: CheckVerdict,
        commit_seq: u64,
        landing_pr: Option<u64>,
        timestamp_ms: i64,
    ) -> IncidentEvent {
        IncidentEvent::TrunkVerdict(TrunkVerdictEvent {
            check: check.into(),
            verdict,
            commit_seq,
            commit_oid: format!("oid-{commit_seq}"),
            landing_pr,
            timestamp_ms,
            signature: None,
            failing_files: Vec::new(),
        })
    }

    #[test]
    fn ledger_opens_suspected_on_3_of_10_batches_without_common_change_and_evicts_old_batches() {
        let mut ledger = IncidentLedger::default();
        let sig = ratchet_sig("docs/prototypes/app.js");

        // 2 failing batches are below the 3-of-10 threshold.
        for (batch_id, pr) in [(1, 101), (2, 102)] {
            let transitions = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: alloc::vec![pr],
                timestamp_ms: batch_id as i64 * 1000,
                failure_signatures: alloc::vec![sig.clone()],
            }));
            assert!(transitions.is_empty());
        }
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);

        // 9 passing batches evict batch 1 from the 10-batch window (only batch 2 remains).
        for batch_id in 3..=11 {
            assert!(
                ledger
                    .apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                        batch_id,
                        members: alloc::vec![batch_id + 100],
                        timestamp_ms: batch_id as i64 * 1000,
                        failure_signatures: Vec::new(),
                    }))
                    .is_empty()
            );
        }
        assert_eq!(ledger.recent_batches_len(), 10);

        // One more failing batch only makes 2 in the last 10 (batch 2 and batch 12).
        assert!(
            ledger
                .apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                    batch_id: 12,
                    members: alloc::vec![112],
                    timestamp_ms: 12_000,
                    failure_signatures: alloc::vec![sig.clone()],
                }))
                .is_empty()
        );
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);

        // Batch 12 evicted batch 2, so batches 13 and 14 bring matching count to 3.
        assert!(
            ledger
                .apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                    batch_id: 13,
                    members: alloc::vec![113],
                    timestamp_ms: 13_000,
                    failure_signatures: alloc::vec![sig.clone()],
                }))
                .is_empty()
        );
        let opened = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
            batch_id: 14,
            members: alloc::vec![114],
            timestamp_ms: 14_000,
            failure_signatures: alloc::vec![sig.clone()],
        }));
        assert_eq!(
            opened,
            alloc::vec![IncidentTransition::Opened {
                incident_id: "inc:file-size-ratchet:over-baseline:docs/prototypes/app.js#1".into(),
                cause: IncidentCause::Signature(sig),
                severity: IncidentSeverity::Suspected,
            }]
        );
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Suspected);
    }

    #[test]
    fn ledger_suppresses_batch_incident_when_common_change_is_present() {
        let mut ledger = IncidentLedger::default();
        let sig = ratchet_sig("crates/foo/src/lib.rs");

        // All 4 failing batches share PR #77 -> single culprit, not a systemic incident.
        for (batch_id, extra_pr) in [(1, 10), (2, 20), (3, 30), (4, 40)] {
            let transitions = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: alloc::vec![77, extra_pr],
                timestamp_ms: batch_id as i64 * 1000,
                failure_signatures: alloc::vec![sig.clone()],
            }));
            assert!(transitions.is_empty());
        }
        assert!(ledger.incidents().is_empty());
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);

        // Once a batch WITHOUT PR #77 fails with the same signature, intersection becomes empty.
        let transitions = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
            batch_id: 5,
            members: alloc::vec![99],
            timestamp_ms: 5000,
            failure_signatures: alloc::vec![sig.clone()],
        }));
        assert_eq!(transitions.len(), 1);
        assert!(matches!(
            transitions[0],
            IncidentTransition::Opened {
                severity: IncidentSeverity::Suspected,
                ..
            }
        ));
    }

    #[test]
    fn ledger_deduplicates_repeated_failures_and_promotes_suspected_to_confirmed() {
        let mut ledger = IncidentLedger::default();
        let sig = ratchet_sig("scripts/experiment-2/selftest-perf.sh");

        for (batch_id, member) in [(1, 10), (2, 20), (3, 30)] {
            ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: alloc::vec![member],
                timestamp_ms: batch_id as i64 * 1000,
                failure_signatures: alloc::vec![sig.clone()],
            }));
        }
        assert_eq!(ledger.incidents().len(), 1);
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Suspected);

        // 4th failing batch deduplicates against the existing open incident.
        let dup_batch = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
            batch_id: 4,
            members: alloc::vec![40],
            timestamp_ms: 4000,
            failure_signatures: alloc::vec![sig.clone()],
        }));
        assert_eq!(
            dup_batch,
            alloc::vec![IncidentTransition::Updated {
                incident_id: ledger.incidents()[0].id.clone(),
                cause: IncidentCause::Signature(sig.clone()),
            }]
        );
        assert_eq!(ledger.incidents().len(), 1);

        // Trunk failure promotes Suspected -> Confirmed without opening a duplicate.
        let promoted = ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Fail,
            410,
            Some(4568),
            5000,
        ));
        assert_eq!(
            promoted,
            alloc::vec![IncidentTransition::PromotedToConfirmed {
                incident_id: ledger.incidents()[0].id.clone(),
                cause: IncidentCause::Signature(sig.clone()),
            }]
        );
        assert_eq!(ledger.incidents().len(), 1);
        assert_eq!(ledger.incidents()[0].severity, IncidentSeverity::Confirmed);
        assert_eq!(
            ledger.incidents()[0]
                .first_bad_landing
                .as_ref()
                .and_then(|l| l.landing_pr),
            Some(4568)
        );

        // Consecutive trunk failure updates existing incident and preserves first_bad_landing.
        let dup_trunk = ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Fail,
            411,
            Some(4493),
            6000,
        ));
        assert_eq!(
            dup_trunk,
            alloc::vec![IncidentTransition::Updated {
                incident_id: ledger.incidents()[0].id.clone(),
                cause: IncidentCause::Signature(sig),
            }]
        );
        assert_eq!(ledger.incidents().len(), 1);
        assert_eq!(
            ledger.incidents()[0]
                .first_bad_landing
                .as_ref()
                .and_then(|l| l.landing_pr),
            Some(4568)
        );
    }

    #[test]
    fn ledger_tracks_multiple_concurrent_causes_and_enforces_monotonic_check_scoped_close() {
        let mut ledger = IncidentLedger::default();

        // Open two distinct ratchet signatures AND a second check concurrently.
        let sig_a = ratchet_sig("docs/prototypes/a.js");
        let sig_b = ratchet_sig("docs/prototypes/b.js");
        ledger.apply(IncidentEvent::TrunkVerdict(TrunkVerdictEvent {
            check: "file-size-ratchet".into(),
            verdict: CheckVerdict::Fail,
            commit_seq: 10,
            commit_oid: "oid-10".into(),
            landing_pr: Some(100),
            timestamp_ms: 1000,
            signature: Some(sig_a),
            failing_files: alloc::vec!["docs/prototypes/a.js".into()],
        }));
        ledger.apply(IncidentEvent::TrunkVerdict(TrunkVerdictEvent {
            check: "file-size-ratchet".into(),
            verdict: CheckVerdict::Fail,
            commit_seq: 12,
            commit_oid: "oid-12".into(),
            landing_pr: Some(102),
            timestamp_ms: 1200,
            signature: Some(sig_b),
            failing_files: alloc::vec!["docs/prototypes/b.js".into()],
        }));
        ledger.apply(trunk_event(
            "check (linux)",
            CheckVerdict::Fail,
            10,
            Some(100),
            1000,
        ));
        assert_eq!(ledger.open_incidents().count(), 3);

        // NotEvaluated never closes any incident.
        assert!(
            ledger
                .apply(trunk_event(
                    "file-size-ratchet",
                    CheckVerdict::NotEvaluated,
                    15,
                    None,
                    1500
                ))
                .is_empty()
        );
        assert_eq!(ledger.open_incidents().count(), 3);

        // Pass on an earlier or equal commit (commit_seq <= 10) closes nothing.
        assert!(
            ledger
                .apply(trunk_event(
                    "file-size-ratchet",
                    CheckVerdict::Pass,
                    10,
                    None,
                    1050
                ))
                .is_empty()
        );
        assert_eq!(ledger.open_incidents().count(), 3);

        // Pass at commit_seq = 11 closes only sig_a (opened at 10), not sig_b (opened at 12)
        // and not check (linux).
        let closed_11 = ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Pass,
            11,
            Some(101),
            1100,
        ));
        assert_eq!(closed_11.len(), 1);
        assert_eq!(ledger.open_incidents().count(), 2);

        // Pass at commit_seq = 13 closes sig_b, leaving check (linux) open.
        let closed_13 = ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Pass,
            13,
            Some(103),
            1300,
        ));
        assert_eq!(closed_13.len(), 1);
        assert_eq!(ledger.open_incidents().count(), 1);
        assert_eq!(
            ledger.open_incidents().next().unwrap().cause.check(),
            "check (linux)"
        );

        // Pass for check (linux) at commit_seq = 14 closes the final incident.
        let closed_14 = ledger.apply(trunk_event(
            "check (linux)",
            CheckVerdict::Pass,
            14,
            Some(104),
            1400,
        ));
        assert_eq!(closed_14.len(), 1);
        assert_eq!(ledger.open_incidents().count(), 0);
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);
    }

    #[test]
    fn ledger_assigns_distinct_occurrence_scoped_ids_on_rebreakage_and_attaches_repairs() {
        let mut ledger = IncidentLedger::default();

        // Occurrence 1 opens, gets a repair attached, and closes.
        ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Fail,
            410,
            Some(4568),
            1000,
        ));
        let first_id = ledger.incidents()[0].id.clone();
        assert_eq!(first_id, "inc:file-size-ratchet#1");

        let attached = ledger.apply(IncidentEvent::RepairRecognized(RepairRecognizedEvent {
            target: RepairTarget::Check("file-size-ratchet".into()),
            repair: IncidentRepair {
                pull_request: 4581,
                revision_oid: Some("rev-4581".into()),
                has_priority_label: false,
                recognized_at_ms: 1500,
            },
        }));
        assert_eq!(
            attached,
            alloc::vec![IncidentTransition::RepairAttached {
                incident_id: first_id.clone(),
                pull_request: 4581,
            }]
        );
        assert_eq!(
            ledger
                .incident(&first_id)
                .unwrap()
                .repairing_change
                .as_ref()
                .unwrap()
                .to_recognized_repair(),
            RecognizedRepair {
                pull_request: 4581,
                has_priority_label: false,
            }
        );

        ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Pass,
            415,
            Some(4581),
            2000,
        ));
        assert!(!ledger.incident(&first_id).unwrap().is_open());

        // Occurrence 2 re-breaks the same check -> new distinct ID, closed #1 preserved.
        ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Fail,
            438,
            Some(4884),
            3000,
        ));
        assert_eq!(ledger.incidents().len(), 2);
        let second_id = ledger.incidents()[1].id.clone();
        assert_eq!(second_id, "inc:file-size-ratchet#2");
        assert_ne!(first_id, second_id);
        assert_eq!(ledger.incidents()[0].occurrence, 1);
        assert_eq!(ledger.incidents()[1].occurrence, 2);
        assert!(!ledger.incidents()[0].is_open());
        assert!(ledger.incidents()[1].is_open());
        assert!(ledger.incidents()[1].repairing_change.is_none());
    }

    #[test]
    fn trunk_incident_projection_drives_queue_policy_without_pausing_on_suspected() {
        use crate::queue_control::{
            QueueAction, QueueActionGrant, QueueActionKind, QueueDecision, QueueInput, QueuePolicy,
            QueueRepairStrategy,
        };

        let policy = QueuePolicy {
            strategy: QueueRepairStrategy::PauseThenPriority,
            max_pause_duration_ms: 60_000,
        };
        let grant = QueueActionGrant {
            automation_generation: 1,
            repository: "Ordinality-Labs/ordinality",
            actor: "forge",
            kinds: &[
                QueueActionKind::Pause,
                QueueActionKind::Resume,
                QueueActionKind::LabelTrunkFix,
            ],
            expires_at_ms: 100_000,
        };

        let mut ledger = IncidentLedger::default();
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);

        // Open a Suspected incident from 3-of-10 batches -> QueuePolicy must NOT pause.
        let sig = ratchet_sig("docs/prototypes/app.js");
        for (batch_id, pr) in [(1, 10), (2, 20), (3, 30)] {
            ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: alloc::vec![pr],
                timestamp_ms: batch_id as i64 * 1000,
                failure_signatures: alloc::vec![sig.clone()],
            }));
        }
        assert_eq!(ledger.trunk_incident(), TrunkIncident::Suspected);
        let suspected_decisions = policy.decide(
            QueueInput {
                repository: "Ordinality-Labs/ordinality",
                actor: "forge",
                now_ms: 5_000,
                incident: ledger.trunk_incident(),
                repair: None,
                pause: None,
            },
            Some(grant),
        );
        assert!(suspected_decisions.is_empty());

        // Confirm on trunk -> QueuePolicy pauses with a non-empty reason.
        ledger.apply(trunk_event(
            "file-size-ratchet",
            CheckVerdict::Fail,
            448,
            Some(4851),
            6_000,
        ));
        let confirmed = ledger.trunk_incident();
        let TrunkIncident::Confirmed { reason } = confirmed else {
            panic!("expected Confirmed trunk incident, got {confirmed:?}");
        };
        assert!(!reason.trim().is_empty());
        let confirmed_decisions = policy.decide(
            QueueInput {
                repository: "Ordinality-Labs/ordinality",
                actor: "forge",
                now_ms: 6_000,
                incident: confirmed,
                repair: None,
                pause: None,
            },
            Some(grant),
        );
        assert_eq!(
            confirmed_decisions,
            alloc::vec![QueueDecision::Granted(QueueAction::Pause {
                reason,
                deadline_ms: 66_000,
            })]
        );
    }

    #[test]
    fn check_level_trunk_fail_folds_later_batch_and_trunk_signatures_without_duplicates() {
        let mut ledger = IncidentLedger::default();

        // 1. Check-level trunk failure opens one Confirmed Check incident.
        let opened = ledger.apply(trunk_event(
            "check (linux static)",
            CheckVerdict::Fail,
            100,
            Some(5001),
            1_000,
        ));
        assert_eq!(opened.len(), 1);
        assert_eq!(ledger.incidents().len(), 1);
        let original_id = ledger.incidents()[0].id.clone();
        assert_eq!(original_id, "inc:check (linux static)#1");
        assert_eq!(ledger.incidents()[0].occurrence, 1);
        assert_eq!(ledger.incidents()[0].severity, IncidentSeverity::Confirmed);
        assert_eq!(ledger.incidents()[0].observation_count, 1);

        // 2. Three failing batch outcomes for a ratchet signature under the same host check
        //    fold into the open Confirmed Check incident instead of opening a duplicate Suspected one.
        let ratchet: OwnedFailureSignature = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        )
        .into();
        assert_eq!(ratchet.check, "file-size-ratchet");
        assert_eq!(ratchet.host_check.as_deref(), Some("check (linux static)"));

        for (batch_id, pr) in [(1, 10), (2, 20)] {
            let transitions = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: alloc::vec![pr],
                timestamp_ms: 2_000 + batch_id as i64 * 1_000,
                failure_signatures: alloc::vec![ratchet.clone()],
            }));
            assert!(transitions.is_empty());
        }
        let third_batch = ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
            batch_id: 3,
            members: alloc::vec![30],
            timestamp_ms: 5_000,
            failure_signatures: alloc::vec![ratchet.clone()],
        }));
        assert_eq!(
            third_batch,
            alloc::vec![IncidentTransition::Updated {
                incident_id: original_id.clone(),
                cause: IncidentCause::Check {
                    check: "check (linux static)".into(),
                },
            }]
        );
        assert_eq!(ledger.incidents().len(), 1);
        assert_eq!(ledger.open_incidents().count(), 1);
        assert_eq!(ledger.incidents()[0].id, original_id);
        assert_eq!(ledger.incidents()[0].occurrence, 1);
        assert_eq!(ledger.incidents()[0].severity, IncidentSeverity::Confirmed);
        assert_eq!(ledger.incidents()[0].observation_count, 2);

        // 3. A subsequent signature-level TrunkVerdictEvent for the same check also folds
        //    into the existing open Check incident and emits Updated.
        let trunk_sig = ledger.apply(IncidentEvent::TrunkVerdict(TrunkVerdictEvent {
            check: "check (linux static)".into(),
            verdict: CheckVerdict::Fail,
            commit_seq: 101,
            commit_oid: "oid-101".into(),
            landing_pr: Some(5002),
            timestamp_ms: 6_000,
            signature: Some(ratchet),
            failing_files: alloc::vec!["docs/prototypes/app.js".into()],
        }));
        assert_eq!(
            trunk_sig,
            alloc::vec![IncidentTransition::Updated {
                incident_id: original_id.clone(),
                cause: IncidentCause::Check {
                    check: "check (linux static)".into(),
                },
            }]
        );
        assert_eq!(ledger.incidents().len(), 1);
        assert_eq!(ledger.incidents()[0].id, original_id);
        assert_eq!(ledger.incidents()[0].occurrence, 1);
        assert_eq!(ledger.incidents()[0].observation_count, 3);
    }

    #[test]
    fn host_check_verdicts_promote_attach_repair_and_close_ratchet_incidents() {
        for (diagnostic, expected_check) in [
            (
                "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
                "file-size-ratchet",
            ),
            (
                "ERROR: forge-core: 4 unreferenced `pub` item(s) exceeds baseline cap of 2",
                "visibility-ratchet",
            ),
        ] {
            let mut ledger = IncidentLedger::default();
            let sig: OwnedFailureSignature =
                parse_failure_signature("check (linux static)", diagnostic).into();
            assert_eq!(sig.check, expected_check);
            assert_eq!(sig.host_check.as_deref(), Some("check (linux static)"));

            // Open Suspected via 3 failing batches.
            for (batch_id, pr) in [(1, 10), (2, 20), (3, 30)] {
                ledger.apply(IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                    batch_id,
                    members: alloc::vec![pr],
                    timestamp_ms: batch_id as i64 * 1_000,
                    failure_signatures: alloc::vec![sig.clone()],
                }));
            }
            assert_eq!(ledger.incidents().len(), 1);
            assert_eq!(ledger.incidents()[0].severity, IncidentSeverity::Suspected);
            let incident_id = ledger.incidents()[0].id.clone();

            // Host check failure promotes Suspected -> Confirmed.
            let promoted = ledger.apply(trunk_event(
                "check (linux static)",
                CheckVerdict::Fail,
                200,
                Some(6001),
                4_000,
            ));
            assert_eq!(
                promoted,
                alloc::vec![IncidentTransition::PromotedToConfirmed {
                    incident_id: incident_id.clone(),
                    cause: IncidentCause::Signature(sig.clone()),
                }]
            );
            assert_eq!(ledger.incidents().len(), 1);
            assert_eq!(ledger.incidents()[0].severity, IncidentSeverity::Confirmed);

            // RepairTarget::Check with host check name attaches repair.
            let repaired = ledger.apply(IncidentEvent::RepairRecognized(RepairRecognizedEvent {
                target: RepairTarget::Check("check (linux static)".into()),
                repair: IncidentRepair {
                    pull_request: 6002,
                    revision_oid: Some("rev-6002".into()),
                    has_priority_label: true,
                    recognized_at_ms: 5_000,
                },
            }));
            assert_eq!(
                repaired,
                alloc::vec![IncidentTransition::RepairAttached {
                    incident_id: incident_id.clone(),
                    pull_request: 6002,
                }]
            );

            // NotEvaluated and non-later host check passes do not close the incident.
            assert!(
                ledger
                    .apply(trunk_event(
                        "check (linux static)",
                        CheckVerdict::NotEvaluated,
                        205,
                        None,
                        5_500,
                    ))
                    .is_empty()
            );
            assert!(
                ledger
                    .apply(trunk_event(
                        "check (linux static)",
                        CheckVerdict::Pass,
                        200,
                        None,
                        5_600,
                    ))
                    .is_empty()
            );
            assert!(ledger.incident(&incident_id).unwrap().is_open());

            // Strictly later host check pass closes the incident cleanly.
            let closed = ledger.apply(trunk_event(
                "check (linux static)",
                CheckVerdict::Pass,
                201,
                Some(6002),
                6_000,
            ));
            assert_eq!(
                closed,
                alloc::vec![IncidentTransition::Closed {
                    incident_id: incident_id.clone(),
                    cause: IncidentCause::Signature(sig),
                    commit_seq: 201,
                }]
            );
            assert!(!ledger.incident(&incident_id).unwrap().is_open());
            assert_eq!(ledger.trunk_incident(), TrunkIncident::Passing);
        }
    }

    #[test]
    fn host_check_ratchet_signature_matches_standalone_trunk_signature_logically() {
        let batch_sig = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        );
        let standalone_trunk_sig = FailureSignature {
            check: "file-size-ratchet",
            host_check: None,
            kind: "over-baseline",
            subject: Cow::Borrowed("docs/prototypes/app.js"),
        };
        assert_eq!(batch_sig.host_check, Some("check (linux static)"));
        assert!(matches_trunk_signature(
            CheckVerdict::Fail,
            core::slice::from_ref(&standalone_trunk_sig),
            core::slice::from_ref(&batch_sig),
        ));

        let isolated = evaluate_isolated_members(
            &["pr-1", "pr-2"],
            core::slice::from_ref(&batch_sig),
            &[
                MemberVerdict {
                    change_id: "pr-1",
                    verdict: CheckVerdict::Fail,
                    signatures: core::slice::from_ref(&standalone_trunk_sig),
                },
                MemberVerdict {
                    change_id: "pr-2",
                    verdict: CheckVerdict::Pass,
                    signatures: &[],
                },
            ],
        );
        assert_eq!(
            isolated.attribution,
            Attribution::OneChange { change_id: "pr-1" }
        );
    }
}
