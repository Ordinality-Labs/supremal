//! Grant-scoped policy for protecting the queue during a trunk incident,
//! cleaning up automation-applied repair labels, requeueing stranded clean PRs,
//! and modeling multi-lane queue routing with negative full-CI gates.

use alloc::string::String;
use alloc::vec::Vec;

use crate::action::ActionKind;

pub const TRUNK_FIX_LABEL: &str = "trunk-fix";
pub const HOLD_LABEL: &str = "hold";
pub const DEQUEUED_LABEL: &str = "dequeued";
pub const REQUEUE_COMMAND: &str = "@mergifyio queue";
pub const DEFAULT_MAX_PAUSE_DURATION_MS: i64 = 60 * 60 * 1000;

pub const DEFAULT_MAX_TRUNK_FIX_LABELED: usize = 3;
pub const DEFAULT_MAX_TRUNK_FIX_CHANGED_FILES: usize = 25;
pub const DEFAULT_MAX_TRUNK_FIX_CHANGED_LINES: usize = 1500;

pub const DEFAULT_REQUEUE_COOLDOWN_MS: i64 = 10 * 60 * 1000;
pub const DEFAULT_MAX_REQUEUES_PER_RUN: usize = 5;
pub const DEFAULT_MAX_UNPROVEN_REQUEUE_ATTEMPTS_PER_SHA: u32 = 3;
pub const DEFAULT_MAX_OTHER_REQUEUE_ATTEMPTS_PER_SHA: u32 = 2;

pub const CORE_SOLO_LANE: &str = "core-solo";
pub const DEFAULT_LANE: &str = "default";

pub const FULL_CI_NEGATIVE_GATES: &[&str] = &[
    "full-ci / check (linux)",
    "full-ci / check (windows)",
    "full-ci / check (macos apple silicon)",
];

const CORE_SOLO_PREFIXES: &[&str] = &[
    "crates/pqvcs-kernel/",
    "crates/pqvcs-keystore/",
    ".github/workflows/",
    ".mergify.yml",
];

const CORE_CHECK_PREFIXES: &[&str] = &[
    "crates/",
    "scripts/",
    ".github/workflows/",
    "actions/",
    ".config/",
    ".cargo/",
    ".githooks/",
    "sidecars/",
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    "clippy.toml",
    "rust-toolchain.toml",
    "rustfmt.toml",
];

const LINUX_CHECK_PREFIXES: &[&str] = &[
    "crates/",
    "scripts/",
    ".github/workflows/",
    "actions/",
    ".config/",
    ".cargo/",
    ".githooks/",
    "sidecars/",
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    "clippy.toml",
    "rust-toolchain.toml",
    "rustfmt.toml",
    "site/",
    "editors/",
    "infra/",
    "docs/",
    "book.toml",
    "Dockerfile",
    "pyproject.toml",
];

const PRIVACY_CHECK_PREFIXES: &[&str] = &[
    "scripts/",
    ".github/workflows/",
    "actions/",
    "crates/",
    "site/",
    "docs/",
    "sidecars/",
    "editors/",
    "infra/",
    ".githooks/",
    ".opencode/",
];

const GITLEAKS_CHECK_PREFIXES: &[&str] = &[
    ".gitleaks.toml",
    ".github/workflows/gitleaks.yml",
    "scripts/",
    ".github/workflows/",
    "crates/",
    "site/",
    "docs/",
    "actions/",
    "infra/",
    "sidecars/",
    "editors/",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLaneSpec {
    pub name: &'static str,
    pub min_batch_size: usize,
    pub max_batch_size: usize,
}

pub const CORE_SOLO_LANE_SPEC: QueueLaneSpec = QueueLaneSpec {
    name: CORE_SOLO_LANE,
    min_batch_size: 1,
    max_batch_size: 1,
};

pub const DEFAULT_LANE_SPEC: QueueLaneSpec = QueueLaneSpec {
    name: DEFAULT_LANE,
    min_batch_size: 1,
    max_batch_size: 6,
};

pub fn lane_spec(name: &str) -> Option<QueueLaneSpec> {
    if name.eq_ignore_ascii_case(CORE_SOLO_LANE) {
        Some(CORE_SOLO_LANE_SPEC)
    } else if name.eq_ignore_ascii_case(DEFAULT_LANE) {
        Some(DEFAULT_LANE_SPEC)
    } else {
        None
    }
}

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let mut normalized = String::with_capacity(path.len());
    for ch in path.chars() {
        normalized.push(if ch == '\\' { '/' } else { ch });
    }
    let mut slice = normalized.as_str();
    while let Some(rest) = slice.strip_prefix("./") {
        slice = rest;
    }
    if prefix.ends_with('/') {
        slice.starts_with(prefix)
    } else {
        slice == prefix
    }
}

pub fn classify_queue_lane(changed_files: &[&str]) -> &'static str {
    if changed_files.iter().any(|path| {
        CORE_SOLO_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
    }) {
        CORE_SOLO_LANE
    } else {
        DEFAULT_LANE
    }
}

pub fn is_negative_full_ci_gate(check_name: &str) -> bool {
    FULL_CI_NEGATIVE_GATES
        .iter()
        .any(|gate| gate.eq_ignore_ascii_case(check_name.trim()))
}

pub fn repair_path_prefixes_for_check(check_name: &str) -> &'static [&'static str] {
    match check_name {
        "check (linux)" => LINUX_CHECK_PREFIXES,
        "check (windows)" | "check (macos apple silicon)" => CORE_CHECK_PREFIXES,
        "Privacy & hygiene guard" => PRIVACY_CHECK_PREFIXES,
        "Gitleaks secret scan" => GITLEAKS_CHECK_PREFIXES,
        _ => &[],
    }
}

pub fn is_github_actions_bot_identity(identity: &str) -> bool {
    let normalized = identity.trim().to_ascii_lowercase();
    normalized == "github-actions[bot]"
        || normalized == "github-actions"
        || normalized.contains("github-actions[bot]")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRepairStrategy {
    /// The host's priority rule must match `trunk-fix` and allow check interruption.
    PriorityOnly,
    /// The operator has configured a Mergify freeze that excludes `trunk-fix`.
    /// The controller does not create or lift scheduled freezes.
    FreezeExcludingRepairLabel,
    /// Hard-pause only until a ready repair can enter the priority lane.
    PauseThenPriority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrunkIncident<'a> {
    Passing,
    Suspected,
    Confirmed { reason: &'a str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecognizedRepair {
    pub pull_request: u64,
    pub has_priority_label: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrunkFixCandidate<'a> {
    pub pull_request: u64,
    pub head_sha: &'a str,
    pub is_draft: bool,
    pub has_hold_label: bool,
    pub has_trunk_fix_label: bool,
    pub is_same_repo: bool,
    pub is_mergify_pr: bool,
    pub required_checks_passing: bool,
    pub has_failing_full_ci: bool,
    pub changed_files: &'a [&'a str],
    pub changed_lines: usize,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DequeuedCandidate<'a> {
    pub pull_request: u64,
    pub head_sha: &'a str,
    pub is_draft: bool,
    pub has_hold_label: bool,
    pub has_dequeued_label: bool,
    pub is_mergify_pr: bool,
    pub merge_state_clean: bool,
    pub required_checks_passing: bool,
    pub has_failing_full_ci: bool,
    pub unproven_stacked_batch: bool,
    pub dequeued_at_ms: i64,
    pub prior_attempts_for_sha: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseOwner {
    Supremal { deadline_ms: i64 },
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueActionKind {
    Pause,
    Resume,
    LabelTrunkFix,
    RemoveTrunkFixLabel,
    RequeuePullRequest,
}

impl QueueActionKind {
    pub const fn to_action_kind(self) -> ActionKind {
        match self {
            Self::Pause => ActionKind::PauseQueue,
            Self::Resume => ActionKind::ResumeQueue,
            Self::LabelTrunkFix => ActionKind::AddLabel,
            Self::RemoveTrunkFixLabel => ActionKind::RemoveLabel,
            Self::RequeuePullRequest => ActionKind::RequeuePullRequest,
        }
    }

    pub const fn from_action_kind(kind: ActionKind) -> Option<Self> {
        match kind {
            ActionKind::PauseQueue => Some(Self::Pause),
            ActionKind::ResumeQueue => Some(Self::Resume),
            ActionKind::AddLabel => Some(Self::LabelTrunkFix),
            ActionKind::RemoveLabel => Some(Self::RemoveTrunkFixLabel),
            ActionKind::RequeuePullRequest => Some(Self::RequeuePullRequest),
            _ => None,
        }
    }
}

/// Issued by the operator; one actor can only use it on one repository.
#[derive(Debug, Clone, Copy)]
pub struct QueueActionGrant<'a> {
    pub automation_generation: i64,
    pub repository: &'a str,
    pub actor: &'a str,
    pub kinds: &'a [QueueActionKind],
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueAction<'a> {
    Pause {
        reason: &'a str,
        deadline_ms: i64,
    },
    Resume,
    LabelTrunkFix {
        pull_request: u64,
    },
    RemoveTrunkFixLabel {
        pull_request: u64,
    },
    RequeuePullRequest {
        pull_request: u64,
        head_sha: &'a str,
        unproven_stacked_batch: bool,
    },
}

impl QueueAction<'_> {
    pub const fn kind(self) -> QueueActionKind {
        match self {
            Self::Pause { .. } => QueueActionKind::Pause,
            Self::Resume => QueueActionKind::Resume,
            Self::LabelTrunkFix { .. } => QueueActionKind::LabelTrunkFix,
            Self::RemoveTrunkFixLabel { .. } => QueueActionKind::RemoveTrunkFixLabel,
            Self::RequeuePullRequest { .. } => QueueActionKind::RequeuePullRequest,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAttention {
    PauseTimeLimitExceeded,
    PauseStateUnconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueDecision<'a> {
    Recommended(QueueAction<'a>),
    Granted(QueueAction<'a>),
    AskOperator(OperatorAttention),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueRecoveryLimits {
    pub max_trunk_fix_labeled: usize,
    pub max_trunk_fix_changed_files: usize,
    pub max_trunk_fix_changed_lines: usize,
    pub requeue_cooldown_ms: i64,
    pub max_requeues_per_run: usize,
    pub max_unproven_requeue_attempts_per_sha: u32,
    pub max_other_requeue_attempts_per_sha: u32,
}

impl Default for QueueRecoveryLimits {
    fn default() -> Self {
        Self {
            max_trunk_fix_labeled: DEFAULT_MAX_TRUNK_FIX_LABELED,
            max_trunk_fix_changed_files: DEFAULT_MAX_TRUNK_FIX_CHANGED_FILES,
            max_trunk_fix_changed_lines: DEFAULT_MAX_TRUNK_FIX_CHANGED_LINES,
            requeue_cooldown_ms: DEFAULT_REQUEUE_COOLDOWN_MS,
            max_requeues_per_run: DEFAULT_MAX_REQUEUES_PER_RUN,
            max_unproven_requeue_attempts_per_sha: DEFAULT_MAX_UNPROVEN_REQUEUE_ATTEMPTS_PER_SHA,
            max_other_requeue_attempts_per_sha: DEFAULT_MAX_OTHER_REQUEUE_ATTEMPTS_PER_SHA,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QueuePolicy {
    pub strategy: QueueRepairStrategy,
    pub max_pause_duration_ms: i64,
}

impl Default for QueuePolicy {
    fn default() -> Self {
        Self {
            strategy: QueueRepairStrategy::PriorityOnly,
            max_pause_duration_ms: DEFAULT_MAX_PAUSE_DURATION_MS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QueueInput<'a, 'b> {
    pub repository: &'a str,
    pub actor: &'a str,
    pub now_ms: i64,
    pub incident: TrunkIncident<'a>,
    pub repair: Option<RecognizedRepair>,
    pub pause: Option<PauseOwner>,
    pub supremal_trunk_fix_labels: &'b [u64],
    pub trunk_fix_candidates: &'b [TrunkFixCandidate<'a>],
    pub failing_checks: &'b [&'b str],
    pub dequeued_candidates: &'b [DequeuedCandidate<'a>],
}

impl QueuePolicy {
    /// Execute decisions in order and stop on a failure. Opening the fast lane
    /// requires the label to be present or applied before lifting our pause.
    pub fn decide<'a>(
        self,
        input: QueueInput<'a, '_>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Vec<QueueDecision<'a>> {
        self.decide_with_limits(input, grant, QueueRecoveryLimits::default())
    }

    pub fn decide_with_limits<'a>(
        self,
        input: QueueInput<'a, '_>,
        grant: Option<QueueActionGrant<'_>>,
        limits: QueueRecoveryLimits,
    ) -> Vec<QueueDecision<'a>> {
        let mut decisions = Vec::new();
        let owned_pause = if let Some(PauseOwner::Supremal { deadline_ms }) = input.pause {
            if input.now_ms >= deadline_ms {
                decisions.push(QueueDecision::AskOperator(
                    OperatorAttention::PauseTimeLimitExceeded,
                ));
            }
            true
        } else {
            false
        };
        let allowed = |action: QueueAction<'_>| {
            grant.is_some_and(|g| {
                !input.actor.is_empty()
                    && g.actor == input.actor
                    && !input.repository.is_empty()
                    && g.repository.eq_ignore_ascii_case(input.repository)
                    && input.now_ms < g.expires_at_ms
                    && g.kinds.contains(&action.kind())
                    // Do not take a pause we lack permission to lift.
                    && (action.kind() != QueueActionKind::Pause
                        || g.kinds.contains(&QueueActionKind::Resume))
            })
        };
        let mut add = |action, prerequisite| {
            let granted = prerequisite && allowed(action);
            decisions.push(if granted {
                QueueDecision::Granted(action)
            } else {
                QueueDecision::Recommended(action)
            });
            granted
        };
        match input.incident {
            TrunkIncident::Passing => {
                if owned_pause {
                    add(QueueAction::Resume, true);
                }
                let mut removable: Vec<u64> = if input.trunk_fix_candidates.is_empty() {
                    Vec::new()
                } else {
                    input
                        .trunk_fix_candidates
                        .iter()
                        .filter(|candidate| {
                            candidate.has_trunk_fix_label
                                && input
                                    .supremal_trunk_fix_labels
                                    .contains(&candidate.pull_request)
                        })
                        .map(|candidate| candidate.pull_request)
                        .collect()
                };
                removable.sort_unstable();
                removable.dedup();
                for pull_request in removable {
                    add(QueueAction::RemoveTrunkFixLabel { pull_request }, true);
                }
            }
            TrunkIncident::Confirmed { reason } => {
                if !input.trunk_fix_candidates.is_empty() {
                    let currently_labeled = input
                        .trunk_fix_candidates
                        .iter()
                        .filter(|candidate| candidate.has_trunk_fix_label)
                        .count();
                    let remaining_slots = limits
                        .max_trunk_fix_labeled
                        .saturating_sub(currently_labeled);
                    let mut eligible: Vec<&TrunkFixCandidate<'a>> = input
                        .trunk_fix_candidates
                        .iter()
                        .filter(|candidate| {
                            is_trunk_fix_candidate_eligible(candidate, input.failing_checks, limits)
                        })
                        .collect();
                    eligible.sort_unstable_by_key(|c| (c.created_at_ms, c.pull_request));

                    let mut prioritized = currently_labeled > 0;
                    for candidate in eligible.into_iter().take(remaining_slots) {
                        let applied = add(
                            QueueAction::LabelTrunkFix {
                                pull_request: candidate.pull_request,
                            },
                            true,
                        );
                        prioritized |= applied;
                    }
                    if owned_pause && prioritized {
                        add(QueueAction::Resume, true);
                    } else if !prioritized
                        && self.strategy == QueueRepairStrategy::PauseThenPriority
                        && input.pause.is_none()
                        && self.max_pause_duration_ms > 0
                        && !reason.trim().is_empty()
                    {
                        add(
                            QueueAction::Pause {
                                reason,
                                deadline_ms: input
                                    .now_ms
                                    .saturating_add(self.max_pause_duration_ms),
                            },
                            true,
                        );
                    }
                } else if let Some(repair) = input.repair {
                    let prioritized = repair.has_priority_label
                        || add(
                            QueueAction::LabelTrunkFix {
                                pull_request: repair.pull_request,
                            },
                            true,
                        );
                    if owned_pause {
                        add(QueueAction::Resume, prioritized);
                    }
                } else if self.strategy == QueueRepairStrategy::PauseThenPriority
                    && input.pause.is_none()
                    && self.max_pause_duration_ms > 0
                    && !reason.trim().is_empty()
                {
                    add(
                        QueueAction::Pause {
                            reason,
                            deadline_ms: input.now_ms.saturating_add(self.max_pause_duration_ms),
                        },
                        true,
                    );
                }
            }
            TrunkIncident::Suspected => {}
        }

        if !input.dequeued_candidates.is_empty() && limits.max_requeues_per_run > 0 {
            let mut eligible: Vec<&DequeuedCandidate<'a>> = input
                .dequeued_candidates
                .iter()
                .filter(|candidate| is_dequeued_candidate_eligible(candidate, input.now_ms, limits))
                .collect();
            eligible.sort_unstable_by_key(|c| {
                (!c.unproven_stacked_batch, c.dequeued_at_ms, c.pull_request)
            });
            for candidate in eligible.into_iter().take(limits.max_requeues_per_run) {
                add(
                    QueueAction::RequeuePullRequest {
                        pull_request: candidate.pull_request,
                        head_sha: candidate.head_sha,
                        unproven_stacked_batch: candidate.unproven_stacked_batch,
                    },
                    true,
                );
            }
        }
        decisions
    }
}

pub fn is_trunk_fix_candidate_eligible(
    candidate: &TrunkFixCandidate<'_>,
    failing_checks: &[&str],
    limits: QueueRecoveryLimits,
) -> bool {
    if candidate.pull_request == 0
        || candidate.has_trunk_fix_label
        || candidate.is_draft
        || candidate.has_hold_label
        || !candidate.is_same_repo
        || candidate.is_mergify_pr
        || !candidate.required_checks_passing
        || candidate.has_failing_full_ci
        || candidate.head_sha.trim().is_empty()
        || candidate.changed_files.is_empty()
        || candidate.changed_files.len() > limits.max_trunk_fix_changed_files
        || candidate.changed_lines > limits.max_trunk_fix_changed_lines
    {
        return false;
    }

    let mut has_configured_prefixes = false;
    for check in failing_checks {
        let prefixes = repair_path_prefixes_for_check(check);
        if !prefixes.is_empty() {
            has_configured_prefixes = true;
            if candidate.changed_files.iter().any(|file| {
                prefixes
                    .iter()
                    .any(|prefix| path_matches_prefix(file, prefix))
            }) {
                return true;
            }
        }
    }
    !has_configured_prefixes
}

pub fn is_dequeued_candidate_eligible(
    candidate: &DequeuedCandidate<'_>,
    now_ms: i64,
    limits: QueueRecoveryLimits,
) -> bool {
    if candidate.pull_request == 0
        || candidate.head_sha.trim().is_empty()
        || candidate.is_draft
        || candidate.has_hold_label
        || !candidate.has_dequeued_label
        || candidate.is_mergify_pr
        || !candidate.merge_state_clean
        || !candidate.required_checks_passing
        || candidate.has_failing_full_ci
    {
        return false;
    }
    let elapsed_ms = now_ms.saturating_sub(candidate.dequeued_at_ms);
    if elapsed_ms < limits.requeue_cooldown_ms {
        return false;
    }
    let max_attempts = if candidate.unproven_stacked_batch {
        limits.max_unproven_requeue_attempts_per_sha
    } else {
        limits.max_other_requeue_attempts_per_sha
    };
    candidate.prior_attempts_for_sha < max_attempts
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const POLICY: QueuePolicy = QueuePolicy {
        strategy: QueueRepairStrategy::PauseThenPriority,
        max_pause_duration_ms: 30,
    };
    const INPUT: QueueInput<'static, 'static> = QueueInput {
        repository: "owner/repo",
        actor: "forge",
        now_ms: 10,
        incident: TrunkIncident::Confirmed { reason: "incident" },
        repair: None,
        pause: None,
        supremal_trunk_fix_labels: &[],
        trunk_fix_candidates: &[],
        failing_checks: &[],
        dequeued_candidates: &[],
    };
    const GRANT: QueueActionGrant<'static> = QueueActionGrant {
        automation_generation: 0,
        repository: "Owner/Repo",
        actor: "forge",
        kinds: &[
            QueueActionKind::Pause,
            QueueActionKind::Resume,
            QueueActionKind::LabelTrunkFix,
        ],
        expires_at_ms: 20,
    };
    const PAUSE: QueueAction<'static> = QueueAction::Pause {
        reason: "incident",
        deadline_ms: 40,
    };
    const REPAIR: RecognizedRepair = RecognizedRepair {
        pull_request: 7,
        has_priority_label: false,
    };
    const LABEL: QueueAction<'static> = QueueAction::LabelTrunkFix { pull_request: 7 };

    #[test]
    fn soft_strategies_never_hard_pause_and_use_the_priority_label() {
        for strategy in [
            QueueRepairStrategy::PriorityOnly,
            QueueRepairStrategy::FreezeExcludingRepairLabel,
        ] {
            let policy = QueuePolicy { strategy, ..POLICY };
            assert!(policy.decide(INPUT, Some(GRANT)).is_empty());
            assert_eq!(
                policy.decide(
                    QueueInput {
                        repair: Some(REPAIR),
                        ..INPUT
                    },
                    Some(GRANT)
                ),
                vec![QueueDecision::Granted(LABEL)]
            );
        }
    }

    #[test]
    fn a_suspected_incident_never_pauses() {
        assert!(
            POLICY
                .decide(
                    QueueInput {
                        incident: TrunkIncident::Suspected,
                        ..INPUT
                    },
                    Some(GRANT)
                )
                .is_empty()
        );
    }

    #[test]
    fn absent_wrong_expired_or_incomplete_grants_can_only_recommend() {
        for grant in [
            None,
            Some(QueueActionGrant {
                repository: "owner/other",
                ..GRANT
            }),
            Some(QueueActionGrant {
                actor: "someone else",
                ..GRANT
            }),
            Some(QueueActionGrant {
                expires_at_ms: 10,
                ..GRANT
            }),
            Some(QueueActionGrant {
                kinds: &[QueueActionKind::Pause],
                ..GRANT
            }),
        ] {
            assert_eq!(
                POLICY.decide(INPUT, grant),
                vec![QueueDecision::Recommended(PAUSE)]
            );
        }
        assert_eq!(
            POLICY.decide(INPUT, Some(GRANT)),
            vec![QueueDecision::Granted(PAUSE)]
        );
    }

    #[test]
    fn a_human_pause_is_not_lifted_even_when_trunk_passes() {
        let input = QueueInput {
            pause: Some(PauseOwner::Human),
            ..INPUT
        };
        assert!(
            POLICY
                .decide(
                    QueueInput {
                        incident: TrunkIncident::Passing,
                        ..input
                    },
                    Some(GRANT)
                )
                .is_empty()
        );
        assert_eq!(
            POLICY.decide(
                QueueInput {
                    repair: Some(REPAIR),
                    ..input
                },
                Some(GRANT)
            ),
            vec![QueueDecision::Granted(LABEL)]
        );
    }

    #[test]
    fn an_owned_pause_is_lifted_after_the_label_or_after_trunk_passes() {
        let input = QueueInput {
            pause: Some(PauseOwner::Supremal { deadline_ms: 15 }),
            repair: Some(REPAIR),
            ..INPUT
        };
        let resume_only = QueueActionGrant {
            kinds: &[QueueActionKind::Resume],
            ..GRANT
        };
        assert_eq!(
            POLICY.decide(input, Some(resume_only)),
            vec![
                QueueDecision::Recommended(LABEL),
                QueueDecision::Recommended(QueueAction::Resume)
            ]
        );
        assert_eq!(
            POLICY.decide(input, Some(GRANT)),
            vec![
                QueueDecision::Granted(LABEL),
                QueueDecision::Granted(QueueAction::Resume)
            ]
        );
        assert_eq!(
            POLICY.decide(
                QueueInput {
                    now_ms: 15,
                    incident: TrunkIncident::Passing,
                    ..input
                },
                Some(GRANT)
            ),
            vec![
                QueueDecision::AskOperator(OperatorAttention::PauseTimeLimitExceeded),
                QueueDecision::Granted(QueueAction::Resume)
            ]
        );
    }

    #[test]
    fn trunk_fix_labeling_enforces_cap_diff_bounds_and_path_prefixes() {
        let files_ok: &[&str] = &["crates/pqvcs-kernel/src/lib.rs"];
        let files_docs: &[&str] = &["docs/notes.md"];
        let files_too_many: [&str; 26] = ["crates/a.rs"; 26];
        let base = TrunkFixCandidate {
            pull_request: 1,
            head_sha: "abc1234",
            is_draft: false,
            has_hold_label: false,
            has_trunk_fix_label: false,
            is_same_repo: true,
            is_mergify_pr: false,
            required_checks_passing: true,
            has_failing_full_ci: false,
            changed_files: files_ok,
            changed_lines: 100,
            created_at_ms: 100,
        };
        let candidates = [
            // Already labeled (counts toward cap of 3)
            TrunkFixCandidate {
                pull_request: 10,
                has_trunk_fix_label: true,
                ..base
            },
            // Skipped: draft, hold, fork, oversized files, oversized lines, wrong prefix, failing full-ci
            TrunkFixCandidate {
                pull_request: 11,
                is_draft: true,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 12,
                has_hold_label: true,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 13,
                is_same_repo: false,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 14,
                changed_files: &files_too_many,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 15,
                changed_lines: 1501,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 16,
                changed_files: files_docs,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 17,
                has_failing_full_ci: true,
                ..base
            },
            // Eligible candidates (oldest first, only 2 slots remain since PR 10 is already labeled)
            TrunkFixCandidate {
                pull_request: 22,
                created_at_ms: 300,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 20,
                created_at_ms: 100,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 21,
                created_at_ms: 200,
                ..base
            },
        ];

        let decisions = QueuePolicy::default().decide(
            QueueInput {
                trunk_fix_candidates: &candidates,
                failing_checks: &["check (windows)"],
                ..INPUT
            },
            Some(GRANT),
        );
        assert_eq!(
            decisions,
            vec![
                QueueDecision::Granted(QueueAction::LabelTrunkFix { pull_request: 20 }),
                QueueDecision::Granted(QueueAction::LabelTrunkFix { pull_request: 21 }),
            ]
        );
    }

    #[test]
    fn passing_trunk_removes_only_supremal_owned_labels_and_preserves_manual_labels() {
        let base = TrunkFixCandidate {
            pull_request: 1,
            head_sha: "abc1234",
            is_draft: false,
            has_hold_label: false,
            has_trunk_fix_label: true,
            is_same_repo: true,
            is_mergify_pr: false,
            required_checks_passing: true,
            has_failing_full_ci: false,
            changed_files: &["crates/a.rs"],
            changed_lines: 10,
            created_at_ms: 1,
        };
        let candidates = [
            TrunkFixCandidate {
                pull_request: 101,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 102,
                ..base
            },
            TrunkFixCandidate {
                pull_request: 103,
                has_trunk_fix_label: false,
                ..base
            },
        ];
        let full_grant = QueueActionGrant {
            kinds: &[
                QueueActionKind::Resume,
                QueueActionKind::RemoveTrunkFixLabel,
            ],
            ..GRANT
        };
        let decisions = POLICY.decide(
            QueueInput {
                incident: TrunkIncident::Passing,
                pause: Some(PauseOwner::Supremal { deadline_ms: 50 }),
                supremal_trunk_fix_labels: &[101, 103, 999],
                trunk_fix_candidates: &candidates,
                ..INPUT
            },
            Some(full_grant),
        );
        assert_eq!(
            decisions,
            vec![
                QueueDecision::Granted(QueueAction::Resume),
                QueueDecision::Granted(QueueAction::RemoveTrunkFixLabel { pull_request: 101 }),
            ]
        );
    }

    #[test]
    fn requeues_prioritize_unproven_stacked_batch_and_enforce_cooldown_and_caps() {
        let now = 2_000_000;
        let base = DequeuedCandidate {
            pull_request: 1,
            head_sha: "sha1",
            is_draft: false,
            has_hold_label: false,
            has_dequeued_label: true,
            is_mergify_pr: false,
            merge_state_clean: true,
            required_checks_passing: true,
            has_failing_full_ci: false,
            unproven_stacked_batch: false,
            dequeued_at_ms: now - DEFAULT_REQUEUE_COOLDOWN_MS - 1,
            prior_attempts_for_sha: 0,
        };
        let candidates = [
            // Ineligible: cooldown not elapsed
            DequeuedCandidate {
                pull_request: 1,
                dequeued_at_ms: now - DEFAULT_REQUEUE_COOLDOWN_MS + 1000,
                ..base
            },
            // Ineligible: hold, draft, failing full-ci, cap reached (2 for other, 3 for unproven)
            DequeuedCandidate {
                pull_request: 2,
                has_hold_label: true,
                ..base
            },
            DequeuedCandidate {
                pull_request: 3,
                is_draft: true,
                ..base
            },
            DequeuedCandidate {
                pull_request: 4,
                has_failing_full_ci: true,
                ..base
            },
            DequeuedCandidate {
                pull_request: 5,
                prior_attempts_for_sha: 2,
                unproven_stacked_batch: false,
                ..base
            },
            DequeuedCandidate {
                pull_request: 6,
                prior_attempts_for_sha: 3,
                unproven_stacked_batch: true,
                ..base
            },
            // Eligible other (attempts = 1 < 2), dequeued earliest
            DequeuedCandidate {
                pull_request: 30,
                head_sha: "sha30",
                prior_attempts_for_sha: 1,
                dequeued_at_ms: now - DEFAULT_REQUEUE_COOLDOWN_MS - 5000,
                ..base
            },
            // Eligible unproven (attempts = 2 < 3), must sort ahead of PR 30
            DequeuedCandidate {
                pull_request: 40,
                head_sha: "sha40",
                unproven_stacked_batch: true,
                prior_attempts_for_sha: 2,
                dequeued_at_ms: now - DEFAULT_REQUEUE_COOLDOWN_MS - 100,
                ..base
            },
            // Additional eligible candidates to verify per-run cap of 5
            DequeuedCandidate {
                pull_request: 41,
                head_sha: "sha41",
                unproven_stacked_batch: true,
                ..base
            },
            DequeuedCandidate {
                pull_request: 42,
                head_sha: "sha42",
                ..base
            },
            DequeuedCandidate {
                pull_request: 43,
                head_sha: "sha43",
                ..base
            },
            DequeuedCandidate {
                pull_request: 44,
                head_sha: "sha44",
                ..base
            },
        ];
        let requeue_grant = QueueActionGrant {
            kinds: &[QueueActionKind::RequeuePullRequest],
            expires_at_ms: now + 1000,
            ..GRANT
        };
        let decisions = QueuePolicy::default().decide(
            QueueInput {
                now_ms: now,
                incident: TrunkIncident::Passing,
                dequeued_candidates: &candidates,
                ..INPUT
            },
            Some(requeue_grant),
        );
        assert_eq!(decisions.len(), 5);
        assert_eq!(
            decisions[0],
            QueueDecision::Granted(QueueAction::RequeuePullRequest {
                pull_request: 40,
                head_sha: "sha40",
                unproven_stacked_batch: true,
            })
        );
        assert_eq!(
            decisions[1],
            QueueDecision::Granted(QueueAction::RequeuePullRequest {
                pull_request: 41,
                head_sha: "sha41",
                unproven_stacked_batch: true,
            })
        );
        assert_eq!(
            decisions[2],
            QueueDecision::Granted(QueueAction::RequeuePullRequest {
                pull_request: 30,
                head_sha: "sha30",
                unproven_stacked_batch: false,
            })
        );
    }

    #[test]
    fn classifies_core_solo_and_default_lanes_and_negative_full_ci_gates() {
        assert_eq!(
            classify_queue_lane(&["crates/pqvcs-kernel/src/lib.rs"]),
            CORE_SOLO_LANE
        );
        assert_eq!(
            classify_queue_lane(&["crates/pqvcs-keystore/src/lib.rs"]),
            CORE_SOLO_LANE
        );
        assert_eq!(
            classify_queue_lane(&[".github/workflows/check.yml"]),
            CORE_SOLO_LANE
        );
        assert_eq!(classify_queue_lane(&[".mergify.yml"]), CORE_SOLO_LANE);
        assert_eq!(
            classify_queue_lane(&["crates/pqvcs-cli/src/main.rs"]),
            DEFAULT_LANE
        );
        assert_eq!(lane_spec(CORE_SOLO_LANE), Some(CORE_SOLO_LANE_SPEC));
        assert_eq!(lane_spec(DEFAULT_LANE), Some(DEFAULT_LANE_SPEC));
        assert!(is_negative_full_ci_gate("full-ci / check (linux)"));
        assert!(is_negative_full_ci_gate("full-ci / check (windows)"));
        assert!(is_negative_full_ci_gate(
            "full-ci / check (macos apple silicon)"
        ));
        assert!(!is_negative_full_ci_gate("check (linux)"));
        assert!(is_github_actions_bot_identity("github-actions[bot]"));
        assert!(!is_github_actions_bot_identity("supremal-requeue-app[bot]"));
    }
}
