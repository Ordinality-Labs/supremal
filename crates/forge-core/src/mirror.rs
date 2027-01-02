//! One-way repository mirror policy.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const DEFAULT_RETENTION_SECS: u64 = 14 * 24 * 60 * 60;
pub const DEFAULT_STALE_AFTER_SECS: u64 = 24 * 60 * 60;
pub const MIRROR_STALE_AFTER_ENV: &str = "SUP_MIRROR_STALE_AFTER_SECS";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorDirection {
    Incoming,
    Outgoing,
}

impl MirrorDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepositoryAuthority<'a> {
    Remote { address: &'a str },
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorConfig {
    Incoming { source: String },
    Outgoing { destination: String },
}

impl MirrorConfig {
    pub fn direction(&self) -> MirrorDirection {
        match self {
            Self::Incoming { .. } => MirrorDirection::Incoming,
            Self::Outgoing { .. } => MirrorDirection::Outgoing,
        }
    }

    pub fn authority(&self) -> RepositoryAuthority<'_> {
        match self {
            Self::Incoming { source } => RepositoryAuthority::Remote { address: source },
            Self::Outgoing { .. } => RepositoryAuthority::Local,
        }
    }

    pub fn remote_address(&self) -> &str {
        match self {
            Self::Incoming { source } => source,
            Self::Outgoing { destination } => destination,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PushDecision<'a> {
    Allowed,
    Refused {
        reason: &'static str,
        authoritative_address: &'a str,
    },
}

pub fn check_push_allowed(config: &MirrorConfig) -> PushDecision<'_> {
    match config.authority() {
        RepositoryAuthority::Local => PushDecision::Allowed,
        RepositoryAuthority::Remote { address } => PushDecision::Refused {
            reason: "incoming mirror is read-only; push to the authoritative repository",
            authoritative_address: address,
        },
    }
}

pub type Refs = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChangeKind {
    Created,
    FastForward,
    ForcePush,
    DeletedBranch,
    MovedTag,
    DeletedTag,
    ReplacedRef,
    DeletedRef,
    Unchanged,
}

impl RefChangeKind {
    pub fn retention_reason(self) -> Option<&'static str> {
        match self {
            Self::ForcePush => Some("force_push"),
            Self::DeletedBranch => Some("deleted_branch"),
            Self::MovedTag => Some("moved_tag"),
            Self::DeletedTag => Some("deleted_tag"),
            Self::ReplacedRef => Some("replaced_ref"),
            Self::DeletedRef => Some("deleted_ref"),
            _ => None,
        }
    }
}

pub fn incoming_change(
    name: &str,
    old: Option<&str>,
    new: Option<&str>,
    is_ancestor: bool,
) -> RefChangeKind {
    let tag = name.starts_with("refs/tags/");
    let branch = name.starts_with("refs/heads/");
    match (old, new) {
        (old, new) if old == new => RefChangeKind::Unchanged,
        (None, Some(_)) => RefChangeKind::Created,
        (Some(_), None) if tag => RefChangeKind::DeletedTag,
        (Some(_), None) if branch => RefChangeKind::DeletedBranch,
        (Some(_), None) => RefChangeKind::DeletedRef,
        (Some(_), Some(_)) if tag => RefChangeKind::MovedTag,
        (Some(_), Some(_)) if is_ancestor => RefChangeKind::FastForward,
        (Some(_), Some(_)) if branch => RefChangeKind::ForcePush,
        (Some(_), Some(_)) => RefChangeKind::ReplacedRef,
        (None, None) => RefChangeKind::Unchanged,
    }
}

pub fn differing_refs<'a>(left: &'a Refs, right: &'a Refs) -> Vec<&'a str> {
    left.keys()
        .chain(right.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|name| left.get(*name) != right.get(*name))
        .map(String::as_str)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct RefConflict<'a> {
    pub name: &'a str,
    pub expected: Option<&'a str>,
    pub actual: Option<&'a str>,
}

pub fn outgoing_conflicts<'a>(expected: &'a Refs, actual: &'a Refs) -> Vec<RefConflict<'a>> {
    differing_refs(expected, actual)
        .into_iter()
        .map(|name| RefConflict {
            name,
            expected: expected.get(name).map(String::as_str),
            actual: actual.get(name).map(String::as_str),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorState {
    Active,
    Stopped { reason: String },
    NeverSynced,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MirrorLag<'a> {
    pub lag_secs: Option<u64>,
    pub refs_behind: Option<usize>,
    pub reason: Option<&'a str>,
}

pub fn mirror_lag<'a>(
    state: &'a MirrorState,
    last_success_at_ms: Option<i64>,
    last_attempt_at_ms: Option<i64>,
    refs_behind: Option<usize>,
) -> MirrorLag<'a> {
    let lag_secs = match (state, refs_behind, last_success_at_ms, last_attempt_at_ms) {
        (MirrorState::Active, Some(0), _, _) => Some(0),
        (_, Some(n), Some(success), Some(attempt)) if n > 0 => {
            Some((attempt.saturating_sub(success).max(0) as u64) / 1_000)
        }
        _ => None,
    };
    MirrorLag {
        lag_secs,
        refs_behind,
        reason: match state {
            MirrorState::Active => None,
            MirrorState::Stopped { reason } => Some(reason),
            MirrorState::NeverSynced => Some("mirror has never synced"),
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorFreshnessState {
    Fresh,
    Stale,
    NeverSynced,
}

impl MirrorFreshnessState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::NeverSynced => "never_synced",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirrorFreshness {
    pub state: MirrorFreshnessState,
    pub last_sync_age_secs: Option<u64>,
    pub stale_after_secs: u64,
    pub stale: bool,
}

pub fn mirror_freshness(
    last_success_at_ms: Option<i64>,
    now_ms: i64,
    stale_after_secs: u64,
) -> MirrorFreshness {
    match last_success_at_ms {
        None => MirrorFreshness {
            state: MirrorFreshnessState::NeverSynced,
            last_sync_age_secs: None,
            stale_after_secs,
            stale: false,
        },
        Some(success_ms) => {
            let elapsed_ms = now_ms.saturating_sub(success_ms).max(0) as u64;
            let age_secs = elapsed_ms / 1_000;
            let stale = age_secs > stale_after_secs;
            MirrorFreshness {
                state: if stale {
                    MirrorFreshnessState::Stale
                } else {
                    MirrorFreshnessState::Fresh
                },
                last_sync_age_secs: Some(age_secs),
                stale_after_secs,
                stale,
            }
        }
    }
}

pub fn format_age_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{rem}s")
        }
    } else if secs < 86_400 {
        let hours = secs / 3_600;
        let mins = (secs % 3_600) / 60;
        if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h{mins}m")
        }
    } else {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3_600;
        if hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d{hours}h")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_authority_accepts_pushes() {
        let incoming = MirrorConfig::Incoming {
            source: "origin".into(),
        };
        assert_eq!(incoming.direction(), MirrorDirection::Incoming);
        assert!(matches!(
            check_push_allowed(&incoming),
            PushDecision::Refused {
                authoritative_address: "origin",
                ..
            }
        ));
        let outgoing = MirrorConfig::Outgoing {
            destination: "replica".into(),
        };
        assert_eq!(outgoing.direction(), MirrorDirection::Outgoing);
        assert_eq!(outgoing.authority(), RepositoryAuthority::Local);
        assert_eq!(check_push_allowed(&outgoing), PushDecision::Allowed);
    }

    #[test]
    fn only_replaced_or_deleted_histories_need_retention() {
        use RefChangeKind::*;
        let branch = "refs/heads/main";
        let tag = "refs/tags/v1";
        for (name, old, new, ancestor, kind, retained) in [
            (branch, None, None, false, Unchanged, false),
            (branch, None, Some("b"), false, Created, false),
            (branch, Some("a"), Some("a"), false, Unchanged, false),
            (branch, Some("a"), Some("b"), true, FastForward, false),
            (branch, Some("a"), Some("b"), false, ForcePush, true),
            (branch, Some("a"), None, false, DeletedBranch, true),
            (tag, Some("a"), Some("b"), true, MovedTag, true),
            (tag, Some("a"), None, false, DeletedTag, true),
            (
                "refs/notes/commits",
                Some("a"),
                None,
                false,
                DeletedRef,
                true,
            ),
            (
                "refs/notes/commits",
                Some("a"),
                Some("b"),
                false,
                ReplacedRef,
                true,
            ),
        ] {
            let change = incoming_change(name, old, new, ancestor);
            assert_eq!(change, kind);
            assert_eq!(change.retention_reason().is_some(), retained);
        }
    }

    #[test]
    fn outgoing_detects_created_deleted_and_changed_remote_refs() {
        let expected = [("a".into(), "old".into()), ("b".into(), "old".into())].into();
        let actual = [("b".into(), "new".into()), ("c".into(), "new".into())].into();
        assert!(outgoing_conflicts(&expected, &expected).is_empty());
        assert_eq!(
            outgoing_conflicts(&expected, &actual),
            [
                RefConflict {
                    name: "a",
                    expected: Some("old"),
                    actual: None
                },
                RefConflict {
                    name: "b",
                    expected: Some("old"),
                    actual: Some("new")
                },
                RefConflict {
                    name: "c",
                    expected: None,
                    actual: Some("new")
                },
            ],
        );
    }

    #[test]
    fn lag_distinguishes_current_unknown_and_diverged() {
        assert_eq!(
            mirror_lag(&MirrorState::Active, Some(1), Some(1), Some(0)).lag_secs,
            Some(0)
        );
        let unknown = mirror_lag(&MirrorState::NeverSynced, None, None, None);
        assert_eq!(unknown.refs_behind, None);
        assert_eq!(unknown.reason, Some("mirror has never synced"));
        let stopped = MirrorState::Stopped {
            reason: "destination changed".into(),
        };
        let behind = mirror_lag(&stopped, Some(1), Some(10_001), Some(2));
        assert_eq!(behind.lag_secs, Some(10));
        assert_eq!(behind.reason, Some("destination changed"));
        assert_eq!(
            mirror_lag(&stopped, Some(1), Some(10_001), None).lag_secs,
            None
        );
    }

    #[test]
    fn freshness_handles_fresh_stale_clock_skew_never_synced_and_offline_stopped() {
        let last_success = 1_000_000;
        let threshold = DEFAULT_STALE_AFTER_SECS;

        // Fresh (well within threshold)
        let fresh = mirror_freshness(Some(last_success), last_success + 300_000, threshold);
        assert_eq!(fresh.state, MirrorFreshnessState::Fresh);
        assert_eq!(fresh.state.as_str(), "fresh");
        assert_eq!(fresh.last_sync_age_secs, Some(300));
        assert_eq!(fresh.stale_after_secs, threshold);
        assert!(!fresh.stale);

        // Exact threshold boundary is still fresh
        let boundary = mirror_freshness(
            Some(last_success),
            last_success + (threshold as i64) * 1_000,
            threshold,
        );
        assert_eq!(boundary.state, MirrorFreshnessState::Fresh);
        assert_eq!(boundary.last_sync_age_secs, Some(threshold));
        assert!(!boundary.stale);

        // Past threshold is stale even when refs_behind == Some(0)
        let stale_now = last_success + (3 * 86_400) * 1_000;
        let stale = mirror_freshness(Some(last_success), stale_now, threshold);
        assert_eq!(stale.state, MirrorFreshnessState::Stale);
        assert_eq!(stale.state.as_str(), "stale");
        assert_eq!(stale.last_sync_age_secs, Some(3 * 86_400));
        assert!(stale.stale);
        assert_eq!(
            mirror_lag(
                &MirrorState::Active,
                Some(last_success),
                Some(last_success),
                Some(0)
            )
            .lag_secs,
            Some(0)
        );

        // Clock skew (now_ms < last_success_at_ms) saturates at 0
        let skewed = mirror_freshness(Some(50_000), 10_000, threshold);
        assert_eq!(skewed.state, MirrorFreshnessState::Fresh);
        assert_eq!(skewed.last_sync_age_secs, Some(0));
        assert!(!skewed.stale);

        let extreme_skew = mirror_freshness(Some(i64::MAX), i64::MIN, threshold);
        assert_eq!(extreme_skew.last_sync_age_secs, Some(0));
        assert!(!extreme_skew.stale);

        // Never synced
        let never = mirror_freshness(None, stale_now, threshold);
        assert_eq!(never.state, MirrorFreshnessState::NeverSynced);
        assert_eq!(never.state.as_str(), "never_synced");
        assert_eq!(never.last_sync_age_secs, None);
        assert!(!never.stale);

        // Offline stopped mirror with refs_behind == None still reports wall-clock sync age
        let stopped = MirrorState::Stopped {
            reason: "lost access to source".into(),
        };
        let lag = mirror_lag(&stopped, Some(last_success), Some(stale_now), None);
        assert_eq!(lag.lag_secs, None);
        assert_eq!(lag.refs_behind, None);
        let stopped_freshness = mirror_freshness(Some(last_success), stale_now, threshold);
        assert_eq!(stopped_freshness.last_sync_age_secs, Some(3 * 86_400));
        assert!(stopped_freshness.stale);
    }

    #[test]
    fn format_age_secs_renders_human_readable_units() {
        assert_eq!(format_age_secs(0), "0s");
        assert_eq!(format_age_secs(45), "45s");
        assert_eq!(format_age_secs(60), "1m");
        assert_eq!(format_age_secs(90), "1m30s");
        assert_eq!(format_age_secs(3_600), "1h");
        assert_eq!(format_age_secs(3_660), "1h1m");
        assert_eq!(format_age_secs(86_400), "1d");
        assert_eq!(format_age_secs(90_000), "1d1h");
        assert_eq!(format_age_secs(3 * 86_400), "3d");
    }
}
