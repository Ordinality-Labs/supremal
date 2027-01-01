//! Pure fork object-store isolation, existence-hiding access checks, and safe maintenance policy (ORD-77).
//!
//! Enforces:
//! - Separate object stores by default; sharing only with the same owner and visibility.
//! - Access check runs before existence check so private object IDs never leak.
//! - Unreachable objects are retained for at least 14 days and while any pin holds them.

use crate::account::AccountId;

/// Minimum grace period before an unpinned unreachable object may be pruned (14 days).
pub const MIN_UNREACHABLE_RETENTION_SECS: u64 = 14 * 24 * 60 * 60;

/// Visibility classification for a hosted repository.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepoVisibility {
    Private,
    Public,
}

/// Minimal repository descriptor for fork object-store sharing decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkRepo<'a> {
    pub id: &'a str,
    pub profile: &'a str,
    pub owner: &'a AccountId,
    pub visibility: RepoVisibility,
}

/// Decide whether `fork` may share an object store (alternates) with `upstream`.
///
/// Sharing is opt-in and only allowed when both repositories belong to the same
/// non-empty profile, have the same typed [`AccountId`] owner, and share the
/// same visibility, preventing private objects from leaking across forks or profiles.
pub fn may_share_object_store(
    upstream: &ForkRepo<'_>,
    fork: &ForkRepo<'_>,
    opt_in_share: bool,
) -> bool {
    opt_in_share
        && !upstream.profile.is_empty()
        && upstream.profile == fork.profile
        && upstream.owner == fork.owner
        && upstream.visibility == fork.visibility
}

/// Uniform error returned when an actor lacks access or an object does not exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectNotFound;

/// Check access before disclosing whether an object exists in a repository.
///
/// Both unauthorized access and missing objects return [`ObjectNotFound`],
/// preventing existence probing through a fork or alternate repository.
pub fn lookup_object_if_authorized(
    has_access: bool,
    object_exists: bool,
) -> Result<(), ObjectNotFound> {
    if !has_access {
        return Err(ObjectNotFound);
    }
    if !object_exists {
        return Err(ObjectNotFound);
    }
    Ok(())
}

/// Reason an object is pinned and must never be pruned during maintenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinKind {
    Review,
    LandingQueue,
    Proof,
    Mirror,
    Backup,
}

/// Candidate object evaluated by [`plan_object_removal`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectMaintenanceCandidate<'a> {
    pub oid: &'a str,
    pub reachable: bool,
    pub unreachable_since_secs: Option<u64>,
    pub pins: &'a [PinKind],
}

/// Decision for one object during maintenance or dry-run planning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceAction {
    KeepReachable,
    KeepPinned,
    KeepInGracePeriod,
    Remove,
}

/// Decide whether a single object may be removed at `now_secs` under `retention_secs`.
///
/// Effective retention is always clamped to at least [`MIN_UNREACHABLE_RETENTION_SECS`].
pub fn plan_object_removal(
    candidate: &ObjectMaintenanceCandidate<'_>,
    now_secs: u64,
    retention_secs: u64,
) -> MaintenanceAction {
    if candidate.reachable {
        return MaintenanceAction::KeepReachable;
    }
    if !candidate.pins.is_empty() {
        return MaintenanceAction::KeepPinned;
    }
    let effective_retention = retention_secs.max(MIN_UNREACHABLE_RETENTION_SECS);
    let Some(since) = candidate.unreachable_since_secs else {
        // Fail safe: unknown age means keep.
        return MaintenanceAction::KeepInGracePeriod;
    };
    if now_secs.saturating_sub(since) < effective_retention {
        MaintenanceAction::KeepInGracePeriod
    } else {
        MaintenanceAction::Remove
    }
}

/// Summary produced by a dry-run maintenance pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MaintenanceSummary {
    pub keep_reachable: u64,
    pub keep_pinned: u64,
    pub keep_grace: u64,
    pub remove: u64,
}

/// Produce a non-mutating dry-run summary for a batch of candidate objects.
pub fn dry_run_maintenance(
    candidates: &[ObjectMaintenanceCandidate<'_>],
    now_secs: u64,
    retention_secs: u64,
) -> MaintenanceSummary {
    let mut summary = MaintenanceSummary::default();
    for candidate in candidates {
        match plan_object_removal(candidate, now_secs, retention_secs) {
            MaintenanceAction::KeepReachable => summary.keep_reachable += 1,
            MaintenanceAction::KeepPinned => summary.keep_pinned += 1,
            MaintenanceAction::KeepInGracePeriod => summary.keep_grace += 1,
            MaintenanceAction::Remove => summary.remove += 1,
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_object_store_only_for_opt_in_same_profile_owner_and_visibility() {
        let alice_gh = AccountId::new("github", "github.com", "alice").unwrap();
        let alice_enterprise = AccountId::new("github", "work.example", "alice").unwrap();
        let bob = AccountId::new("github", "github.com", "bob").unwrap();

        let priv_a = ForkRepo {
            id: "1",
            profile: "work",
            owner: &alice_gh,
            visibility: RepoVisibility::Private,
        };
        let priv_a_fork = ForkRepo {
            id: "2",
            profile: "work",
            owner: &alice_gh,
            visibility: RepoVisibility::Private,
        };
        let priv_a_other_profile = ForkRepo {
            id: "3",
            profile: "personal",
            owner: &alice_gh,
            visibility: RepoVisibility::Private,
        };
        let priv_a_other_account = ForkRepo {
            id: "4",
            profile: "work",
            owner: &alice_enterprise,
            visibility: RepoVisibility::Private,
        };
        let pub_a = ForkRepo {
            id: "5",
            profile: "work",
            owner: &alice_gh,
            visibility: RepoVisibility::Public,
        };
        let priv_b = ForkRepo {
            id: "6",
            profile: "work",
            owner: &bob,
            visibility: RepoVisibility::Private,
        };

        assert!(!may_share_object_store(&priv_a, &priv_a_fork, false));
        assert!(may_share_object_store(&priv_a, &priv_a_fork, true));
        assert!(!may_share_object_store(
            &priv_a,
            &priv_a_other_profile,
            true
        ));
        assert!(!may_share_object_store(
            &priv_a,
            &priv_a_other_account,
            true
        ));
        assert!(!may_share_object_store(&priv_a, &pub_a, true));
        assert!(!may_share_object_store(&priv_a, &priv_b, true));
    }

    #[test]
    fn access_check_hides_existence_of_private_objects() {
        assert_eq!(
            lookup_object_if_authorized(false, true),
            Err(ObjectNotFound)
        );
        assert_eq!(
            lookup_object_if_authorized(false, false),
            Err(ObjectNotFound)
        );
        assert_eq!(
            lookup_object_if_authorized(true, false),
            Err(ObjectNotFound)
        );
        assert_eq!(lookup_object_if_authorized(true, true), Ok(()));
    }

    #[test]
    fn maintenance_enforces_pins_14_day_floor_and_unknown_age() {
        let now = MIN_UNREACHABLE_RETENTION_SECS + 100;
        let candidates = [
            ObjectMaintenanceCandidate {
                oid: "reachable",
                reachable: true,
                unreachable_since_secs: None,
                pins: &[],
            },
            ObjectMaintenanceCandidate {
                oid: "pinned",
                reachable: false,
                unreachable_since_secs: Some(0),
                pins: &[PinKind::Review],
            },
            ObjectMaintenanceCandidate {
                oid: "young",
                reachable: false,
                unreachable_since_secs: Some(200),
                pins: &[],
            },
            ObjectMaintenanceCandidate {
                oid: "unknown-age",
                reachable: false,
                unreachable_since_secs: None,
                pins: &[],
            },
            ObjectMaintenanceCandidate {
                oid: "expired",
                reachable: false,
                unreachable_since_secs: Some(0),
                pins: &[],
            },
        ];

        // Even if caller passes 0s retention, 14-day minimum floor still applies.
        let summary = dry_run_maintenance(&candidates, now, 0);
        assert_eq!(
            summary,
            MaintenanceSummary {
                keep_reachable: 1,
                keep_pinned: 1,
                keep_grace: 2,
                remove: 1,
            }
        );
    }
}
