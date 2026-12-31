//! Local background service state, deduplicated notifications, and perf guard (Design §19, §22).
//!
//! Opens no network ports. Coordinates polling catch-up after sleep/restart,
//! fires at most one notification per incident/blocker/decision, and enforces
//! the 3-consecutive-run 20% performance regression rule.

use std::collections::{BTreeMap, BTreeSet};

use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StoreError};

use forge_core::trunk::{CheckVerdict, HostGateStatus};
use forge_eval::{
    EvalError, EvalPolicy, OpenChange, RepairOutcomeSummary, RepairSearchReport,
    TrunkEvaluationReport, evaluate_trunk_checks, find_repair_for_check,
    load_trunk_checks_from_commit,
};
use forge_git::ManagedMirror;

/// Design §19 idle memory budget: 150 MB.
pub const IDLE_MEMORY_BUDGET_BYTES: u64 = 150 * 1024 * 1024;
/// Design §19 host-change-to-visible budget: 90 seconds p95.
pub const HOST_SYNC_BUDGET_MS: u64 = 90_000;
/// Maximum allowed consecutive runs slower than 120% of baseline before failing CI.
pub const MAX_CONSECUTIVE_SLOW_RUNS: usize = 3;

/// Events eligible to notify the user. Everything else stays quiet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotifyKind {
    NewIncident,
    ChangedBlocker,
    NewDecision,
}

/// A user-facing notification emitted by the local service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub kind: NotifyKind,
    pub key: String,
    pub summary: String,
}

/// Deduplicates notifications so one incident produces exactly one notification,
/// however many queue batches fail against it.
#[derive(Debug, Default)]
pub struct NotificationGate {
    sent: BTreeSet<(NotifyKind, String)>,
}

impl NotificationGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(Notification)` the first time `(kind, key)` is seen, and
    /// `None` for repeats until cleared.
    pub fn consider(&mut self, kind: NotifyKind, key: &str, summary: &str) -> Option<Notification> {
        let entry = (kind.clone(), key.to_owned());
        if self.sent.insert(entry) {
            Some(Notification {
                kind,
                key: key.to_owned(),
                summary: summary.to_owned(),
            })
        } else {
            None
        }
    }

    /// Clear a resolved incident key so a future recurrence can notify again.
    pub fn clear(&mut self, kind: NotifyKind, key: &str) {
        self.sent.remove(&(kind, key.to_owned()));
    }

    pub fn sent_count(&self) -> usize {
        self.sent.len()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AccountNotification {
    pub account: AccountId,
    pub notification: Notification,
}

pub struct ProfileNotifications {
    profile: Profile,
    gates: BTreeMap<AccountId, NotificationGate>,
}

impl ProfileNotifications {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            gates: BTreeMap::new(),
        }
    }

    pub fn consider(
        &mut self,
        account: &AccountId,
        kind: NotifyKind,
        key: &str,
        summary: &str,
    ) -> Result<Option<AccountNotification>, StoreError> {
        if !SqliteStore::open_readonly(self.profile.database())?.is_account_active(account)? {
            self.gates.remove(account);
            return Ok(None);
        }
        let notification = self
            .gates
            .entry(account.clone())
            .or_default()
            .consider(kind, key, summary);
        Ok(notification.map(|notification| AccountNotification {
            account: account.clone(),
            notification,
        }))
    }
}

/// Plan returned when resuming after sleep, network loss, restart, or kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchUpPlan {
    pub gap_ms: u64,
    pub needs_catch_up: bool,
    pub resume_after_seq: i64,
}

/// Persistent checkpoint state for `sup serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCheckpoint {
    pub last_poll_ms: u64,
    pub last_observation_seq: i64,
}

impl ServiceCheckpoint {
    pub const fn new(last_poll_ms: u64, last_observation_seq: i64) -> Self {
        Self {
            last_poll_ms,
            last_observation_seq,
        }
    }

    /// Compute whether the service slept or stalled and where to resume without
    /// missing or repeating any record.
    pub fn plan_catch_up(&self, now_ms: u64, poll_interval_ms: u64) -> CatchUpPlan {
        let gap_ms = now_ms.saturating_sub(self.last_poll_ms);
        CatchUpPlan {
            gap_ms,
            needs_catch_up: gap_ms > poll_interval_ms.saturating_mul(2),
            resume_after_seq: self.last_observation_seq,
        }
    }

    /// Advance checkpoint monotonically after committing a batch of observations.
    pub fn advance(&mut self, now_ms: u64, committed_seq: i64) {
        self.last_poll_ms = self.last_poll_ms.max(now_ms);
        self.last_observation_seq = self.last_observation_seq.max(committed_seq);
    }
}

/// Outcome of the Design §19 / R19.3 performance regression check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegressionVerdict {
    Ok,
    Failed { consecutive_slow: usize },
}

/// Fails only when three runs in a row are more than 20% slower than `baseline_ms`.
/// Uses integer math (`run * 100 > baseline * 120`) to avoid floating-point drift.
pub fn check_perf_regression(baseline_ms: u64, recent_runs_ms: &[u64]) -> RegressionVerdict {
    let mut consecutive = 0_usize;
    let limit_scaled = baseline_ms.saturating_mul(120);
    for &run in recent_runs_ms {
        if run.saturating_mul(100) > limit_scaled {
            consecutive += 1;
            if consecutive >= MAX_CONSECUTIVE_SLOW_RUNS {
                return RegressionVerdict::Failed {
                    consecutive_slow: consecutive,
                };
            }
        } else {
            consecutive = 0;
        }
    }
    RegressionVerdict::Ok
}

/// Snapshot returned by evaluating configured trunk checks and searching for
/// repair candidates when the trunk is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkRepairSnapshot {
    pub trunk: TrunkEvaluationReport,
    pub repairs: Vec<RepairSearchReport>,
    pub notifications: Vec<Notification>,
}

/// Evaluate configured `[[trunk_check]]` definitions from `trusted_trunk_commit`
/// against `trunk_tip`, run `find_repair_for_check` for any failing check, and
/// record deduplicated incident / repair-decision notifications.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_trunk_and_repairs(
    mirror: &ManagedMirror,
    trusted_trunk_commit: &str,
    trunk_tip: &str,
    failing_files: &[String],
    open_changes: &[OpenChange],
    host_gate: HostGateStatus,
    policy: &EvalPolicy,
    gate: &mut NotificationGate,
) -> Result<TrunkRepairSnapshot, EvalError> {
    let checks = load_trunk_checks_from_commit(mirror, trusted_trunk_commit, None)?;
    let trunk = evaluate_trunk_checks(
        mirror,
        trusted_trunk_commit,
        trunk_tip,
        &checks,
        host_gate,
        policy,
    )?;

    let mut repairs = Vec::new();
    let mut notifications = Vec::new();

    for (check_cfg, eval) in checks.iter().zip(trunk.checks.iter()) {
        let incident_key = format!("trunk:{}", check_cfg.name);
        match eval.decision.verdict {
            CheckVerdict::Fail => {
                if let Some(n) = gate.consider(
                    NotifyKind::NewIncident,
                    &incident_key,
                    &format!("Trunk broken on check `{}`", check_cfg.name),
                ) {
                    notifications.push(n);
                }

                let repair_report = find_repair_for_check(
                    mirror,
                    trusted_trunk_commit,
                    trunk_tip,
                    check_cfg,
                    failing_files,
                    open_changes,
                    policy,
                )?;
                if let RepairOutcomeSummary::Found {
                    pr_number,
                    ref revision,
                } = repair_report.outcome
                {
                    let decision_key = format!("repair:{}:{pr_number}:{revision}", check_cfg.name);
                    if let Some(n) = gate.consider(
                        NotifyKind::NewDecision,
                        &decision_key,
                        &format!(
                            "PR #{pr_number} ({revision}) repairs broken check `{}`",
                            check_cfg.name
                        ),
                    ) {
                        notifications.push(n);
                    }
                }
                repairs.push(repair_report);
            }
            CheckVerdict::Pass => {
                gate.clear(NotifyKind::NewIncident, &incident_key);
            }
            CheckVerdict::NotEvaluated => {}
        }
    }

    Ok(TrunkRepairSnapshot {
        trunk,
        repairs,
        notifications,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_are_isolated_and_disconnect_mutes_only_the_selected_profile() {
        let root = std::env::temp_dir().join(format!("sup-profile-notify-{}", std::process::id()));
        let work = Profile::new(&root, "work").unwrap();
        let personal = Profile::new(&root, "personal").unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        let mut work_store = SqliteStore::open(work.database()).unwrap();
        work_store.activate_account(&account).unwrap();
        let mut personal_store = SqliteStore::open(personal.database()).unwrap();
        let mut work = ProfileNotifications::new(work);
        let mut personal = ProfileNotifications::new(personal);
        let notice = |gate: &mut ProfileNotifications, key, summary| {
            gate.consider(&account, NotifyKind::NewIncident, key, summary)
                .unwrap()
        };
        assert_eq!(
            notice(&mut work, "key", "private work").unwrap().account,
            account
        );
        assert!(notice(&mut personal, "key", "private work").is_none());
        personal_store.activate_account(&account).unwrap();
        assert_eq!(
            notice(&mut personal, "key", "personal")
                .unwrap()
                .notification
                .summary,
            "personal"
        );
        assert!(notice(&mut work, "key", "private work").is_none());
        work_store.disconnect_account(&account).unwrap();
        assert!(notice(&mut work, "next", "private work").is_none());
        assert!(notice(&mut personal, "next", "personal").is_some());
        drop(work_store);
        drop(personal_store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_incident_gives_one_notification_across_many_failed_batches() {
        let mut gate = NotificationGate::new();
        let first = gate.consider(
            NotifyKind::NewIncident,
            "ratchet:4568",
            "Main broken by #4568",
        );
        assert!(first.is_some());

        for _ in 0..200 {
            assert!(
                gate.consider(
                    NotifyKind::NewIncident,
                    "ratchet:4568",
                    "Main broken by #4568",
                )
                .is_none()
            );
        }
        assert_eq!(gate.sent_count(), 1);

        // Once cleared on a passing trunk verdict, a later recurrence notifies again.
        gate.clear(NotifyKind::NewIncident, "ratchet:4568");
        assert!(
            gate.consider(
                NotifyKind::NewIncident,
                "ratchet:4884",
                "Main broken by #4884",
            )
            .is_some()
        );
    }

    #[test]
    fn resumes_cleanly_after_one_hour_asleep_without_repeating_records() {
        let mut cp = ServiceCheckpoint::new(10_000, 42);
        let one_hour_later = 10_000 + 3_600_000;
        let plan = cp.plan_catch_up(one_hour_later, 30_000);
        assert!(plan.needs_catch_up);
        assert_eq!(plan.gap_ms, 3_600_000);
        assert_eq!(plan.resume_after_seq, 42);

        // Monotonic advance ignores stale/older sequence numbers.
        cp.advance(one_hour_later, 10);
        assert_eq!(cp.last_observation_seq, 42);
        cp.advance(one_hour_later + 1_000, 105);
        assert_eq!(cp.last_observation_seq, 105);
    }

    #[test]
    fn three_consecutive_runs_over_20_percent_slower_fail_the_build() {
        assert_eq!(
            check_perf_regression(100, &[125, 130, 120]),
            RegressionVerdict::Ok
        );
        assert_eq!(
            check_perf_regression(100, &[121, 119, 121, 121]),
            RegressionVerdict::Ok
        );
        assert_eq!(
            check_perf_regression(100, &[121, 125, 130]),
            RegressionVerdict::Failed {
                consecutive_slow: 3
            }
        );
    }

    #[test]
    fn evaluates_broken_trunk_finds_repair_and_deduplicates_notifications() {
        use std::fs;
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};

        use forge_core::trunk::TrunkHealth;

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "supremal-server-repair-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("source");
        let data = root.join("data");
        fs::create_dir_all(&source).unwrap();

        let py = ["python3", "python"]
            .into_iter()
            .find(|exe| {
                Command::new(exe)
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
            .expect("python3 or python required");

        let git = |args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(&source)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.invalid"]);
        fs::create_dir_all(source.join("scripts")).unwrap();
        fs::write(
            source.join("supremal.toml"),
            format!(
                "[[trunk_check]]\nname = \"ratchet\"\nrun = [\"{py}\", \"{{tool}}/scripts/check.py\"]\nsubject = \"{{tree}}\"\nclass = \"whole-tree\"\ntimeout = \"30s\"\n"
            ),
        )
        .unwrap();
        fs::write(
            source.join("scripts/check.py"),
            "import pathlib, sys\np = pathlib.Path(sys.argv[1]) / 'app.txt'\nif len(p.read_text().splitlines()) > 2:\n    sys.exit(1)\n",
        )
        .unwrap();
        fs::write(source.join("app.txt"), "ok\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "passing trunk"]);
        let trusted = git(&["rev-parse", "HEAD"]);

        fs::write(source.join("app.txt"), "1\n2\n3\n4\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-m", "break trunk"]);
        let broken = git(&["rev-parse", "HEAD"]);

        git(&["checkout", "-b", "fix-pr", &broken]);
        fs::write(source.join("app.txt"), "1\n").unwrap();
        git(&["add", "app.txt"]);
        git(&["commit", "-m", "repair"]);
        let repair_rev = git(&["rev-parse", "HEAD"]);

        let mirror = ManagedMirror::ensure_from_local(&data, "srv-repo", &source).unwrap();
        let mut gate = NotificationGate::new();
        let candidates = vec![OpenChange {
            pr_number: 5092,
            revision: repair_rev.clone(),
            updated_at_secs: 100,
            touched_paths: Vec::new(),
        }];

        let first = evaluate_trunk_and_repairs(
            &mirror,
            &trusted,
            &broken,
            &[String::from("app.txt")],
            &candidates,
            HostGateStatus::Green,
            &EvalPolicy::default(),
            &mut gate,
        )
        .unwrap();
        assert_eq!(first.trunk.status.health, TrunkHealth::Broken);
        assert_eq!(first.repairs.len(), 1);
        assert_eq!(
            first.repairs[0].outcome,
            RepairOutcomeSummary::Found {
                pr_number: 5092,
                revision: repair_rev,
            }
        );
        assert_eq!(first.notifications.len(), 2);
        assert_eq!(first.notifications[0].kind, NotifyKind::NewIncident);
        assert_eq!(first.notifications[1].kind, NotifyKind::NewDecision);

        // Repeat run on the same broken state emits zero duplicate notifications.
        let second = evaluate_trunk_and_repairs(
            &mirror,
            &trusted,
            &broken,
            &[String::from("app.txt")],
            &candidates,
            HostGateStatus::Green,
            &EvalPolicy::default(),
            &mut gate,
        )
        .unwrap();
        assert!(second.notifications.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
