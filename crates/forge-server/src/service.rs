//! Local background service state, deduplicated notifications, and perf guard (Design §19).

use std::collections::BTreeSet;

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

/// Deduplicates notifications so one incident produces exactly one notification.
#[derive(Debug, Default)]
pub struct NotificationGate {
    sent: BTreeSet<(NotifyKind, String)>,
}

impl NotificationGate {
    pub fn new() -> Self {
        Self::default()
    }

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

    pub fn clear(&mut self, kind: NotifyKind, key: &str) {
        self.sent.remove(&(kind, key.to_owned()));
    }

    pub fn sent_count(&self) -> usize {
        self.sent.len()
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

    pub fn plan_catch_up(&self, now_ms: u64, poll_interval_ms: u64) -> CatchUpPlan {
        let gap_ms = now_ms.saturating_sub(self.last_poll_ms);
        CatchUpPlan {
            gap_ms,
            needs_catch_up: gap_ms > poll_interval_ms.saturating_mul(2),
            resume_after_seq: self.last_observation_seq,
        }
    }

    pub fn advance(&mut self, now_ms: u64, committed_seq: i64) {
        self.last_poll_ms = self.last_poll_ms.max(now_ms);
        self.last_observation_seq = self.last_observation_seq.max(committed_seq);
    }
}

/// Outcome of the Design §19 performance regression check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegressionVerdict {
    Ok,
    Failed { consecutive_slow: usize },
}

/// Fails only when three runs in a row are more than 20% slower than `baseline_ms`.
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
