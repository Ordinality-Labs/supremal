//! Read-only explanations of a change at an evidence snapshot.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::next_step::{ChangeState, NextStep, decide_next_step};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineKind {
    Revision,
    Check,
    QueueAttempt,
    Incident,
    Review,
    Action,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionStatus {
    Current,
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionSummary {
    pub oid: String,
    pub timestamp_ms: u64,
    pub status: RevisionStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEntry {
    pub timestamp_ms: u64,
    pub sequence: u64,
    pub kind: TimelineKind,
    pub title: String,
    pub detail: String,
    pub revision_oid: Option<String>,
    pub is_old_revision: bool,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StateDurations {
    pub waiting_on_broken_trunk_secs: u64,
    pub queue_secs: u64,
    pub ci_secs: u64,
    pub repair_secs: u64,
    pub review_secs: u64,
    pub unknown_secs: u64,
    pub total_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeLinks {
    pub host_url: Option<String>,
    pub latest_job_url: Option<String>,
    pub latest_batch_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeExplanation {
    pub change_id: String,
    pub summary: String,
    pub step: NextStep,
    pub reason_code: &'static str,
    pub reason_text: String,
    pub do_not_push: bool,
    pub evidence_age_ms: u64,
    pub current_revision: Option<String>,
    pub revisions: Vec<RevisionSummary>,
    pub state_durations: StateDurations,
    pub links: ChangeLinks,
    pub timeline: Vec<TimelineEntry>,
    pub first_green_ms: Option<u64>,
    pub opened_ms: Option<u64>,
    pub landed_ms: Option<u64>,
}

/// The first active state wins when measurements overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimedState {
    Ci,
    WaitingOnBrokenTrunk,
    Repair,
    Review,
    Queue,
}

#[derive(Debug, Clone, Copy)]
pub struct StateSpan {
    pub start_ms: u64,
    pub end_ms: u64,
    pub state: TimedState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionFact<'a> {
    Check {
        name: &'a str,
        failed: bool,
        trunk_passes: Option<bool>,
    },
    ConflictsWithTrunk,
    QueueAttempt {
        batch: u64,
        active: bool,
    },
    NeedsReview(bool),
    RepairsOpenIncident(bool),
}

/// Facts without a proven revision must not be used for a current decision.
#[derive(Debug, Clone, Copy)]
pub struct RevisionObservation<'a> {
    pub oid: &'a str,
    pub timestamp_ms: u64,
    pub sequence: u64,
    pub fact: RevisionFact<'a>,
}

#[derive(Debug, Clone, Default)]
pub struct ChangeEvidence<'a> {
    pub change_id: String,
    pub as_of_ms: u64,
    pub opened_ms: Option<u64>,
    pub landed_ms: Option<u64>,
    pub first_green_ms: Option<u64>,
    pub incident_open: bool,
    pub incident_id: Option<String>,
    pub stale: bool,
    pub observations: Vec<RevisionObservation<'a>>,
    pub spans: Vec<StateSpan>,
    pub host_url: Option<String>,
    pub timeline: Vec<TimelineEntry>,
}

pub fn explain_change(mut evidence: ChangeEvidence<'_>) -> ChangeExplanation {
    evidence
        .timeline
        .retain(|entry| entry.timestamp_ms <= evidence.as_of_ms);
    evidence
        .timeline
        .sort_by_key(|entry| (entry.timestamp_ms, entry.sequence));
    let current_entry = evidence
        .timeline
        .iter()
        .rev()
        .find(|entry| entry.kind == TimelineKind::Revision && entry.revision_oid.is_some());
    let current_revision = current_entry.and_then(|entry| entry.revision_oid.clone());
    let current_since = current_entry.map(|entry| (entry.timestamp_ms, entry.sequence));
    let mut revisions = Vec::new();
    for entry in &mut evidence.timeline {
        if let Some(oid) = &entry.revision_oid {
            let order = (entry.timestamp_ms, entry.sequence);
            entry.is_old_revision = current_revision.as_ref() != Some(oid)
                || current_since.is_some_and(|since| order < since);
            if entry.kind == TimelineKind::Revision {
                revisions.push(RevisionSummary {
                    oid: oid.clone(),
                    timestamp_ms: entry.timestamp_ms,
                    status: if entry.is_old_revision {
                        RevisionStatus::Replaced
                    } else {
                        RevisionStatus::Current
                    },
                });
            }
        }
    }

    let evidence_age_ms = evidence.timeline.last().map_or(0, |entry| {
        evidence.as_of_ms.saturating_sub(entry.timestamp_ms)
    });
    evidence
        .observations
        .sort_by_key(|fact| (fact.timestamp_ms, fact.sequence));
    let mut checks = BTreeMap::new();
    let mut attempts = BTreeMap::new();
    let mut conflicts = false;
    let mut needs_review = false;
    let mut repairs_open_incident = false;
    for observation in evidence.observations {
        if current_revision.as_deref() != Some(observation.oid)
            || observation.timestamp_ms > evidence.as_of_ms
            || current_since
                .is_some_and(|since| (observation.timestamp_ms, observation.sequence) < since)
        {
            continue;
        }
        match observation.fact {
            RevisionFact::Check {
                name,
                failed,
                trunk_passes,
            } => {
                checks.insert(name, (failed, trunk_passes));
            }
            RevisionFact::ConflictsWithTrunk => conflicts = true,
            RevisionFact::QueueAttempt { batch, active } => {
                attempts.insert(batch, active);
            }
            RevisionFact::NeedsReview(required) => needs_review = required,
            RevisionFact::RepairsOpenIncident(repairs) => repairs_open_incident = repairs,
        }
    }
    let own_check_failed = checks
        .values()
        .any(|&(failed, trunk)| failed && trunk == Some(true));
    let queued = attempts.values().any(|&active| active);
    let missing_check_comparison = checks
        .values()
        .any(|&(failed, trunk)| failed && trunk.is_none());
    let decision = decide_next_step(&ChangeState {
        data_missing_or_stale: evidence.stale
            || current_revision.is_none()
            || missing_check_comparison
            || !(own_check_failed || conflicts || evidence.incident_open || needs_review || queued),
        own_check_failed_while_trunk_passes: own_check_failed,
        conflicts_with_trunk: conflicts,
        incident_open: evidence.incident_open,
        repairs_open_incident,
        incident_id: evidence.incident_id.as_deref(),
        needs_decision: needs_review,
        conflicts_with_change_ahead: false,
        queued,
        evidence_age_ms,
        ..ChangeState::EMPTY
    });
    let landed_ms = evidence.landed_ms.filter(|&at| at <= evidence.as_of_ms);
    let (step, reason_code, reason_text, summary, do_not_push) = if landed_ms.is_some() {
        (
            NextStep::Wait,
            "landed",
            "Already landed",
            "This change has landed; no action is needed.".into(),
            false,
        )
    } else if decision.step == NextStep::Unknown {
        let summary = if decision.do_not_push {
            "The current reason is unknown; refresh the evidence before acting. Do not push; pushing loses its place in the queue."
        } else {
            "The current reason is unknown; refresh the evidence before acting."
        };
        (
            decision.step,
            decision.reason_code,
            "unknown",
            summary.into(),
            decision.do_not_push,
        )
    } else {
        let next = match decision.step {
            NextStep::Wait => "wait without pushing",
            NextStep::Repair => "repair the current revision",
            NextStep::Decide => "ask a maintainer to decide",
            NextStep::Unknown => unreachable!(),
        };
        (
            decision.step,
            decision.reason_code,
            decision.message,
            format!("{} Next step: {next}.", decision.message),
            decision.do_not_push,
        )
    };
    let latest_url = |kind| {
        evidence
            .timeline
            .iter()
            .rev()
            .filter(|entry| entry.kind == kind && !entry.is_old_revision)
            .find_map(|entry| entry.url.clone())
    };

    ChangeExplanation {
        change_id: evidence.change_id,
        summary,
        step,
        reason_code,
        reason_text: reason_text.into(),
        do_not_push,
        evidence_age_ms,
        current_revision,
        revisions,
        state_durations: evidence
            .opened_ms
            .map_or_else(StateDurations::default, |start| {
                durations(
                    &evidence.spans,
                    start,
                    landed_ms.unwrap_or(evidence.as_of_ms),
                )
            }),
        links: ChangeLinks {
            host_url: evidence.host_url,
            latest_job_url: latest_url(TimelineKind::Check),
            latest_batch_url: latest_url(TimelineKind::QueueAttempt),
        },
        timeline: evidence.timeline,
        first_green_ms: evidence.first_green_ms,
        opened_ms: evidence.opened_ms,
        landed_ms,
    }
}

fn durations(spans: &[StateSpan], start: u64, end: u64) -> StateDurations {
    let mut boundaries = Vec::new();
    for span in spans {
        let from = span.start_ms.max(start);
        let to = span.end_ms.min(end);
        if from < to {
            let state = span.state as usize;
            boundaries.push((from, state, true));
            boundaries.push((to, state, false));
        }
    }
    boundaries.sort_unstable();
    let mut active = [0_usize; 5];
    let mut totals = [0; 6];
    let mut last = start;
    for (time, state, entering) in boundaries {
        totals[active.iter().position(|&count| count != 0).unwrap_or(5)] += time - last;
        if entering {
            active[state] += 1;
        } else {
            active[state] -= 1;
        }
        last = time;
    }
    totals[5] += end.saturating_sub(last);
    StateDurations {
        ci_secs: totals[0] / 1_000,
        waiting_on_broken_trunk_secs: totals[1] / 1_000,
        repair_secs: totals[2] / 1_000,
        review_secs: totals[3] / 1_000,
        queue_secs: totals[4] / 1_000,
        unknown_secs: totals[5] / 1_000,
        total_secs: end.saturating_sub(start) / 1_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn entry(oid: &str, timestamp_ms: u64, sequence: u64, kind: TimelineKind) -> TimelineEntry {
        TimelineEntry {
            timestamp_ms,
            sequence,
            kind,
            title: String::new(),
            detail: String::new(),
            revision_oid: Some(oid.into()),
            is_old_revision: false,
            url: None,
        }
    }

    #[test]
    fn replaced_failures_never_drive_the_present_decision() {
        let history = ChangeEvidence {
            as_of_ms: 10,
            timeline: vec![
                entry("old", 9, 5, TimelineKind::Check),
                entry("current", 5, 3, TimelineKind::Revision),
                entry("old", 1, 0, TimelineKind::Revision),
                entry("old", 9, 4, TimelineKind::QueueAttempt),
            ],
            observations: vec![RevisionObservation {
                oid: "old",
                timestamp_ms: 9,
                sequence: 5,
                fact: RevisionFact::Check {
                    name: "test",
                    failed: true,
                    trunk_passes: Some(true),
                },
            }],
            ..ChangeEvidence::default()
        };
        let result = explain_change(history.clone());
        assert_eq!(result.step, NextStep::Unknown);
        assert_eq!(result.reason_text, "unknown");
        assert_eq!(result.current_revision.as_deref(), Some("current"));
        assert_eq!(result.revisions[0].status, RevisionStatus::Replaced);
        assert_eq!(result.timeline[2].sequence, 4);
        assert!(result.timeline[2].is_old_revision);
        assert!(result.timeline[3].is_old_revision);

        let mut current_failure = history;
        current_failure.observations[0].oid = "current";
        assert_eq!(
            explain_change(current_failure.clone()).reason_code,
            "own_check_failed"
        );
        current_failure.stale = true;
        assert_eq!(explain_change(current_failure).reason_text, "unknown");
    }

    #[test]
    fn overlapping_spans_are_not_double_counted_and_clip_to_landing() {
        let span = |state, start, end| StateSpan {
            state,
            start_ms: start,
            end_ms: end,
        };
        let result = durations(
            &[
                span(TimedState::Queue, 0, 15_000),
                span(TimedState::WaitingOnBrokenTrunk, 3_000, 7_000),
                span(TimedState::Ci, 6_000, 9_000),
                span(TimedState::Ci, 7_000, 10_000),
                span(TimedState::Repair, 20_000, 25_000),
            ],
            1_000,
            12_000,
        );
        assert_eq!(result.waiting_on_broken_trunk_secs, 3);
        assert_eq!(result.ci_secs, 4);
        assert_eq!(result.queue_secs, 4);
        assert_eq!(result.total_secs, 11);
        assert_eq!(result.unknown_secs, 0);
    }

    #[test]
    fn queued_unknown_states_preserve_push_hold_and_warning() {
        let base = ChangeEvidence {
            as_of_ms: 10,
            timeline: vec![entry("current", 1, 0, TimelineKind::Revision)],
            observations: vec![RevisionObservation {
                oid: "current",
                timestamp_ms: 2,
                sequence: 1,
                fact: RevisionFact::QueueAttempt {
                    batch: 51,
                    active: true,
                },
            }],
            ..ChangeEvidence::default()
        };

        let mut stale = base.clone();
        stale.stale = true;
        let stale_result = explain_change(stale);
        assert_eq!(stale_result.step, NextStep::Unknown);
        assert_eq!(stale_result.reason_code, "data_missing_or_stale");
        assert!(stale_result.do_not_push);
        assert!(stale_result.summary.contains("Do not push"));

        let mut uncompared_failure = base.clone();
        uncompared_failure.observations.push(RevisionObservation {
            oid: "current",
            timestamp_ms: 3,
            sequence: 2,
            fact: RevisionFact::Check {
                name: "test",
                failed: true,
                trunk_passes: None,
            },
        });
        let uncompared_result = explain_change(uncompared_failure);
        assert_eq!(uncompared_result.step, NextStep::Unknown);
        assert_eq!(uncompared_result.reason_code, "data_missing_or_stale");
        assert!(uncompared_result.do_not_push);
        assert!(uncompared_result.summary.contains("Do not push"));

        let mut landed = base;
        landed.stale = true;
        landed.incident_open = true;
        landed.landed_ms = Some(9);
        let landed_result = explain_change(landed);
        assert_eq!(landed_result.reason_code, "landed");
        assert!(!landed_result.do_not_push);
        assert_eq!(
            landed_result.summary,
            "This change has landed; no action is needed."
        );

        let unqueued_stale = explain_change(ChangeEvidence {
            as_of_ms: 10,
            stale: true,
            timeline: vec![entry("current", 1, 0, TimelineKind::Revision)],
            ..ChangeEvidence::default()
        });
        assert_eq!(unqueued_stale.step, NextStep::Unknown);
        assert!(!unqueued_stale.do_not_push);
        assert_eq!(
            unqueued_stale.summary,
            "The current reason is unknown; refresh the evidence before acting."
        );
    }

    #[test]
    fn current_revision_repair_promotes_open_incident_to_decide() {
        let result = explain_change(ChangeEvidence {
            as_of_ms: 10,
            incident_open: true,
            incident_id: Some("inc-2026-042".into()),
            timeline: vec![entry("current", 5, 1, TimelineKind::Revision)],
            observations: vec![RevisionObservation {
                oid: "current",
                timestamp_ms: 7,
                sequence: 2,
                fact: RevisionFact::RepairsOpenIncident(true),
            }],
            ..ChangeEvidence::default()
        });
        assert_eq!(result.step, NextStep::Decide);
        assert_eq!(result.reason_code, "repairs_open_incident");
        assert!(result.do_not_push);
        assert!(result.summary.contains("ask a maintainer to decide"));
    }

    #[test]
    fn replaced_and_out_of_window_repair_observations_are_ignored() {
        let base = ChangeEvidence {
            as_of_ms: 10,
            incident_open: true,
            incident_id: Some("inc-2026-042".into()),
            timeline: vec![
                entry("old", 1, 0, TimelineKind::Revision),
                entry("current", 5, 2, TimelineKind::Revision),
            ],
            ..ChangeEvidence::default()
        };

        let mut replaced = base.clone();
        replaced.observations.push(RevisionObservation {
            oid: "old",
            timestamp_ms: 7,
            sequence: 3,
            fact: RevisionFact::RepairsOpenIncident(true),
        });
        let replaced_result = explain_change(replaced);
        assert_eq!(replaced_result.step, NextStep::Wait);
        assert_eq!(replaced_result.reason_code, "open_incident");

        let mut before_current = base.clone();
        before_current.observations.push(RevisionObservation {
            oid: "current",
            timestamp_ms: 4,
            sequence: 1,
            fact: RevisionFact::RepairsOpenIncident(true),
        });
        assert_eq!(explain_change(before_current).reason_code, "open_incident");

        let mut after_as_of = base;
        after_as_of.observations.push(RevisionObservation {
            oid: "current",
            timestamp_ms: 11,
            sequence: 3,
            fact: RevisionFact::RepairsOpenIncident(true),
        });
        assert_eq!(explain_change(after_as_of).reason_code, "open_incident");
    }

    #[test]
    fn repair_revocation_falls_back_to_open_incident() {
        let result = explain_change(ChangeEvidence {
            as_of_ms: 10,
            incident_open: true,
            incident_id: Some("inc-2026-042".into()),
            timeline: vec![entry("current", 5, 1, TimelineKind::Revision)],
            observations: vec![
                RevisionObservation {
                    oid: "current",
                    timestamp_ms: 8,
                    sequence: 3,
                    fact: RevisionFact::RepairsOpenIncident(false),
                },
                RevisionObservation {
                    oid: "current",
                    timestamp_ms: 6,
                    sequence: 2,
                    fact: RevisionFact::RepairsOpenIncident(true),
                },
            ],
            ..ChangeEvidence::default()
        });
        assert_eq!(result.step, NextStep::Wait);
        assert_eq!(result.reason_code, "open_incident");
        assert!(result.do_not_push);
    }

    #[test]
    fn own_check_failure_and_trunk_conflict_take_precedence_over_incident_repair() {
        let base = ChangeEvidence {
            as_of_ms: 10,
            incident_open: true,
            incident_id: Some("inc-2026-042".into()),
            timeline: vec![entry("current", 5, 1, TimelineKind::Revision)],
            observations: vec![RevisionObservation {
                oid: "current",
                timestamp_ms: 6,
                sequence: 2,
                fact: RevisionFact::RepairsOpenIncident(true),
            }],
            ..ChangeEvidence::default()
        };

        let mut check_failed = base.clone();
        check_failed.observations.push(RevisionObservation {
            oid: "current",
            timestamp_ms: 7,
            sequence: 3,
            fact: RevisionFact::Check {
                name: "test",
                failed: true,
                trunk_passes: Some(true),
            },
        });
        let check_result = explain_change(check_failed);
        assert_eq!(check_result.step, NextStep::Repair);
        assert_eq!(check_result.reason_code, "own_check_failed");
        assert!(!check_result.do_not_push);

        let mut conflict = base;
        conflict.observations.push(RevisionObservation {
            oid: "current",
            timestamp_ms: 7,
            sequence: 3,
            fact: RevisionFact::ConflictsWithTrunk,
        });
        let conflict_result = explain_change(conflict);
        assert_eq!(conflict_result.step, NextStep::Repair);
        assert_eq!(conflict_result.reason_code, "conflicts_with_trunk");
        assert!(!conflict_result.do_not_push);
    }

    #[test]
    fn repair_fact_without_open_incident_does_not_trigger_rule_4_or_mask_unknown() {
        let no_other_facts = explain_change(ChangeEvidence {
            as_of_ms: 10,
            incident_open: false,
            timeline: vec![entry("current", 5, 1, TimelineKind::Revision)],
            observations: vec![RevisionObservation {
                oid: "current",
                timestamp_ms: 6,
                sequence: 2,
                fact: RevisionFact::RepairsOpenIncident(true),
            }],
            ..ChangeEvidence::default()
        });
        assert_eq!(no_other_facts.step, NextStep::Unknown);
        assert_eq!(no_other_facts.reason_code, "data_missing_or_stale");
        assert!(!no_other_facts.do_not_push);

        let with_queue = explain_change(ChangeEvidence {
            as_of_ms: 10,
            incident_open: false,
            timeline: vec![entry("current", 5, 1, TimelineKind::Revision)],
            observations: vec![
                RevisionObservation {
                    oid: "current",
                    timestamp_ms: 6,
                    sequence: 2,
                    fact: RevisionFact::RepairsOpenIncident(true),
                },
                RevisionObservation {
                    oid: "current",
                    timestamp_ms: 7,
                    sequence: 3,
                    fact: RevisionFact::QueueAttempt {
                        batch: 51,
                        active: true,
                    },
                },
            ],
            ..ChangeEvidence::default()
        });
        assert_eq!(with_queue.step, NextStep::Wait);
        assert_eq!(with_queue.reason_code, "queued_or_running");
        assert!(with_queue.do_not_push);
    }
}
