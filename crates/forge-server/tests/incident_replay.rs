use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use flate2::read::GzDecoder;
use forge_core::incident::{
    BatchOutcomeEvent, IncidentCause, IncidentEvent, IncidentLedger, IncidentSeverity,
    OwnedFailureSignature, TrunkVerdictEvent,
};
use forge_core::queue_control::{
    QueueAction, QueueActionGrant, QueueActionKind, QueueDecision, QueueInput, QueuePolicy,
    QueueRepairStrategy, TrunkIncident,
};
use forge_core::trunk::CheckVerdict;
use serde_json::Value;

const RATCHET_CHECK: &str = "file-size-ratchet";
const RATCHET_JOBS: [&str; 2] = ["check (linux static)", "check (linux automation)"];

/// Format a UTC Unix timestamp in milliseconds as `"MM-DD HH:MM"`, matching
/// `scripts/replay_check.py`'s `utc_minute`.
fn format_utc_minute(timestamp_ms: i64) -> String {
    let secs = timestamp_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };

    format!("{month:02}-{day:02} {hour:02}:{minute:02}")
}

#[derive(Debug, Default)]
struct BatchAccumulator {
    members: Vec<u64>,
    base_commit_seq: Option<u64>,
    last_timestamp_ms: i64,
    failed_ratchet_jobs: BTreeSet<String>,
    saw_check: bool,
}

#[test]
fn replays_ordinality_recorded_window_and_matches_expected_ratchet_incidents() {
    let fixture_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/ordinality-2026-12-28");
    let events_path = fixture_dir.join("events.jsonl.gz");
    let expected_path = fixture_dir.join("expected.json");

    let expected_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&expected_path).unwrap()).unwrap();
    let expected_incidents = expected_json["incidents"].as_array().unwrap();
    assert_eq!(expected_incidents.len(), 3);

    let file = File::open(&events_path).unwrap();
    let reader = BufReader::new(GzDecoder::new(file));

    let mut batches: BTreeMap<u64, BatchAccumulator> = BTreeMap::new();
    let mut timed_events: Vec<(i64, u8, u64, IncidentEvent)> = Vec::new();
    let mut ratchet_only_events: Vec<IncidentEvent> = Vec::new();
    let mut main_commit_seq: u64 = 0;

    for line in reader.lines() {
        let line = line.unwrap();
        let event: Value = serde_json::from_str(&line).unwrap();
        let kind = event["kind"].as_str().unwrap();
        let timestamp_ms = event["timestamp_ms"].as_i64().unwrap();

        match kind {
            "main" => {
                let ratchet_broken = event["ratchet_broken"].as_bool().unwrap();
                let verdict = if ratchet_broken {
                    CheckVerdict::Fail
                } else {
                    CheckVerdict::Pass
                };
                let failing_files = event["ratchet_files"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let commit_seq = main_commit_seq;
                let trunk_event = IncidentEvent::TrunkVerdict(TrunkVerdictEvent {
                    check: RATCHET_CHECK.into(),
                    verdict,
                    commit_seq,
                    commit_oid: event["oid"].as_str().unwrap().into(),
                    landing_pr: event["landing_pr"].as_u64(),
                    timestamp_ms,
                    signature: None,
                    failing_files,
                });
                main_commit_seq += 1;
                ratchet_only_events.push(trunk_event.clone());
                timed_events.push((timestamp_ms, 0, commit_seq, trunk_event));
            }
            "batch_opened" => {
                let number = event["number"].as_u64().unwrap();
                let members = event["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap())
                    .collect();
                batches.insert(
                    number,
                    BatchAccumulator {
                        members,
                        base_commit_seq: main_commit_seq.checked_sub(1),
                        last_timestamp_ms: timestamp_ms,
                        failed_ratchet_jobs: BTreeSet::new(),
                        saw_check: false,
                    },
                );
            }
            "batch_check" => {
                let number = event["number"].as_u64().unwrap();
                let name = event["name"].as_str().unwrap();
                let conclusion = event["conclusion"].as_str().unwrap();
                if let Some(batch) = batches.get_mut(&number) {
                    batch.saw_check = true;
                    batch.last_timestamp_ms = batch.last_timestamp_ms.max(timestamp_ms);
                    if matches!(conclusion, "FAILURE" | "TIMED_OUT") && RATCHET_JOBS.contains(&name)
                    {
                        batch.failed_ratchet_jobs.insert(name.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    assert_eq!(main_commit_seq, 454);
    assert_eq!(batches.len(), 941);

    // Interleave batch outcomes with trunk verdicts in chronological order,
    // stamping each batch with the trunk commit sequence it was opened against.
    for (batch_id, batch) in batches {
        if !batch.saw_check {
            continue;
        }
        assert!(
            batch.base_commit_seq.is_some(),
            "batch {batch_id} should have a base trunk commit sequence"
        );
        let failure_signatures = if batch.failed_ratchet_jobs.is_empty() {
            Vec::new()
        } else {
            vec![OwnedFailureSignature::new(
                RATCHET_CHECK,
                "batch-fail",
                RATCHET_CHECK,
            )]
        };
        timed_events.push((
            batch.last_timestamp_ms,
            1,
            batch_id,
            IncidentEvent::BatchOutcome(BatchOutcomeEvent {
                batch_id,
                members: batch.members,
                timestamp_ms: batch.last_timestamp_ms,
                trunk_commit_seq: batch.base_commit_seq,
                failure_signatures,
            }),
        ));
    }

    timed_events.sort_by_key(|(ts, kind_order, id, _)| (*ts, *kind_order, *id));
    let trunk_and_batch_events: Vec<IncidentEvent> = timed_events
        .into_iter()
        .map(|(_, _, _, event)| event)
        .collect();

    let mut ledger = IncidentLedger::default();
    let transitions = ledger.apply_all(trunk_and_batch_events.clone());
    assert!(!transitions.is_empty());

    // Assert across all checks: exactly the 3 expected file-size-ratchet incidents,
    // 1 open Confirmed incident (#4851), and 0 leaked open Suspected incidents.
    let all_incidents = ledger.incidents();
    assert_eq!(all_incidents.len(), 3);
    assert_eq!(ledger.open_incidents().count(), 1);
    assert_eq!(
        ledger
            .open_incidents()
            .filter(|incident| incident.severity == IncidentSeverity::Suspected)
            .count(),
        0
    );

    for (index, (actual, expected)) in all_incidents
        .iter()
        .zip(expected_incidents.iter())
        .enumerate()
    {
        let occurrence = (index + 1) as u64;
        assert_eq!(
            actual.cause,
            IncidentCause::Check {
                check: RATCHET_CHECK.into(),
            }
        );
        assert_eq!(actual.occurrence, occurrence);
        assert_eq!(actual.id, format!("inc:{RATCHET_CHECK}#{occurrence}"));
        assert_eq!(actual.severity, IncidentSeverity::Confirmed);

        let expected_pr = expected["landing_pr"].as_u64().unwrap();
        let actual_pr = actual
            .first_bad_landing
            .as_ref()
            .and_then(|landing| landing.landing_pr);
        assert_eq!(actual_pr, Some(expected_pr));

        let expected_opened = expected["opened"].as_str().unwrap();
        assert_eq!(format_utc_minute(actual.opened_at_ms), expected_opened);

        let expected_closed = expected["closed"].as_str();
        let actual_closed = actual.closed_at_ms().map(format_utc_minute);
        assert_eq!(actual_closed.as_deref(), expected_closed);
    }

    // The final ratchet incident (#4851) remains open at the end of the window,
    // so trunk_incident() projects Confirmed with a non-empty reason that pauses the queue.
    let projected = ledger.trunk_incident();
    let TrunkIncident::Confirmed { reason } = projected else {
        panic!("expected Confirmed trunk incident for #4851, got {projected:?}");
    };
    assert!(reason.contains("inc:file-size-ratchet#3"), "{reason}");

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
        expires_at_ms: i64::MAX,
    };
    let decisions = policy.decide(
        QueueInput {
            repository: "Ordinality-Labs/ordinality",
            actor: "forge",
            now_ms: 1_798_654_028_000,
            incident: projected,
            repair: None,
            pause: None,
        },
        Some(grant),
    );
    assert_eq!(
        decisions,
        vec![QueueDecision::Granted(QueueAction::Pause {
            reason,
            deadline_ms: 1_798_654_088_000,
        })]
    );

    // Verify deterministic rebuild from the event stream.
    let mut rebuilt = IncidentLedger::default();
    rebuilt.apply_all(trunk_and_batch_events);
    assert_eq!(ledger, rebuilt);

    // Verify ratchet-only replay also produces the exact 3 incidents and transitions
    // through Passing -> Confirmed -> Passing -> Confirmed -> Passing -> Confirmed.
    let mut ratchet_ledger = IncidentLedger::default();
    let mut phase_transitions = Vec::new();
    let mut last_confirmed = false;
    for event in ratchet_only_events {
        ratchet_ledger.apply(event);
        let is_confirmed = matches!(
            ratchet_ledger.trunk_incident(),
            TrunkIncident::Confirmed { .. }
        );
        if is_confirmed != last_confirmed {
            phase_transitions.push(is_confirmed);
            last_confirmed = is_confirmed;
        }
    }
    assert_eq!(phase_transitions, vec![true, false, true, false, true]);
    assert_eq!(ratchet_ledger.incidents().len(), 3);
}
