use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use flate2::read::GzDecoder;
use forge_core::culprit::{
    BISECT_THRESHOLD, BreakageReport, CheckSkipRule, SearchStrategy, find_first_bad,
    is_check_exposed,
};
use forge_core::incident::{
    Attribution, AttributionInput, IncidentThresholds, attribute_batch, parse_failure_signature,
    should_close_incident, should_open_incident,
};
use forge_core::next_step::{Actor, ChangeState, NextStep, decide_next_step};
use forge_core::sim::ReplayClock;
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, EvaluationRun, HostGateStatus, NotEvaluatedReason,
    ObservedConclusion, ObservedRun, TrunkHealth, TrunkStatus, VerdictBasis, VerdictDecision,
    classify_trunk, judge_check,
};
use serde_json::Value;

const RATCHET_JOBS: [&str; 2] = ["check (linux static)", "check (linux automation)"];

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("ordinality-2026-12-28")
        .join(name)
}

fn load_expected() -> Value {
    let raw = std::fs::read_to_string(fixture_path("expected.json")).expect("read expected.json");
    serde_json::from_str(&raw).expect("parse expected.json")
}

#[derive(Debug, Clone)]
struct MainCommit {
    at: u64,
    oid: String,
    landing_pr: u64,
    ratchet_broken: bool,
    ratchet_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct BatchCheck {
    name: String,
    conclusion: String,
    started_at: Option<u64>,
    completed_at: Option<u64>,
}

#[derive(Debug, Clone)]
struct BatchRecord {
    number: u64,
    opened: u64,
    source_order: u64,
    members: Vec<u64>,
    checks: Vec<BatchCheck>,
    ratchet_broken_at_open: Option<bool>,
}

#[derive(Debug, Clone)]
struct ConflictRecord {
    number: u64,
    reported_at: u64,
    breaker_at: Option<u64>,
    predictable: bool,
}

#[derive(Debug, Default)]
struct ReplayedFixture {
    event_count: usize,
    main_commits: Vec<MainCommit>,
    linux_gate: HashMap<String, String>,
    batches: BTreeMap<u64, BatchRecord>,
    conflicts: Vec<ConflictRecord>,
}

impl ReplayedFixture {
    fn load_via_replay_clock() -> Self {
        let file = File::open(fixture_path("events.jsonl.gz")).expect("open events.jsonl.gz");
        let reader = BufReader::new(GzDecoder::new(file));

        let mut timed_events: Vec<(u64, Value)> = Vec::new();
        for (expected_seq, line_res) in reader.lines().enumerate() {
            let line = line_res.expect("read event line");
            let event: Value = serde_json::from_str(&line).expect("parse event JSON");
            let seq = event["sequence"]
                .as_u64()
                .expect("event must have integer sequence");
            assert_eq!(
                seq, expected_seq as u64,
                "events must be in strict sequence order"
            );
            let timestamp_ms = event["timestamp_ms"]
                .as_u64()
                .expect("event must have integer timestamp_ms");
            timed_events.push((timestamp_ms, event));
        }

        let mut clock = ReplayClock::new(0, &timed_events)
            .expect("events.jsonl.gz timestamps must be nondecreasing");
        let mut state = Self::default();

        while let Some((timestamp_ms, event)) = clock.next_event() {
            assert_eq!(clock.now_ms(), *timestamp_ms);
            state.observe(*timestamp_ms / 1000, event);
            state.event_count += 1;
        }

        assert_eq!(state.event_count, timed_events.len());
        assert_eq!(clock.visible().len(), timed_events.len());
        state
    }

    fn observe(&mut self, at: u64, event: &Value) {
        let kind = event["kind"].as_str().expect("event must have kind");
        match kind {
            "main" => {
                let ratchet_files = event["ratchet_files"]
                    .as_array()
                    .expect("ratchet_files array")
                    .iter()
                    .map(|v| v.as_str().expect("ratchet file str").to_owned())
                    .collect();
                self.main_commits.push(MainCommit {
                    at,
                    oid: event["oid"].as_str().expect("main oid").to_owned(),
                    landing_pr: event["landing_pr"].as_u64().expect("main landing_pr"),
                    ratchet_broken: event["ratchet_broken"]
                        .as_bool()
                        .expect("main ratchet_broken"),
                    ratchet_files,
                });
            }
            "linux_gate_snapshot" => {
                let verdicts = event["verdicts"].as_object().expect("verdicts object");
                self.linux_gate = verdicts
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().expect("verdict str").to_owned()))
                    .collect();
            }
            "batch_opened" => {
                let number = event["number"].as_u64().expect("batch number");
                let source_order = event["source_order"].as_u64().expect("batch source_order");
                let members = event["members"]
                    .as_array()
                    .expect("batch members")
                    .iter()
                    .map(|v| v.as_u64().expect("member pr"))
                    .collect();
                let ratchet_broken_at_open = self.main_commits.last().map(|m| m.ratchet_broken);
                self.batches.insert(
                    number,
                    BatchRecord {
                        number,
                        opened: at,
                        source_order,
                        members,
                        checks: Vec::new(),
                        ratchet_broken_at_open,
                    },
                );
            }
            "batch_check" => {
                let number = event["number"].as_u64().expect("batch_check number");
                let batch = self
                    .batches
                    .get_mut(&number)
                    .expect("batch_check references opened batch");
                batch.checks.push(BatchCheck {
                    name: event["name"].as_str().expect("check name").to_owned(),
                    conclusion: event["conclusion"].as_str().unwrap_or_default().to_owned(),
                    started_at: event["started_at"].as_u64(),
                    completed_at: event["completed_at"].as_u64(),
                });
            }
            "conflict_replay" => {
                self.conflicts.push(ConflictRecord {
                    number: event["number"].as_u64().expect("conflict number"),
                    reported_at: event["reported_at"].as_u64().expect("conflict reported_at"),
                    breaker_at: event["breaker_at"].as_u64(),
                    predictable: event["predictable"]
                        .as_bool()
                        .expect("conflict predictable"),
                });
            }
            "pr_opened" | "revision" | "pr_check" | "pr_landed" | "landing_replay" => {}
            other => panic!("unexpected event kind: {other}"),
        }
    }

    fn evaluate_trunk(&self) -> Vec<(VerdictDecision, VerdictDecision, TrunkStatus)> {
        let mut results = Vec::with_capacity(self.main_commits.len());
        let mut prev_ratchet: Option<CheckVerdict> = None;
        let mut prev_gate: Option<CheckVerdict> = None;

        for commit in &self.main_commits {
            let ratchet_decision = judge_check(&CheckJudgmentInput {
                observed: None,
                evaluated: Some(EvaluationRun {
                    passed: !commit.ratchet_broken,
                    used_trusted_tool: true,
                    hit_timeout: false,
                    hit_memory_limit: false,
                    hit_network_block: false,
                    hit_disk_limit: false,
                    hit_process_limit: false,
                    sandbox_unavailable: false,
                    ran_in_sandbox: false,
                }),
                previous_verdict: prev_ratchet,
                declares_inputs: false,
                inputs_unchanged: false,
                change_edits_checker: false,
            });
            assert_eq!(ratchet_decision.basis, VerdictBasis::Evaluated);
            prev_ratchet = Some(ratchet_decision.verdict);

            let observed_gate = self
                .linux_gate
                .get(&commit.oid)
                .and_then(|v| match v.as_str() {
                    "SUCCESS" => Some(ObservedRun {
                        conclusion: ObservedConclusion::Success,
                        trusted_reporter: true,
                    }),
                    "FAILURE" => Some(ObservedRun {
                        conclusion: ObservedConclusion::Failure,
                        trusted_reporter: true,
                    }),
                    _ => None,
                });

            let gate_decision = judge_check(&CheckJudgmentInput {
                observed: observed_gate,
                evaluated: None,
                previous_verdict: prev_gate,
                declares_inputs: true,
                inputs_unchanged: true,
                change_edits_checker: false,
            });
            if matches!(
                gate_decision.verdict,
                CheckVerdict::Pass | CheckVerdict::Fail
            ) {
                prev_gate = Some(gate_decision.verdict);
            }

            let host_gate = match gate_decision.verdict {
                CheckVerdict::Pass => HostGateStatus::Green,
                CheckVerdict::Fail => HostGateStatus::Red,
                CheckVerdict::NotEvaluated => HostGateStatus::Unknown,
            };

            let status = classify_trunk(&[ratchet_decision], host_gate);
            results.push((ratchet_decision, gate_decision, status));
        }

        results
    }

    fn active_main_at(&self, at: u64) -> Option<&MainCommit> {
        let idx = self.main_commits.partition_point(|m| m.at <= at);
        idx.checked_sub(1).map(|i| &self.main_commits[i])
    }

    fn failed_batch_numbers(&self) -> BTreeSet<u64> {
        self.batches
            .values()
            .filter(|b| !b.checks.is_empty())
            .filter(|b| {
                b.checks
                    .iter()
                    .any(|c| matches!(c.conclusion.as_str(), "FAILURE" | "TIMED_OUT"))
            })
            .map(|b| b.number)
            .collect()
    }
}

fn join_spans(mut spans: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    spans.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn total_span_len(spans: &[(u64, u64)]) -> u64 {
    spans.iter().map(|(a, b)| b.saturating_sub(*a)).sum()
}

fn round_half_to_even(value: f64) -> u64 {
    value.round_ties_even() as u64
}

fn round_tenths(value: f64) -> f64 {
    (value * 10.0).round_ties_even() / 10.0
}

fn percent(part: u64, total: u64) -> u64 {
    round_half_to_even(100.0 * (part as f64) / (total as f64))
}

/// Convert Unix epoch seconds to UTC `MM-DD HH:MM` using civil-from-days.
fn format_utc_minute(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;

    // Howard Hinnant's civil_from_days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };

    format!("{month:02}-{day:02} {hour:02}:{minute:02}")
}

fn parse_utc_iso8601(ts: &str) -> u64 {
    // Format: YYYY-MM-DDTHH:MM:SSZ
    let year: i64 = ts[0..4].parse().expect("year");
    let month: i64 = ts[5..7].parse().expect("month");
    let day: i64 = ts[8..10].parse().expect("day");
    let hour: u64 = ts[11..13].parse().expect("hour");
    let minute: u64 = ts[14..16].parse().expect("minute");
    let second: u64 = ts[17..19].parse().expect("second");

    // Howard Hinnant's days_from_civil algorithm.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    (days as u64) * 86_400 + hour * 3600 + minute * 60 + second
}

#[test]
fn replays_events_through_replay_clock_and_matches_trunk_and_queue_parity() {
    let fixture = ReplayedFixture::load_via_replay_clock();
    let expected = load_expected();

    assert_eq!(fixture.main_commits.len(), 454);

    let evaluated = fixture.evaluate_trunk();
    let start = fixture.main_commits.first().expect("first main").at;
    let end = fixture.main_commits.last().expect("last main").at;
    let window_secs = end - start;

    let mut ratchet_spans = Vec::new();
    let mut red_spans = Vec::new();
    let mut observed_gate_count = 0_usize;
    let mut carried_gate_count = 0_usize;

    for (i, commit) in fixture.main_commits.iter().enumerate() {
        let stop = fixture.main_commits.get(i + 1).map_or(end, |next| next.at);
        let (_, gate_decision, status) = evaluated[i];

        match gate_decision.basis {
            VerdictBasis::Observed => observed_gate_count += 1,
            VerdictBasis::Carried => carried_gate_count += 1,
            VerdictBasis::Evaluated | VerdictBasis::NotEvaluated => {}
        }

        if status.health == TrunkHealth::Broken {
            ratchet_spans.push((commit.at, stop));
        }
        if status.host_gate == HostGateStatus::Red {
            red_spans.push((commit.at, stop));
        }
    }

    assert!(observed_gate_count > 0, "expected observed host gate runs");
    assert!(carried_gate_count > 0, "expected carried host gate runs");

    let ratchet_merged = join_spans(ratchet_spans);
    let red_merged = join_spans(red_spans);
    let mut either_raw = ratchet_merged.clone();
    either_raw.extend_from_slice(&red_merged);
    let either_merged = join_spans(either_raw);

    let ratchet_secs = total_span_len(&ratchet_merged);
    let red_secs = total_span_len(&red_merged);
    let either_secs = total_span_len(&either_merged);

    let expected_trunk = &expected["trunk"];
    assert_eq!(
        fixture.main_commits.len() as u64,
        expected_trunk["commits"].as_u64().unwrap()
    );
    assert_eq!(
        round_tenths(window_secs as f64 / 3600.0),
        expected_trunk["window_hours"].as_f64().unwrap()
    );
    assert_eq!(
        percent(ratchet_secs, window_secs),
        expected_trunk["ratchet_broken_percent"].as_u64().unwrap()
    );
    assert_eq!(
        percent(red_secs, window_secs),
        expected_trunk["linux_gate_red_percent"].as_u64().unwrap()
    );
    assert_eq!(
        percent(either_secs, window_secs),
        expected_trunk["either_broken_percent"].as_u64().unwrap()
    );
    assert_eq!(
        round_tenths((either_secs - red_secs) as f64 / 3600.0),
        expected_trunk["broken_but_not_red_hours"].as_f64().unwrap()
    );

    // Queue parity using trunk health from classify_trunk at batch open time.
    let ran: Vec<&BatchRecord> = fixture
        .batches
        .values()
        .filter(|b| !b.checks.is_empty())
        .collect();
    let failed = fixture.failed_batch_numbers();

    let mut failed_job_secs = 0_u64;
    let mut passed_job_secs = 0_u64;
    let mut failed_in_ratchet_jobs = 0_u64;
    let mut broken_batches = 0_u64;
    let mut broken_failed = 0_u64;
    let mut intact_batches = 0_u64;
    let mut intact_failed = 0_u64;

    for batch in &ran {
        let is_failed = failed.contains(&batch.number);
        for check in &batch.checks {
            if let (Some(started), Some(completed)) = (check.started_at, check.completed_at)
                && check.conclusion != "SKIPPED"
                && !check.name.starts_with("Mergify")
            {
                let duration = completed.saturating_sub(started);
                if is_failed {
                    failed_job_secs += duration;
                } else {
                    passed_job_secs += duration;
                }
            }
        }
        if batch.checks.iter().any(|c| {
            RATCHET_JOBS.contains(&c.name.as_str())
                && matches!(c.conclusion.as_str(), "FAILURE" | "TIMED_OUT")
        }) {
            failed_in_ratchet_jobs += 1;
        }

        let trunk_idx = fixture
            .main_commits
            .partition_point(|m| m.at <= batch.opened)
            .checked_sub(1);
        let trunk_broken = trunk_idx.map(|idx| evaluated[idx].2.health == TrunkHealth::Broken);
        assert_eq!(trunk_broken, batch.ratchet_broken_at_open);

        match trunk_broken {
            Some(true) => {
                broken_batches += 1;
                if is_failed {
                    broken_failed += 1;
                }
            }
            Some(false) => {
                intact_batches += 1;
                if is_failed {
                    intact_failed += 1;
                }
            }
            None => {}
        }
    }

    let total_job_secs = failed_job_secs + passed_job_secs;
    let expected_queue = &expected["queue"];
    assert_eq!(
        fixture.batches.len() as u64,
        expected_queue["batches"].as_u64().unwrap()
    );
    assert_eq!(
        failed.len() as u64,
        expected_queue["failed"].as_u64().unwrap()
    );
    assert_eq!(
        round_half_to_even(total_job_secs as f64 / 60.0),
        expected_queue["job_minutes"].as_u64().unwrap()
    );
    assert_eq!(
        percent(failed_job_secs, total_job_secs),
        expected_queue["failed_batch_job_percent"].as_u64().unwrap()
    );
    assert_eq!(
        failed_in_ratchet_jobs,
        expected_queue["failed_in_ratchet_jobs"].as_u64().unwrap()
    );
    assert_eq!(
        broken_batches,
        expected_queue["ratchet_broken"]["batches"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        percent(broken_failed, broken_batches),
        expected_queue["ratchet_broken"]["failed_percent"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        intact_batches,
        expected_queue["ratchet_intact"]["batches"]
            .as_u64()
            .unwrap()
    );
    assert_eq!(
        percent(intact_failed, intact_batches),
        expected_queue["ratchet_intact"]["failed_percent"]
            .as_u64()
            .unwrap()
    );
}

#[test]
fn locates_recorded_breakage_culprits_and_exposed_ratchet_checks() {
    let fixture = ReplayedFixture::load_via_replay_clock();
    let expected = load_expected();
    let evaluated = fixture.evaluate_trunk();
    let failed_batches = fixture.failed_batch_numbers();
    let end = fixture.main_commits.last().expect("last main").at;

    // Group contiguous broken trunk commit index ranges.
    let mut broken_spans: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < evaluated.len() {
        if evaluated[idx].2.health == TrunkHealth::Broken {
            let start_idx = idx;
            while idx + 1 < evaluated.len() && evaluated[idx + 1].2.health == TrunkHealth::Broken {
                idx += 1;
            }
            broken_spans.push((start_idx, idx));
        }
        idx += 1;
    }

    let expected_breakages = expected["breakages"]
        .as_array()
        .expect("expected breakages array");
    assert_eq!(broken_spans.len(), expected_breakages.len());
    assert_eq!(broken_spans.len(), 3);

    let mut saw_linear = false;
    let mut saw_bisect = false;
    let mut found_landing_prs = Vec::new();

    for ((span_start, span_end), expected_row) in broken_spans.iter().zip(expected_breakages.iter())
    {
        // Search from the preceding intact window start so both bisect (>16) and linear (<=16)
        // culprit search paths are verified against real recorded spans.
        let prev_broken_end = broken_spans
            .iter()
            .filter(|(_, e)| *e < *span_start)
            .map(|(_, e)| *e + 1)
            .max()
            .unwrap_or(0);

        let wide_len = span_end - prev_broken_end + 1;
        let wide_res = find_first_bad(wide_len, |offset| {
            Some(evaluated[prev_broken_end + offset].2.health == TrunkHealth::Broken)
        });
        assert_eq!(wide_res.first_bad_index, Some(span_start - prev_broken_end));
        if wide_len > BISECT_THRESHOLD {
            assert_eq!(wide_res.strategy, SearchStrategy::Bisect);
            saw_bisect = true;
        } else {
            assert_eq!(wide_res.strategy, SearchStrategy::Linear);
        }

        // Also verify linear walk-back on a short local window around the breakage onset.
        let local_start = span_start.saturating_sub(4);
        let local_end = (*span_start + 3).min(*span_end);
        let local_len = local_end - local_start + 1;
        assert!(local_len <= BISECT_THRESHOLD);
        let local_res = find_first_bad(local_len, |offset| {
            Some(evaluated[local_start + offset].2.health == TrunkHealth::Broken)
        });
        assert_eq!(local_res.strategy, SearchStrategy::Linear);
        assert_eq!(local_res.first_bad_index, Some(span_start - local_start));
        saw_linear = true;

        let culprit_idx = prev_broken_end + wide_res.first_bad_index.expect("culprit index");
        let culprit = &fixture.main_commits[culprit_idx];
        found_landing_prs.push(culprit.landing_pr);

        assert_eq!(
            culprit.landing_pr,
            expected_row["landing_pr"].as_u64().unwrap()
        );

        let span_start_at = culprit.at;
        let span_stop_at = fixture
            .main_commits
            .get(span_end + 1)
            .map_or(end, |next| next.at);
        assert_eq!(
            format_utc_minute(span_start_at),
            expected_row["from"].as_str().unwrap()
        );
        assert_eq!(
            format_utc_minute(span_stop_at),
            expected_row["until"].as_str().unwrap()
        );

        // Locate the passing landing batch for the culprit PR.
        let landing_batch = fixture
            .batches
            .values()
            .filter(|b| !b.checks.is_empty() && !failed_batches.contains(&b.number))
            .filter(|b| b.members.contains(&culprit.landing_pr))
            .max_by_key(|b| b.source_order)
            .expect("landing batch for culprit PR");

        let mut skipped_count = 0_usize;
        let mut conclusions = Vec::new();
        for job_name in RATCHET_JOBS {
            let conclusion = landing_batch
                .checks
                .iter()
                .rev()
                .find(|c| c.name == job_name)
                .map(|c| c.conclusion.as_str())
                .expect("ratchet job present on landing batch");
            conclusions.push(conclusion);

            let observed = match conclusion {
                "SKIPPED" => ObservedConclusion::Skipped,
                "SUCCESS" => ObservedConclusion::Success,
                "FAILURE" => ObservedConclusion::Failure,
                _ => ObservedConclusion::Other,
            };
            let decision = judge_check(&CheckJudgmentInput {
                observed: Some(ObservedRun {
                    conclusion: observed,
                    trusted_reporter: true,
                }),
                evaluated: None,
                previous_verdict: None,
                declares_inputs: false,
                inputs_unchanged: false,
                change_edits_checker: false,
            });
            assert_eq!(decision.verdict, CheckVerdict::NotEvaluated);
            assert_eq!(decision.reason, Some(NotEvaluatedReason::Skipped));
            skipped_count += 1;
        }

        let expected_jobs: Vec<&str> = expected_row["landing_batch_ratchet_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(conclusions, expected_jobs);

        let report = BreakageReport {
            landing_pr: culprit.landing_pr,
            batch_number: Some(landing_batch.number),
            check_ran_in_batch: false,
            skipped_check_jobs: skipped_count,
        };
        assert!(!report.check_ran_in_batch);
        assert_eq!(report.skipped_check_jobs, 2);

        let skip_paths: Vec<&str> = culprit.ratchet_files.iter().map(String::as_str).collect();
        let skip_rule = CheckSkipRule {
            check_name: "file-size-ratchet",
            skippable_by_batch: report.skipped_check_jobs > 0,
            can_fail_on_trunk: evaluated[culprit_idx].2.health == TrunkHealth::Broken,
            skip_paths: &skip_paths,
        };
        assert!(is_check_exposed(&skip_rule));

        let opened_in_span: Vec<&BatchRecord> = fixture
            .batches
            .values()
            .filter(|b| !b.checks.is_empty())
            .filter(|b| span_start_at <= b.opened && b.opened < span_stop_at)
            .collect();
        let failed_in_span = opened_in_span
            .iter()
            .filter(|b| failed_batches.contains(&b.number))
            .count();
        assert_eq!(
            opened_in_span.len() as u64,
            expected_row["batches_opened"].as_u64().unwrap()
        );
        assert_eq!(
            failed_in_span as u64,
            expected_row["batches_failed"].as_u64().unwrap()
        );

        let top_files: Vec<&str> = culprit
            .ratchet_files
            .iter()
            .take(3)
            .map(String::as_str)
            .collect();
        let expected_files: Vec<&str> = expected_row["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(top_files, expected_files);
    }

    assert_eq!(found_landing_prs, vec![4568, 4884, 4851]);
    assert!(saw_linear && saw_bisect);

    // A non-skippable required check must not be flagged as exposed.
    let always_on = CheckSkipRule {
        check_name: "Gitleaks secret scan",
        skippable_by_batch: false,
        can_fail_on_trunk: true,
        skip_paths: &[],
    };
    assert!(!is_check_exposed(&always_on));
}

#[test]
fn parses_failed_batch_logs_attributes_causes_and_tracks_incidents() {
    let fixture = ReplayedFixture::load_via_replay_clock();
    let expected = load_expected();
    let evaluated = fixture.evaluate_trunk();

    let file = File::open(fixture_path("failed_batch_logs.json.gz"))
        .expect("open failed_batch_logs.json.gz");
    let logs: Vec<Value> =
        serde_json::from_reader(GzDecoder::new(file)).expect("parse failed_batch_logs.json.gz");
    assert_eq!(logs.len(), 60);

    let mut trunk_attributed = 0_usize;
    let mut unknown_attributed = 0_usize;
    let mut saw_ratchet_sig = false;
    let mut saw_compile_sig = false;
    let mut saw_unittest_sig = false;

    for record in &logs {
        let number = record["number"].as_u64().expect("batch number");
        let opened_str = record["opened"].as_str().expect("opened timestamp");
        let opened_ts = parse_utc_iso8601(opened_str);
        let expected_label = record["label"].as_str().expect("label");
        let expected_ratchet_broken = record["ratchet_broken_at_open"]
            .as_bool()
            .expect("ratchet_broken_at_open");

        let active_main = fixture
            .active_main_at(opened_ts)
            .expect("active trunk commit at batch open");
        assert_eq!(
            active_main.ratchet_broken, expected_ratchet_broken,
            "trunk state mismatch for batch #{number}"
        );

        let excerpts = record["excerpts"].as_object().expect("excerpts object");
        let mut reproduces_on_trunk = false;
        let mut parsed_count = 0_usize;

        for (check_name, lines_val) in excerpts {
            let lines = lines_val.as_array().expect("excerpt lines array");
            for line_val in lines {
                let line = line_val.as_str().expect("excerpt line str");
                let sig = parse_failure_signature(check_name, line);
                parsed_count += 1;

                if sig.check == "file-size-ratchet" {
                    saw_ratchet_sig = true;
                    if active_main.ratchet_broken
                        && active_main
                            .ratchet_files
                            .iter()
                            .any(|path| path == sig.subject.as_ref())
                    {
                        reproduces_on_trunk = true;
                    }
                } else if sig.kind == "compile-error" {
                    saw_compile_sig = true;
                } else if sig.kind == "unittest-fail" {
                    saw_unittest_sig = true;
                }
            }
        }
        assert!(
            parsed_count > 0,
            "batch #{number} must have parsed excerpts"
        );

        let member_count = fixture.batches.get(&number).map_or(1, |b| b.members.len());
        let attribution = attribute_batch(&AttributionInput {
            is_infrastructure: false,
            reproduces_on_trunk,
            failing_members_alone: 0,
            all_members_pass_alone: false,
            member_count,
            historical_single_culprit: false,
        });

        let expected_attribution = match expected_label {
            "trunk" => {
                trunk_attributed += 1;
                Attribution::Trunk
            }
            "unknown" => {
                unknown_attributed += 1;
                Attribution::Unknown
            }
            other => panic!("unexpected label in failed_batch_logs: {other}"),
        };
        assert_eq!(
            attribution, expected_attribution,
            "attribution mismatch for batch #{number}"
        );
    }

    assert_eq!(trunk_attributed, 28);
    assert_eq!(unknown_attributed, 32);
    assert!(saw_ratchet_sig && saw_compile_sig && saw_unittest_sig);

    // Track incident open/close transitions across all 454 trunk commits.
    assert!(
        !should_close_incident(CheckVerdict::NotEvaluated),
        "skipped/not-evaluated checks must never close an open incident"
    );

    #[derive(Debug, PartialEq, Eq)]
    struct IncidentSummary {
        landing_pr: u64,
        opened: String,
        closed: Option<String>,
    }

    let mut incidents: Vec<IncidentSummary> = Vec::new();
    let mut open_incident: Option<IncidentSummary> = None;

    for (commit, (ratchet_decision, _, status)) in fixture.main_commits.iter().zip(evaluated.iter())
    {
        if open_incident.is_none() {
            if should_open_incident(
                status.health == TrunkHealth::Broken,
                0,
                false,
                IncidentThresholds::DEFAULT,
            ) {
                open_incident = Some(IncidentSummary {
                    landing_pr: commit.landing_pr,
                    opened: format_utc_minute(commit.at),
                    closed: None,
                });
            }
        } else if should_close_incident(ratchet_decision.verdict) {
            let mut finished = open_incident.take().expect("open incident");
            finished.closed = Some(format_utc_minute(commit.at));
            incidents.push(finished);
        }
    }
    if let Some(still_open) = open_incident.take() {
        incidents.push(still_open);
    }

    let expected_incidents: Vec<IncidentSummary> = expected["incidents"]
        .as_array()
        .expect("expected incidents array")
        .iter()
        .map(|row| IncidentSummary {
            landing_pr: row["landing_pr"].as_u64().unwrap(),
            opened: row["opened"].as_str().unwrap().to_owned(),
            closed: row["closed"].as_str().map(ToOwned::to_owned),
        })
        .collect();

    assert_eq!(incidents, expected_incidents);
}

#[test]
fn evaluates_next_step_during_active_incidents_and_intact_trunk_windows() {
    let fixture = ReplayedFixture::load_via_replay_clock();
    let evaluated = fixture.evaluate_trunk();

    let file = File::open(fixture_path("failed_batch_logs.json.gz"))
        .expect("open failed_batch_logs.json.gz");
    let logs: Vec<Value> =
        serde_json::from_reader(GzDecoder::new(file)).expect("parse failed_batch_logs.json.gz");

    let base_state = |evidence_age_ms| ChangeState {
        data_missing_or_stale: false,
        own_check_failed_while_trunk_passes: false,
        conflicts_with_trunk: false,
        incident_open: false,
        repairs_open_incident: false,
        needs_decision: false,
        conflicts_with_change_ahead: false,
        queued: false,
        evidence_age_ms,
    };

    // 1. Queued innocent change during an active incident (batch #4650, attributed to Trunk).
    let trunk_batch_log = logs
        .iter()
        .find(|r| r["label"].as_str() == Some("trunk"))
        .expect("trunk-attributed failed batch");
    let trunk_batch_num = trunk_batch_log["number"].as_u64().unwrap();
    let trunk_batch = &fixture.batches[&trunk_batch_num];
    assert_eq!(trunk_batch.ratchet_broken_at_open, Some(true));
    assert!(!trunk_batch.members.is_empty());

    let wait_incident = decide_next_step(&ChangeState {
        incident_open: true,
        queued: true,
        ..base_state(15_000)
    });
    assert_eq!(wait_incident.step, NextStep::Wait);
    assert_eq!(wait_incident.reason_code, "open_incident");
    assert_eq!(wait_incident.actor, Actor::None);
    assert!(wait_incident.do_not_push);

    // 2. Recorded repair PR (4581 / 4894) that closes an active incident -> Decide + do_not_push.
    let repair_prs: Vec<u64> = fixture
        .main_commits
        .windows(2)
        .enumerate()
        .filter(|(i, _)| {
            evaluated[*i].2.health == TrunkHealth::Broken
                && evaluated[*i + 1].2.health == TrunkHealth::Working
        })
        .map(|(_, pair)| pair[1].landing_pr)
        .collect();
    assert_eq!(repair_prs, vec![4581, 4894]);

    let decide_repair = decide_next_step(&ChangeState {
        incident_open: true,
        repairs_open_incident: true,
        queued: true,
        ..base_state(10_000)
    });
    assert_eq!(decide_repair.step, NextStep::Decide);
    assert_eq!(decide_repair.reason_code, "repairs_open_incident");
    assert_eq!(decide_repair.actor, Actor::Maintainer);
    assert!(decide_repair.do_not_push);

    // 3. Change failing its own compile check during an active incident (e.g. batch #4939) -> Repair.
    let own_fail_during_incident = logs
        .iter()
        .find(|r| {
            r["ratchet_broken_at_open"].as_bool() == Some(true)
                && r["label"].as_str() == Some("unknown")
        })
        .expect("non-trunk failure during broken trunk window");
    assert!(own_fail_during_incident["number"].as_u64().is_some());

    let repair_own = decide_next_step(&ChangeState {
        incident_open: true,
        own_check_failed_while_trunk_passes: true,
        queued: true,
        ..base_state(5_000)
    });
    assert_eq!(repair_own.step, NextStep::Repair);
    assert_eq!(repair_own.reason_code, "own_check_failed");
    assert_eq!(repair_own.actor, Actor::Agent);
    assert!(!repair_own.do_not_push);

    // 4. Open PR with a recorded conflict against an intact trunk -> Repair (not do_not_push).
    let intact_conflict = fixture
        .conflicts
        .iter()
        .find(|c| {
            c.breaker_at.is_some()
                && fixture
                    .active_main_at(c.reported_at)
                    .is_some_and(|m| !m.ratchet_broken)
        })
        .expect("conflict during intact trunk window");
    assert!(intact_conflict.number > 0);

    let repair_conflict = decide_next_step(&ChangeState {
        incident_open: false,
        conflicts_with_trunk: true,
        queued: false,
        ..base_state(20_000)
    });
    assert_eq!(repair_conflict.step, NextStep::Repair);
    assert_eq!(repair_conflict.reason_code, "conflicts_with_trunk");
    assert_eq!(repair_conflict.actor, Actor::Agent);
    assert!(!repair_conflict.do_not_push);

    // 5. Queued change during an intact trunk window -> Wait + do_not_push.
    let intact_batch = fixture
        .batches
        .values()
        .find(|b| b.ratchet_broken_at_open == Some(false) && !b.members.is_empty())
        .expect("queued batch during intact trunk");
    assert!(intact_batch.number > 0);

    let wait_queued = decide_next_step(&ChangeState {
        incident_open: false,
        queued: true,
        ..base_state(3_000)
    });
    assert_eq!(wait_queued.step, NextStep::Wait);
    assert_eq!(wait_queued.reason_code, "queued_or_running");
    assert_eq!(wait_queued.actor, Actor::None);
    assert!(wait_queued.do_not_push);

    // 6. Predictable sibling conflict during an intact trunk window -> Wait + do_not_push.
    assert!(intact_conflict.predictable);
    let wait_sibling = decide_next_step(&ChangeState {
        incident_open: false,
        conflicts_with_change_ahead: true,
        queued: true,
        ..base_state(4_000)
    });
    assert_eq!(wait_sibling.step, NextStep::Wait);
    assert_eq!(wait_sibling.reason_code, "queued_sibling_conflict");
    assert_eq!(wait_sibling.actor, Actor::None);
    assert!(wait_sibling.do_not_push);

    // 7. Unqueued change needing maintainer review/policy decision during intact trunk -> Decide.
    let decide_review = decide_next_step(&ChangeState {
        incident_open: false,
        needs_decision: true,
        queued: false,
        ..base_state(2_000)
    });
    assert_eq!(decide_review.step, NextStep::Decide);
    assert_eq!(decide_review.reason_code, "needs_decision");
    assert_eq!(decide_review.actor, Actor::Maintainer);
    assert!(!decide_review.do_not_push);
}
