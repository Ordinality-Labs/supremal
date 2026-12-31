use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::report::{
    CONCURRENT_WAIT_CAVEAT, DEFAULT_DATA_LIMITS, DateWindow, GroupSummary, LandingRecord, TimeSpan,
    UnmergedChangeKind, UnmergedChangeRecord, build_landing_report, compute_detailed_breakdown,
    compute_trunk_metrics, compute_unmerged_summaries, compute_verified_landing_metrics,
    compute_volume_metrics, compute_waiting_breakdown, days_hundredths, evaluate_d2,
    filter_landings, filter_unmerged, hours_tenths, hundredths_parts, merge_spans,
    secs_to_tenths_of_minute, tenths_parts,
};
use forge_store::{Observation, RecordKind, SqliteStore};
use serde_json::{Number, Value, json};

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, gzip, redact_secrets};

const REQUIRED_CHECKS: [&str; 5] = [
    "check (linux)",
    "check (windows)",
    "check (macos apple silicon)",
    "Gitleaks secret scan",
    "Privacy & hygiene guard",
];

const BAD_CONCLUSIONS: [&str; 2] = ["FAILURE", "TIMED_OUT"];

pub(super) struct ReportArgs<'a> {
    pub json: bool,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub db: Option<&'a str>,
    pub fixture: Option<&'a str>,
}

pub(super) fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup report landing [--from ISO-8601] [--to ISO-8601] [--db PATH | --fixture PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(args: ReportArgs<'_>) -> ExitCode {
    if args.db.is_some() && args.fixture.is_some() {
        return report_error(
            args.json,
            "cannot specify both --db and --fixture",
            EXIT_USAGE,
        );
    }

    let from_secs = match args.from {
        Some(raw) => match parse_iso_utc(raw, false) {
            Ok(ts) => Some(ts),
            Err(msg) => {
                return report_error(
                    args.json,
                    &format!("invalid --from value '{}': {msg}", redact_secrets(raw)),
                    EXIT_USAGE,
                );
            }
        },
        None => None,
    };

    let to_secs = match args.to {
        Some(raw) => match parse_iso_utc(raw, true) {
            Ok(ts) => Some(ts),
            Err(msg) => {
                return report_error(
                    args.json,
                    &format!("invalid --to value '{}': {msg}", redact_secrets(raw)),
                    EXIT_USAGE,
                );
            }
        },
        None => None,
    };

    if let (Some(f), Some(t)) = (from_secs, to_secs)
        && f > t
    {
        return report_error(
            args.json,
            "--from must be earlier than or equal to --to",
            EXIT_USAGE,
        );
    }

    let window = DateWindow { from_secs, to_secs };

    let dataset = if let Some(fixture_path) = args.fixture {
        match load_fixture(Path::new(fixture_path), window) {
            Ok(ds) => ds,
            Err(err) => return report_error(args.json, &err.message, err.exit_code),
        }
    } else if let Some(db_path) = args.db {
        match load_store(Path::new(db_path), window) {
            Ok(ds) => ds,
            Err(err) => return report_error(args.json, &err.message, err.exit_code),
        }
    } else {
        let default_db = Path::new(".supremal/forge.db");
        if default_db.exists() {
            match load_store(default_db, window) {
                Ok(ds) => ds,
                Err(err) => return report_error(args.json, &err.message, err.exit_code),
            }
        } else {
            NormalizedDataset::empty(window)
        }
    };

    emit_report(args.json, &dataset);
    ExitCode::from(EXIT_OK)
}

struct LoadError {
    message: String,
    exit_code: u8,
}

impl LoadError {
    fn unreadable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            exit_code: EXIT_UNREADABLE,
        }
    }
}

struct NormalizedDataset {
    has_observations: bool,
    landings: Vec<LandingRecord>,
    unmerged: Vec<UnmergedChangeRecord>,
    ratchet_spans: Vec<TimeSpan>,
    red_spans: Vec<TimeSpan>,
    either_spans: Vec<TimeSpan>,
    effective_start_secs: Option<u64>,
    effective_end_secs: Option<u64>,
    main_start_secs: u64,
    main_end_secs: u64,
    main_commits: usize,
    queue_batches: usize,
    failed_queue_batches: usize,
    reviews_seen: usize,
}

impl NormalizedDataset {
    fn empty(window: DateWindow) -> Self {
        Self {
            has_observations: false,
            landings: Vec::new(),
            unmerged: Vec::new(),
            ratchet_spans: Vec::new(),
            red_spans: Vec::new(),
            either_spans: Vec::new(),
            effective_start_secs: window.from_secs,
            effective_end_secs: window.to_secs,
            main_start_secs: 0,
            main_end_secs: 0,
            main_commits: 0,
            queue_batches: 0,
            failed_queue_batches: 0,
            reviews_seen: 0,
        }
    }
}

fn load_fixture(path: &Path, window: DateWindow) -> Result<NormalizedDataset, LoadError> {
    let file_path = resolve_fixture_file(path)?;
    let raw = fs::read(&file_path).map_err(|_| {
        LoadError::unreadable(format!(
            "cannot read fixture: {}",
            redact_secrets(&file_path.display().to_string())
        ))
    })?;

    let is_gzip = raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
    let bytes = if is_gzip {
        gzip::decompress(&raw)
            .map_err(|reason| LoadError::unreadable(format!("invalid gzip fixture: {reason}")))?
    } else {
        raw
    };

    let text = String::from_utf8(bytes)
        .map_err(|_| LoadError::unreadable("fixture is not valid UTF-8"))?;

    let mut events = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed).map_err(|err| {
            LoadError::unreadable(format!(
                "invalid JSON in fixture at line {}: {}",
                line_no + 1,
                redact_secrets(&err.to_string())
            ))
        })?;
        events.push(value);
    }

    Ok(project_event_stream(&events, window))
}

fn resolve_fixture_file(path: &Path) -> Result<PathBuf, LoadError> {
    if path.is_dir() {
        let gz = path.join("events.jsonl.gz");
        if gz.is_file() {
            return Ok(gz);
        }
        let plain = path.join("events.jsonl");
        if plain.is_file() {
            return Ok(plain);
        }
        return Err(LoadError::unreadable(format!(
            "fixture directory missing events.jsonl.gz or events.jsonl: {}",
            redact_secrets(&path.display().to_string())
        )));
    }
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    Err(LoadError::unreadable(format!(
        "cannot read fixture: {}",
        redact_secrets(&path.display().to_string())
    )))
}

fn load_store(path: &Path, window: DateWindow) -> Result<NormalizedDataset, LoadError> {
    if !path.is_file() {
        return Err(LoadError::unreadable(format!(
            "cannot open store read-only: {}",
            redact_secrets(&path.display().to_string())
        )));
    }
    let store = SqliteStore::open_readonly(path).map_err(|err| {
        LoadError::unreadable(format!(
            "cannot open store read-only: {}",
            redact_secrets(&err.to_string())
        ))
    })?;

    let landing_views = store
        .list_view_records(RecordKind::Landing)
        .map_err(|err| {
            LoadError::unreadable(format!(
                "cannot read landing views: {}",
                redact_secrets(&err.to_string())
            ))
        })?;
    if !landing_views.is_empty() {
        let mut payloads = Vec::with_capacity(landing_views.len());
        for rec in &landing_views {
            let value: Value = serde_json::from_str(&rec.payload).map_err(|err| {
                LoadError::unreadable(format!(
                    "invalid landing view payload: {}",
                    redact_secrets(&err.to_string())
                ))
            })?;
            payloads.push((value, 0_u64));
        }
        return Ok(project_direct_records(&payloads, window));
    }

    let observations = store.list_observations().map_err(|err| {
        LoadError::unreadable(format!(
            "cannot read observations: {}",
            redact_secrets(&err.to_string())
        ))
    })?;
    if observations.is_empty() {
        return Ok(NormalizedDataset::empty(window));
    }

    project_observations(&observations, window)
}

fn project_observations(
    observations: &[Observation],
    window: DateWindow,
) -> Result<NormalizedDataset, LoadError> {
    let mut events = Vec::new();
    let mut direct = Vec::new();

    for obs in observations {
        let Ok(mut value) = serde_json::from_str::<Value>(&obs.payload) else {
            continue;
        };
        let fallback_secs = u64::try_from(obs.occurred_at_ms.max(0) / 1_000).unwrap_or(0);
        if value.get("kind").and_then(Value::as_str).is_some() {
            if value.get("timestamp_ms").is_none()
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert("timestamp_ms".to_owned(), json!(obs.occurred_at_ms));
            }
            events.push(value);
        } else {
            direct.push((value, fallback_secs));
        }
    }

    if !events.is_empty() {
        Ok(project_event_stream(&events, window))
    } else if !direct.is_empty() {
        Ok(project_direct_records(&direct, window))
    } else {
        Ok(NormalizedDataset::empty(window))
    }
}

fn project_direct_records(records: &[(Value, u64)], window: DateWindow) -> NormalizedDataset {
    let mut all_landings = Vec::new();
    let mut all_unmerged = Vec::new();
    let mut ratchet_spans = Vec::new();
    let mut red_spans = Vec::new();
    let mut min_ts = u64::MAX;
    let mut max_ts = 0_u64;

    let mut observe_ts = |ts: u64| {
        if ts > 0 {
            min_ts = min_ts.min(ts);
            max_ts = max_ts.max(ts);
        }
    };

    for (val, fallback_secs) in records {
        if let Some(span_kind) = val.get("trunk_span").and_then(Value::as_str) {
            if let (Some(start), Some(end)) = (
                parse_ts_field(val, "start_secs", "start_at"),
                parse_ts_field(val, "end_secs", "end_at"),
            ) {
                observe_ts(start);
                observe_ts(end);
                let span = TimeSpan::new(start, end);
                if span_kind == "ratchet" {
                    ratchet_spans.push(span);
                } else if span_kind == "linux_gate" || span_kind == "red" {
                    red_spans.push(span);
                }
            }
            continue;
        }

        let state = val
            .get("state")
            .or_else(|| val.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("merged");
        let opened_at = parse_ts_field(val, "opened_at_secs", "opened_at")
            .or_else(|| parse_ts_field(val, "created_at_secs", "created_at"))
            .unwrap_or(*fallback_secs);
        observe_ts(opened_at);

        match state {
            "open" => {
                all_unmerged.push(UnmergedChangeRecord {
                    kind: UnmergedChangeKind::Open,
                    opened_at_secs: opened_at,
                    closed_at_secs: None,
                });
            }
            "abandoned" | "closed" | "closed_unmerged" => {
                let closed_at = parse_ts_field(val, "closed_at_secs", "closed_at")
                    .or(Some(*fallback_secs).filter(|&t| t > 0));
                if let Some(c) = closed_at {
                    observe_ts(c);
                }
                all_unmerged.push(UnmergedChangeRecord {
                    kind: UnmergedChangeKind::Abandoned,
                    opened_at_secs: opened_at,
                    closed_at_secs: closed_at,
                });
            }
            _ => {
                let landed_at = parse_ts_field(val, "landed_at_secs", "landed_at")
                    .or_else(|| parse_ts_field(val, "merged_at_secs", "merged_at"))
                    .unwrap_or(*fallback_secs);
                let first_green_at = parse_ts_field(val, "first_green_at_secs", "first_green_at");
                let ratchet_verified_at =
                    parse_ts_field(val, "ratchet_verified_at_secs", "ratchet_verified_at");
                let strict_verified_at =
                    parse_ts_field(val, "strict_verified_at_secs", "strict_verified_at");
                observe_ts(landed_at);
                if let Some(v) = ratchet_verified_at {
                    observe_ts(v);
                }
                if let Some(v) = strict_verified_at {
                    observe_ts(v);
                }
                all_landings.push(LandingRecord {
                    opened_at_secs: opened_at,
                    first_green_at_secs: first_green_at,
                    landed_at_secs: landed_at,
                    ratchet_verified_at_secs: ratchet_verified_at,
                    strict_verified_at_secs: strict_verified_at,
                    queue_wall_secs: val
                        .get("queue_wall_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    batch_ci_wall_secs: val
                        .get("batch_ci_wall_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    batch_ci_job_secs: val
                        .get("batch_ci_job_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    repair_secs: val.get("repair_secs").and_then(Value::as_u64).unwrap_or(0),
                });
            }
        }
    }

    if all_landings.is_empty() && all_unmerged.is_empty() {
        return NormalizedDataset::empty(window);
    }

    let mut filtered_landings_buf = vec![
        LandingRecord {
            opened_at_secs: 0,
            first_green_at_secs: None,
            landed_at_secs: 0,
            ratchet_verified_at_secs: None,
            strict_verified_at_secs: None,
            queue_wall_secs: 0,
            batch_ci_wall_secs: 0,
            batch_ci_job_secs: 0,
            repair_secs: 0,
        };
        all_landings.len()
    ];
    let landings = filter_landings(&all_landings, window, &mut filtered_landings_buf).to_vec();

    let mut filtered_unmerged_buf = vec![
        UnmergedChangeRecord {
            kind: UnmergedChangeKind::Open,
            opened_at_secs: 0,
            closed_at_secs: None,
        };
        all_unmerged.len()
    ];
    let unmerged = filter_unmerged(&all_unmerged, window, &mut filtered_unmerged_buf).to_vec();

    let mut either_spans = Vec::with_capacity(ratchet_spans.len() + red_spans.len());
    either_spans.extend_from_slice(&ratchet_spans);
    either_spans.extend_from_slice(&red_spans);
    let r_len = merge_spans(&mut ratchet_spans);
    ratchet_spans.truncate(r_len);
    let red_len = merge_spans(&mut red_spans);
    red_spans.truncate(red_len);
    let e_len = merge_spans(&mut either_spans);
    either_spans.truncate(e_len);

    let effective_start = window
        .from_secs
        .or_else(|| (min_ts != u64::MAX).then_some(min_ts));
    let effective_end = window.to_secs.or_else(|| (max_ts > 0).then_some(max_ts));
    let main_start = effective_start.unwrap_or(0);
    let main_end = effective_end.unwrap_or(main_start);

    NormalizedDataset {
        has_observations: true,
        landings,
        unmerged,
        ratchet_spans,
        red_spans,
        either_spans,
        effective_start_secs: effective_start,
        effective_end_secs: effective_end,
        main_start_secs: main_start,
        main_end_secs: main_end,
        main_commits: 0,
        queue_batches: 0,
        failed_queue_batches: 0,
        reviews_seen: 0,
    }
}

struct MainEvent {
    at: u64,
    oid: String,
    landing_pr: Option<u64>,
    ratchet_broken: bool,
}

struct BatchCheck {
    at: u64,
    name: String,
    conclusion: String,
    started_at: Option<u64>,
    completed_at: Option<u64>,
}

struct BatchState {
    opened: u64,
    members: Vec<u64>,
    checks: Vec<BatchCheck>,
}

struct PrCheck {
    name: String,
    conclusion: String,
    completed_at: u64,
}

struct PrState {
    number: u64,
    opened: u64,
    landed: Option<u64>,
    closed: Option<u64>,
    revisions: BTreeMap<u64, u64>,
    checks: HashMap<u64, Vec<PrCheck>>,
}

fn first_green(pr: &PrState, stop_cap: u64) -> Option<u64> {
    for (&index, &start) in &pr.revisions {
        let stop = pr
            .revisions
            .get(&(index + 1))
            .copied()
            .map_or(stop_cap, |next_start| stop_cap.min(next_start));
        let mut latest: HashMap<&str, &PrCheck> = HashMap::new();
        if let Some(checks) = pr.checks.get(&index) {
            for check in checks {
                let done = check.completed_at;
                if done <= stop
                    && latest
                        .get(check.name.as_str())
                        .is_none_or(|prev| done > prev.completed_at)
                {
                    latest.insert(check.name.as_str(), check);
                }
            }
        }
        if REQUIRED_CHECKS
            .iter()
            .all(|name| latest.get(name).is_some_and(|c| c.conclusion == "SUCCESS"))
        {
            let done = latest.values().map(|c| c.completed_at).max().unwrap_or(0);
            if done >= start {
                return Some(done);
            }
        }
    }
    None
}

fn first_verified_after(
    pr_number: u64,
    landed_at: u64,
    main_events: &[MainEvent],
    linux_gate: &HashMap<String, String>,
    require_linux_gate_success: bool,
) -> Option<u64> {
    for ev in main_events {
        if ev.at < landed_at && ev.landing_pr != Some(pr_number) {
            continue;
        }
        if ev.ratchet_broken {
            continue;
        }
        if require_linux_gate_success
            && linux_gate.get(&ev.oid).map(String::as_str) != Some("SUCCESS")
        {
            continue;
        }
        return Some(ev.at.max(landed_at));
    }
    None
}

fn build_trunk_spans(
    main_events: &[MainEvent],
    linux_gate: &HashMap<String, String>,
    window_end: u64,
) -> (Vec<TimeSpan>, Vec<TimeSpan>, Vec<TimeSpan>) {
    if main_events.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let mut ratchet_spans: Vec<TimeSpan> = Vec::new();
    for (i, ev) in main_events.iter().enumerate() {
        if ev.ratchet_broken {
            let stop = main_events
                .get(i + 1)
                .map_or(window_end, |next| next.at)
                .max(ev.at);
            if let Some(last) = ratchet_spans.last_mut()
                && last.end_secs == ev.at
            {
                last.end_secs = stop;
            } else {
                ratchet_spans.push(TimeSpan::new(ev.at, stop));
            }
        }
    }

    let gate_points: Vec<(u64, &str)> = main_events
        .iter()
        .filter_map(|ev| {
            let verdict = linux_gate.get(&ev.oid).map(String::as_str)?;
            matches!(verdict, "SUCCESS" | "FAILURE").then_some((ev.at, verdict))
        })
        .collect();
    let mut red_spans: Vec<TimeSpan> = Vec::new();
    for (i, &(at, verdict)) in gate_points.iter().enumerate() {
        if verdict == "FAILURE" {
            let stop = gate_points
                .get(i + 1)
                .map_or(window_end, |&(next_at, _)| next_at)
                .max(at);
            red_spans.push(TimeSpan::new(at, stop));
        }
    }

    let mut either_spans = Vec::with_capacity(ratchet_spans.len() + red_spans.len());
    either_spans.extend_from_slice(&ratchet_spans);
    either_spans.extend_from_slice(&red_spans);
    let merged_len = merge_spans(&mut either_spans);
    either_spans.truncate(merged_len);

    (ratchet_spans, red_spans, either_spans)
}

fn project_event_stream(events: &[Value], window: DateWindow) -> NormalizedDataset {
    let mut main_events: Vec<MainEvent> = Vec::new();
    let mut linux_gate: HashMap<String, String> = HashMap::new();
    let mut batches: HashMap<u64, BatchState> = HashMap::new();
    let mut prs: BTreeMap<u64, PrState> = BTreeMap::new();
    let mut conflicts_by_pr: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut reviews_seen = 0_usize;
    let mut last_recorded_ts = 0_u64;

    for ev in events {
        let Some(kind) = ev.get("kind").and_then(Value::as_str) else {
            continue;
        };
        let at = ev
            .get("timestamp_ms")
            .and_then(Value::as_u64)
            .map_or(0, |ms| ms / 1_000);
        last_recorded_ts = at;
        if let Some(to_secs) = window.to_secs
            && at > to_secs
            && kind != "linux_gate_snapshot"
        {
            continue;
        }
        match kind {
            "main" => {
                main_events.push(MainEvent {
                    at,
                    oid: ev
                        .get("oid")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    landing_pr: ev.get("landing_pr").and_then(Value::as_u64),
                    ratchet_broken: ev
                        .get("ratchet_broken")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }
            "linux_gate_snapshot" => {
                if let Some(verdicts) = ev.get("verdicts").and_then(Value::as_object) {
                    linux_gate.clear();
                    for (oid, verdict) in verdicts {
                        if let Some(v) = verdict.as_str() {
                            linux_gate.insert(oid.clone(), v.to_owned());
                        }
                    }
                }
            }
            "batch_opened" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64) {
                    let members = ev
                        .get("members")
                        .and_then(Value::as_array)
                        .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                        .unwrap_or_default();
                    batches.insert(
                        num,
                        BatchState {
                            opened: at,
                            members,
                            checks: Vec::new(),
                        },
                    );
                }
            }
            "batch_check" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64)
                    && let Some(batch) = batches.get_mut(&num)
                {
                    batch.checks.push(BatchCheck {
                        at,
                        name: ev
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        conclusion: ev
                            .get("conclusion")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        started_at: ev.get("started_at").and_then(Value::as_u64),
                        completed_at: ev.get("completed_at").and_then(Value::as_u64),
                    });
                }
            }
            "pr_opened" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64) {
                    prs.insert(
                        num,
                        PrState {
                            number: num,
                            opened: at,
                            landed: None,
                            closed: None,
                            revisions: BTreeMap::new(),
                            checks: HashMap::new(),
                        },
                    );
                }
            }
            "revision" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64)
                    && let Some(pr) = prs.get_mut(&num)
                    && let (Some(idx), Some(committed_at)) = (
                        ev.get("index").and_then(Value::as_u64),
                        ev.get("committed_at").and_then(Value::as_u64),
                    )
                {
                    pr.revisions.insert(idx, committed_at);
                }
            }
            "pr_check" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64)
                    && let Some(pr) = prs.get_mut(&num)
                    && let Some(idx) = ev.get("index").and_then(Value::as_u64)
                {
                    pr.checks.entry(idx).or_default().push(PrCheck {
                        name: ev
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        conclusion: ev
                            .get("conclusion")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        completed_at: ev.get("completed_at").and_then(Value::as_u64).unwrap_or(at),
                    });
                }
            }
            "pr_landed" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64)
                    && let Some(pr) = prs.get_mut(&num)
                {
                    pr.landed = Some(at);
                }
            }
            "pr_closed" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64)
                    && let Some(pr) = prs.get_mut(&num)
                {
                    pr.closed = Some(at);
                }
            }
            "conflict_replay" => {
                if let Some(num) = ev.get("number").and_then(Value::as_u64) {
                    let reported_at = ev.get("reported_at").and_then(Value::as_u64).unwrap_or(at);
                    conflicts_by_pr.entry(num).or_default().push(reported_at);
                }
            }
            "pr_review" => reviews_seen += 1,
            _ => {}
        }
    }

    if (prs.is_empty() && main_events.is_empty())
        || window.from_secs.is_some_and(|f| f > last_recorded_ts)
    {
        return NormalizedDataset::empty(window);
    }

    let effective_end = window.to_secs.unwrap_or(last_recorded_ts);
    let effective_start = window.from_secs.unwrap_or_else(|| {
        main_events
            .first()
            .map(|e| e.at)
            .or_else(|| prs.values().map(|p| p.opened).min())
            .unwrap_or(0)
    });

    let (ratchet_spans, red_spans, either_spans) =
        build_trunk_spans(&main_events, &linux_gate, effective_end);

    let mut batches_by_pr: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut ran_batches = 0_usize;
    let mut failed_batches: BTreeSet<u64> = BTreeSet::new();
    for (&batch_num, batch) in &batches {
        for &member in &batch.members {
            batches_by_pr.entry(member).or_default().push(batch_num);
        }
        if !window.contains(batch.opened) {
            continue;
        }
        if !batch.checks.is_empty() {
            ran_batches += 1;
            if batch
                .checks
                .iter()
                .any(|c| BAD_CONCLUSIONS.contains(&c.conclusion.as_str()))
            {
                failed_batches.insert(batch_num);
            }
        }
    }

    let mut all_landings = Vec::new();
    let mut all_unmerged = Vec::new();

    for pr in prs.values() {
        if let Some(landed_at) = pr.landed {
            let opened_at = pr.opened;
            let green = first_green(pr, landed_at);
            let ratchet_verified =
                first_verified_after(pr.number, landed_at, &main_events, &linux_gate, false);
            let strict_verified =
                first_verified_after(pr.number, landed_at, &main_events, &linux_gate, true);

            let mut pr_batch_spans = Vec::new();
            let mut pr_ci_spans = Vec::new();
            let mut pr_ci_jobs = 0_u64;
            if let Some(batch_ids) = batches_by_pr.get(&pr.number) {
                for batch_id in batch_ids {
                    if let Some(batch) = batches.get(batch_id) {
                        if batch.checks.is_empty() {
                            continue;
                        }
                        let end_b = batch
                            .checks
                            .iter()
                            .map(|c| c.completed_at.unwrap_or(c.at))
                            .max()
                            .unwrap_or(batch.opened);
                        pr_batch_spans.push(TimeSpan::new(batch.opened, end_b.max(batch.opened)));
                        for check in &batch.checks {
                            if let (Some(started), Some(completed)) =
                                (check.started_at, check.completed_at)
                                && completed >= started
                                && check.conclusion != "SKIPPED"
                                && !check.name.starts_with("Mergify")
                            {
                                pr_ci_spans.push(TimeSpan::new(started, completed));
                                pr_ci_jobs = pr_ci_jobs.saturating_add(completed - started);
                            }
                        }
                    }
                }
            }
            let batch_len = merge_spans(&mut pr_batch_spans);
            let queue_wall_secs = forge_core::report::total_span_secs(&pr_batch_spans[..batch_len]);
            let ci_len = merge_spans(&mut pr_ci_spans);
            let batch_ci_wall_secs = forge_core::report::total_span_secs(&pr_ci_spans[..ci_len]);

            let mut rev_times: Vec<u64> = pr.revisions.values().copied().collect();
            rev_times.sort_unstable();
            let repair_secs = if rev_times.len() > 1 {
                let mut min_anchor: Option<u64> = None;
                if let Some(conflicts) = conflicts_by_pr.get(&pr.number) {
                    for &t in conflicts {
                        if t >= opened_at && t <= landed_at {
                            min_anchor = Some(min_anchor.map_or(t, |cur| cur.min(t)));
                        }
                    }
                }
                if let Some(g) = green {
                    min_anchor = Some(min_anchor.map_or(g, |cur| cur.min(g)));
                }
                if let Some(repair_start) = min_anchor {
                    let repair_end = (*rev_times.last().unwrap_or(&repair_start)).max(repair_start);
                    repair_end.min(landed_at).saturating_sub(repair_start)
                } else {
                    0
                }
            } else {
                0
            };

            all_landings.push(LandingRecord {
                opened_at_secs: opened_at,
                first_green_at_secs: green,
                landed_at_secs: landed_at,
                ratchet_verified_at_secs: ratchet_verified,
                strict_verified_at_secs: strict_verified,
                queue_wall_secs,
                batch_ci_wall_secs,
                batch_ci_job_secs: pr_ci_jobs,
                repair_secs,
            });
        } else if let Some(closed_at) = pr.closed {
            all_unmerged.push(UnmergedChangeRecord {
                kind: UnmergedChangeKind::Abandoned,
                opened_at_secs: pr.opened,
                closed_at_secs: Some(closed_at),
            });
        } else {
            all_unmerged.push(UnmergedChangeRecord {
                kind: UnmergedChangeKind::Open,
                opened_at_secs: pr.opened,
                closed_at_secs: None,
            });
        }
    }

    let mut landing_buf = vec![
        LandingRecord {
            opened_at_secs: 0,
            first_green_at_secs: None,
            landed_at_secs: 0,
            ratchet_verified_at_secs: None,
            strict_verified_at_secs: None,
            queue_wall_secs: 0,
            batch_ci_wall_secs: 0,
            batch_ci_job_secs: 0,
            repair_secs: 0,
        };
        all_landings.len()
    ];
    let landings = filter_landings(&all_landings, window, &mut landing_buf).to_vec();

    let mut unmerged_buf = vec![
        UnmergedChangeRecord {
            kind: UnmergedChangeKind::Open,
            opened_at_secs: 0,
            closed_at_secs: None,
        };
        all_unmerged.len()
    ];
    let unmerged = filter_unmerged(&all_unmerged, window, &mut unmerged_buf).to_vec();

    let main_commits = main_events.iter().filter(|e| window.contains(e.at)).count();
    let main_start_secs = main_events
        .first()
        .map_or(effective_start, |first| effective_start.max(first.at));
    let main_end_secs =
        if window.from_secs.is_some() || window.to_secs.is_some() || main_events.is_empty() {
            effective_end
        } else {
            main_events.last().map_or(effective_end, |last| last.at)
        };

    NormalizedDataset {
        has_observations: true,
        landings,
        unmerged,
        ratchet_spans,
        red_spans,
        either_spans,
        effective_start_secs: Some(effective_start),
        effective_end_secs: Some(effective_end),
        main_start_secs,
        main_end_secs,
        main_commits,
        queue_batches: ran_batches,
        failed_queue_batches: failed_batches.len(),
        reviews_seen,
    }
}

fn emit_report(json_mode: bool, ds: &NormalizedDataset) {
    let scratch_len = ds.landings.len().max(ds.unmerged.len()).max(1);
    let mut scratch = vec![0_u64; scratch_len];

    let verified = compute_verified_landing_metrics(&ds.landings, &mut scratch);
    let detailed = compute_detailed_breakdown(
        &ds.landings,
        &ds.ratchet_spans,
        &ds.either_spans,
        &mut scratch,
    );
    let waiting = compute_waiting_breakdown(&ds.landings, &ds.either_spans);
    let effective_end = ds.effective_end_secs.unwrap_or(0);
    let (open_sum, abandoned_sum) =
        compute_unmerged_summaries(&ds.unmerged, effective_end, &mut scratch);
    let landing_report = build_landing_report(
        verified.publication_to_merge,
        open_sum,
        abandoned_sum,
        waiting,
    );

    let window_span_secs = match (ds.effective_start_secs, ds.effective_end_secs) {
        (Some(start), Some(end)) => end.saturating_sub(start).max(1),
        _ => 0,
    };
    let volume = compute_volume_metrics(
        &ds.landings,
        window_span_secs,
        ds.queue_batches,
        ds.failed_queue_batches,
    );
    let trunk = compute_trunk_metrics(
        &ds.ratchet_spans,
        &ds.red_spans,
        &ds.either_spans,
        ds.main_start_secs,
        ds.main_end_secs,
    );
    let d2 = evaluate_d2(
        verified.first_green_to_merge,
        volume.landings_per_day_window_tenths,
    );

    if json_mode {
        let data = json!({
            "merged": group_summary_json(landing_report.merged),
            "open": group_summary_json(landing_report.open),
            "abandoned": group_summary_json(landing_report.abandoned),
            "window": {
                "from": ds.effective_start_secs.map(format_iso_utc),
                "to": ds.effective_end_secs.map(format_iso_utc),
                "days": hundredths_json(days_hundredths(window_span_secs)),
                "main_commits": ds.main_commits,
                "main_span_hours": tenths_json(hours_tenths(trunk.main_span_secs)),
            },
            "volume": {
                "landed_prs": volume.landed_prs,
                "landings_per_day_window": tenths_json(volume.landings_per_day_window_tenths),
                "landings_per_day_active_span": tenths_json(volume.landings_per_day_active_span_tenths),
                "active_landing_span_days": hundredths_json(volume.active_landing_span_days_hundredths),
                "queue_batches": volume.queue_batches,
                "failed_queue_batches": volume.failed_queue_batches,
                "failed_batch_percent": volume.failed_batch_percent,
            },
            "trunk": {
                "ratchet_broken_percent": trunk.ratchet_broken_percent,
                "linux_gate_red_percent": trunk.linux_gate_red_percent,
                "either_broken_percent": trunk.either_broken_percent,
                "broken_but_not_red_hours": tenths_json(trunk.broken_but_not_red_hours_tenths),
            },
            "time_to_verified_landing": {
                "publication_to_merge": group_summary_json(verified.publication_to_merge),
                "publication_to_ratchet_verified": group_summary_json(verified.publication_to_ratchet_verified),
                "publication_to_strict_verified": group_summary_json(verified.publication_to_strict_verified),
                "first_green_to_merge": group_summary_json(verified.first_green_to_merge),
                "first_green_to_ratchet_verified": group_summary_json(verified.first_green_to_ratchet_verified),
                "unverified_at_end_ratchet": verified.unverified_at_end_ratchet,
                "unverified_at_end_strict": verified.unverified_at_end_strict,
            },
            "breakdown": {
                "broken_trunk_secs": landing_report.breakdown.broken_trunk_secs,
                "queue_secs": landing_report.breakdown.queue_secs,
                "ci_secs": landing_report.breakdown.ci_secs,
                "repair_secs": landing_report.breakdown.repair_secs,
                "review_secs": landing_report.breakdown.review_secs,
                "broken_trunk_ratchet_total": group_summary_json(detailed.broken_trunk_ratchet_total),
                "broken_trunk_either_total": group_summary_json(detailed.broken_trunk_either_total),
                "broken_trunk_ratchet_after_green": group_summary_json(detailed.broken_trunk_ratchet_after_green),
                "broken_trunk_either_after_green": group_summary_json(detailed.broken_trunk_either_after_green),
                "broken_trunk_ratchet_share_of_green_to_merge_percent": detailed.broken_trunk_ratchet_share_of_green_to_merge_percent,
                "broken_trunk_either_share_of_green_to_merge_percent": detailed.broken_trunk_either_share_of_green_to_merge_percent,
                "queue_wall_time": group_summary_json(detailed.queue_wall_time),
                "batch_ci_wall_time": group_summary_json(detailed.batch_ci_wall_time),
                "batch_ci_job_time": group_summary_json(detailed.batch_ci_job_time),
                "repair_post_anchor": group_summary_json(detailed.repair_post_anchor),
                "review_events": ds.reviews_seen,
            },
            "largest_cause": landing_report.largest_cause.as_str(),
            "d2_evaluation": {
                "target_median_green_to_merge_minutes": tenths_json(d2.target_median_green_to_merge_tenths),
                "target_landings_per_day": tenths_json(d2.target_landings_per_day_tenths),
                "measured_median_green_to_merge_minutes": d2.measured_median_green_to_merge_tenths.map(tenths_json),
                "measured_landings_per_day_window": tenths_json(d2.measured_landings_per_day_window_tenths),
                "meets_time_target": d2.meets_time_target,
                "meets_volume_target": d2.meets_volume_target,
                "meets_d2": d2.meets_d2,
            },
            "caveat": landing_report.caveat,
            "data_limits": DEFAULT_DATA_LIMITS,
        });
        emit_json("report landing", true, &data.to_string());
    } else if !ds.has_observations {
        println!("Landing report: no observations recorded yet.");
        println!("  largest_cause: {}", landing_report.largest_cause.as_str());
        println!("  caveat: {CONCURRENT_WAIT_CAVEAT}");
        println!(
            "  limits: agent start time unknown; commit times stand in for push times; review timing unmeasured when absent."
        );
    } else {
        let from_str = ds
            .effective_start_secs
            .map_or_else(|| "none".to_owned(), format_iso_utc);
        let to_str = ds
            .effective_end_secs
            .map_or_else(|| "none".to_owned(), format_iso_utc);
        println!(
            "Landing report ({from_str} -> {to_str}, {} days, {} main commits)",
            fmt_hundredths(days_hundredths(window_span_secs)),
            ds.main_commits
        );
        println!(
            "  Landed PRs: {} ({}/day window, {}/day active span)",
            volume.landed_prs,
            fmt_tenths(volume.landings_per_day_window_tenths),
            fmt_tenths(volume.landings_per_day_active_span_tenths),
        );
        println!(
            "  Publication -> merge:            {}",
            fmt_group_summary(verified.publication_to_merge)
        );
        println!(
            "  Publication -> ratchet verified: {} (unverified: {})",
            fmt_group_summary(verified.publication_to_ratchet_verified),
            verified.unverified_at_end_ratchet
        );
        println!(
            "  Publication -> strict verified:  {} (unverified: {})",
            fmt_group_summary(verified.publication_to_strict_verified),
            verified.unverified_at_end_strict
        );
        println!(
            "  First green -> merge (D2):       {}",
            fmt_group_summary(verified.first_green_to_merge)
        );
        println!(
            "  First green -> ratchet verified: {}",
            fmt_group_summary(verified.first_green_to_ratchet_verified)
        );
        println!(
            "  Open changes:                    {}",
            fmt_group_summary(open_sum)
        );
        println!(
            "  Abandoned changes:               {}",
            fmt_group_summary(abandoned_sum)
        );
        println!("  largest_cause: {}", landing_report.largest_cause.as_str());
        println!(
            "  D2 target (<{}m at >={}/day): median {}m at {}/day -> {}",
            fmt_tenths(d2.target_median_green_to_merge_tenths),
            fmt_tenths(d2.target_landings_per_day_tenths),
            d2.measured_median_green_to_merge_tenths
                .map_or_else(|| "n/a".to_owned(), fmt_tenths),
            fmt_tenths(d2.measured_landings_per_day_window_tenths),
            if d2.meets_d2 { "PASS" } else { "FAIL" }
        );
        println!("  caveat: {}", landing_report.caveat);
        for limit in DEFAULT_DATA_LIMITS {
            println!("  limit: {limit}");
        }
    }
}

fn tenths_json(tenths: u64) -> Value {
    let (whole, frac) = tenths_parts(tenths);
    let num: Number = format!("{whole}.{frac}").parse().expect("valid decimal");
    Value::Number(num)
}

fn hundredths_json(hundredths: u64) -> Value {
    let (whole, frac) = hundredths_parts(hundredths);
    let num: Number = format!("{whole}.{frac:02}").parse().expect("valid decimal");
    Value::Number(num)
}

fn fmt_tenths(tenths: u64) -> String {
    let (whole, frac) = tenths_parts(tenths);
    format!("{whole}.{frac}")
}

fn fmt_hundredths(hundredths: u64) -> String {
    let (whole, frac) = hundredths_parts(hundredths);
    format!("{whole}.{frac:02}")
}

fn fmt_group_summary(summary: GroupSummary) -> String {
    if summary.count == 0 {
        return "n=0".to_owned();
    }
    let med = summary.median_secs.map_or_else(
        || "n/a".to_owned(),
        |s| fmt_tenths(secs_to_tenths_of_minute(s)),
    );
    let p90 = summary.p90_secs.map_or_else(
        || "n/a".to_owned(),
        |s| fmt_tenths(secs_to_tenths_of_minute(s)),
    );
    let max = summary.max_secs.map_or_else(
        || "n/a".to_owned(),
        |s| fmt_tenths(secs_to_tenths_of_minute(s)),
    );
    format!(
        "median {med}m, p90 {p90}m, max {max}m (n={})",
        summary.count
    )
}

fn group_summary_json(summary: GroupSummary) -> Value {
    json!({
        "count": summary.count,
        "median_minutes": summary.median_tenths_of_minute().map(tenths_json),
        "p90_minutes": summary.p90_tenths_of_minute().map(tenths_json),
        "max_minutes": summary.max_tenths_of_minute().map(tenths_json),
    })
}

fn report_error(json_mode: bool, message: &str, code: u8) -> ExitCode {
    let safe = redact_secrets(message);
    if json_mode {
        emit_json(
            "report landing",
            false,
            &json!({ "error": safe }).to_string(),
        );
    } else {
        eprintln!("{safe}");
    }
    ExitCode::from(code)
}

fn parse_ts_field(val: &Value, secs_key: &str, iso_key: &str) -> Option<u64> {
    if let Some(secs) = val.get(secs_key).and_then(Value::as_u64) {
        return Some(secs);
    }
    match val.get(iso_key) {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => parse_iso_utc(s, false).ok(),
        _ => None,
    }
}

/// Parse an ISO-8601 date (`YYYY-MM-DD`) or datetime (`YYYY-MM-DDTHH:MM:SS[Z|±HH:MM]`)
/// into UTC epoch seconds.
pub(super) fn parse_iso_utc(input: &str, end_of_day: bool) -> Result<u64, &'static str> {
    let s = input.trim();
    if s.len() < 10 {
        return Err("expected YYYY-MM-DD or ISO-8601 timestamp");
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err("expected YYYY-MM-DD date prefix");
    }
    let year: i64 = s[0..4].parse().map_err(|_| "invalid year")?;
    let month: u32 = s[5..7].parse().map_err(|_| "invalid month")?;
    let day: u32 = s[8..10].parse().map_err(|_| "invalid day")?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err("date out of range");
    }

    let (hour, min, sec, offset_secs): (u32, u32, u32, i64) = if s.len() == 10 {
        if end_of_day {
            (23, 59, 59, 0)
        } else {
            (0, 0, 0, 0)
        }
    } else {
        if bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ' {
            return Err("expected 'T' separator between date and time");
        }
        let time_part = &s[11..];
        if time_part.len() < 8 || &time_part[2..3] != ":" || &time_part[5..6] != ":" {
            return Err("expected HH:MM:SS time");
        }
        let h: u32 = time_part[0..2].parse().map_err(|_| "invalid hour")?;
        let m: u32 = time_part[3..5].parse().map_err(|_| "invalid minute")?;
        let sc: u32 = time_part[6..8].parse().map_err(|_| "invalid second")?;
        if h > 23 || m > 59 || sc > 59 {
            return Err("time out of range");
        }
        let mut rest = &time_part[8..];
        if let Some(after_dot) = rest.strip_prefix('.') {
            let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return Err("invalid fractional seconds");
            }
            rest = &after_dot[digits..];
        }
        let offset = if rest.is_empty() || rest == "Z" || rest == "z" {
            0
        } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() == 6 {
            if &rest[3..4] != ":" {
                return Err("expected timezone offset ±HH:MM");
            }
            let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
            let oh: i64 = rest[1..3].parse().map_err(|_| "invalid timezone hour")?;
            let om: i64 = rest[4..6].parse().map_err(|_| "invalid timezone minute")?;
            if oh > 23 || om > 59 {
                return Err("timezone offset out of range");
            }
            sign * (oh * 3_600 + om * 60)
        } else {
            return Err("invalid timezone suffix");
        };
        (h, m, sc, offset)
    };

    let days = days_from_civil(year, month, day);
    let total = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec)))
        .and_then(|t| t.checked_sub(offset_secs))
        .ok_or("timestamp overflow")?;
    u64::try_from(total).map_err(|_| "timestamp precedes Unix epoch")
}

/// Format UTC epoch seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub(super) fn format_iso_utc(ts_secs: u64) -> String {
    let days = (ts_secs / 86_400) as i64;
    let rem = ts_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of `days_from_civil` (days since 1970-01-01 -> (year, month, day)).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_iso_8601_utc_dates_and_timestamps() {
        let start = parse_iso_utc("2026-12-28", false).unwrap();
        assert_eq!(format_iso_utc(start), "2026-12-28T00:00:00Z");
        let end = parse_iso_utc("2026-12-30", true).unwrap();
        assert_eq!(format_iso_utc(end), "2026-12-30T23:59:59Z");
        let exact = parse_iso_utc("2026-12-28T23:02:53Z", false).unwrap();
        assert_eq!(exact, 1_798_498_973);
        assert_eq!(format_iso_utc(exact), "2026-12-28T23:02:53Z");
        let offset = parse_iso_utc("2026-12-29T01:02:53+02:00", false).unwrap();
        assert_eq!(offset, exact);
        assert!(parse_iso_utc("not-a-date", false).is_err());
        assert!(parse_iso_utc("2026-02-30", false).is_err());
    }
}
