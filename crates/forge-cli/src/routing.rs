use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::num::NonZeroU32;
use std::path::Path;
use std::process::ExitCode;

use flate2::read::MultiGzDecoder;
use forge_core::routing::{
    Candidate, Destination, JobRequirements, Network, RecordedJob, RejectedDestination,
    RoutingDecision, RoutingRecommendation, ScenarioTotals, SimulationReport, TrustClass,
    simulate_routing,
};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::ser::{Serialize, SerializeSeq, SerializeStruct, Serializer};
use serde_json::json;

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const DEFAULT_EVENTS: &str = "fixtures/ordinality-2026-12-28/events.jsonl.gz";
const LINUX: &str = "github-linux-x64";
const DIRECT_CHECKS: [&str; 2] = ["Gitleaks secret scan", "Privacy & hygiene guard"];
const REQUIRED_CHECKS: [&str; 5] = [
    "check (linux)",
    "check (windows)",
    "check (macos apple silicon)",
    DIRECT_CHECKS[0],
    DIRECT_CHECKS[1],
];
const PLATFORM_GATES: usize = REQUIRED_CHECKS.len() - DIRECT_CHECKS.len();
const LIMITS: &str = "PR runner placement and policy are inferred from check names; commit time substitutes for an unrecorded submission. Platform gates are used as readiness constraints, not priced as runner jobs. Missing PR starts use matching successful batch-check median run time (or elapsed time if unavailable). Prices are GitHub list rates, not invoices; capacity, startup, transfer, reliability and speed are assumptions. Landing changes model required-check readiness, not merge-queue, review or trunk delays.";

fn usage() -> ExitCode {
    eprintln!("Usage: sup route-sim [--events <path>] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &[String]) -> ExitCode {
    let mut events = None;
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--events" if events.is_none() => {
                let Some(path) = args.next().filter(|p| !p.is_empty() && !p.starts_with('-'))
                else {
                    return usage();
                };
                events = Some(path.as_str());
            }
            _ => return usage(),
        }
    }
    let path = Path::new(events.unwrap_or(DEFAULT_EVENTS));
    match load(path) {
        Ok(replay) => {
            let report = simulate_routing(&replay.jobs, &catalog());
            if json {
                emit_json("route-sim", true, &report_json(&replay, &report));
            } else {
                print_report(&replay, &report);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let message = match error.kind() {
                io::ErrorKind::InvalidData => "invalid recorded events",
                _ => "could not read recorded events",
            };
            if json {
                emit_json("route-sim", false, &json!({"error": message}).to_string());
            } else {
                eprintln!("sup route-sim: {message}");
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
}

fn catalog() -> [Destination; 4] {
    // https://docs.github.com/en/billing/reference/actions-runner-pricing
    [
        (LINUX, "linux", "x64", 20, 5, 1, 10_000, 6_000),
        (
            "github-linux-x64-4core",
            "linux",
            "x64",
            5,
            8,
            2,
            15_000,
            12_000,
        ),
        (
            "github-windows-x64",
            "windows",
            "x64",
            10,
            10,
            2,
            10_000,
            10_000,
        ),
        (
            "github-macos-arm64",
            "macos",
            "arm64",
            5,
            10,
            2,
            10_000,
            62_000,
        ),
    ]
    .map(
        |(id, platform, arch, capacity, startup, transfer, speed, price)| Destination {
            id: id.into(),
            platform: platform.into(),
            arch: arch.into(),
            tools: ["git", "gitleaks", "python"].map(String::from).into(),
            trust_class: TrustClass::Untrusted,
            network: Network::Limited,
            secrets_allowed: false,
            region: "github-hosted".into(),
            licence: "github-actions".into(),
            capacity,
            startup_secs: startup,
            artifact_transfer_secs: transfer,
            speed_factor_bps: NonZeroU32::new(speed).expect("positive catalog speed"),
            reliability_bps: 9_900,
            price_per_min_micro_usd: price,
            artifact_transfer_micro_usd: 0,
        },
    )
}

type Revision = (u64, u64);

struct Check {
    revision: Revision,
    sequence: u64,
    name: usize,
    successful: bool,
    cancelled: bool,
    started: Option<u64>,
    submitted: Option<u64>,
    completed: u64,
}

impl Check {
    fn timing(&self, commit: u64) -> Option<(u64, u64, Option<u64>)> {
        let submitted = self.submitted.unwrap_or(commit);
        let elapsed = self.completed.checked_sub(submitted)?;
        let run = match self.started {
            Some(started) if (submitted..=self.completed).contains(&started) => {
                Some(self.completed - started)
            }
            Some(_) => return None,
            None => None,
        };
        (!self.cancelled).then_some((submitted, elapsed, run))
    }
}

#[derive(Default)]
struct Replay {
    jobs: Vec<RecordedJob>,
    excluded_checks: usize,
    estimated_jobs: usize,
}

fn load(path: &Path) -> io::Result<Replay> {
    let file = File::open(path)?;
    if path.extension().is_some_and(|ext| ext == "gz") {
        read_events(BufReader::new(MultiGzDecoder::new(file)))
    } else {
        read_events(BufReader::new(file))
    }
}

fn invalid_event() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid routing replay event")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventKind {
    Revision,
    PrLanded,
    PrCheck,
    BatchCheck,
    Other,
}

impl<'de> Deserialize<'de> for EventKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;

        impl Visitor<'_> for KindVisitor {
            type Value = EventKind;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("non-empty event kind string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<EventKind, E> {
                match value {
                    "" => Err(E::custom("empty event kind")),
                    "revision" => Ok(EventKind::Revision),
                    "pr_landed" => Ok(EventKind::PrLanded),
                    "pr_check" => Ok(EventKind::PrCheck),
                    "batch_check" => Ok(EventKind::BatchCheck),
                    _ => Ok(EventKind::Other),
                }
            }
        }

        deserializer.deserialize_str(KindVisitor)
    }
}

#[derive(Clone, Copy)]
enum CheckName {
    Required(usize),
    Other,
}

impl<'de> Deserialize<'de> for CheckName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameVisitor;

        impl Visitor<'_> for NameVisitor {
            type Value = CheckName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("check name string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<CheckName, E> {
                Ok(REQUIRED_CHECKS
                    .iter()
                    .position(|check| *check == value)
                    .map_or(CheckName::Other, CheckName::Required))
            }
        }

        deserializer.deserialize_str(NameVisitor)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Conclusion {
    Success,
    Cancelled,
    Other,
}

impl<'de> Deserialize<'de> for Conclusion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ConclusionVisitor;

        impl Visitor<'_> for ConclusionVisitor {
            type Value = Conclusion;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("check conclusion string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Conclusion, E> {
                Ok(match value {
                    "SUCCESS" => Conclusion::Success,
                    "CANCELLED" | "SKIPPED" | "NEUTRAL" => Conclusion::Cancelled,
                    _ => Conclusion::Other,
                })
            }
        }

        deserializer.deserialize_str(ConclusionVisitor)
    }
}

enum RawField {
    Kind,
    Number,
    Index,
    CommittedAt,
    TimestampMs,
    Sequence,
    Name,
    Conclusion,
    StartedAt,
    SubmittedAt,
    CompletedAt,
    Ignore,
}

impl<'de> Deserialize<'de> for RawField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;

        impl Visitor<'_> for FieldVisitor {
            type Value = RawField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("routing event field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RawField, E> {
                Ok(match value {
                    "kind" => RawField::Kind,
                    "number" => RawField::Number,
                    "index" => RawField::Index,
                    "committed_at" => RawField::CommittedAt,
                    "timestamp_ms" => RawField::TimestampMs,
                    "sequence" => RawField::Sequence,
                    "name" => RawField::Name,
                    "conclusion" => RawField::Conclusion,
                    "started_at" => RawField::StartedAt,
                    "submitted_at" => RawField::SubmittedAt,
                    "completed_at" => RawField::CompletedAt,
                    _ => RawField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

struct RawEvent {
    kind: EventKind,
    number: Option<u64>,
    index: Option<u64>,
    committed_at: Option<u64>,
    timestamp_ms: Option<u64>,
    sequence: Option<u64>,
    name: Option<CheckName>,
    conclusion: Option<Conclusion>,
    started_at: Option<u64>,
    submitted_at: Option<u64>,
    completed_at: Option<u64>,
}

impl<'de> Deserialize<'de> for RawEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawEventVisitor;

        impl<'de> Visitor<'de> for RawEventVisitor {
            type Value = RawEvent;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a routing replay event object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<RawEvent, A::Error> {
                let mut kind = None;
                let mut number = None;
                let mut index = None;
                let mut committed_at = None;
                let mut timestamp_ms = None;
                let mut sequence = None;
                let mut name = None;
                let mut conclusion = None;
                let mut started_at = None;
                let mut submitted_at = None;
                let mut completed_at = None;

                while let Some(field) = map.next_key::<RawField>()? {
                    if kind == Some(EventKind::Other) && !matches!(field, RawField::Kind) {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    match field {
                        RawField::Kind => kind = Some(map.next_value()?),
                        RawField::Number => number = map.next_value()?,
                        RawField::Index => index = map.next_value()?,
                        RawField::CommittedAt => committed_at = map.next_value()?,
                        RawField::TimestampMs => timestamp_ms = map.next_value()?,
                        RawField::Sequence => sequence = map.next_value()?,
                        RawField::Name => name = map.next_value()?,
                        RawField::Conclusion => conclusion = map.next_value()?,
                        RawField::StartedAt => started_at = map.next_value()?,
                        RawField::SubmittedAt => submitted_at = map.next_value()?,
                        RawField::CompletedAt => completed_at = map.next_value()?,
                        RawField::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(RawEvent {
                    kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
                    number,
                    index,
                    committed_at,
                    timestamp_ms,
                    sequence,
                    name,
                    conclusion,
                    started_at,
                    submitted_at,
                    completed_at,
                })
            }
        }

        deserializer.deserialize_map(RawEventVisitor)
    }
}

fn read_events(mut reader: impl BufRead) -> io::Result<Replay> {
    let mut revisions = BTreeMap::new();
    let mut heads = BTreeMap::<u64, u64>::new();
    let mut landed = BTreeMap::new();
    let mut checks = Vec::new();
    let mut batch_samples = [Vec::new(), Vec::new()];
    let mut replay = Replay::default();
    let mut line = Vec::new();
    while reader.read_until(b'\n', &mut line)? != 0 {
        if !line.iter().all(u8::is_ascii_whitespace) {
            let event: RawEvent = serde_json::from_slice(&line).map_err(|_| invalid_event())?;
            match event.kind {
                EventKind::Revision => {
                    let pr = event.number.ok_or_else(invalid_event)?;
                    let index = event.index.ok_or_else(invalid_event)?;
                    revisions.insert((pr, index), event.committed_at.ok_or_else(invalid_event)?);
                    heads
                        .entry(pr)
                        .and_modify(|head| *head = (*head).max(index))
                        .or_insert(index);
                }
                EventKind::PrLanded => {
                    landed.insert(
                        event.number.ok_or_else(invalid_event)?,
                        event.timestamp_ms.ok_or_else(invalid_event)? / 1_000,
                    );
                }
                EventKind::PrCheck => match event.name.ok_or_else(invalid_event)? {
                    CheckName::Required(name) => {
                        let outcome = event.conclusion.ok_or_else(invalid_event)?;
                        checks.push(Check {
                            revision: (
                                event.number.ok_or_else(invalid_event)?,
                                event.index.ok_or_else(invalid_event)?,
                            ),
                            sequence: event.sequence.ok_or_else(invalid_event)?,
                            name,
                            successful: outcome == Conclusion::Success,
                            cancelled: outcome == Conclusion::Cancelled,
                            started: event.started_at,
                            submitted: event.submitted_at,
                            completed: event.completed_at.ok_or_else(invalid_event)?,
                        });
                    }
                    CheckName::Other => {
                        replay.excluded_checks += 1;
                    }
                },
                EventKind::BatchCheck if event.conclusion == Some(Conclusion::Success) => {
                    if let Some(CheckName::Required(name)) = event.name
                        && let Some(i) = name.checked_sub(PLATFORM_GATES)
                        && let (Some(started), Some(completed)) =
                            (event.started_at, event.completed_at)
                        && completed >= started
                    {
                        batch_samples[i].push(completed - started);
                    }
                }
                EventKind::BatchCheck | EventKind::Other => {}
            }
        }
        line.clear();
    }
    let medians = batch_samples.map(|mut samples| {
        samples.sort_unstable();
        samples.get(samples.len() / 2).copied()
    });
    checks.sort_by_key(|check| (check.completed, check.sequence));
    let mut required = BTreeMap::new();
    for check in &checks {
        let (pr, index) = check.revision;
        if heads.get(&pr) == Some(&index) && landed.get(&pr).is_some_and(|t| check.completed <= *t)
        {
            required
                .entry(check.revision)
                .or_insert([None; REQUIRED_CHECKS.len()])[check.name] = Some(check);
        }
    }
    for check in &checks {
        let Some(direct) = check.name.checked_sub(PLATFORM_GATES) else {
            replay.excluded_checks += 1;
            continue;
        };
        let Some(&commit) = revisions.get(&check.revision) else {
            replay.excluded_checks += 1;
            continue;
        };
        let Some((submitted, elapsed, measured_run)) = check.timing(commit) else {
            replay.excluded_checks += 1;
            continue;
        };
        let run = measured_run.unwrap_or_else(|| {
            replay.estimated_jobs += 1;
            medians[direct].map_or(elapsed, |median| median.min(elapsed))
        });
        let (pr, revision) = check.revision;
        let mut landing_group_id = None;
        let mut landing_blocked_until_secs = None;
        let mut on_critical_path = false;
        let mut slack = None;
        if let Some(gates) = required.get(&check.revision)
            && gates
                .iter()
                .all(|gate| gate.is_some_and(|gate| gate.successful))
            && gates[check.name].is_some_and(|gate| gate.sequence == check.sequence)
        {
            let other = gates
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != check.name)
                .filter_map(|(_, gate)| gate.map(|gate| gate.completed))
                .max()
                .unwrap_or(0);
            on_critical_path = check.completed > other;
            slack = Some(check.completed.abs_diff(other));
            landing_group_id = Some(format!("#{pr}/{revision}"));
            landing_blocked_until_secs = gates
                .iter()
                .enumerate()
                .filter_map(|(i, gate)| {
                    gate.filter(|gate| i < PLATFORM_GATES || gate.timing(commit).is_none())
                        .map(|gate| gate.completed)
                })
                .max();
        }
        replay.jobs.push(RecordedJob {
            id: format!("#{pr}/{revision}/{}", check.sequence),
            check_name: DIRECT_CHECKS[direct].into(),
            submitted_at_secs: submitted,
            actual_wait_secs: elapsed - run,
            actual_run_secs: run,
            actual_destination_id: LINUX.into(),
            landing_group_id,
            landing_blocked_until_secs,
            on_critical_path,
            landing_slack_secs: slack,
            requirements: JobRequirements {
                platform: "linux".into(),
                arch: "x64".into(),
                required_tools: ["git".into(), ["gitleaks", "python"][direct].into()].into(),
                trust_class: TrustClass::Untrusted,
                network: Network::Limited,
                needs_secrets: false,
                region: None,
                licence: Some("github-actions".into()),
            },
        });
    }
    Ok(replay)
}

fn recommendation(report: &SimulationReport) -> (&'static str, &'static str) {
    match report.recommendation {
        RoutingRecommendation::Continue { rationale } => ("Continue", rationale),
        RoutingRecommendation::Stop { rationale } => ("Stop", rationale),
    }
}

struct TotalsJson<'a>(&'a ScenarioTotals);

impl Serialize for TotalsJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("ScenarioTotals", 6)?;
        s.serialize_field("jobs", &self.0.jobs)?;
        s.serialize_field("wait_secs", &self.0.wait_secs)?;
        s.serialize_field("run_secs", &self.0.run_secs)?;
        s.serialize_field("cost_micro_usd", &self.0.cost_micro_usd)?;
        s.serialize_field("unpriced_jobs", &self.0.unpriced_jobs)?;
        s.serialize_field("landing_delta_secs", &self.0.landing_delta_secs)?;
        s.end()
    }
}

struct RecommendationJson {
    decision: &'static str,
    rationale: &'static str,
}

impl Serialize for RecommendationJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("Recommendation", 2)?;
        s.serialize_field("decision", self.decision)?;
        s.serialize_field("rationale", self.rationale)?;
        s.end()
    }
}

struct CandidateJson<'a>(&'a Candidate);

impl Serialize for CandidateJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("Candidate", 9)?;
        s.serialize_field("destination_id", &self.0.destination_id)?;
        s.serialize_field("predicted_wait_secs", &self.0.predicted_wait_secs)?;
        s.serialize_field("predicted_startup_secs", &self.0.predicted_startup_secs)?;
        s.serialize_field("predicted_run_secs", &self.0.predicted_run_secs)?;
        s.serialize_field("predicted_artifact_secs", &self.0.predicted_artifact_secs)?;
        s.serialize_field("predicted_total_secs", &self.0.predicted_total_secs)?;
        s.serialize_field(
            "predicted_landing_delta_secs",
            &self.0.predicted_landing_delta_secs,
        )?;
        s.serialize_field("reliability_bps", &self.0.reliability_bps)?;
        s.serialize_field("predicted_cost_micro_usd", &self.0.predicted_cost_micro_usd)?;
        s.end()
    }
}

struct CandidatesJson<'a>(&'a [Candidate]);

impl Serialize for CandidatesJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for candidate in self.0 {
            seq.serialize_element(&CandidateJson(candidate))?;
        }
        seq.end()
    }
}

struct RejectedDestinationJson<'a>(&'a RejectedDestination);

impl Serialize for RejectedDestinationJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct ReasonsJson<'a>(&'a RejectedDestination);

        impl Serialize for ReasonsJson<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut seq = serializer.serialize_seq(Some(self.0.reasons.len()))?;
                for reason in &self.0.reasons {
                    seq.serialize_element(&reason.explanation())?;
                }
                seq.end()
            }
        }

        let mut s = serializer.serialize_struct("RejectedDestination", 2)?;
        s.serialize_field("destination_id", &self.0.destination_id)?;
        s.serialize_field("reasons", &ReasonsJson(self.0))?;
        s.end()
    }
}

struct RejectedDestinationsJson<'a>(&'a [RejectedDestination]);

impl Serialize for RejectedDestinationsJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for rejected in self.0 {
            seq.serialize_element(&RejectedDestinationJson(rejected))?;
        }
        seq.end()
    }
}

struct DecisionJson<'a>(&'a RoutingDecision);

impl Serialize for DecisionJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("RoutingDecision", 7)?;
        s.serialize_field("job_id", &self.0.job_id)?;
        s.serialize_field("check_name", &self.0.check_name)?;
        s.serialize_field("actual_destination_id", &self.0.actual_destination_id)?;
        s.serialize_field("chosen_destination_id", &self.0.chosen_destination_id)?;
        s.serialize_field("explanation", &self.0.explanation)?;
        s.serialize_field(
            "ranked_candidates",
            &CandidatesJson(&self.0.ranked_candidates),
        )?;
        s.serialize_field(
            "rejected_destinations",
            &RejectedDestinationsJson(&self.0.rejected_destinations),
        )?;
        s.end()
    }
}

struct DecisionsJson<'a>(&'a [RoutingDecision]);

impl Serialize for DecisionsJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for decision in self.0 {
            seq.serialize_element(&DecisionJson(decision))?;
        }
        seq.end()
    }
}

struct ReportJson<'a> {
    recorded_placement: TotalsJson<'a>,
    estimated_timing_jobs: usize,
    excluded_checks: usize,
    current_placement_replay: TotalsJson<'a>,
    routed_replay: TotalsJson<'a>,
    landing_time_saved_secs: i64,
    recommendation: RecommendationJson,
    limits: &'static str,
    decisions: DecisionsJson<'a>,
}

impl Serialize for ReportJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("Report", 9)?;
        s.serialize_field("recorded_placement", &self.recorded_placement)?;
        s.serialize_field("estimated_timing_jobs", &self.estimated_timing_jobs)?;
        s.serialize_field("excluded_checks", &self.excluded_checks)?;
        s.serialize_field("current_placement_replay", &self.current_placement_replay)?;
        s.serialize_field("routed_replay", &self.routed_replay)?;
        s.serialize_field("landing_time_saved_secs", &self.landing_time_saved_secs)?;
        s.serialize_field("recommendation", &self.recommendation)?;
        s.serialize_field("limits", self.limits)?;
        s.serialize_field("decisions", &self.decisions)?;
        s.end()
    }
}

fn report_json(replay: &Replay, report: &SimulationReport) -> String {
    let (decision, rationale) = recommendation(report);
    serde_json::to_string(&ReportJson {
        recorded_placement: TotalsJson(&report.actual),
        estimated_timing_jobs: replay.estimated_jobs,
        excluded_checks: replay.excluded_checks,
        current_placement_replay: TotalsJson(&report.current_placement),
        routed_replay: TotalsJson(&report.routed),
        landing_time_saved_secs: report.landing_time_saved_secs,
        recommendation: RecommendationJson {
            decision,
            rationale,
        },
        limits: LIMITS,
        decisions: DecisionsJson(&report.decisions),
    })
    .expect("routing report serialization cannot fail")
}

fn print_report(replay: &Replay, report: &SimulationReport) {
    println!(
        "Routing simulation (no dispatch): {} jobs; {} PR checks excluded.",
        replay.jobs.len(),
        replay.excluded_checks
    );
    println!(
        "Timing split estimated for {} jobs. Costs are list-price estimates without credits.",
        replay.estimated_jobs
    );
    println!(
        "{:24} {:>12} {:>12} {:>16} {:>16}",
        "Scenario", "Wait (s)", "Run (s)", "Cost (micro-USD)", "Landing Δ (s)"
    );
    for (label, totals) in [
        ("Recorded placement", &report.actual),
        ("Current placement replay", &report.current_placement),
        ("Routed replay", &report.routed),
    ] {
        println!(
            "{label:24} {:>12} {:>12} {:>16} {:>16}",
            totals.wait_secs, totals.run_secs, totals.cost_micro_usd, totals.landing_delta_secs
        );
    }
    println!(
        "Modeled landing seconds saved vs current replay: {}.",
        report.landing_time_saved_secs
    );
    for decision in report.decisions.iter().take(2) {
        println!(
            "- {} ({}): {}",
            decision.job_id, decision.check_name, decision.explanation
        );
        for dest in &decision.rejected_destinations {
            let reasons: Vec<_> = dest
                .reasons
                .iter()
                .map(|reason| reason.explanation())
                .collect();
            println!(
                "  Rejected {}: {}.",
                dest.destination_id,
                reasons.join("; ")
            );
        }
    }
    println!("{LIMITS}");
    let (recommendation, rationale) = recommendation(report);
    println!("Recommendation: {recommendation}. {rationale}");
}
