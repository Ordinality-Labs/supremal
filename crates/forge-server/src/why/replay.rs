use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use forge_core::why::{
    ChangeEvidence, ChangeExplanation, QueuePlacementSummary, RevisionFact, RevisionObservation,
    StateSpan, TimedState, TimelineEntry, TimelineKind, explain_change,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::{host_url, safe_link};

const REQUIRED_CHECKS: [&str; 5] = [
    "check (linux)",
    "check (windows)",
    "check (macos apple silicon)",
    "Gitleaks secret scan",
    "Privacy & hygiene guard",
];

#[derive(Debug)]
struct Event {
    timestamp_ms: u64,
    sequence: u64,
    kind: String,
    number: Option<u64>,
    index: Option<u64>,
    oid: Option<String>,
    head: Option<String>,
    members: Vec<u64>,
    name: Option<String>,
    detail: Option<String>,
    conclusion: Option<String>,
    started_at: Option<u64>,
    completed_at: Option<u64>,
    checks_complete: Option<bool>,
    paths: Vec<String>,
    ratchet_files: Vec<String>,
    tried: Option<u64>,
    breaker_at: Option<u64>,
    ratchet_broken: Option<bool>,
    landing_pr: Option<u64>,
    trunk_passes: Option<bool>,
    review_required: Option<bool>,
    url: Option<String>,
    partition: Option<String>,
    queue_position: Option<u32>,
    queue_depth: Option<u32>,
    priority_tier: Option<String>,
    freeze_active: Option<bool>,
    freeze_window: Option<String>,
    estimated_wait_ms: Option<u64>,
    data_source: Option<String>,
}

impl Event {
    fn read(line: &[u8]) -> serde_json::Result<Self> {
        let mut record: Map<String, Value> = serde_json::from_slice(line)?;
        let url = ["url", "details_url", "detailsUrl"]
            .into_iter()
            .find_map(|name| record.remove(name))
            .unwrap_or_default();
        Ok(Self {
            timestamp_ms: field(&mut record, "timestamp_ms")?,
            sequence: field(&mut record, "sequence")?,
            kind: field(&mut record, "kind")?,
            number: field(&mut record, "number")?,
            index: field(&mut record, "index")?,
            oid: field(&mut record, "oid")?,
            head: field(&mut record, "head")?,
            members: field::<Option<_>>(&mut record, "members")?.unwrap_or_default(),
            name: field(&mut record, "name")?,
            detail: field(&mut record, "detail")?,
            conclusion: field(&mut record, "conclusion")?,
            started_at: field(&mut record, "started_at")?,
            completed_at: field(&mut record, "completed_at")?,
            checks_complete: field(&mut record, "checks_complete")?,
            paths: field::<Option<_>>(&mut record, "paths")?.unwrap_or_default(),
            ratchet_files: field::<Option<_>>(&mut record, "ratchet_files")?.unwrap_or_default(),
            tried: field(&mut record, "tried")?,
            breaker_at: field(&mut record, "breaker_at")?,
            ratchet_broken: field(&mut record, "ratchet_broken")?,
            landing_pr: field(&mut record, "landing_pr")?,
            trunk_passes: field(&mut record, "trunk_passes")?,
            review_required: field(&mut record, "review_required")?,
            url: serde_json::from_value(url)?,
            partition: field(&mut record, "partition")?,
            queue_position: field(&mut record, "queue_position")?,
            queue_depth: field(&mut record, "queue_depth")?,
            priority_tier: field(&mut record, "priority_tier")?,
            freeze_active: field(&mut record, "freeze_active")?,
            freeze_window: field(&mut record, "freeze_window")?,
            estimated_wait_ms: field(&mut record, "estimated_wait_ms")?,
            data_source: field(&mut record, "data_source")?,
        })
    }

    fn order(&self) -> (u64, u64) {
        (self.timestamp_ms, self.sequence)
    }

    fn failed(&self) -> bool {
        matches!(self.conclusion.as_deref(), Some("FAILURE" | "TIMED_OUT"))
    }

    fn entry(&self, kind: TimelineKind, title: String, detail: String) -> TimelineEntry {
        TimelineEntry {
            timestamp_ms: self.timestamp_ms,
            sequence: self.sequence,
            kind,
            title,
            detail,
            revision_oid: None,
            is_old_revision: false,
            url: self.url.as_deref().and_then(safe_link),
        }
    }
}

fn field<T: DeserializeOwned>(
    record: &mut Map<String, Value>,
    name: &str,
) -> serde_json::Result<T> {
    serde_json::from_value(record.remove(name).unwrap_or_default())
}

/// Indexed, immutable replay. The last record is the replay clock, not wall time.
pub struct WhyReplay {
    events: Vec<Event>,
    changes: BTreeMap<u64, Vec<usize>>,
    batches: BTreeMap<u64, Vec<usize>>,
    trunk: Vec<usize>,
}

impl WhyReplay {
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        if path.extension().is_some_and(|ext| ext == "gz") {
            Self::read(BufReader::new(MultiGzDecoder::new(file)))
        } else {
            Self::read(BufReader::new(file))
        }
    }

    pub fn read(mut reader: impl BufRead) -> io::Result<Self> {
        let mut events = Vec::new();
        let mut line = Vec::new();
        let mut line_number = 0;
        while reader.read_until(b'\n', &mut line)? != 0 {
            line_number += 1;
            if !line.iter().all(u8::is_ascii_whitespace) {
                let event = Event::read(&line).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid event at line {line_number}"),
                    )
                })?;
                if event.kind.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("missing event kind at line {line_number}"),
                    ));
                }
                events.push(event);
            }
            line.clear();
        }
        events.sort_by_key(Event::order);
        let mut replay = Self {
            events,
            changes: BTreeMap::new(),
            batches: BTreeMap::new(),
            trunk: Vec::new(),
        };
        for (index, event) in replay.events.iter().enumerate() {
            match event.kind.as_str() {
                "main" => replay.trunk.push(index),
                "batch_opened" => {
                    for member in &event.members {
                        replay.changes.entry(*member).or_default().push(index);
                    }
                }
                "batch_check" | "batch_completed" | "batch_closed" | "batch_landed" => {
                    if let Some(number) = event.number {
                        replay.batches.entry(number).or_default().push(index);
                    }
                }
                _ => {
                    if let Some(number) = event.number {
                        replay.changes.entry(number).or_default().push(index);
                    }
                }
            }
        }
        Ok(replay)
    }

    pub fn explain(&self, change: &str) -> ChangeExplanation {
        let as_of_ms = self.events.last().map_or(0, |event| event.timestamp_ms);
        let Some(number) = change
            .strip_prefix('#')
            .unwrap_or(change)
            .parse::<u64>()
            .ok()
        else {
            return super::unknown(change);
        };
        let mut evidence = ChangeEvidence {
            as_of_ms,
            change_id: format!("#{number}"),
            host_url: Some(host_url(number)),
            ..ChangeEvidence::default()
        };
        let Some(indexes) = self.changes.get(&number) else {
            return explain_change(evidence);
        };
        let events: Vec<_> = indexes.iter().map(|&index| &self.events[index]).collect();
        let revisions: Vec<_> = events
            .iter()
            .copied()
            .filter(|event| event.kind == "revision" && event.oid.is_some())
            .collect();
        let by_index: BTreeMap<_, _> = revisions
            .iter()
            .filter_map(|event| Some((event.index?, event.oid.as_deref()?)))
            .collect();
        evidence.opened_ms = events
            .iter()
            .find(|event| event.kind == "pr_opened")
            .map(|event| event.timestamp_ms);
        evidence.landed_ms = events
            .iter()
            .find(|event| event.kind == "pr_landed")
            .map(|event| event.timestamp_ms);
        let end = evidence.landed_ms.unwrap_or(as_of_ms);
        let mut required = BTreeMap::<&str, BTreeSet<&str>>::new();
        for event in events {
            let revision = if event.kind == "revision" {
                event.oid.as_deref()
            } else {
                event
                    .head
                    .as_deref()
                    .or(event.oid.as_deref())
                    .or_else(|| by_index.get(&event.index?).copied())
            };
            let revision_at_event = active_revision(&revisions, event);
            let mut entry = match event.kind.as_str() {
                "pr_opened" => {
                    event.entry(TimelineKind::Action, "Change opened".into(), String::new())
                }
                "pr_landed" => {
                    event.entry(TimelineKind::Action, "Change landed".into(), String::new())
                }
                "revision" => event.entry(
                    TimelineKind::Revision,
                    "Revision published".into(),
                    String::new(),
                ),
                "pr_check" => {
                    if let Some(oid) = revision {
                        observe_check(event, oid, &mut evidence);
                        let name = event.name.as_deref().unwrap_or_default();
                        if event.timestamp_ms <= end
                            && Some(oid) == revision_at_event
                            && REQUIRED_CHECKS.contains(&name)
                        {
                            let passing = required.entry(oid).or_default();
                            if event.conclusion.as_deref() == Some("SUCCESS") {
                                passing.insert(name);
                                if passing.len() == REQUIRED_CHECKS.len()
                                    && evidence.first_green_ms.is_none()
                                {
                                    evidence.first_green_ms = Some(event.timestamp_ms);
                                }
                            } else {
                                passing.remove(name);
                            }
                        }
                        if let (Some(start), Some(completed)) =
                            (event.started_at, event.completed_at)
                            && event.conclusion.as_deref() != Some("SKIPPED")
                        {
                            push_span(
                                &mut evidence,
                                TimedState::Ci,
                                to_ms(start),
                                to_ms(completed),
                            );
                        }
                    }
                    check_entry(event)
                }
                "batch_opened" => {
                    let Some(batch) = event.number else { continue };
                    self.add_batch(
                        event,
                        batch,
                        revision.or(revision_at_event),
                        end,
                        &mut evidence,
                    );
                    continue;
                }
                "conflict_replay" => {
                    let reproduced = event.breaker_at.is_some() && revision.is_some();
                    if let Some(oid) = revision.filter(|_| reproduced) {
                        observe(event, oid, RevisionFact::ConflictsWithTrunk, &mut evidence);
                        if Some(oid) == revision_at_event {
                            let next = revisions
                                .iter()
                                .find(|r| r.order() > event.order())
                                .map_or(end, |r| r.timestamp_ms);
                            push_span(&mut evidence, TimedState::Repair, event.timestamp_ms, next);
                        }
                    }
                    event.entry(
                        TimelineKind::Action,
                        if reproduced {
                            "Conflict with trunk reproduced"
                        } else {
                            "Conflict with trunk not reproduced"
                        }
                        .into(),
                        event.paths.join(", "),
                    )
                }
                "landing_replay" => event.entry(
                    TimelineKind::Action,
                    "Landing replay".into(),
                    event.tried.map_or_else(String::new, |tried| {
                        format!("{tried} trunk revisions tried.")
                    }),
                ),
                "pr_review" => {
                    if let (Some(oid), Some(required)) = (revision, event.review_required) {
                        observe(
                            event,
                            oid,
                            RevisionFact::NeedsReview(required),
                            &mut evidence,
                        );
                        if required && Some(oid) == revision_at_event {
                            let stop = indexes
                                .iter()
                                .map(|&index| &self.events[index])
                                .find(|later| {
                                    later.order() > event.order()
                                        && ((later.kind == "revision")
                                            || (later.kind == "pr_review"
                                                && later.review_required == Some(false)
                                                && later
                                                    .head
                                                    .as_deref()
                                                    .or(later.oid.as_deref())
                                                    .or_else(|| {
                                                        by_index.get(&later.index?).copied()
                                                    })
                                                    == Some(oid)))
                                })
                                .map_or(end, |later| later.timestamp_ms);
                            push_span(&mut evidence, TimedState::Review, event.timestamp_ms, stop);
                        }
                    }
                    event.entry(
                        TimelineKind::Review,
                        "Review recorded".into(),
                        event
                            .detail
                            .clone()
                            .or_else(|| event.conclusion.clone())
                            .unwrap_or_else(|| "unknown".into()),
                    )
                }
                "pr_action" => event.entry(
                    TimelineKind::Action,
                    "Action recorded".into(),
                    event.detail.clone().unwrap_or_else(|| "unknown".into()),
                ),
                "queue_status" => {
                    evidence.queue_placement = Some(QueuePlacementSummary {
                        partition: event.partition.clone(),
                        position: event.queue_position,
                        queue_depth: event.queue_depth,
                        priority_tier: event.priority_tier.clone(),
                        freeze_active: event.freeze_active.unwrap_or(false),
                        freeze_window: event.freeze_window.clone(),
                        estimated_wait_ms: event.estimated_wait_ms,
                        data_source: event.data_source.clone(),
                    });
                    event.entry(
                        TimelineKind::QueueAttempt,
                        "Queue status observed".into(),
                        event.detail.clone().unwrap_or_default(),
                    )
                }
                _ => continue,
            };
            entry.revision_oid = revision.map(str::to_owned);
            evidence.timeline.push(entry);
        }
        self.add_incidents(end, &mut evidence);
        explain_change(evidence)
    }

    fn add_batch<'a>(
        &'a self,
        opened: &'a Event,
        number: u64,
        oid: Option<&'a str>,
        end: u64,
        evidence: &mut ChangeEvidence<'a>,
    ) {
        let mut entry = opened.entry(
            TimelineKind::QueueAttempt,
            format!("Batch #{number} opened"),
            String::new(),
        );
        entry.url = Some(entry.url.unwrap_or_else(|| host_url(number)));
        entry.revision_oid = oid.map(str::to_owned);
        let mut failed = 0;
        let mut count = 0;
        let mut completed = opened.timestamp_ms;
        let mut terminal = None;
        for check in self
            .batches
            .get(&number)
            .into_iter()
            .flatten()
            .map(|&index| &self.events[index])
        {
            if check.order() < opened.order() {
                continue;
            }
            if check.kind != "batch_check" {
                terminal.get_or_insert(check);
                let mut result = check.entry(
                    TimelineKind::QueueAttempt,
                    format!("Batch #{number} ended"),
                    check.conclusion.clone().unwrap_or_default(),
                );
                result.url = entry.url.clone();
                result.revision_oid = oid.map(str::to_owned);
                evidence.timeline.push(result);
                continue;
            }
            count += 1;
            let blocking_failure = check.failed()
                || matches!(
                    check.conclusion.as_deref(),
                    Some("CANCELLED" | "ACTION_REQUIRED")
                );
            failed += usize::from(blocking_failure);
            completed = completed.max(check.timestamp_ms);
            if blocking_failure || check.checks_complete == Some(true) {
                terminal.get_or_insert(check);
            }
            if let (Some(from), Some(to)) = (check.started_at, check.completed_at)
                && check.conclusion.as_deref() != Some("SKIPPED")
            {
                push_span(
                    evidence,
                    TimedState::Ci,
                    to_ms(from).max(opened.timestamp_ms),
                    to_ms(to),
                );
            }
            let mut check_entry = check_entry(check);
            check_entry.title = format!("Batch #{number}: {}", check_entry.title);
            check_entry.revision_oid = oid.map(str::to_owned);
            evidence.timeline.push(check_entry);
        }
        let active = terminal.is_none();
        entry.detail = if failed > 0 {
            format!("{failed} failed batch checks; attribution unknown.")
        } else if active {
            format!("{count} check results; no final batch verdict recorded.")
        } else {
            format!("{count} check results; no failed batch checks observed.")
        };
        evidence.timeline.push(entry);
        if let Some(oid) = oid {
            observe(
                opened,
                oid,
                RevisionFact::QueueAttempt {
                    batch: number,
                    active: true,
                },
                evidence,
            );
            if let Some(terminal) = terminal {
                evidence.observations.push(RevisionObservation {
                    oid,
                    timestamp_ms: terminal.timestamp_ms,
                    sequence: terminal.sequence,
                    fact: RevisionFact::QueueAttempt {
                        batch: number,
                        active: false,
                    },
                });
            }
        }
        push_span(
            evidence,
            TimedState::Queue,
            opened.timestamp_ms,
            terminal.map_or_else(
                || {
                    if evidence.landed_ms.is_some() {
                        completed
                    } else {
                        end
                    }
                },
                |event| event.timestamp_ms,
            ),
        );
    }

    fn add_incidents(&self, end: u64, evidence: &mut ChangeEvidence<'_>) {
        let Some(change_start) = evidence.opened_ms else {
            return;
        };
        let mut broken_since: Option<&Event> = None;
        for event in self.trunk.iter().map(|&index| &self.events[index]) {
            if event.timestamp_ms > end {
                break;
            }
            match (event.ratchet_broken, broken_since) {
                (Some(true), None) => broken_since = Some(event),
                (Some(false), Some(start)) => {
                    if event.timestamp_ms >= change_start {
                        incident(evidence, start, event.timestamp_ms);
                        evidence.timeline.push(event.entry(
                            TimelineKind::Incident,
                            "Trunk ratchet recovered".into(),
                            String::new(),
                        ));
                    }
                    broken_since = None;
                }
                _ => {}
            }
        }
        if let Some(start) = broken_since {
            evidence.incident_open = true;
            incident(evidence, start, end);
        }
    }
}

fn active_revision<'a>(revisions: &[&'a Event], at: &Event) -> Option<&'a str> {
    revisions[..revisions.partition_point(|revision| revision.order() <= at.order())]
        .last()?
        .oid
        .as_deref()
}

fn to_ms(seconds: u64) -> u64 {
    seconds.saturating_mul(1_000)
}

fn push_span(evidence: &mut ChangeEvidence<'_>, state: TimedState, start_ms: u64, end_ms: u64) {
    evidence.spans.push(StateSpan {
        start_ms,
        end_ms,
        state,
    });
}

fn incident(evidence: &mut ChangeEvidence<'_>, start: &Event, end: u64) {
    let mut entry = start.entry(
        TimelineKind::Incident,
        "Trunk ratchet broke".into(),
        start.ratchet_files.join(", "),
    );
    entry.url = start.landing_pr.map(host_url);
    evidence.timeline.push(entry);
    if let Some(green) = evidence.first_green_ms {
        push_span(
            evidence,
            TimedState::WaitingOnBrokenTrunk,
            start.timestamp_ms.max(green),
            end,
        );
    }
}

fn observe<'a>(
    event: &Event,
    oid: &'a str,
    fact: RevisionFact<'a>,
    evidence: &mut ChangeEvidence<'a>,
) {
    evidence.observations.push(RevisionObservation {
        oid,
        timestamp_ms: event.timestamp_ms,
        sequence: event.sequence,
        fact,
    });
}

fn observe_check<'a>(event: &'a Event, oid: &'a str, evidence: &mut ChangeEvidence<'a>) {
    if let Some(name) = &event.name
        && matches!(
            event.conclusion.as_deref(),
            Some("SUCCESS" | "FAILURE" | "TIMED_OUT")
        )
    {
        observe(
            event,
            oid,
            RevisionFact::Check {
                name,
                failed: event.failed(),
                trunk_passes: event.trunk_passes,
            },
            evidence,
        );
    }
}

fn check_entry(event: &Event) -> TimelineEntry {
    event.entry(
        TimelineKind::Check,
        event.name.clone().unwrap_or_else(|| "Unnamed check".into()),
        event.conclusion.clone().unwrap_or_else(|| "unknown".into()),
    )
}
