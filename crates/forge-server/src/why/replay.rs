use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use forge_core::why::{
    ChangeEvidence, ChangeExplanation, RevisionFact, RevisionObservation, StateSpan, TimedState,
    TimelineEntry, TimelineKind, explain_change,
};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};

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
}

enum EventField {
    TimestampMs,
    Sequence,
    Kind,
    Number,
    Index,
    Oid,
    Head,
    Members,
    Name,
    Detail,
    Conclusion,
    StartedAt,
    CompletedAt,
    ChecksComplete,
    Paths,
    RatchetFiles,
    Tried,
    BreakerAt,
    RatchetBroken,
    LandingPr,
    TrunkPasses,
    ReviewRequired,
    Url,
    DetailsUrl,
    DetailsUrlCamel,
    Ignore,
}

impl<'de> Deserialize<'de> for EventField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;

        impl Visitor<'_> for FieldVisitor {
            type Value = EventField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("event field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<EventField, E> {
                Ok(match value {
                    "timestamp_ms" => EventField::TimestampMs,
                    "sequence" => EventField::Sequence,
                    "kind" => EventField::Kind,
                    "number" => EventField::Number,
                    "index" => EventField::Index,
                    "oid" => EventField::Oid,
                    "head" => EventField::Head,
                    "members" => EventField::Members,
                    "name" => EventField::Name,
                    "detail" => EventField::Detail,
                    "conclusion" => EventField::Conclusion,
                    "started_at" => EventField::StartedAt,
                    "completed_at" => EventField::CompletedAt,
                    "checks_complete" => EventField::ChecksComplete,
                    "paths" => EventField::Paths,
                    "ratchet_files" => EventField::RatchetFiles,
                    "tried" => EventField::Tried,
                    "breaker_at" => EventField::BreakerAt,
                    "ratchet_broken" => EventField::RatchetBroken,
                    "landing_pr" => EventField::LandingPr,
                    "trunk_passes" => EventField::TrunkPasses,
                    "review_required" => EventField::ReviewRequired,
                    "url" => EventField::Url,
                    "details_url" => EventField::DetailsUrl,
                    "detailsUrl" => EventField::DetailsUrlCamel,
                    _ => EventField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EventVisitor;

        impl<'de> Visitor<'de> for EventVisitor {
            type Value = Event;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a replay event object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Event, A::Error> {
                let mut timestamp_ms = None;
                let mut sequence = None;
                let mut kind = None;
                let mut number = None;
                let mut index = None;
                let mut oid = None;
                let mut head = None;
                let mut members: Option<Vec<u64>> = None;
                let mut name = None;
                let mut detail = None;
                let mut conclusion = None;
                let mut started_at = None;
                let mut completed_at = None;
                let mut checks_complete = None;
                let mut paths: Option<Vec<String>> = None;
                let mut ratchet_files: Option<Vec<String>> = None;
                let mut tried = None;
                let mut breaker_at = None;
                let mut ratchet_broken = None;
                let mut landing_pr = None;
                let mut trunk_passes = None;
                let mut review_required = None;
                let mut url: Option<Option<String>> = None;
                let mut details_url: Option<Option<String>> = None;
                let mut details_url_camel: Option<Option<String>> = None;

                while let Some(field) = map.next_key::<EventField>()? {
                    match field {
                        EventField::TimestampMs => timestamp_ms = Some(map.next_value()?),
                        EventField::Sequence => sequence = Some(map.next_value()?),
                        EventField::Kind => kind = Some(map.next_value()?),
                        EventField::Number => number = map.next_value()?,
                        EventField::Index => index = map.next_value()?,
                        EventField::Oid => oid = map.next_value()?,
                        EventField::Head => head = map.next_value()?,
                        EventField::Members => members = map.next_value()?,
                        EventField::Name => name = map.next_value()?,
                        EventField::Detail => detail = map.next_value()?,
                        EventField::Conclusion => conclusion = map.next_value()?,
                        EventField::StartedAt => started_at = map.next_value()?,
                        EventField::CompletedAt => completed_at = map.next_value()?,
                        EventField::ChecksComplete => checks_complete = map.next_value()?,
                        EventField::Paths => paths = map.next_value()?,
                        EventField::RatchetFiles => ratchet_files = map.next_value()?,
                        EventField::Tried => tried = map.next_value()?,
                        EventField::BreakerAt => breaker_at = map.next_value()?,
                        EventField::RatchetBroken => ratchet_broken = map.next_value()?,
                        EventField::LandingPr => landing_pr = map.next_value()?,
                        EventField::TrunkPasses => trunk_passes = map.next_value()?,
                        EventField::ReviewRequired => review_required = map.next_value()?,
                        EventField::Url => url = Some(map.next_value()?),
                        EventField::DetailsUrl => details_url = Some(map.next_value()?),
                        EventField::DetailsUrlCamel => details_url_camel = Some(map.next_value()?),
                        EventField::Ignore => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                Ok(Event {
                    timestamp_ms: timestamp_ms
                        .ok_or_else(|| de::Error::missing_field("timestamp_ms"))?,
                    sequence: sequence.ok_or_else(|| de::Error::missing_field("sequence"))?,
                    kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
                    number,
                    index,
                    oid,
                    head,
                    members: members.unwrap_or_default(),
                    name,
                    detail,
                    conclusion,
                    started_at,
                    completed_at,
                    checks_complete,
                    paths: paths.unwrap_or_default(),
                    ratchet_files: ratchet_files.unwrap_or_default(),
                    tried,
                    breaker_at,
                    ratchet_broken,
                    landing_pr,
                    trunk_passes,
                    review_required,
                    url: url.or(details_url).or(details_url_camel).flatten(),
                })
            }
        }

        deserializer.deserialize_map(EventVisitor)
    }
}

impl Event {
    fn read(line: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(line)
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

fn parse_change_number(change: &str) -> Option<u64> {
    change
        .strip_prefix('#')
        .unwrap_or(change)
        .parse::<u64>()
        .ok()
}

fn event_revision<'a>(event: &'a Event, by_index: &BTreeMap<u64, &'a str>) -> Option<&'a str> {
    event
        .head
        .as_deref()
        .or(event.oid.as_deref())
        .or_else(|| by_index.get(&event.index?).copied())
}

/// Indexed, immutable replay. The last record is the replay clock, not wall time.
pub struct WhyReplay {
    events: Vec<Event>,
    changes: BTreeMap<u64, Vec<usize>>,
    batches: BTreeMap<u64, Vec<usize>>,
    trunk: Vec<usize>,
    as_of_ms: u64,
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

    pub fn load_change(path: &Path, change: &str) -> io::Result<Self> {
        let file = File::open(path)?;
        if path.extension().is_some_and(|ext| ext == "gz") {
            Self::read_change(BufReader::new(MultiGzDecoder::new(file)), change)
        } else {
            Self::read_change(BufReader::new(file), change)
        }
    }

    pub fn read(reader: impl BufRead) -> io::Result<Self> {
        Self::read_filtered(reader, None)
    }

    pub fn read_change(reader: impl BufRead, change: &str) -> io::Result<Self> {
        Self::read_filtered(reader, Some(parse_change_number(change)))
    }

    fn read_filtered(mut reader: impl BufRead, filter: Option<Option<u64>>) -> io::Result<Self> {
        let mut events = Vec::new();
        let mut matching_batches = BTreeSet::new();
        let mut ignored_batches = BTreeSet::new();
        let mut pending_batch_events = Vec::new();
        let mut latest_order: Option<(u64, u64)> = None;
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
                let order = event.order();
                if latest_order.is_none_or(|current| order > current) {
                    latest_order = Some(order);
                }
                match filter {
                    None => events.push(event),
                    Some(None) => {}
                    Some(Some(target)) => match event.kind.as_str() {
                        "main" => events.push(event),
                        "batch_opened" => {
                            if event.members.contains(&target) {
                                if let Some(batch) = event.number {
                                    matching_batches.insert(batch);
                                    ignored_batches.remove(&batch);
                                }
                                events.push(event);
                            } else if let Some(batch) = event.number
                                && !matching_batches.contains(&batch)
                            {
                                ignored_batches.insert(batch);
                            }
                        }
                        "batch_check" | "batch_completed" | "batch_closed" | "batch_landed" => {
                            if let Some(batch) = event.number {
                                if matching_batches.contains(&batch) {
                                    events.push(event);
                                } else if !ignored_batches.contains(&batch) {
                                    pending_batch_events.push(event);
                                }
                            }
                        }
                        _ => {
                            if event.number == Some(target) {
                                events.push(event);
                            }
                        }
                    },
                }
            }
            line.clear();
        }
        if !pending_batch_events.is_empty() && !matching_batches.is_empty() {
            events.extend(pending_batch_events.into_iter().filter(|event| {
                event
                    .number
                    .is_some_and(|batch| matching_batches.contains(&batch))
            }));
        }
        events.sort_by_key(Event::order);
        let as_of_ms = latest_order.map_or(0, |(timestamp_ms, _)| timestamp_ms);
        let mut replay = Self {
            events,
            changes: BTreeMap::new(),
            batches: BTreeMap::new(),
            trunk: Vec::new(),
            as_of_ms,
        };
        for (index, event) in replay.events.iter().enumerate() {
            match event.kind.as_str() {
                "main" => replay.trunk.push(index),
                "batch_opened" => {
                    for member in &event.members {
                        if filter.is_none_or(|target| target == Some(*member)) {
                            replay.changes.entry(*member).or_default().push(index);
                        }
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
        let as_of_ms = self.as_of_ms;
        let Some(number) = parse_change_number(change) else {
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
        let review_stops = precompute_review_stops(&events, &by_index, end);
        let mut required = BTreeMap::<&str, BTreeSet<&str>>::new();
        for (idx, &event) in events.iter().enumerate() {
            let revision = if event.kind == "revision" {
                event.oid.as_deref()
            } else {
                event_revision(event, &by_index)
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
                            let next_idx =
                                revisions.partition_point(|r| r.order() <= event.order());
                            let next = revisions.get(next_idx).map_or(end, |r| r.timestamp_ms);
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
                            push_span(
                                &mut evidence,
                                TimedState::Review,
                                event.timestamp_ms,
                                review_stops[idx],
                            );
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
        let change_start = evidence.opened_ms.or_else(|| {
            evidence
                .timeline
                .iter()
                .map(|entry| entry.timestamp_ms)
                .min()
        });
        let mut broken_since: Option<&Event> = None;
        for event in self.trunk.iter().map(|&index| &self.events[index]) {
            if event.timestamp_ms > end {
                break;
            }
            match (event.ratchet_broken, broken_since) {
                (Some(true), None) => broken_since = Some(event),
                (Some(false), Some(start)) => {
                    if change_start.is_some_and(|start_ms| event.timestamp_ms >= start_ms) {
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

fn precompute_review_stops<'a>(
    events: &[&'a Event],
    by_index: &BTreeMap<u64, &'a str>,
    end: u64,
) -> Vec<u64> {
    let mut stops = vec![end; events.len()];
    let mut next_revision_ts: Option<u64> = None;
    let mut next_clear_review_ts = BTreeMap::<&'a str, u64>::new();
    let mut group_end = events.len();
    while group_end > 0 {
        let order = events[group_end - 1].order();
        let mut group_start = group_end - 1;
        while group_start > 0 && events[group_start - 1].order() == order {
            group_start -= 1;
        }
        for idx in group_start..group_end {
            let event = events[idx];
            if event.kind == "pr_review"
                && event.review_required == Some(true)
                && let Some(oid) = event_revision(event, by_index)
            {
                let clear_ts = next_clear_review_ts.get(oid).copied();
                stops[idx] = match (next_revision_ts, clear_ts) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) | (None, Some(a)) => a,
                    (None, None) => end,
                };
            }
        }
        for &event in &events[group_start..group_end] {
            if event.kind == "revision" {
                next_revision_ts = Some(event.timestamp_ms);
            } else if event.kind == "pr_review"
                && event.review_required == Some(false)
                && let Some(oid) = event_revision(event, by_index)
            {
                next_clear_review_ts.insert(oid, event.timestamp_ms);
            }
        }
        group_end = group_start;
    }
    stops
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
