use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use forge_core::packet::{ConflictContext, FailureKind, PacketInput, PacketTarget};
use forge_core::why::{
    ChangeEvidence, ChangeExplanation, RevisionFact, RevisionObservation, StateSpan, TimedState,
    TimelineEntry, TimelineKind, explain_change,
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
    id: Option<String>,
    incident: Option<String>,
    base: Option<String>,
    breaker_pr: Option<u64>,
    failure_kind: Option<String>,
    signature: Option<String>,
    reproduction_command: Option<String>,
    log_excerpt: Option<String>,
    checks: Vec<String>,
    other_change: Option<String>,
    ord_repair_package: Option<Value>,
    repository_text: Option<String>,
    pr_body: Option<String>,
    branch_name: Option<String>,
    change_text: Option<String>,
}

impl Event {
    fn read(line: &[u8]) -> serde_json::Result<Self> {
        let mut record: Map<String, Value> = serde_json::from_slice(line)?;
        let url = ["url", "details_url", "detailsUrl"]
            .into_iter()
            .find_map(|name| record.remove(name))
            .unwrap_or_default();
        let base = ["base", "base_oid", "base_sha"]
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
            id: field(&mut record, "id")?,
            incident: field(&mut record, "incident")?,
            base: serde_json::from_value(base)?,
            breaker_pr: field(&mut record, "breaker_pr")?,
            failure_kind: field(&mut record, "failure_kind")?,
            signature: field(&mut record, "signature")?,
            reproduction_command: field(&mut record, "reproduction_command")?,
            log_excerpt: field(&mut record, "log_excerpt")?,
            checks: field::<Option<_>>(&mut record, "checks")?.unwrap_or_default(),
            other_change: field(&mut record, "other_change")?,
            ord_repair_package: record.remove("ord_repair_package"),
            repository_text: field(&mut record, "repository_text")?,
            pr_body: field(&mut record, "pr_body")?,
            branch_name: field(&mut record, "branch_name")?,
            change_text: field(&mut record, "change_text")?,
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

    /// Resolve read-only packet evidence for a change or trunk incident from
    /// indexed replay events.
    pub(crate) fn resolve_packet(&self, target: &PacketTarget) -> PacketInput {
        match target {
            PacketTarget::Change(id) => self.resolve_change_packet(id),
            PacketTarget::Incident(id) => self.resolve_incident_packet(id),
        }
    }

    fn resolve_change_packet(&self, id: &str) -> PacketInput {
        let mut input = PacketInput::new(PacketTarget::Change(id.to_owned()));
        let Some(number) = parse_change_number(id) else {
            return input;
        };
        let Some(indexes) = self.changes.get(&number) else {
            return input;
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

        let current_revision = revisions
            .last()
            .and_then(|event| event.oid.as_deref())
            .or_else(|| {
                events.iter().rev().find_map(|event| {
                    event
                        .head
                        .as_deref()
                        .or(event.oid.as_deref())
                        .or_else(|| by_index.get(&event.index?).copied())
                })
            });
        let Some(current_rev) = current_revision else {
            return input;
        };
        input.current_revision = Some(current_rev.to_owned());

        let mut latest_order = (0u64, 0u64);
        let mut failed_checks = Vec::new();
        let mut all_checks = Vec::new();
        for event in &events {
            let rev = if event.kind == "revision" {
                event.oid.as_deref()
            } else {
                event
                    .head
                    .as_deref()
                    .or(event.oid.as_deref())
                    .or_else(|| by_index.get(&event.index?).copied())
            };
            if rev != Some(current_rev) {
                continue;
            }
            latest_order = latest_order.max(event.order());
            if let Some(base) = &event.base {
                input.base = Some(base.clone());
            }
            if let Some(text) = &event.repository_text {
                input.repository_text = Some(text.clone());
            }
            if let Some(text) = &event.pr_body {
                input.pr_body = Some(text.clone());
            }
            if let Some(text) = &event.branch_name {
                input.branch_name = Some(text.clone());
            }
            if let Some(text) = &event.change_text {
                input.change_text = Some(text.clone());
            }
            for check in &event.checks {
                push_unique(&mut all_checks, check);
            }
            match event.kind.as_str() {
                "revision" => {
                    if let Some(kind) = event.failure_kind.as_deref().and_then(parse_failure_kind) {
                        input.failure_kind = kind;
                    }
                    if let Some(sig) = &event.signature {
                        input.signature = Some(sig.clone());
                    }
                    if let Some(cmd) = &event.reproduction_command {
                        input.reproduction_command = Some(cmd.clone());
                    }
                    if let Some(log) = event.log_excerpt.as_ref().or(event.detail.as_ref()) {
                        input.log_excerpt = log.clone();
                    }
                    for path in &event.paths {
                        push_unique(&mut input.paths, path);
                    }
                }
                "pr_check" => {
                    if let Some(name) = &event.name {
                        push_unique(&mut all_checks, name);
                        if event.failed() {
                            push_unique(&mut failed_checks, name);
                        }
                    }
                    if event.failed() {
                        input.failure_kind = event
                            .failure_kind
                            .as_deref()
                            .and_then(parse_failure_kind)
                            .unwrap_or_else(|| {
                                infer_check_failure_kind(
                                    event.name.as_deref(),
                                    event.signature.as_deref(),
                                    event.detail.as_deref(),
                                )
                            });
                        input.signature = event
                            .signature
                            .clone()
                            .or_else(|| event.detail.clone())
                            .or_else(|| {
                                event.name.as_ref().map(|name| {
                                    format!(
                                        "{name}: {}",
                                        event.conclusion.as_deref().unwrap_or("FAILURE")
                                    )
                                })
                            });
                        if let Some(cmd) = &event.reproduction_command {
                            input.reproduction_command = Some(cmd.clone());
                        }
                        if let Some(log) = event.log_excerpt.as_ref().or(event.detail.as_ref()) {
                            input.log_excerpt = log.clone();
                        }
                        for path in &event.paths {
                            push_unique(&mut input.paths, path);
                        }
                    }
                }
                "conflict_replay" => {
                    let reproduced = event.breaker_at.is_some() || !event.paths.is_empty();
                    if reproduced {
                        input.failure_kind = event
                            .failure_kind
                            .as_deref()
                            .and_then(parse_failure_kind)
                            .unwrap_or(FailureKind::Conflict);
                        for path in &event.paths {
                            push_unique(&mut input.paths, path);
                        }
                        let other_change = event
                            .other_change
                            .clone()
                            .or_else(|| event.breaker_pr.map(|pr| format!("#{pr}")))
                            .unwrap_or_else(|| "main".to_owned());
                        let ord_repair_package = event
                            .ord_repair_package
                            .as_ref()
                            .and_then(repair_package_string);
                        input.conflict = Some(ConflictContext {
                            other_change,
                            paths: event.paths.clone(),
                            ord_repair_package,
                        });
                        if let Some(sig) = event.signature.as_ref().or(event.detail.as_ref()) {
                            input.signature = Some(sig.clone());
                        } else if input.signature.is_none() {
                            input.signature = Some("conflict with trunk".to_owned());
                        }
                        if let Some(cmd) = &event.reproduction_command {
                            input.reproduction_command = Some(cmd.clone());
                        }
                        if let Some(log) = event.log_excerpt.as_ref().or(event.detail.as_ref()) {
                            input.log_excerpt = log.clone();
                        }
                    }
                }
                _ => {}
            }
        }

        if input.base.is_none() {
            input.base = self
                .trunk
                .iter()
                .map(|&index| &self.events[index])
                .filter(|event| event.order() <= latest_order)
                .filter_map(|event| event.oid.as_deref())
                .next_back()
                .or_else(|| {
                    self.trunk
                        .iter()
                        .map(|&index| &self.events[index])
                        .filter_map(|event| event.oid.as_deref())
                        .next_back()
                })
                .map(str::to_owned);
        }

        for check in failed_checks {
            push_unique(&mut input.checks, &check);
        }
        for check in all_checks {
            push_unique(&mut input.checks, &check);
        }
        input
    }

    fn resolve_incident_packet(&self, id: &str) -> PacketInput {
        let mut input = PacketInput::new(PacketTarget::Incident(id.to_owned()));
        struct TrunkIncident<'a> {
            start: &'a Event,
            latest: &'a Event,
            base: Option<&'a str>,
            open: bool,
        }
        let mut incidents: Vec<TrunkIncident<'_>> = Vec::new();
        let mut last_green_oid: Option<&str> = None;
        for event in self.trunk.iter().map(|&index| &self.events[index]) {
            match event.ratchet_broken {
                Some(true) => {
                    if let Some(current) = incidents.last_mut().filter(|inc| inc.open) {
                        current.latest = event;
                    } else {
                        incidents.push(TrunkIncident {
                            start: event,
                            latest: event,
                            base: event.base.as_deref().or(last_green_oid),
                            open: true,
                        });
                    }
                }
                Some(false) => {
                    if let Some(current) = incidents.last_mut().filter(|inc| inc.open) {
                        current.open = false;
                    }
                    if let Some(oid) = event.oid.as_deref() {
                        last_green_oid = Some(oid);
                    }
                }
                None => {
                    if let Some(oid) = event.oid.as_deref() {
                        last_green_oid = Some(oid);
                    }
                }
            }
        }

        let matched = incidents
            .iter()
            .rev()
            .find(|inc| matches_trunk_incident(id, inc.start, inc.latest, inc.open));
        let Some(inc) = matched else {
            return input;
        };

        input.failure_kind = if inc.open || inc.start.ratchet_broken == Some(true) {
            FailureKind::TrunkIncident
        } else {
            FailureKind::Other
        };
        input.current_revision = inc.latest.oid.clone().or_else(|| inc.start.oid.clone());
        input.base = inc
            .latest
            .base
            .clone()
            .or_else(|| inc.start.base.clone())
            .or_else(|| inc.base.map(str::to_owned));
        for path in inc
            .latest
            .ratchet_files
            .iter()
            .chain(&inc.start.ratchet_files)
            .chain(&inc.latest.paths)
            .chain(&inc.start.paths)
        {
            push_unique(&mut input.paths, path);
        }
        input.signature = inc
            .latest
            .signature
            .clone()
            .or_else(|| inc.start.signature.clone())
            .or_else(|| inc.latest.detail.clone())
            .or_else(|| inc.start.detail.clone())
            .or_else(|| Some("trunk ratchet broken".to_owned()));
        input.reproduction_command = inc
            .latest
            .reproduction_command
            .clone()
            .or_else(|| inc.start.reproduction_command.clone());
        for check in inc
            .latest
            .checks
            .iter()
            .chain(&inc.start.checks)
            .chain(inc.latest.name.iter())
            .chain(inc.start.name.iter())
        {
            push_unique(&mut input.checks, check);
        }
        input.log_excerpt = inc
            .latest
            .log_excerpt
            .clone()
            .or_else(|| inc.start.log_excerpt.clone())
            .or_else(|| inc.latest.detail.clone())
            .or_else(|| inc.start.detail.clone())
            .unwrap_or_else(|| input.paths.join(", "));
        input.repository_text = inc
            .latest
            .repository_text
            .clone()
            .or_else(|| inc.start.repository_text.clone());
        input.pr_body = inc
            .latest
            .pr_body
            .clone()
            .or_else(|| inc.start.pr_body.clone());
        input.branch_name = inc
            .latest
            .branch_name
            .clone()
            .or_else(|| inc.start.branch_name.clone());
        input.change_text = inc
            .latest
            .change_text
            .clone()
            .or_else(|| inc.start.change_text.clone());
        input
    }
}

fn parse_change_number(id: &str) -> Option<u64> {
    let trimmed = id.trim();
    let stripped = trimmed
        .strip_prefix('#')
        .or_else(|| trimmed.strip_prefix("pr-"))
        .or_else(|| trimmed.strip_prefix("change:"))
        .unwrap_or(trimmed);
    stripped.parse::<u64>().ok()
}

fn parse_failure_kind(value: &str) -> Option<FailureKind> {
    match value {
        "ratchet" => Some(FailureKind::Ratchet),
        "test" => Some(FailureKind::Test),
        "conflict" => Some(FailureKind::Conflict),
        "trunk_incident" => Some(FailureKind::TrunkIncident),
        "other" => Some(FailureKind::Other),
        _ => None,
    }
}

fn infer_check_failure_kind(
    name: Option<&str>,
    signature: Option<&str>,
    detail: Option<&str>,
) -> FailureKind {
    let mentions_ratchet = [name, signature, detail]
        .into_iter()
        .flatten()
        .any(|text| text.to_ascii_lowercase().contains("ratchet"));
    if mentions_ratchet {
        FailureKind::Ratchet
    } else {
        FailureKind::Test
    }
}

fn matches_trunk_incident(id: &str, start: &Event, latest: &Event, open: bool) -> bool {
    let needle = id.trim();
    if open && matches!(needle, "trunk" | "current" | "open") {
        return true;
    }
    for event in [latest, start] {
        if event.incident.as_deref() == Some(needle)
            || event.id.as_deref() == Some(needle)
            || event.oid.as_deref() == Some(needle)
        {
            return true;
        }
        if let Some(pr) = event.landing_pr
            && (needle == pr.to_string()
                || needle == format!("#{pr}")
                || needle == format!("pr-{pr}")
                || needle == format!("trunk-{pr}")
                || needle == format!("incident-{pr}")
                || needle == format!("ratchet-{pr}"))
        {
            return true;
        }
        if needle == format!("trunk-{}", event.sequence)
            || needle == format!("incident-{}", event.sequence)
        {
            return true;
        }
    }
    false
}

fn push_unique(items: &mut Vec<String>, value: &str) {
    if !value.trim().is_empty() && !items.iter().any(|existing| existing == value) {
        items.push(value.to_owned());
    }
}

fn repair_package_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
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
