use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use forge_core::ci_evidence::CiResult;
use forge_core::why::{
    ChangeEvidence, ChangeExplanation, RevisionFact, RevisionObservation, StateSpan, TimedState,
    TimelineEntry, TimelineKind, explain_change,
};
use forge_store::ci_evidence::CiScope;
use forge_store::{DerivedRecord, Observation, RecordKind, SqliteStore, StoreError};
use serde_json::Value;

use super::{host_url_for, safe_link, unknown};

#[derive(Debug, Clone)]
struct ChangeQuery {
    raw: String,
    repository: Option<String>,
    number: Option<u64>,
}

impl ChangeQuery {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let (repository, number) = parse_repo_and_number(trimmed);
        Self {
            raw: trimmed.to_owned(),
            repository,
            number,
        }
    }

    fn matches_str(&self, candidate: &str) -> bool {
        let candidate = candidate.trim();
        if candidate.is_empty() {
            return false;
        }
        if candidate.eq_ignore_ascii_case(&self.raw) {
            return true;
        }
        let (cand_repo, cand_num) = parse_repo_and_number(candidate);
        match (self.number, cand_num) {
            (Some(want), Some(have)) if want == have => match (&self.repository, &cand_repo) {
                (Some(want_repo), Some(have_repo)) => want_repo.eq_ignore_ascii_case(have_repo),
                (Some(_), None) => false,
                (None, _) => true,
            },
            _ => false,
        }
    }

    fn matches_record(&self, id: &str, repository: Option<&str>, number: Option<u64>) -> bool {
        if self.matches_str(id) {
            return true;
        }
        if let Some(repo) = repository
            && let Some(num) = number
        {
            if let Some(want_num) = self.number {
                if num != want_num {
                    return false;
                }
                if let Some(want_repo) = &self.repository {
                    return want_repo.eq_ignore_ascii_case(repo);
                }
                return true;
            }
        } else if let Some(num) = number
            && self.repository.is_none()
            && self.number == Some(num)
        {
            return true;
        }
        false
    }
}

fn parse_repo_and_number(input: &str) -> (Option<String>, Option<u64>) {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    // Forms: owner/repo#42
    if let Some((repo, num_str)) = trimmed.split_once('#') {
        let repo = repo.trim();
        let num = parse_number_token(num_str);
        if let Some(num) = num {
            if is_repo_slug(repo) {
                return (Some(repo.to_owned()), Some(num));
            }
            if repo.is_empty() || repo.eq_ignore_ascii_case("pr") {
                return (None, Some(num));
            }
        }
    }
    // Forms: owner/repo/pull/42 or owner/repo/pulls/42 or owner/repo/42
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() == 4
        && matches!(parts[2], "pull" | "pulls" | "change" | "changes")
        && let Some(num) = parse_number_token(parts[3])
    {
        let repo = format!("{}/{}", parts[0], parts[1]);
        if is_repo_slug(&repo) {
            return (Some(repo), Some(num));
        }
    }
    if parts.len() == 3
        && let Some(num) = parse_number_token(parts[2])
    {
        let repo = format!("{}/{}", parts[0], parts[1]);
        if is_repo_slug(&repo) {
            return (Some(repo), Some(num));
        }
    }
    if parts.len() == 2
        && matches!(parts[0], "pull" | "pulls" | "pr" | "change")
        && let Some(num) = parse_number_token(parts[1])
    {
        return (None, Some(num));
    }
    // Unqualified forms: 42, #42, pr-42, pr_42, PR #42
    (None, parse_number_token(trimmed))
}

fn parse_number_token(token: &str) -> Option<u64> {
    let token = token.trim();
    let token = token
        .strip_prefix("PR #")
        .or_else(|| token.strip_prefix("pr #"))
        .or_else(|| token.strip_prefix("PR#"))
        .or_else(|| token.strip_prefix("pr#"))
        .or_else(|| token.strip_prefix("pr-"))
        .or_else(|| token.strip_prefix("PR-"))
        .or_else(|| token.strip_prefix("pr_"))
        .or_else(|| token.strip_prefix('#'))
        .unwrap_or(token)
        .trim();
    (!token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()))
        .then(|| token.parse::<u64>().ok())
        .flatten()
}

fn is_repo_slug(value: &str) -> bool {
    let Some((owner, name)) = value.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

struct OwnedObservation {
    oid: String,
    timestamp_ms: u64,
    sequence: u64,
    fact: OwnedFact,
}

enum OwnedFact {
    Check {
        name: String,
        failed: bool,
        trunk_passes: Option<bool>,
    },
    ConflictsWithTrunk,
    QueueAttempt {
        batch: u64,
        active: bool,
    },
    NeedsReview(bool),
}

/// Explain a change by reading observations, derived views, and CI results
/// from a local SQLite database path without creating a missing database.
pub fn explain_from_db_path(path: &Path, change: &str) -> Result<ChangeExplanation, StoreError> {
    if !path.exists() {
        return Ok(unknown(change));
    }
    let store = SqliteStore::open_readonly(path)?;
    explain_from_store(&store, change)
}

/// Explain a change using stored observations, derived views, and CI evidence.
pub fn explain_from_store(
    store: &SqliteStore,
    change: &str,
) -> Result<ChangeExplanation, StoreError> {
    let query = ChangeQuery::parse(change);
    if query.raw.is_empty() {
        return Ok(unknown(change));
    }

    let observations = store.list_observations()?;
    let change_views = store.list_view_records(RecordKind::Change)?;
    let revision_views = store.list_view_records(RecordKind::Revision)?;
    let check_views = store.list_view_records(RecordKind::Check)?;
    let verdict_views = store.list_view_records(RecordKind::Verdict)?;
    let attempt_views = store.list_view_records(RecordKind::Attempt)?;
    let incident_views = store.list_view_records(RecordKind::Incident)?;
    let landing_views = store.list_view_records(RecordKind::Landing)?;

    let mut found_evidence = false;
    let mut as_of_ms: u64 = 0;
    let mut opened_ms: Option<u64> = None;
    let mut landed_ms: Option<u64> = None;
    let mut first_green_ms: Option<u64> = None;
    let mut incident_open = false;
    let mut stale = false;
    let mut host_url: Option<String> = None;
    let mut timeline: Vec<TimelineEntry> = Vec::new();
    let mut rev_observations: Vec<OwnedObservation> = Vec::new();
    let mut spans: Vec<StateSpan> = Vec::new();
    let mut known_revisions: BTreeMap<String, u64> = BTreeMap::new();
    let mut scopes: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut trunk_verdicts: BTreeMap<String, bool> = BTreeMap::new();
    let mut matched_batches: BTreeSet<u64> = BTreeSet::new();
    let mut resolved_repo: Option<(String, String)> = None;
    let mut resolved_number: Option<u64> = query.number;
    let mut next_seq: u64 = 1;

    // 1. Collect trunk verdicts from view_verdicts first so CI checks can compare against trunk.
    for record in &verdict_views {
        if let Ok(payload) = serde_json::from_str::<Value>(&record.payload) {
            let scope = payload["scope"].as_str().or(payload["target"].as_str());
            let is_trunk = scope.is_some_and(|s| s.eq_ignore_ascii_case("trunk"))
                || payload["is_trunk"].as_bool() == Some(true)
                || record.id.starts_with("trunk:");
            if is_trunk
                && let Some(name) = str_field(&payload, &["check", "name", "check_name"])
                && let Some(passes) = parse_pass_verdict(&payload)
            {
                trunk_verdicts.insert(name.to_owned(), passes);
            }
        }
    }

    // 2. Scan observations in append order.
    let mut main_events: Vec<(u64, u64, Value, String, String)> = Vec::new();
    let mut batch_events: Vec<(&Observation, Value)> = Vec::new();
    for obs in &observations {
        let Ok(payload) = serde_json::from_str::<Value>(&obs.payload) else {
            continue;
        };
        let seq = u64_field(&payload, &["sequence"]).unwrap_or_else(|| obs.seq.max(0) as u64);
        next_seq = next_seq.max(seq.saturating_add(1));
        let ts = u64_field(&payload, &["timestamp_ms"]).unwrap_or_else(|| {
            if obs.occurred_at_ms > 0 {
                obs.occurred_at_ms as u64
            } else {
                obs.observed_at_ms.max(0) as u64
            }
        });
        let kind = payload["kind"].as_str().unwrap_or("");
        let repo = payload_repo(&payload, &obs.native_id);
        let number = payload_number(&payload, &obs.native_id);

        if kind == "main" {
            if let Some(check_name) = str_field(&payload, &["check", "name"])
                && let Some(passes) = parse_pass_verdict(&payload)
            {
                trunk_verdicts.insert(check_name.to_owned(), passes);
            }
            main_events.push((
                ts,
                seq,
                payload,
                obs.instance.clone(),
                repo.unwrap_or_default(),
            ));
            continue;
        }
        if matches!(
            kind,
            "batch_check" | "batch_completed" | "batch_closed" | "batch_landed"
        ) {
            batch_events.push((obs, payload));
            continue;
        }
        if kind == "batch_opened" {
            let matches_member = payload["members"].as_array().is_some_and(|members| {
                members.iter().any(|m| {
                    m.as_u64()
                        .is_some_and(|n| resolved_number == Some(n) || query.number == Some(n))
                        || m.as_str().is_some_and(|s| query.matches_str(s))
                })
            }) && repo_matches(&query, repo.as_deref());
            if matches_member {
                found_evidence = true;
                as_of_ms = as_of_ms.max(ts);
                if let Some(batch) = u64_field(&payload, &["number", "batch"]) {
                    matched_batches.insert(batch);
                    if let Some(r) = &repo {
                        scopes.insert((obs.provider.clone(), obs.instance.clone(), r.clone()));
                        resolved_repo.get_or_insert_with(|| (obs.instance.clone(), r.clone()));
                    }
                    let oid = str_field(&payload, &["head", "oid", "revision"]).map(str::to_owned);
                    let batch_url = extract_url(&payload).or_else(|| {
                        repo.as_deref()
                            .and_then(|r| host_url_for(&obs.instance, r, batch))
                    });
                    timeline.push(TimelineEntry {
                        timestamp_ms: ts,
                        sequence: seq,
                        kind: TimelineKind::QueueAttempt,
                        title: format!("Batch #{batch} opened"),
                        detail: str_field(&payload, &["detail"]).unwrap_or("").to_owned(),
                        revision_oid: oid.clone(),
                        is_old_revision: false,
                        url: batch_url,
                    });
                    if let Some(oid) = oid {
                        rev_observations.push(OwnedObservation {
                            oid,
                            timestamp_ms: ts,
                            sequence: seq,
                            fact: OwnedFact::QueueAttempt {
                                batch,
                                active: true,
                            },
                        });
                    }
                }
            }
            continue;
        }

        let id_candidate = str_field(&payload, &["change_id", "change"]).unwrap_or(&obs.native_id);
        if !query.matches_record(id_candidate, repo.as_deref(), number) {
            continue;
        }

        found_evidence = true;
        as_of_ms = as_of_ms.max(ts);
        if let Some(num) = number {
            resolved_number.get_or_insert(num);
        }
        if let Some(r) = &repo {
            scopes.insert((obs.provider.clone(), obs.instance.clone(), r.clone()));
            resolved_repo.get_or_insert_with(|| (obs.instance.clone(), r.clone()));
        }
        if host_url.is_none()
            && let Some(url) = extract_host_url(&payload)
        {
            host_url = Some(url);
        }

        let oid = str_field(
            &payload,
            &["head", "head_sha", "oid", "revision", "commit_oid"],
        )
        .map(str::to_owned);

        match kind {
            "pr_opened" => {
                opened_ms = Some(opened_ms.map_or(ts, |prev| prev.min(ts)));
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Action,
                    title: "Change opened".into(),
                    detail: String::new(),
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "pr_landed" => {
                landed_ms = Some(landed_ms.map_or(ts, |prev| prev.min(ts)));
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Action,
                    title: "Change landed".into(),
                    detail: String::new(),
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "revision" => {
                if let Some(ref rev_oid) = oid {
                    known_revisions
                        .entry(rev_oid.clone())
                        .and_modify(|prev| *prev = (*prev).min(ts))
                        .or_insert(ts);
                }
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Revision,
                    title: "Revision published".into(),
                    detail: String::new(),
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "pr_check" | "check" => {
                let name = str_field(&payload, &["name", "check", "check_name"])
                    .unwrap_or("Unnamed check")
                    .to_owned();
                let conclusion = str_field(&payload, &["conclusion", "verdict", "status"])
                    .unwrap_or("unknown")
                    .to_owned();
                let failed = is_failed_conclusion(&conclusion);
                let trunk_passes = payload["trunk_passes"]
                    .as_bool()
                    .or_else(|| trunk_verdicts.get(&name).copied());
                if let Some(ref rev_oid) = oid {
                    known_revisions.entry(rev_oid.clone()).or_insert(ts);
                    if is_terminal_conclusion(&conclusion) {
                        rev_observations.push(OwnedObservation {
                            oid: rev_oid.clone(),
                            timestamp_ms: ts,
                            sequence: seq,
                            fact: OwnedFact::Check {
                                name: name.clone(),
                                failed,
                                trunk_passes,
                            },
                        });
                    }
                }
                if let (Some(start), Some(completed)) = (
                    u64_field(&payload, &["started_at_ms", "started_at"]),
                    u64_field(&payload, &["completed_at_ms", "completed_at"]),
                ) && !conclusion.eq_ignore_ascii_case("SKIPPED")
                {
                    let start_ms = normalize_ms(start);
                    let end_ms = normalize_ms(completed);
                    spans.push(StateSpan {
                        start_ms,
                        end_ms,
                        state: TimedState::Ci,
                    });
                }
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Check,
                    title: name,
                    detail: conclusion,
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "conflict_replay" | "conflict" => {
                let reproduced = payload["breaker_at"].is_u64()
                    || payload["conflicts_with_trunk"].as_bool() == Some(true)
                    || payload["reproduced"].as_bool() == Some(true);
                if reproduced && let Some(ref rev_oid) = oid {
                    rev_observations.push(OwnedObservation {
                        oid: rev_oid.clone(),
                        timestamp_ms: ts,
                        sequence: seq,
                        fact: OwnedFact::ConflictsWithTrunk,
                    });
                }
                let paths = payload["paths"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Action,
                    title: if reproduced {
                        "Conflict with trunk reproduced"
                    } else {
                        "Conflict with trunk not reproduced"
                    }
                    .into(),
                    detail: paths,
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "pr_review" | "review" => {
                if let (Some(rev_oid), Some(required)) =
                    (&oid, payload["review_required"].as_bool())
                {
                    rev_observations.push(OwnedObservation {
                        oid: rev_oid.clone(),
                        timestamp_ms: ts,
                        sequence: seq,
                        fact: OwnedFact::NeedsReview(required),
                    });
                }
                let detail = str_field(&payload, &["detail", "conclusion", "state"])
                    .unwrap_or("unknown")
                    .to_owned();
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Review,
                    title: "Review recorded".into(),
                    detail,
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            "pr_action" | "action" => {
                let detail = str_field(&payload, &["detail", "action"])
                    .unwrap_or("unknown")
                    .to_owned();
                timeline.push(TimelineEntry {
                    timestamp_ms: ts,
                    sequence: seq,
                    kind: TimelineKind::Action,
                    title: "Action recorded".into(),
                    detail,
                    revision_oid: oid,
                    is_old_revision: false,
                    url: extract_url(&payload),
                });
            }
            _ => {
                // Snapshot/state-style observation for a change/PR.
                apply_change_snapshot(
                    &payload,
                    ts,
                    seq,
                    &trunk_verdicts,
                    &mut opened_ms,
                    &mut landed_ms,
                    &mut first_green_ms,
                    &mut stale,
                    &mut known_revisions,
                    &mut timeline,
                    &mut rev_observations,
                    &mut spans,
                );
            }
        }
    }

    // Apply batch_check / batch_closed events for any batches this change joined.
    for (obs, payload) in &batch_events {
        let Some(batch) = u64_field(payload, &["number", "batch"]) else {
            continue;
        };
        if !matched_batches.contains(&batch) {
            continue;
        }
        let seq = u64_field(payload, &["sequence"]).unwrap_or_else(|| obs.seq.max(0) as u64);
        let ts = u64_field(payload, &["timestamp_ms"]).unwrap_or_else(|| {
            if obs.occurred_at_ms > 0 {
                obs.occurred_at_ms as u64
            } else {
                obs.observed_at_ms.max(0) as u64
            }
        });
        as_of_ms = as_of_ms.max(ts);
        let kind = payload["kind"].as_str().unwrap_or("");
        let oid = known_revisions.keys().next_back().cloned();
        if kind == "batch_check" {
            let name = str_field(payload, &["name", "check"]).unwrap_or("Unnamed check");
            let conclusion = str_field(payload, &["conclusion"]).unwrap_or("unknown");
            let blocking_failure = is_failed_conclusion(conclusion)
                || matches!(conclusion, "CANCELLED" | "ACTION_REQUIRED");
            if (blocking_failure || payload["checks_complete"].as_bool() == Some(true))
                && let Some(ref rev_oid) = oid
            {
                rev_observations.push(OwnedObservation {
                    oid: rev_oid.clone(),
                    timestamp_ms: ts,
                    sequence: seq,
                    fact: OwnedFact::QueueAttempt {
                        batch,
                        active: false,
                    },
                });
            }
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Check,
                title: format!("Batch #{batch}: {name}"),
                detail: conclusion.to_owned(),
                revision_oid: oid,
                is_old_revision: false,
                url: extract_url(payload),
            });
        } else {
            if let Some(ref rev_oid) = oid {
                rev_observations.push(OwnedObservation {
                    oid: rev_oid.clone(),
                    timestamp_ms: ts,
                    sequence: seq,
                    fact: OwnedFact::QueueAttempt {
                        batch,
                        active: false,
                    },
                });
            }
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::QueueAttempt,
                title: format!("Batch #{batch} ended"),
                detail: str_field(payload, &["conclusion"]).unwrap_or("").to_owned(),
                revision_oid: oid,
                is_old_revision: false,
                url: extract_url(payload),
            });
        }
    }

    // 3. Apply derived views (Change, Revision, Check, Attempt, Incident, Landing).
    for record in &change_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let repo = payload_repo(&payload, &record.id);
        let number = payload_number(&payload, &record.id);
        let id_candidate = str_field(&payload, &["change_id", "change"]).unwrap_or(&record.id);
        if !query.matches_record(id_candidate, repo.as_deref(), number) {
            continue;
        }
        found_evidence = true;
        let ts = u64_field(&payload, &["updated_at_ms", "timestamp_ms", "opened_ms"]).unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = record.source_seq.max(0) as u64;
        next_seq = next_seq.max(seq.saturating_add(1));
        if let Some(num) = number {
            resolved_number.get_or_insert(num);
        }
        let provider = str_field(&payload, &["provider"]).unwrap_or("github");
        let instance = str_field(&payload, &["instance"]).unwrap_or("github.com");
        if let Some(r) = &repo {
            scopes.insert((provider.to_owned(), instance.to_owned(), r.clone()));
            resolved_repo.get_or_insert_with(|| (instance.to_owned(), r.clone()));
        }
        if host_url.is_none()
            && let Some(url) = extract_host_url(&payload)
        {
            host_url = Some(url);
        }
        apply_change_snapshot(
            &payload,
            ts,
            seq,
            &trunk_verdicts,
            &mut opened_ms,
            &mut landed_ms,
            &mut first_green_ms,
            &mut stale,
            &mut known_revisions,
            &mut timeline,
            &mut rev_observations,
            &mut spans,
        );
    }

    for record in &revision_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        if !record_matches_change(&query, record, &payload) {
            continue;
        }
        let Some(oid) = str_field(&payload, &["oid", "head_sha", "commit_oid", "revision"]) else {
            continue;
        };
        found_evidence = true;
        let ts = u64_field(&payload, &["timestamp_ms", "published_at_ms"]).unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = record.source_seq.max(0) as u64;
        next_seq = next_seq.max(seq.saturating_add(1));
        if known_revisions.insert(oid.to_owned(), ts).is_none() {
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Revision,
                title: "Revision published".into(),
                detail: String::new(),
                revision_oid: Some(oid.to_owned()),
                is_old_revision: false,
                url: extract_url(&payload),
            });
        }
    }

    for record in &check_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let oid = str_field(&payload, &["oid", "head_sha", "commit_oid", "revision"]);
        let matches_rev = oid.is_some_and(|o| known_revisions.contains_key(o));
        if !matches_rev && !record_matches_change(&query, record, &payload) {
            continue;
        }
        found_evidence = true;
        let ts = u64_field(&payload, &["timestamp_ms", "completed_at_ms"]).unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = record.source_seq.max(0) as u64;
        next_seq = next_seq.max(seq.saturating_add(1));
        let name = str_field(&payload, &["name", "check", "check_name"])
            .unwrap_or("Unnamed check")
            .to_owned();
        let conclusion = str_field(&payload, &["conclusion", "verdict", "status"])
            .unwrap_or("unknown")
            .to_owned();
        let failed = is_failed_conclusion(&conclusion);
        let trunk_passes = payload["trunk_passes"]
            .as_bool()
            .or_else(|| trunk_verdicts.get(&name).copied());
        if let Some(oid) = oid
            && is_terminal_conclusion(&conclusion)
        {
            rev_observations.push(OwnedObservation {
                oid: oid.to_owned(),
                timestamp_ms: ts,
                sequence: seq,
                fact: OwnedFact::Check {
                    name: name.clone(),
                    failed,
                    trunk_passes,
                },
            });
        }
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::Check,
            title: name,
            detail: conclusion,
            revision_oid: oid.map(str::to_owned),
            is_old_revision: false,
            url: extract_url(&payload),
        });
    }

    for record in &attempt_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        if !record_matches_change(&query, record, &payload) {
            continue;
        }
        found_evidence = true;
        let ts = u64_field(&payload, &["timestamp_ms", "opened_ms"]).unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = record.source_seq.max(0) as u64;
        next_seq = next_seq.max(seq.saturating_add(1));
        let batch = u64_field(&payload, &["batch", "number"]).unwrap_or(0);
        let active = payload["active"].as_bool().unwrap_or(false);
        let oid = str_field(&payload, &["oid", "head_sha", "revision"])
            .map(str::to_owned)
            .or_else(|| known_revisions.keys().next_back().cloned());
        if let Some(ref rev_oid) = oid {
            rev_observations.push(OwnedObservation {
                oid: rev_oid.clone(),
                timestamp_ms: ts,
                sequence: seq,
                fact: OwnedFact::QueueAttempt { batch, active },
            });
        }
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::QueueAttempt,
            title: if batch > 0 {
                format!("Batch #{batch} attempt")
            } else {
                "Queue attempt".into()
            },
            detail: str_field(&payload, &["detail", "status"])
                .unwrap_or("")
                .to_owned(),
            revision_oid: oid,
            is_old_revision: false,
            url: extract_url(&payload),
        });
    }

    for record in &landing_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        if !record_matches_change(&query, record, &payload) {
            continue;
        }
        found_evidence = true;
        let ts = u64_field(&payload, &["landed_ms", "timestamp_ms"]).unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        landed_ms = Some(landed_ms.map_or(ts, |prev| prev.min(ts)));
        let seq = record.source_seq.max(0) as u64;
        next_seq = next_seq.max(seq.saturating_add(1));
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::Action,
            title: "Change landed".into(),
            detail: String::new(),
            revision_oid: str_field(&payload, &["oid", "head_sha"]).map(str::to_owned),
            is_old_revision: false,
            url: extract_url(&payload),
        });
    }

    // 4. Attach CI evidence from ci_results for discovered repository scopes.
    if scopes.is_empty()
        && let Some(repo) = &query.repository
    {
        scopes.insert(("github".to_owned(), "github.com".to_owned(), repo.clone()));
    }
    let existing_checks: BTreeSet<(String, String, String)> = timeline
        .iter()
        .filter(|e| e.kind == TimelineKind::Check)
        .map(|e| {
            (
                e.revision_oid.clone().unwrap_or_default(),
                e.title.clone(),
                e.detail.to_ascii_lowercase(),
            )
        })
        .collect();

    for (provider, instance, repository) in &scopes {
        let scope = CiScope {
            provider,
            instance,
            repository,
        };
        let Ok(results) = store.list_ci_results(scope) else {
            continue;
        };
        for ci in results {
            append_ci_result_evidence(
                &ci,
                &known_revisions,
                &existing_checks,
                &trunk_verdicts,
                &mut found_evidence,
                &mut as_of_ms,
                &mut next_seq,
                &mut timeline,
                &mut rev_observations,
            );
        }
    }

    if !found_evidence {
        return Ok(unknown(change));
    }

    // 5. Apply trunk incidents (from main observations and view_incidents).
    let end = landed_ms.unwrap_or(as_of_ms);
    apply_trunk_incidents(
        &query,
        &main_events,
        &incident_views,
        opened_ms,
        first_green_ms,
        end,
        &mut incident_open,
        &mut as_of_ms,
        &mut next_seq,
        &mut timeline,
        &mut spans,
    );

    // Ensure host_url is built from repository metadata if not explicitly recorded.
    if host_url.is_none()
        && let (Some((instance, repo)), Some(num)) = (&resolved_repo, resolved_number)
    {
        host_url = host_url_for(instance, repo, num);
    }

    let observations_ref: Vec<RevisionObservation<'_>> = rev_observations
        .iter()
        .map(|obs| RevisionObservation {
            oid: obs.oid.as_str(),
            timestamp_ms: obs.timestamp_ms,
            sequence: obs.sequence,
            fact: match &obs.fact {
                OwnedFact::Check {
                    name,
                    failed,
                    trunk_passes,
                } => RevisionFact::Check {
                    name: name.as_str(),
                    failed: *failed,
                    trunk_passes: *trunk_passes,
                },
                OwnedFact::ConflictsWithTrunk => RevisionFact::ConflictsWithTrunk,
                OwnedFact::QueueAttempt { batch, active } => RevisionFact::QueueAttempt {
                    batch: *batch,
                    active: *active,
                },
                OwnedFact::NeedsReview(required) => RevisionFact::NeedsReview(*required),
            },
        })
        .collect();

    let change_id = if let (Some((_, repo)), Some(num)) = (&resolved_repo, resolved_number) {
        if query.repository.is_some() {
            format!("{repo}#{num}")
        } else {
            query.raw
        }
    } else {
        query.raw
    };

    Ok(explain_change(ChangeEvidence {
        change_id,
        as_of_ms,
        opened_ms,
        landed_ms,
        first_green_ms,
        incident_open,
        stale,
        observations: observations_ref,
        spans,
        host_url,
        timeline,
    }))
}

#[allow(clippy::too_many_arguments)]
fn apply_change_snapshot(
    payload: &Value,
    ts: u64,
    seq: u64,
    trunk_verdicts: &BTreeMap<String, bool>,
    opened_ms: &mut Option<u64>,
    landed_ms: &mut Option<u64>,
    first_green_ms: &mut Option<u64>,
    stale: &mut bool,
    known_revisions: &mut BTreeMap<String, u64>,
    timeline: &mut Vec<TimelineEntry>,
    rev_observations: &mut Vec<OwnedObservation>,
    spans: &mut Vec<StateSpan>,
) {
    if let Some(open) = u64_field(payload, &["opened_ms", "created_at_ms"]) {
        *opened_ms = Some(opened_ms.map_or(open, |prev| prev.min(open)));
    }
    if let Some(landed) = u64_field(payload, &["landed_ms", "merged_at_ms"]) {
        *landed_ms = Some(landed_ms.map_or(landed, |prev| prev.min(landed)));
    }
    if let Some(green) = u64_field(payload, &["first_green_ms"]) {
        *first_green_ms = Some(first_green_ms.map_or(green, |prev| prev.min(green)));
    }
    if payload["stale"].as_bool() == Some(true) {
        *stale = true;
    }
    let rev_oid = str_field(
        payload,
        &["current_revision", "head_sha", "head", "oid", "revision"],
    )
    .map(str::to_owned);
    if let Some(ref oid) = rev_oid {
        let rev_ts = u64_field(payload, &["revision_timestamp_ms", "updated_at_ms"])
            .or(*opened_ms)
            .unwrap_or(ts);
        if known_revisions.insert(oid.clone(), rev_ts).is_none() {
            timeline.push(TimelineEntry {
                timestamp_ms: rev_ts,
                sequence: seq,
                kind: TimelineKind::Revision,
                title: "Revision published".into(),
                detail: String::new(),
                revision_oid: Some(oid.clone()),
                is_old_revision: false,
                url: extract_url(payload),
            });
        }
        if payload["conflicts_with_trunk"].as_bool() == Some(true) {
            rev_observations.push(OwnedObservation {
                oid: oid.clone(),
                timestamp_ms: ts,
                sequence: seq,
                fact: OwnedFact::ConflictsWithTrunk,
            });
        }
        if let Some(required) = payload["review_required"].as_bool() {
            rev_observations.push(OwnedObservation {
                oid: oid.clone(),
                timestamp_ms: ts,
                sequence: seq,
                fact: OwnedFact::NeedsReview(required),
            });
        }
    }
    if let Some(checks) = payload["checks"].as_array() {
        for (idx, check) in checks.iter().enumerate() {
            let name = str_field(check, &["name", "check"]).unwrap_or("Unnamed check");
            let conclusion =
                str_field(check, &["conclusion", "verdict", "status"]).unwrap_or("unknown");
            let check_ts = u64_field(check, &["timestamp_ms", "completed_at_ms"]).unwrap_or(ts);
            let check_seq = seq.saturating_add(idx as u64 + 1);
            let check_oid = str_field(check, &["oid", "head_sha", "revision"])
                .map(str::to_owned)
                .or_else(|| rev_oid.clone());
            let failed = is_failed_conclusion(conclusion);
            let trunk_passes = check["trunk_passes"]
                .as_bool()
                .or_else(|| trunk_verdicts.get(name).copied());
            if let Some(ref oid) = check_oid
                && is_terminal_conclusion(conclusion)
            {
                rev_observations.push(OwnedObservation {
                    oid: oid.clone(),
                    timestamp_ms: check_ts,
                    sequence: check_seq,
                    fact: OwnedFact::Check {
                        name: name.to_owned(),
                        failed,
                        trunk_passes,
                    },
                });
            }
            if let (Some(start), Some(completed)) = (
                u64_field(check, &["started_at_ms", "started_at"]),
                u64_field(check, &["completed_at_ms", "completed_at"]),
            ) && !conclusion.eq_ignore_ascii_case("SKIPPED")
            {
                spans.push(StateSpan {
                    start_ms: normalize_ms(start),
                    end_ms: normalize_ms(completed),
                    state: TimedState::Ci,
                });
            }
            timeline.push(TimelineEntry {
                timestamp_ms: check_ts,
                sequence: check_seq,
                kind: TimelineKind::Check,
                title: name.to_owned(),
                detail: conclusion.to_owned(),
                revision_oid: check_oid,
                is_old_revision: false,
                url: extract_url(check),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn append_ci_result_evidence(
    ci: &CiResult,
    known_revisions: &BTreeMap<String, u64>,
    existing_checks: &BTreeSet<(String, String, String)>,
    trunk_verdicts: &BTreeMap<String, bool>,
    found_evidence: &mut bool,
    as_of_ms: &mut u64,
    next_seq: &mut u64,
    timeline: &mut Vec<TimelineEntry>,
    rev_observations: &mut Vec<OwnedObservation>,
) {
    let Some(commit) = ci.binding.commit.as_deref() else {
        return;
    };
    let Some(&rev_ts) = known_revisions.get(commit) else {
        return;
    };
    let name = ci
        .binding
        .check
        .as_deref()
        .unwrap_or("Unnamed check")
        .to_owned();
    let conclusion = ci.conclusion.as_deref().unwrap_or("unknown").to_owned();
    let key = (
        commit.to_owned(),
        name.clone(),
        conclusion.to_ascii_lowercase(),
    );
    if existing_checks.contains(&key) {
        return;
    }
    *found_evidence = true;
    let ts = (*as_of_ms).max(rev_ts);
    *as_of_ms = ts;
    let seq = *next_seq;
    *next_seq = next_seq.saturating_add(1);
    let failed = is_failed_conclusion(&conclusion);
    let trunk_passes = trunk_verdicts.get(&name).copied();
    if is_terminal_conclusion(&conclusion) {
        rev_observations.push(OwnedObservation {
            oid: commit.to_owned(),
            timestamp_ms: ts,
            sequence: seq,
            fact: OwnedFact::Check {
                name: name.clone(),
                failed,
                trunk_passes,
            },
        });
    }
    let detail = match ci.attempt {
        Some(attempt) => format!("{conclusion} (attempt {attempt})"),
        None => conclusion,
    };
    timeline.push(TimelineEntry {
        timestamp_ms: ts,
        sequence: seq,
        kind: TimelineKind::Check,
        title: name,
        detail,
        revision_oid: Some(commit.to_owned()),
        is_old_revision: false,
        url: None,
    });
}

#[allow(clippy::too_many_arguments)]
fn apply_trunk_incidents(
    query: &ChangeQuery,
    main_events: &[(u64, u64, Value, String, String)],
    incident_views: &[DerivedRecord],
    opened_ms: Option<u64>,
    first_green_ms: Option<u64>,
    end: u64,
    incident_open: &mut bool,
    as_of_ms: &mut u64,
    next_seq: &mut u64,
    timeline: &mut Vec<TimelineEntry>,
    spans: &mut Vec<StateSpan>,
) {
    let change_start = opened_ms.unwrap_or(0);
    let mut broken_since: Option<&(u64, u64, Value, String, String)> = None;
    for event in main_events {
        let (ts, seq, payload, _instance, repo) = event;
        if *ts > end && end > 0 {
            break;
        }
        if !repo.is_empty() && !repo_matches(query, Some(repo.as_str())) {
            continue;
        }
        match (payload["ratchet_broken"].as_bool(), broken_since) {
            (Some(true), None) => broken_since = Some(event),
            (Some(false), Some(start)) => {
                if *ts >= change_start {
                    let detail = start.2["ratchet_files"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    let url = u64_field(&start.2, &["landing_pr"])
                        .and_then(|n| host_url_for(&start.3, &start.4, n))
                        .or_else(|| extract_url(&start.2));
                    timeline.push(TimelineEntry {
                        timestamp_ms: start.0,
                        sequence: start.1,
                        kind: TimelineKind::Incident,
                        title: "Trunk ratchet broke".into(),
                        detail,
                        revision_oid: None,
                        is_old_revision: false,
                        url,
                    });
                    if let Some(green) = first_green_ms {
                        spans.push(StateSpan {
                            start_ms: start.0.max(green),
                            end_ms: *ts,
                            state: TimedState::WaitingOnBrokenTrunk,
                        });
                    }
                    timeline.push(TimelineEntry {
                        timestamp_ms: *ts,
                        sequence: *seq,
                        kind: TimelineKind::Incident,
                        title: "Trunk ratchet recovered".into(),
                        detail: String::new(),
                        revision_oid: None,
                        is_old_revision: false,
                        url: extract_url(payload),
                    });
                }
                broken_since = None;
            }
            _ => {}
        }
    }
    if let Some(start) = broken_since {
        *incident_open = true;
        let detail = start.2["ratchet_files"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let url = u64_field(&start.2, &["landing_pr"])
            .and_then(|n| host_url_for(&start.3, &start.4, n))
            .or_else(|| extract_url(&start.2));
        timeline.push(TimelineEntry {
            timestamp_ms: start.0,
            sequence: start.1,
            kind: TimelineKind::Incident,
            title: "Trunk ratchet broke".into(),
            detail,
            revision_oid: None,
            is_old_revision: false,
            url,
        });
        if let Some(green) = first_green_ms {
            spans.push(StateSpan {
                start_ms: start.0.max(green),
                end_ms: end,
                state: TimedState::WaitingOnBrokenTrunk,
            });
        }
    }

    for record in incident_views {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let repo = payload_repo(&payload, &record.id);
        if !repo_matches(query, repo.as_deref()) {
            continue;
        }
        let open = payload["open"].as_bool() == Some(true)
            || str_field(&payload, &["status"]).is_some_and(|s| s.eq_ignore_ascii_case("open"));
        let ts = u64_field(&payload, &["started_at_ms", "opened_ms", "timestamp_ms"]).unwrap_or(0);
        if open {
            *incident_open = true;
            *as_of_ms = (*as_of_ms).max(ts);
            let seq = *next_seq;
            *next_seq = next_seq.saturating_add(1);
            let title = str_field(&payload, &["title", "check"])
                .map(|c| format!("Trunk incident: {c}"))
                .unwrap_or_else(|| "Trunk incident open".into());
            let detail = str_field(&payload, &["detail", "reason"])
                .unwrap_or("")
                .to_owned();
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Incident,
                title,
                detail,
                revision_oid: None,
                is_old_revision: false,
                url: extract_url(&payload),
            });
            if let Some(green) = first_green_ms {
                spans.push(StateSpan {
                    start_ms: ts.max(green),
                    end_ms: (*as_of_ms).max(end),
                    state: TimedState::WaitingOnBrokenTrunk,
                });
            }
        }
    }
}

fn record_matches_change(query: &ChangeQuery, record: &DerivedRecord, payload: &Value) -> bool {
    let repo = payload_repo(payload, &record.id);
    let number = payload_number(payload, &record.id);
    let id_candidate = str_field(payload, &["change_id", "change"]).unwrap_or(&record.id);
    query.matches_record(id_candidate, repo.as_deref(), number)
}

fn repo_matches(query: &ChangeQuery, candidate: Option<&str>) -> bool {
    match (&query.repository, candidate) {
        (Some(want), Some(have)) => want.eq_ignore_ascii_case(have),
        _ => true,
    }
}

fn payload_repo(payload: &Value, fallback_id: &str) -> Option<String> {
    str_field(payload, &["repository", "repo"])
        .filter(|s| is_repo_slug(s))
        .map(str::to_owned)
        .or_else(|| parse_repo_and_number(fallback_id).0)
}

fn payload_number(payload: &Value, fallback_id: &str) -> Option<u64> {
    u64_field(payload, &["number", "pr_number"])
        .or_else(|| {
            str_field(payload, &["change_id", "change"]).and_then(|s| parse_repo_and_number(s).1)
        })
        .or_else(|| parse_repo_and_number(fallback_id).1)
}

fn str_field<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

fn u64_field(value: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_u64))
}

fn extract_url(value: &Value) -> Option<String> {
    str_field(value, &["url", "details_url", "detailsUrl", "html_url"]).and_then(safe_link)
}

fn extract_host_url(value: &Value) -> Option<String> {
    str_field(value, &["host_url", "html_url", "url"]).and_then(safe_link)
}

fn normalize_ms(raw: u64) -> u64 {
    // Timestamps in seconds (e.g. 1_700_000_000) vs milliseconds (1_700_000_000_000).
    if raw < 10_000_000_000 {
        raw.saturating_mul(1_000)
    } else {
        raw
    }
}

fn is_failed_conclusion(conclusion: &str) -> bool {
    matches!(
        conclusion.to_ascii_uppercase().as_str(),
        "FAILURE" | "FAIL" | "FAILED" | "TIMED_OUT" | "ERROR"
    )
}

fn is_terminal_conclusion(conclusion: &str) -> bool {
    matches!(
        conclusion.to_ascii_uppercase().as_str(),
        "SUCCESS" | "PASS" | "PASSED" | "FAILURE" | "FAIL" | "FAILED" | "TIMED_OUT" | "ERROR"
    )
}

fn parse_pass_verdict(payload: &Value) -> Option<bool> {
    if let Some(passes) = payload["passes"].as_bool() {
        return Some(passes);
    }
    let verdict = str_field(payload, &["verdict", "conclusion", "status"])?;
    match verdict.to_ascii_uppercase().as_str() {
        "PASS" | "PASSED" | "SUCCESS" => Some(true),
        "FAIL" | "FAILED" | "FAILURE" | "TIMED_OUT" | "ERROR" => Some(false),
        _ => None,
    }
}
