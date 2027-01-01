use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use forge_core::why::{
    ChangeEvidence, ChangeExplanation, RevisionFact, RevisionObservation, TimelineEntry,
    TimelineKind, explain_change,
};
use forge_server::views;
use forge_server::why::{
    WhyReplay, render_change_json, render_change_page_html, render_change_text,
};
use forge_store::{RecordKind, RehearsalKind, SqliteStore};
use serde_json::{Value, json};

use crate::context::RepoContext;
use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

pub fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup why <change> [--json] [--events <path>] [--html <path>] [--repo <path>] [--store <path>]"
    );
    ExitCode::from(EXIT_USAGE)
}

pub fn run(
    json: bool,
    changes: &[&str],
    events: Option<&str>,
    html: Option<&str>,
    repo: Option<&str>,
    store: Option<&str>,
) -> ExitCode {
    if json && html.is_some() {
        return usage();
    }
    let [change] = changes else {
        if json {
            let data = if changes.is_empty() {
                r#"{"error":"missing change identifier"}"#
            } else {
                r#"{"error":"expected exactly one change identifier"}"#
            };
            emit_json("why", false, data);
        } else {
            eprintln!("Usage: sup why <change> [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    };
    if change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }
    if let Some(events_path) = events {
        let Ok(replay) = WhyReplay::load(Path::new(events_path)) else {
            return unreadable(json, "could not read change events");
        };
        let explanation = replay.explain(change);
        return write_explanation(json, html, Some(events_path), &explanation);
    }

    let resolved = RepoContext::resolve(repo.map(Path::new), store.map(Path::new)).ok();
    if let Some(ctx) = resolved.as_ref()
        && let Ok(Some(db)) = ctx.open_store_readonly()
        && let Some(explanation) = explain_from_store(&db, ctx, change)
    {
        return write_explanation(json, html, None, &explanation);
    }

    if html.is_some() {
        let explanation = explain_change(ChangeEvidence {
            change_id: (*change).to_owned(),
            ..ChangeEvidence::default()
        });
        return write_explanation(json, html, None, &explanation);
    }

    if json {
        println!("{}", views::why(change));
    } else {
        let source = resolved
            .as_ref()
            .map(|ctx| redact_secrets(&ctx.store_path.to_string_lossy()))
            .unwrap_or_else(|| ".supremal/supremal.db".to_owned());
        println!(
            "Change {}: unknown (data_missing_or_stale — no observations recorded in {source}).",
            redact_secrets(change)
        );
        println!(
            "Next: run `sup init` and `sup rehearse` to record local observations, or pass `--events <path>` for offline replay."
        );
    }
    ExitCode::from(EXIT_OK)
}

fn write_explanation(
    json: bool,
    html: Option<&str>,
    source_events: Option<&str>,
    explanation: &ChangeExplanation,
) -> ExitCode {
    let result = match html {
        Some("-") => io::stdout()
            .lock()
            .write_all(render_change_page_html(explanation).as_bytes()),
        Some(path) => {
            if let Some(events) = source_events {
                let same_path = fs::canonicalize(events).ok().is_some_and(|source| {
                    fs::canonicalize(path).is_ok_and(|destination| source == destination)
                });
                if same_path {
                    return unreadable(json, "HTML output cannot be the source replay");
                }
            }
            File::create_new(path).and_then(|mut file| {
                file.write_all(render_change_page_html(explanation).as_bytes())
            })
        }
        None => {
            let output = if json {
                render_change_json(explanation)
            } else {
                render_change_text(explanation)
            };
            writeln!(io::stdout().lock(), "{}", output.trim_end())
        }
    };
    if result.is_err() {
        return unreadable(json, "could not write change explanation");
    }
    ExitCode::from(EXIT_OK)
}

fn explain_from_store(
    store: &SqliteStore,
    ctx: &RepoContext,
    change: &str,
) -> Option<ChangeExplanation> {
    let normalized = change.trim().trim_start_matches('#');
    let resolved_commit = ctx.resolve_rev(change);
    let mut timeline = Vec::new();
    let mut latest_ms: u64 = 0;
    let mut matched_any = false;
    let mut seq = 0u64;

    enum OwnedFact {
        Check {
            oid: String,
            ts: u64,
            seq: u64,
            name: String,
            failed: bool,
        },
        ConflictsWithTrunk {
            oid: String,
            ts: u64,
            seq: u64,
        },
    }
    let mut owned_facts: Vec<OwnedFact> = Vec::new();
    let mut has_revision_entry = false;

    if let Ok(observations) = store.list_observations() {
        for obs in observations {
            let payload_val = serde_json::from_str::<Value>(&obs.payload).ok();
            let id_matches = obs.native_id == change
                || obs.native_id.trim_start_matches('#') == normalized
                || resolved_commit.as_deref() == Some(obs.native_id.as_str())
                || payload_val.as_ref().is_some_and(|v| {
                    v["number"].as_u64().map(|n| n.to_string()).as_deref() == Some(normalized)
                        || v["change"].as_str() == Some(change)
                        || v["change_id"].as_str() == Some(change)
                });
            if !id_matches {
                continue;
            }
            matched_any = true;
            let ts = u64::try_from(obs.occurred_at_ms.max(0)).unwrap_or(0);
            latest_ms = latest_ms.max(ts);
            let title = payload_val
                .as_ref()
                .and_then(|v| v["kind"].as_str().or_else(|| v["name"].as_str()))
                .unwrap_or("observation")
                .to_owned();
            let detail = payload_val
                .as_ref()
                .and_then(|v| v["conclusion"].as_str().or_else(|| v["status"].as_str()))
                .unwrap_or(&obs.native_id)
                .to_owned();
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Action,
                title,
                detail,
                is_old_revision: false,
                revision_oid: resolved_commit.clone(),
                url: None,
            });
            seq += 1;
        }
    }

    if let Ok(ci_rows) = store.list_all_ci_results() {
        for row in ci_rows {
            let commit_matches = row.result.binding.commit.as_deref() == Some(change)
                || (resolved_commit.is_some()
                    && row.result.binding.commit.as_deref() == resolved_commit.as_deref());
            if !commit_matches {
                continue;
            }
            matched_any = true;
            let ts = u64::try_from(row.seq.max(0)).unwrap_or(0);
            latest_ms = latest_ms.max(ts);
            let check = row
                .result
                .binding
                .check
                .clone()
                .unwrap_or_else(|| "check".to_owned());
            let conclusion = row
                .result
                .conclusion
                .clone()
                .unwrap_or_else(|| "unknown".to_owned());
            let failed = matches!(
                conclusion.to_ascii_lowercase().as_str(),
                "failure" | "failed" | "fail"
            );
            if let Some(oid) = row.result.binding.commit.clone() {
                owned_facts.push(OwnedFact::Check {
                    oid: oid.clone(),
                    ts,
                    seq,
                    name: check.clone(),
                    failed,
                });
                if !has_revision_entry {
                    has_revision_entry = true;
                    timeline.push(TimelineEntry {
                        timestamp_ms: ts,
                        sequence: seq,
                        kind: TimelineKind::Revision,
                        title: "recorded revision".to_owned(),
                        detail: oid.clone(),
                        is_old_revision: false,
                        revision_oid: Some(oid),
                        url: None,
                    });
                    seq += 1;
                }
            }
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Check,
                title: check,
                detail: conclusion,
                is_old_revision: false,
                revision_oid: row.result.binding.commit.clone(),
                url: None,
            });
            seq += 1;
        }
    }

    if let Ok(rehearsals) = store.list_rehearsals() {
        for row in rehearsals {
            let matches_right = row.right_commit == change
                || resolved_commit.as_deref() == Some(row.right_commit.as_str());
            let matches_left = row.kind == RehearsalKind::Pair
                && (row.left_commit == change
                    || resolved_commit.as_deref() == Some(row.left_commit.as_str()));
            if !matches_right && !matches_left {
                continue;
            }
            matched_any = true;
            let ts = u64::try_from(row.merge.computed_at_ms.max(0)).unwrap_or(0);
            latest_ms = latest_ms.max(ts);
            let oid = if matches_right {
                row.right_commit.clone()
            } else {
                row.left_commit.clone()
            };
            if matches!(row.kind, RehearsalKind::Trunk) && !row.merge.clean {
                owned_facts.push(OwnedFact::ConflictsWithTrunk {
                    oid: oid.clone(),
                    ts,
                    seq,
                });
            }
            has_revision_entry = true;
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::Revision,
                title: match row.kind {
                    RehearsalKind::Trunk => "trunk rehearsal".to_owned(),
                    RehearsalKind::Pair => "pair rehearsal".to_owned(),
                },
                detail: if row.merge.clean {
                    "clean text merge".to_owned()
                } else {
                    format!("conflict: {}", row.merge.conflict_paths.join(", "))
                },
                is_old_revision: false,
                revision_oid: Some(oid),
                url: None,
            });
            seq += 1;
        }
    }

    if let Ok(view_changes) = store.list_view_records(RecordKind::Change) {
        for record in view_changes {
            if record.id == change
                || record.id.trim_start_matches('#') == normalized
                || resolved_commit.as_deref() == Some(record.id.as_str())
            {
                matched_any = true;
            }
        }
    }

    if !matched_any {
        return None;
    }

    if !has_revision_entry && let Some(oid) = resolved_commit.clone() {
        timeline.push(TimelineEntry {
            timestamp_ms: latest_ms,
            sequence: seq,
            kind: TimelineKind::Revision,
            title: "local revision".to_owned(),
            detail: oid.clone(),
            is_old_revision: false,
            revision_oid: Some(oid),
            url: None,
        });
    }

    let observations: Vec<RevisionObservation<'_>> = owned_facts
        .iter()
        .map(|fact| match fact {
            OwnedFact::Check {
                oid,
                ts,
                seq,
                name,
                failed,
            } => RevisionObservation {
                oid,
                timestamp_ms: *ts,
                sequence: *seq,
                fact: RevisionFact::Check {
                    name,
                    failed: *failed,
                    trunk_passes: None,
                },
            },
            OwnedFact::ConflictsWithTrunk { oid, ts, seq } => RevisionObservation {
                oid,
                timestamp_ms: *ts,
                sequence: *seq,
                fact: RevisionFact::ConflictsWithTrunk,
            },
        })
        .collect();

    let evidence = ChangeEvidence {
        change_id: change.to_owned(),
        as_of_ms: latest_ms.max(1),
        observations,
        timeline,
        ..ChangeEvidence::default()
    };
    Some(explain_change(evidence))
}

fn unreadable(json: bool, message: &str) -> ExitCode {
    if json {
        emit_json("why", false, &json!({"error":message}).to_string());
    } else {
        eprintln!("sup why: {message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}
