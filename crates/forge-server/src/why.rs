//! Shared read-only change explanation for the CLI, HTML and MCP.

mod replay;

use std::fmt::Write as _;

use forge_core::next_step::NextStep;
use forge_core::packet::redact_secrets;
use forge_core::why::{
    ChangeEvidence, ChangeExplanation, RevisionStatus, StateDurations, TimelineKind, explain_change,
};
use serde_json::{Value, json};

use crate::mcp::{MAX_TEXT_BYTES, SCHEMA, bound_text};

pub use replay::WhyReplay;

const HOST: &str = "https://github.com/Ordinality-Labs/ordinality";

fn host_url(number: u64) -> String {
    format!("{HOST}/pull/{number}")
}

fn safe_link(url: &str) -> Option<String> {
    let path = url.strip_prefix(HOST)?.strip_prefix('/')?;
    (!path.is_empty()
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-_#".contains(&byte))
        && redact_secrets(url) == url)
        .then(|| url.to_owned())
}

pub(crate) fn unknown(change: &str) -> ChangeExplanation {
    explain_change(ChangeEvidence {
        change_id: change.into(),
        ..ChangeEvidence::default()
    })
}

fn clean(text: &str) -> String {
    redact_secrets(text)
        .chars()
        .filter(|ch| !ch.is_control() || *ch == '\n')
        .collect()
}

fn untrusted(source: &str, text: &str) -> Value {
    let value = bound_text(&clean(text), MAX_TEXT_BYTES);
    json!({"trust":"untrusted","source":source,"truncated":value.truncated,"text":value.text})
}

fn step_name(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

fn kind_name(kind: TimelineKind) -> &'static str {
    match kind {
        TimelineKind::Revision => "revision",
        TimelineKind::Check => "check",
        TimelineKind::QueueAttempt => "queue_attempt",
        TimelineKind::Incident => "incident",
        TimelineKind::Review => "review",
        TimelineKind::Action => "action",
    }
}

pub fn render_change_json(change: &ChangeExplanation) -> String {
    let durations = change.state_durations;
    let mut context = vec![untrusted("change_id", &change.change_id)];
    let mut text_ref = |source, text: &str| {
        let index = context.len();
        context.push(untrusted(source, text));
        index
    };
    let revisions: Vec<_> = change.revisions.iter().map(|revision| {
        json!({
            "oid": text_ref("revision_oid", &revision.oid),
            "timestamp_ms": revision.timestamp_ms,
            "status": if revision.status == RevisionStatus::Current { "current" } else { "replaced" }
        })
    }).collect();
    let timeline: Vec<_> = change.timeline.iter().map(|entry| {
        json!({
            "timestamp_ms": entry.timestamp_ms, "sequence": entry.sequence,
            "kind": kind_name(entry.kind), "title": text_ref("event_title", &entry.title),
            "detail": text_ref("event_detail", &entry.detail), "is_old_revision":entry.is_old_revision,
            "revision_oid": entry.revision_oid.as_deref().map(|oid| text_ref("revision_oid", oid)),
            "url": entry.url.as_deref().and_then(safe_link),
        })
    }).collect();
    let current_revision = change
        .current_revision
        .as_deref()
        .map(|oid| text_ref("revision_oid", oid));
    let queue_placement = change.queue_placement.as_ref().map(|p| {
        json!({
            "partition": p.partition.as_deref().map(clean),
            "position": p.position,
            "queue_depth": p.queue_depth,
            "priority_tier": p.priority_tier.as_deref().map(clean),
            "freeze_active": p.freeze_active,
            "freeze_window": p.freeze_window.as_deref().map(clean),
            "estimated_wait_ms": p.estimated_wait_ms,
            "data_source": p.data_source.as_deref().map(clean),
            "evidence_age_ms": change.evidence_age_ms,
        })
    });
    let mut data = json!({
        "untrusted_context":context,
        "step":step_name(change.step), "reason_code":change.reason_code, "reason_text":change.reason_text,
        "summary":change.summary, "do_not_push":change.do_not_push, "evidence_age_ms":change.evidence_age_ms,
        "current_revision":current_revision,
        "opened_ms":change.opened_ms, "first_green_ms":change.first_green_ms, "landed_ms":change.landed_ms,
        "revisions":revisions, "timeline":timeline,
        "state_durations":{
            "waiting_on_broken_trunk_secs":durations.waiting_on_broken_trunk_secs, "queue_secs":durations.queue_secs,
            "ci_secs":durations.ci_secs, "repair_secs":durations.repair_secs, "review_secs":durations.review_secs,
            "unknown_secs":durations.unknown_secs, "total_secs":durations.total_secs,
        },
        "links":{
            "host_url":change.links.host_url.as_deref().and_then(safe_link),
            "latest_job_url":change.links.latest_job_url.as_deref().and_then(safe_link),
            "latest_batch_url":change.links.latest_batch_url.as_deref().and_then(safe_link),
        }
    });
    if let Some(placement) = queue_placement {
        data["queue_placement"] = placement;
    }
    json!({
        "schema":SCHEMA, "command":"why", "ok":true, "data":data
    })
    .to_string()
}

fn duration_rows(d: StateDurations) -> [(&'static str, u64); 7] {
    [
        ("Waiting on broken trunk", d.waiting_on_broken_trunk_secs),
        ("Queue", d.queue_secs),
        ("CI", d.ci_secs),
        ("Repair", d.repair_secs),
        ("Review", d.review_secs),
        ("Unknown", d.unknown_secs),
        ("Total", d.total_secs),
    ]
}

fn duration(seconds: u64) -> String {
    format!(
        "{}h {:02}m {:02}s",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn links(change: &ChangeExplanation) -> [(&'static str, Option<&str>); 3] {
    [
        ("Host page", change.links.host_url.as_deref()),
        ("Latest exact job", change.links.latest_job_url.as_deref()),
        ("Latest batch", change.links.latest_batch_url.as_deref()),
    ]
}

fn milestones(change: &ChangeExplanation) -> String {
    match (change.opened_ms, change.first_green_ms, change.landed_ms) {
        (Some(open), Some(green), Some(landed)) => format!(
            "First green in {} seconds; landed {} later.",
            green.saturating_sub(open) / 1_000,
            duration(landed.saturating_sub(green) / 1_000)
        ),
        (Some(open), Some(green), None) => format!(
            "First green in {} seconds.",
            green.saturating_sub(open) / 1_000
        ),
        _ => "First green: unknown.".into(),
    }
}

pub fn render_change_text(change: &ChangeExplanation) -> String {
    let id = clean(&change.change_id);
    let mut out = format!(
        "Change {}: {}\n{}\n",
        id.trim(),
        change.summary,
        milestones(change)
    );
    if let Some(p) = &change.queue_placement {
        let part = p
            .partition
            .as_deref()
            .map_or_else(|| "default".into(), clean);
        let pos = match (p.position, p.queue_depth) {
            (Some(pos), Some(depth)) => format!("{pos}/{depth}"),
            (Some(pos), None) => pos.to_string(),
            _ => "unknown".into(),
        };
        let tier = p
            .priority_tier
            .as_deref()
            .map_or_else(|| "default".into(), clean);
        let freeze = if p.freeze_active {
            match p.freeze_window.as_deref() {
                Some(window) => format!("active ({})", clean(window)),
                None => "active".into(),
            }
        } else {
            "none".into()
        };
        let eta = p
            .estimated_wait_ms
            .map_or_else(|| "unknown".into(), |ms| duration(ms / 1_000));
        let source = p
            .data_source
            .as_deref()
            .map_or_else(|| "unknown".into(), clean);
        let _ = writeln!(
            out,
            "Queue: partition={part} position={pos} priority={tier} freeze={freeze} eta={eta} source={source} age={}ms",
            change.evidence_age_ms
        );
    }
    for (label, seconds) in duration_rows(change.state_durations) {
        let _ = writeln!(out, "{label}: {}", duration(seconds));
    }
    if !change.revisions.is_empty() {
        let _ = writeln!(
            out,
            "Revisions: {} ({} old)",
            change.revisions.len(),
            change.revisions.len() - 1
        );
    }
    for (label, url) in links(change) {
        let _ = writeln!(
            out,
            "{label}: {}",
            url.and_then(safe_link).as_deref().unwrap_or("not recorded")
        );
    }
    for entry in &change.timeline {
        if entry.kind != TimelineKind::Check {
            let title = clean(&entry.title);
            let detail = clean(&entry.detail);
            let old = if entry.is_old_revision {
                " [old revision]"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{}: {}{old} {detail}",
                elapsed(change, entry.timestamp_ms),
                title
            );
        }
    }
    out
}

fn elapsed(change: &ChangeExplanation, at: u64) -> String {
    let start = change
        .opened_ms
        .or_else(|| change.timeline.first().map(|entry| entry.timestamp_ms));
    let start = start.unwrap_or(at);
    let time = duration(at.abs_diff(start) / 1_000);
    if at < start {
        format!("{time} before open")
    } else {
        format!("{time} from open")
    }
}

fn escape(text: &str) -> String {
    let cleaned = clean(text);
    let mut out = String::new();
    for ch in bound_text(&cleaned, MAX_TEXT_BYTES).text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn html_link(out: &mut String, label: &str, url: Option<&str>) {
    if let Some(url) = url.and_then(safe_link) {
        let _ = write!(out, "<a href=\"{}\">{label}</a>", escape(&url));
    } else {
        out.push_str("not recorded");
    }
}

pub fn render_change_page_html(change: &ChangeExplanation) -> String {
    let id = escape(&change.change_id);
    let mut out = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Change {id} · Supremal</title><style>body{{font:1rem/1.5 system-ui,sans-serif;max-width:65rem;margin:2rem auto;padding:0 1rem;color:#17243b;background:#fff}}\
         a{{color:#0b51ab}}dl{{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}}dd{{margin:0}}\
         li{{padding:.35rem 0;overflow-wrap:anywhere}}small{{color:#46546b}}.old{{border:1px solid #756449;padding:0 .3em;border-radius:.25em}}</style></head>\
         <body><main><h1>Change {id}</h1><p><strong>{}</strong></p><p>{}</p>",
        escape(&change.summary),
        escape(&milestones(change))
    );
    out.push_str("<h2>Evidence links</h2><dl>");
    for (label, url) in links(change) {
        let _ = write!(out, "<dt>{label}</dt><dd>");
        html_link(&mut out, label, url);
        out.push_str("</dd>");
    }
    if let Some(p) = &change.queue_placement {
        let part = p.partition.as_deref().unwrap_or("default");
        let pos = match (p.position, p.queue_depth) {
            (Some(pos), Some(depth)) => format!("{pos}/{depth}"),
            (Some(pos), None) => pos.to_string(),
            _ => "unknown".into(),
        };
        let freeze = if p.freeze_active {
            p.freeze_window.as_deref().unwrap_or("active")
        } else {
            "none"
        };
        let eta = p
            .estimated_wait_ms
            .map_or_else(|| "unknown".into(), |ms| duration(ms / 1_000));
        let source = p.data_source.as_deref().unwrap_or("unknown");
        let _ = write!(
            out,
            "</dl><h2>Queue placement</h2><dl>\
             <dt>Partition</dt><dd>{}</dd>\
             <dt>Position</dt><dd>{}</dd>\
             <dt>Priority tier</dt><dd>{}</dd>\
             <dt>Freeze</dt><dd>{}</dd>\
             <dt>Estimated wait</dt><dd>{}</dd>\
             <dt>Source &amp; age</dt><dd>{} ({}ms)</dd>",
            escape(part),
            escape(&pos),
            escape(p.priority_tier.as_deref().unwrap_or("default")),
            escape(freeze),
            escape(&eta),
            escape(source),
            change.evidence_age_ms,
        );
    }
    out.push_str("</dl><h2>Time in each state</h2><dl>");
    for (label, seconds) in duration_rows(change.state_durations) {
        let _ = write!(out, "<dt>{label}</dt><dd>{}</dd>", duration(seconds));
    }
    out.push_str("</dl><p><small>Recorded overlap with a broken trunk is not proof that it caused all the delay. Unmeasured time is unknown.</small></p><h2>Timeline</h2>");
    if change.timeline.is_empty() {
        out.push_str("<p>No events recorded.</p>");
    } else {
        out.push_str("<ol>");
        for entry in &change.timeline {
            let kind = kind_name(entry.kind).replace('_', " ");
            let _ = write!(
                out,
                "<li><small>{} · {kind}</small><br><strong>{}</strong>",
                elapsed(change, entry.timestamp_ms),
                escape(&entry.title)
            );
            if entry.is_old_revision {
                out.push_str(" <span class=\"old\">Old revision</span>");
            }
            if let Some(oid) = &entry.revision_oid {
                let _ = write!(out, " <code>{}</code>", escape(oid));
            }
            if !entry.detail.is_empty() {
                let _ = write!(out, "<br>{}", escape(&entry.detail));
            }
            if entry.url.is_some() {
                out.push_str(" · ");
                html_link(&mut out, "Open evidence", entry.url.as_deref());
            }
            out.push_str("</li>\n");
        }
        out.push_str("</ol>");
    }
    out.push_str("</main></body></html>\n");
    out
}
