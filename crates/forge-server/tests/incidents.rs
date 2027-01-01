use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use flate2::read::MultiGzDecoder;
use forge_server::api::Server;
use forge_server::service::{NotificationGate, NotifyKind};
use forge_server::web::{DataStatus, LandingView, OpenIncidentView, Views};
use forge_store::{IncidentProjector, ObservationInput, SqliteStore, sha256_hex};
use serde_json::{Value, json};

fn obs(native_id: &str, occurred_at_ms: i64, payload: Value) -> ObservationInput {
    let payload = payload.to_string();
    ObservationInput {
        provider: "github".to_owned(),
        instance: "github.com".to_owned(),
        account: "acct-1".to_owned(),
        native_id: native_id.to_owned(),
        observed_at_ms: occurred_at_ms,
        occurred_at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    }
}

fn http_get(server: &Server, target: &str) -> (String, Value) {
    let addr = server.local_addr();
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        server.session_token()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().to_owned();
    let parsed: Value = serde_json::from_str(body).unwrap();
    (status, parsed)
}

#[test]
fn notification_gate_fires_once_for_200_failed_batches_and_notifies_again_after_trunk_pass() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let mut gate = NotificationGate::new();

    // 1. Trunk breaks.
    store
        .append_observation(&obs(
            "trunk/c1",
            1_000,
            json!({
                "kind": "trunk",
                "commit": "c1",
                "landing_pr": 4568,
                "batch": "batch-4631",
                "batch_ran_check": false,
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "fail",
                    "text": "ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds allowlist cap 800"
                }]
            }),
        ))
        .unwrap();

    let first = gate
        .rebuild_incidents_and_notify(&mut store, 1, &mut IncidentProjector::new())
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].kind, NotifyKind::NewIncident);
    assert_eq!(gate.sent_count(), 1);

    // 2. 200 repeated failing queue batches against the same broken trunk.
    let mut pending_batches = Vec::new();
    for batch_num in 1..=200_u64 {
        pending_batches.push(obs(
            &format!("batch/{batch_num}"),
            1_000 + (batch_num as i64) * 100,
            json!({
                "kind": "queue_batch",
                "number": batch_num,
                "members": [batch_num + 5000],
                "outcome": "failed",
                "jobs_failed": ["check (linux static)"],
                "failure_diagnostics": {
                    "check (linux static)": format!(
                        "ERROR: scripts/experiment-2/selftest-perf.sh: {} lines exceeds allowlist cap 800",
                        836 + (batch_num % 5)
                    )
                }
            }),
        ));
        // Rebuild periodically and at the end to verify zero duplicate notifications.
        if batch_num <= 5 || batch_num % 50 == 0 {
            store.append_observations(&pending_batches).unwrap();
            pending_batches.clear();
            let emitted = gate
                .rebuild_incidents_and_notify(&mut store, 1, &mut IncidentProjector::new())
                .unwrap();
            assert!(
                emitted.is_empty(),
                "unexpected duplicate notification at batch {batch_num}"
            );
        }
    }

    let incidents = store.list_incidents().unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].status, "open");
    assert_eq!(incidents[0].attribution, "trunk");
    assert_eq!(incidents[0].affected_batches, 200);
    assert_eq!(gate.sent_count(), 1);

    // 3. Skipped check on trunk must NOT close the incident or clear the gate.
    store
        .append_observation(&obs(
            "trunk/c2-skipped",
            25_000,
            json!({
                "kind": "trunk",
                "commit": "c2-skipped",
                "checks": [{
                    "name": "check (linux static)",
                    "conclusion": "SKIPPED"
                }]
            }),
        ))
        .unwrap();
    let skipped = gate
        .rebuild_incidents_and_notify(&mut store, 1, &mut IncidentProjector::new())
        .unwrap();
    assert!(skipped.is_empty());
    assert_eq!(store.list_incidents().unwrap()[0].status, "open");
    assert_eq!(gate.sent_count(), 1);

    // 4. Passing verdict on a later trunk commit closes the incident and clears the gate.
    store
        .append_observation(&obs(
            "trunk/c3-pass",
            30_000,
            json!({
                "kind": "trunk",
                "commit": "c3-pass",
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "pass"
                }]
            }),
        ))
        .unwrap();
    let closed = gate
        .rebuild_incidents_and_notify(&mut store, 1, &mut IncidentProjector::new())
        .unwrap();
    assert!(closed.is_empty());
    assert_eq!(store.list_incidents().unwrap()[0].status, "closed");
    assert_eq!(gate.sent_count(), 0);

    // 5. A later breakage notifies again exactly once.
    store
        .append_observation(&obs(
            "trunk/c4-break",
            40_000,
            json!({
                "kind": "trunk",
                "commit": "c4-break",
                "landing_pr": 4884,
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "fail",
                    "text": "ERROR: scripts/experiment-2/selftest-perf.sh: 850 lines exceeds allowlist cap 800"
                }]
            }),
        ))
        .unwrap();
    let second = gate
        .rebuild_incidents_and_notify(&mut store, 1, &mut IncidentProjector::new())
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].kind, NotifyKind::NewIncident);
    assert_eq!(gate.sent_count(), 1);
    assert_eq!(store.list_incidents().unwrap().len(), 2);
}

#[test]
fn api_v1_incidents_paginates_view_incidents_and_populates_multi_incident_landing_view() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();

    // Open two concurrent incidents and one closed incident.
    store
        .append_observation(&obs(
            "trunk/c1",
            1_000,
            json!({
                "kind": "trunk",
                "commit": "c1",
                "landing_pr": 101,
                "checks": [{
                    "name": "check (linux)",
                    "verdict": "fail",
                    "text": "error[E0425]: cannot find value `alpha`"
                }]
            }),
        ))
        .unwrap();
    store
        .append_observation(&obs(
            "trunk/c2",
            2_000,
            json!({
                "kind": "trunk",
                "commit": "c2",
                "checks": [{
                    "name": "check (linux)",
                    "verdict": "pass"
                }]
            }),
        ))
        .unwrap();
    store
        .append_observation(&obs(
            "trunk/c3",
            3_000,
            json!({
                "kind": "trunk",
                "commit": "c3",
                "landing_pr": 202,
                "checks": [
                    {
                        "name": "check (linux static)",
                        "verdict": "fail",
                        "text": "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"
                    },
                    {
                        "name": "check (windows)",
                        "verdict": "fail",
                        "text": "error[E0308]: mismatched types"
                    }
                ]
            }),
        ))
        .unwrap();

    let mut projector = IncidentProjector::new();
    store
        .rebuild_views(1, |obs| projector.project(obs))
        .unwrap();
    let stored = store.list_incidents().unwrap();
    assert_eq!(stored.len(), 3);
    assert_eq!(stored.iter().filter(|i| i.is_open()).count(), 2);

    // Populate multi-incident LandingView and verify JSON round-trip.
    let views = Views {
        landing: LandingView {
            data_status: DataStatus::Ready,
            missing_sources: Vec::new(),
            trunk: None,
            open_incidents: stored
                .iter()
                .filter(|i| i.is_open())
                .map(OpenIncidentView::from_incident)
                .collect(),
            changes: Vec::new(),
        },
        ..Views::default()
    };
    let round_tripped = Views::from_json(&views.to_json()).unwrap();
    assert_eq!(round_tripped.landing.open_incidents.len(), 2);
    drop(store);

    // Query paginated /api/v1/incidents?limit=1&cursor=...
    let server = Server::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), &db).unwrap();
    let mut seen_ids = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let target = match &cursor {
            Some(c) => format!("/api/v1/incidents?limit=1&cursor={c}"),
            None => "/api/v1/incidents?limit=1".to_owned(),
        };
        let (status, body) = http_get(&server, &target);
        assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
        assert_eq!(body["command"], "incident");
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["open_incidents"].as_array().unwrap().len(), 2);
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        seen_ids.push(items[0]["id"].as_str().unwrap().to_owned());
        if body["data"]["has_more"] == true {
            cursor = body["data"]["next_cursor"].as_str().map(ToOwned::to_owned);
            assert!(cursor.is_some());
        } else {
            assert!(body["data"]["next_cursor"].is_null());
            break;
        }
    }
    assert_eq!(seen_ids, vec!["inc-000001", "inc-000002", "inc-000003"]);
    server.shutdown().unwrap();
}

#[test]
fn recorded_42_hour_window_attributes_broken_trunk_batches_and_meets_detection_budget() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let file = File::open(&fixture).unwrap();
    let reader = BufReader::new(MultiGzDecoder::new(file));

    let mut raw_events: Vec<Value> = Vec::new();
    for line in reader.lines() {
        let line = line.unwrap();
        if !line.trim().is_empty() {
            raw_events.push(serde_json::from_str(&line).unwrap());
        }
    }
    raw_events.sort_by_key(|e| {
        (
            e["timestamp_ms"].as_u64().unwrap_or(0),
            e["sequence"].as_u64().unwrap_or(0),
        )
    });

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("replay.db");
    let mut store = SqliteStore::open(&db).unwrap();

    struct PendingBatchFailure {
        ts: i64,
        jobs_failed: Vec<String>,
        diagnostics: serde_json::Map<String, Value>,
    }

    let mut batch_members: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut batch_failed_checks: BTreeMap<u64, PendingBatchFailure> = BTreeMap::new();
    let mut pending_observations: Vec<ObservationInput> = Vec::new();

    let flush_batches = |pending_observations: &mut Vec<ObservationInput>,
                         batch_members: &BTreeMap<u64, Vec<u64>>,
                         pending: &mut BTreeMap<u64, PendingBatchFailure>| {
        let drained: Vec<_> = std::mem::take(pending).into_iter().collect();
        for (number, failure) in drained {
            let members = batch_members.get(&number).cloned().unwrap_or_default();
            pending_observations.push(obs(
                &format!("batch/{number}/{}", failure.ts),
                failure.ts,
                json!({
                    "kind": "queue_batch",
                    "number": number,
                    "members": members,
                    "outcome": "failed",
                    "jobs_failed": failure.jobs_failed,
                    "failure_diagnostics": failure.diagnostics
                }),
            ));
        }
    };

    for (idx, event) in raw_events.iter().enumerate() {
        let ts = event["timestamp_ms"].as_i64().unwrap_or(0);
        match event["kind"].as_str().unwrap_or_default() {
            "main" => {
                flush_batches(
                    &mut pending_observations,
                    &batch_members,
                    &mut batch_failed_checks,
                );
                pending_observations.push(obs(&format!("main/{idx}"), ts, event.clone()));
            }
            "batch_opened" => {
                if let Some(number) = event["number"].as_u64() {
                    let members = event["members"]
                        .as_array()
                        .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                        .unwrap_or_default();
                    batch_members.insert(number, members);
                }
            }
            "batch_check" => {
                if let Some(number) = event["number"].as_u64()
                    && matches!(
                        event["conclusion"].as_str(),
                        Some("FAILURE" | "TIMED_OUT" | "ACTION_REQUIRED")
                    )
                {
                    let check_name = event["name"].as_str().unwrap_or("check (linux static)");
                    let entry =
                        batch_failed_checks
                            .entry(number)
                            .or_insert_with(|| PendingBatchFailure {
                                ts,
                                jobs_failed: Vec::new(),
                                diagnostics: serde_json::Map::new(),
                            });
                    entry.ts = entry.ts.max(ts);
                    if !entry.jobs_failed.iter().any(|n| n == check_name) {
                        entry.jobs_failed.push(check_name.to_owned());
                    }
                    entry.diagnostics.insert(
                        check_name.to_owned(),
                        Value::String(
                            event["detail"]
                                .as_str()
                                .unwrap_or("file-size-ratchet failure")
                                .to_owned(),
                        ),
                    );
                }
            }
            _ => {}
        }
    }
    flush_batches(
        &mut pending_observations,
        &batch_members,
        &mut batch_failed_checks,
    );
    store.append_observations(&pending_observations).unwrap();

    // Measure rebuild latency against the 2-minute detection budget (docs/baseline.md).
    let start = Instant::now();
    let mut projector = IncidentProjector::new();
    store
        .rebuild_views(1, |obs| projector.project(obs))
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(120),
        "incident projection exceeded 2-minute budget: {elapsed:?}"
    );

    let incidents = store.list_incidents().unwrap();
    let trunk_incidents: Vec<_> = incidents
        .iter()
        .filter(|inc| inc.attribution == "trunk")
        .collect();
    // Recorded window has 3 trunk breakages (PR #4568, PR #4884, PR #4851): 2 closed, 1 open.
    assert_eq!(trunk_incidents.len(), 3);
    assert_eq!(
        trunk_incidents[0].culprit_landing.as_deref(),
        Some("PR #4568")
    );
    assert_eq!(trunk_incidents[0].status, "closed");
    assert!(trunk_incidents[0].affected_batches > 0);
    assert_eq!(
        trunk_incidents[1].culprit_landing.as_deref(),
        Some("PR #4884")
    );
    assert_eq!(trunk_incidents[1].status, "closed");
    assert!(trunk_incidents[1].affected_batches > 0);
    assert_eq!(
        trunk_incidents[2].culprit_landing.as_deref(),
        Some("PR #4851")
    );
    assert_eq!(trunk_incidents[2].status, "open");
}
