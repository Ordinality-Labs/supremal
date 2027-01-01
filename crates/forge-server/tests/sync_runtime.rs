//! End-to-end integration tests for the embedded sync runtime, incremental view
//! projection, atomic rebuild equivalence, catch-up after restart, and
//! deduplicated notifications using recorded fixtures.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use forge_connect::{
    ActionResult, CapabilityReport, ChangedPage, Connector, ConnectorAction, ConnectorIdentity,
    ConnectorRecord, ConnectorRegistry, ConnectorScope, FetchOutcome, GitHubConnector,
    GraphQlTransport, ListChangedRequest, MergifyConnector, MergifyHttpTransport, RateBudget,
    RecordRef, TransportError,
};
use forge_core::account::AccountId;
use forge_server::api::Server;
use forge_server::service::{Notification, NotifyKind, ServiceCheckpoint};
use forge_server::sync::{PollKind, SyncRuntime, SyncTarget};
use forge_server::{projector, views};
use forge_store::profile::Profile;
use forge_store::{NewAction, RecordKind, SqliteStore};
use serde_json::{Value, json};

const GITHUB_PARTIAL_FIXTURE: &str = include_str!("../../../fixtures/github/partial.json");
const GITHUB_UNKNOWN_STATUS_FIXTURE: &str =
    include_str!("../../../fixtures/github/unknown_status.json");
const MERGIFY_LIVE_STATUS_FIXTURE: &str =
    include_str!("../../../fixtures/mergify/live_status.json");
const MERGIFY_BREAKING_BATCHES_FIXTURE: &str =
    include_str!("../../../fixtures/mergify/breaking_batches.json");

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-sync-test-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.join("supremal.db"))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        if let Some(parent) = self.0.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

struct FixtureGraphQl {
    responses: VecDeque<String>,
    fallback: String,
    account: AccountId,
}

impl FixtureGraphQl {
    fn repeating(payload: &str) -> Self {
        Self {
            responses: VecDeque::new(),
            fallback: payload.to_owned(),
            account: AccountId::new("github", "github.com", "42").unwrap(),
        }
    }

    fn sequence(items: Vec<String>) -> Self {
        let fallback = items.last().cloned().unwrap_or_default();
        Self {
            responses: items.into(),
            fallback,
            account: AccountId::new("github", "github.com", "42").unwrap(),
        }
    }
}

impl GraphQlTransport for FixtureGraphQl {
    fn account_id(&self) -> Option<&AccountId> {
        Some(&self.account)
    }

    fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
        Ok(self
            .responses
            .pop_front()
            .unwrap_or_else(|| self.fallback.clone()))
    }
}

struct FixtureMergify {
    body: String,
}

impl MergifyHttpTransport for FixtureMergify {
    fn get(&mut self, _url: &str, _api_version: &str) -> Result<String, TransportError> {
        Ok(self.body.clone())
    }
}

/// Synthetic trunk-check connector for testing trunk health, incidents, and resolution.
struct ScriptedTrunkConnector {
    pages: VecDeque<Vec<ConnectorRecord>>,
    last: Vec<ConnectorRecord>,
}

impl ScriptedTrunkConnector {
    fn new(pages: Vec<Vec<ConnectorRecord>>) -> Self {
        let last = pages.last().cloned().unwrap_or_default();
        Self {
            pages: pages.into(),
            last,
        }
    }
}

impl Connector for ScriptedTrunkConnector {
    fn id(&self) -> &str {
        "trunk-monitor"
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        FetchOutcome::Complete {
            value: ConnectorIdentity {
                provider_id: "trunk-monitor".into(),
                name: Some("trunk-monitor".into()),
                raw_provider: json!({"id": "trunk-monitor"}),
            },
            fetched_at_ms: now_ms,
        }
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        let records = self.pages.pop_front().unwrap_or_else(|| self.last.clone());
        FetchOutcome::Complete {
            value: ChangedPage {
                records,
                complete: true,
                next_cursor: None,
            },
            fetched_at_ms: now_ms,
        }
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        FetchOutcome::Empty {
            fetched_at_ms: now_ms,
        }
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        CapabilityReport {
            scope: scope.clone(),
            entries: Vec::new(),
        }
    }

    fn act(&mut self, _scope: &ConnectorScope, _action: &ConnectorAction) -> ActionResult {
        ActionResult::Unconfirmed {
            reason: "read-only".into(),
        }
    }
}

fn http_get(server: &Server, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n\r\n",
        server.local_addr(),
        server.session_token()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, body.to_owned())
}

fn http_get_json(server: &Server, path: &str) -> Value {
    let (status, body) = http_get(server, path);
    assert_eq!(status, 200, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if pred() {
            return;
        }
        std::thread::park_timeout(Duration::from_millis(20));
    }
    assert!(pred(), "condition not met within {timeout:?}");
}

#[test]
fn embedded_sync_polls_fixtures_projects_views_emits_sse_and_persists_checkpoint() {
    let db = TempDb::new("live-fixtures");
    let notifications = Arc::new(Mutex::new(Vec::<Notification>::new()));
    let sink = Arc::clone(&notifications);

    let breaking_batches: Value = serde_json::from_str(MERGIFY_BREAKING_BATCHES_FIXTURE).unwrap();
    let mergify_live: Value = serde_json::from_str(MERGIFY_LIVE_STATUS_FIXTURE).unwrap();
    let _ = breaking_batches;
    let mergify_body = mergify_live.to_string();

    let server = Server::bind_with_sync(
        "127.0.0.1:0".parse().unwrap(),
        &db.0,
        None,
        Box::new(move || {
            let mut registry = ConnectorRegistry::default();
            let gh = GitHubConnector::new(
                FixtureGraphQl::repeating(GITHUB_UNKNOWN_STATUS_FIXTURE),
                RateBudget::default_at(0),
            );
            let mergify = MergifyConnector::with_transport(FixtureMergify { body: mergify_body });
            let trunk = ScriptedTrunkConnector::new(vec![vec![ConnectorRecord {
                provider_id: "trunk-commit-1".into(),
                kind: "trunk_commit".into(),
                number: None,
                title: Some("main tip".into()),
                state: Some("SUCCESS".into()),
                url: None,
                updated_at: Some("2026-12-30T22:00:00Z".into()),
                repository: Some("Ordinality-Labs/ordinality".into()),
                renamed_from: None,
                transferred_from: None,
                raw_provider: json!({
                    "oid": "628e9a62e3edff15302dc28a9d4418ae164aaa2c",
                    "checks": [
                        {"name": "check (linux)", "conclusion": "SUCCESS"},
                        {"name": "file-size-ratchet", "conclusion": "SUCCESS"}
                    ]
                }),
            }]]);
            registry.register(gh).unwrap();
            registry.register(mergify).unwrap();
            registry.register(trunk).unwrap();

            let targets = vec![
                SyncTarget::new(
                    "github",
                    ConnectorScope {
                        host: "github.com".into(),
                        account: Some("42".into()),
                        repository: Some("Ordinality-Labs/ordinality".into()),
                    },
                    PollKind::OpenChanges,
                )
                .with_interval_ms(100),
                SyncTarget::new(
                    "mergify",
                    ConnectorScope {
                        host: "api.mergify.com".into(),
                        account: Some("mergify:api.mergify.com:1".into()),
                        repository: Some("Ordinality-Labs/ordinality".into()),
                    },
                    PollKind::OpenChanges,
                )
                .with_interval_ms(100),
                SyncTarget::new(
                    "trunk-monitor",
                    ConnectorScope {
                        host: "github.com".into(),
                        account: Some("github:github.com:42".into()),
                        repository: Some("Ordinality-Labs/ordinality".into()),
                    },
                    PollKind::Trunk,
                )
                .with_interval_ms(100),
            ];
            SyncRuntime::new(registry, targets)
                .with_intervals(100, 100)
                .with_notification_sink(sink)
        }),
    )
    .unwrap();

    // Wait for background sync to append observations and project views.
    wait_until(Duration::from_secs(5), || {
        ServiceCheckpoint::load(&db.0)
            .ok()
            .flatten()
            .is_some_and(|cp| cp.last_observation_seq >= 4)
    });

    // Checkpoint is persisted on disk and advanced monotonically.
    let cp = ServiceCheckpoint::load(&db.0).unwrap().unwrap();
    assert!(cp.last_observation_seq >= 4);
    assert!(cp.last_poll_ms > 0);

    // SSE /api/v1/events?once=1 emits observation events without manual rebuild.
    let (status, sse_body) = http_get(&server, "/api/v1/events?once=1");
    assert_eq!(status, 200);
    assert!(sse_body.contains("event: observation"), "{sse_body}");
    assert!(sse_body.contains("pull_request:PR_kwDO2"), "{sse_body}");

    // Live HTTP views return projected data instead of placeholders.
    let trunk = http_get_json(&server, "/api/v1/trunk");
    assert_eq!(trunk["data"]["health"], "working", "{trunk}");
    assert_eq!(trunk["data"]["host_gate"], "green", "{trunk}");
    assert_eq!(trunk["data"]["checks"].as_array().unwrap().len(), 2);

    let next = http_get_json(&server, "/api/v1/next");
    assert_eq!(next["data"]["total"], 1, "{next}");
    assert_eq!(
        next["data"]["items"][0]["change"],
        "Ordinality-Labs/ordinality#202"
    );
    assert_eq!(next["data"]["items"][0]["step"], "wait");

    let why = http_get_json(&server, "/api/v1/why/Ordinality-Labs%2Fordinality%23202");
    assert_eq!(
        why["data"]["change"], "Ordinality-Labs/ordinality#202",
        "{why}"
    );
    assert_eq!(why["data"]["current_revision"], "def456", "{why}");
    assert!(why["data"]["summary"].is_string(), "{why}");

    // Unknown change still returns explicit data_missing_or_stale fallback.
    let missing_why = http_get_json(&server, "/api/v1/why/nonexistent%23999");
    assert_eq!(missing_why["data"]["step"], "unknown");
    assert_eq!(missing_why["data"]["reason_code"], "data_missing_or_stale");

    server.shutdown().unwrap();
}

#[test]
fn incremental_projection_matches_full_rebuild_and_preserves_action_ledger() {
    let db = TempDb::new("incremental-vs-rebuild");
    let writer_lock = Mutex::new(());

    // Seed an action in the separate action ledger to verify rebuild never mutates it.
    {
        let mut store = SqliteStore::open(&db.0).unwrap();
        store
            .record_action(&NewAction {
                id: "act-1".into(),
                idempotency_key: "idem-1".into(),
                action_class: "A1".into(),
                state: "confirmed".into(),
                actor: "operator".into(),
                account: "github:github.com:42".into(),
                grant_id: None,
                payload: r#"{"kind":"add_label"}"#.into(),
                outcome: Some("ok".into()),
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
            })
            .unwrap();
    }

    let mut registry = ConnectorRegistry::default();
    let gh = GitHubConnector::new(
        FixtureGraphQl::sequence(vec![
            GITHUB_PARTIAL_FIXTURE.to_owned(),
            GITHUB_UNKNOWN_STATUS_FIXTURE.to_owned(),
        ]),
        RateBudget::default_at(0),
    );
    let mergify = MergifyConnector::with_transport(FixtureMergify {
        body: MERGIFY_LIVE_STATUS_FIXTURE.to_owned(),
    });
    let trunk = ScriptedTrunkConnector::new(vec![
        vec![ConnectorRecord {
            provider_id: "trunk-1".into(),
            kind: "trunk_commit".into(),
            number: None,
            title: Some("failing trunk".into()),
            state: Some("FAILURE".into()),
            url: None,
            updated_at: Some("2026-12-30T11:46:00Z".into()),
            repository: Some("Ordinality-Labs/ordinality".into()),
            renamed_from: None,
            transferred_from: None,
            raw_provider: json!({
                "oid": "bad001",
                "checks": [
                    {"name": "file-size-ratchet", "conclusion": "FAILURE"}
                ]
            }),
        }],
        vec![ConnectorRecord {
            provider_id: "trunk-2".into(),
            kind: "trunk_commit".into(),
            number: None,
            title: Some("repaired trunk".into()),
            state: Some("SUCCESS".into()),
            url: None,
            updated_at: Some("2026-12-30T17:41:00Z".into()),
            repository: Some("Ordinality-Labs/ordinality".into()),
            renamed_from: None,
            transferred_from: None,
            raw_provider: json!({
                "oid": "good002",
                "checks": [
                    {"name": "file-size-ratchet", "conclusion": "SUCCESS"}
                ]
            }),
        }],
    ]);
    registry.register(gh).unwrap();
    registry.register(mergify).unwrap();
    registry.register(trunk).unwrap();

    let targets = vec![
        SyncTarget::new(
            "github",
            ConnectorScope {
                host: "github.com".into(),
                account: Some("42".into()),
                repository: Some("Ordinality-Labs/ordinality".into()),
            },
            PollKind::OpenChanges,
        ),
        SyncTarget::new(
            "mergify",
            ConnectorScope {
                host: "api.mergify.com".into(),
                account: Some("mergify:api.mergify.com:1".into()),
                repository: Some("Ordinality-Labs/ordinality".into()),
            },
            PollKind::OpenChanges,
        ),
        SyncTarget::new(
            "trunk-monitor",
            ConnectorScope {
                host: "github.com".into(),
                account: Some("github:github.com:42".into()),
                repository: Some("Ordinality-Labs/ordinality".into()),
            },
            PollKind::Trunk,
        ),
    ];

    let mut runtime = SyncRuntime::new(registry, targets).with_intervals(30_000, 60_000);

    // Tick 1: initial observations -> incremental projection at VIEW_VERSION.
    let r1 = runtime.sync_once(&db.0, &writer_lock, 100_000).unwrap();
    assert!(r1.observations_appended >= 4, "r1={r1:?}");

    // Tick 2: new observations arrive -> incremental projection updates views.
    let r2 = runtime.sync_once(&db.0, &writer_lock, 200_000).unwrap();
    assert!(r2.observations_appended >= 2);

    // Snapshot all 12 derived view tables after incremental projection.
    let incremental_snapshot: Vec<_> = {
        let store = SqliteStore::open_readonly(&db.0).unwrap();
        assert_eq!(
            store.view_meta().unwrap().unwrap().view_version,
            projector::VIEW_VERSION
        );
        RecordKind::ALL
            .iter()
            .map(|&kind| (kind, store.list_view_records(kind).unwrap()))
            .collect()
    };

    // Bump projector version -> triggers atomic SqliteStore::rebuild_views.
    let bumped_version = projector::VIEW_VERSION + 1;
    let rebuilt_meta = {
        let mut store = SqliteStore::open(&db.0).unwrap();
        projector::sync_views(&mut store, bumped_version).unwrap()
    };
    assert_eq!(rebuilt_meta.view_version, bumped_version);

    let rebuilt_snapshot: Vec<_> = {
        let store = SqliteStore::open_readonly(&db.0).unwrap();
        // Action ledger must be untouched by view rebuild.
        let actions = store.list_actions().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].id, "act-1");
        RecordKind::ALL
            .iter()
            .map(|&kind| (kind, store.list_view_records(kind).unwrap()))
            .collect()
    };

    assert_eq!(
        incremental_snapshot, rebuilt_snapshot,
        "incremental projection must match atomic full rebuild byte-for-byte"
    );
}

#[test]
fn catch_up_after_restart_and_deduplicated_profile_notifications() {
    let temp = TempDb::new("catch-up-notify");
    let root = temp.0.parent().unwrap();
    let profile = Profile::new(root, "work").unwrap();
    let db_path = profile.database();
    let account = AccountId::new("github", "github.com", "42").unwrap();
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        store.activate_account(&account).unwrap();
    }

    let writer_lock = Mutex::new(());
    let failing_trunk = || {
        vec![ConnectorRecord {
            provider_id: "trunk-bad".into(),
            kind: "trunk_commit".into(),
            number: None,
            title: Some("broken ratchet".into()),
            state: Some("FAILURE".into()),
            url: None,
            updated_at: Some("2026-12-30T11:46:00Z".into()),
            repository: Some("Ordinality-Labs/ordinality".into()),
            renamed_from: None,
            transferred_from: None,
            raw_provider: json!({
                "oid": "bad001",
                "checks": [{"name": "file-size-ratchet", "conclusion": "FAILURE"}]
            }),
        }]
    };

    let build_runtime = |pages: Vec<Vec<ConnectorRecord>>| {
        let mut registry = ConnectorRegistry::default();
        registry
            .register(ScriptedTrunkConnector::new(pages))
            .unwrap();
        let target = SyncTarget::new(
            "trunk-monitor",
            ConnectorScope {
                host: "github.com".into(),
                account: Some(account.to_string()),
                repository: Some("Ordinality-Labs/ordinality".into()),
            },
            PollKind::Trunk,
        );
        SyncRuntime::new(registry, vec![target]).with_intervals(30_000, 60_000)
    };

    // Session 1: incident opens -> exactly 1 NewIncident notification across repeated polls.
    let mut rt1 = build_runtime(vec![failing_trunk(), failing_trunk()]);
    let r1 = rt1.sync_once(&db_path, &writer_lock, 10_000).unwrap();
    assert_eq!(r1.observations_appended, 1);
    assert_eq!(
        r1.notifications
            .iter()
            .filter(|n| n.kind == NotifyKind::NewIncident)
            .count(),
        1
    );

    // Second poll with identical failing payload -> 0 new observations, 0 duplicate notifications.
    let r2 = rt1.sync_once(&db_path, &writer_lock, 45_000).unwrap();
    assert_eq!(r2.observations_appended, 0);
    assert!(r2.notifications.is_empty());

    // Verify trunk view reports broken and incidents view reports the open incident.
    {
        let store = SqliteStore::open_readonly(&db_path).unwrap();
        let trunk = views::trunk_from_store(Some(&store));
        assert_eq!(trunk["data"]["health"], "broken");
        let incidents = views::incidents_from_store(Some(&store), None, None);
        assert_eq!(
            incidents["data"]["open_incidents"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    // Simulate 1-hour sleep + service restart with a new resolving commit.
    let resolving_trunk = vec![ConnectorRecord {
        provider_id: "trunk-fixed".into(),
        kind: "trunk_commit".into(),
        number: None,
        title: Some("fixed ratchet".into()),
        state: Some("SUCCESS".into()),
        url: None,
        updated_at: Some("2026-12-30T17:41:00Z".into()),
        repository: Some("Ordinality-Labs/ordinality".into()),
        renamed_from: None,
        transferred_from: None,
        raw_provider: json!({
            "oid": "good002",
            "checks": [{"name": "file-size-ratchet", "conclusion": "SUCCESS"}]
        }),
    }];
    let mut rt2 = build_runtime(vec![resolving_trunk]);
    let one_hour_later = 45_000 + 3_600_000;
    let r3 = rt2
        .sync_once(&db_path, &writer_lock, one_hour_later)
        .unwrap();
    assert!(r3.caught_up, "restart after 1h gap should trigger catch-up");
    assert_eq!(r3.observations_appended, 1);

    // Incident is now resolved and trunk is working again.
    let store = SqliteStore::open_readonly(&db_path).unwrap();
    let trunk = views::trunk_from_store(Some(&store));
    assert_eq!(trunk["data"]["health"], "working");
    let incidents = views::incidents_from_store(Some(&store), None, None);
    assert!(
        incidents["data"]["open_incidents"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Disconnecting the profile account mutes further notifications for that account.
    drop(store);
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        store.disconnect_account(&account).unwrap();
    }
    let mut rt3 = build_runtime(vec![vec![ConnectorRecord {
        provider_id: "trunk-bad-2".into(),
        kind: "trunk_commit".into(),
        number: None,
        title: Some("second breakage".into()),
        state: Some("FAILURE".into()),
        url: None,
        updated_at: Some("2026-12-30T18:00:00Z".into()),
        repository: Some("Ordinality-Labs/ordinality".into()),
        renamed_from: None,
        transferred_from: None,
        raw_provider: json!({
            "oid": "bad003",
            "checks": [{"name": "file-size-ratchet", "conclusion": "FAILURE"}]
        }),
    }]]);
    let r4 = rt3
        .sync_once(&db_path, &writer_lock, one_hour_later + 60_000)
        .unwrap();
    assert_eq!(r4.observations_appended, 1);
    assert!(
        r4.notifications.is_empty(),
        "disconnected profile account must not emit notifications"
    );
}
