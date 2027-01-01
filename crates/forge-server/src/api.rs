//! Authenticated HTTP/1.1 on a literal loopback socket.

mod actions;
mod contract;
pub(crate) mod http;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ctutils::CtEq;
use forge_core::account::AccountId;
use forge_store::profile::Profile;
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{ServiceCheckpointRecord, SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, NotifyKind, ProfileNotifications, ServiceCheckpoint,
};
use crate::{claims, views};
use http::{Fault, Request, Result, decode};

pub use actions::ActionIdentity;
pub use contract::openapi_document;

const POLL: Duration = Duration::from_millis(50);
const BACKUP_POLL: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 32;
const MAX_PAGE: usize = 100;
/// Bounded timeout for draining in-flight worker threads during graceful shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Thread-safe trigger to initiate graceful [`Server`] shutdown without taking ownership.
#[derive(Clone)]
pub struct ShutdownHandle {
    stop: Arc<AtomicBool>,
}

impl ShutdownHandle {
    pub fn trigger(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub fn is_triggered(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

/// Notification candidate surfaced by a host sync pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNotificationCandidate {
    pub account: AccountId,
    pub kind: NotifyKind,
    pub key: String,
    pub summary: String,
}

/// Notification key cleared when a host sync pass observes a resolved incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNotificationClear {
    pub account: AccountId,
    pub kind: NotifyKind,
    pub key: String,
}

/// Result returned by a [`HostSyncHook`] pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostSyncOutcome {
    pub notifications: Vec<HostNotificationCandidate>,
    pub cleared: Vec<HostNotificationClear>,
}

/// Callback invoked by the background host poll and catch-up scheduler.
pub type HostSyncHook =
    Arc<dyn Fn(&Path, &CatchUpPlan, &AtomicBool) -> io::Result<HostSyncOutcome> + Send + Sync>;

/// Optional configuration for [`Server::bind_with_options`].
#[derive(Clone)]
pub struct ServerOptions {
    pub poll_interval_ms: u64,
    pub shutdown_drain_timeout: Duration,
    pub host_sync: Option<HostSyncHook>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            poll_interval_ms: forge_connect::TRUNK_POLL_INTERVAL_MS,
            shutdown_drain_timeout: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT,
            host_sync: None,
        }
    }
}

pub struct Server {
    addr: SocketAddr,
    state: Arc<State>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct State {
    host: String,
    origin: String,
    token: String,
    db: PathBuf,
    storage: StorageConfig,
    stop: Arc<AtomicBool>,
    actions: Option<actions::Actions>,
    poll_interval_ms: u64,
    shutdown_drain_timeout: Duration,
    host_sync: Option<HostSyncHook>,
}

impl Server {
    pub fn bind(addr: SocketAddr, db: impl AsRef<Path>) -> io::Result<Self> {
        Self::start(addr, db.as_ref(), None, ServerOptions::default())
    }

    /// Bind a write-enabled session to a trusted, launch-time actor and account.
    pub fn bind_with_actions(
        addr: SocketAddr,
        db: impl AsRef<Path>,
        identity: ActionIdentity,
    ) -> io::Result<Self> {
        let db = db.as_ref();
        Self::start(
            addr,
            db,
            Some(actions::Actions::github(identity, db)?),
            ServerOptions::default(),
        )
    }

    /// Bind a session with custom background poll cadence, host sync hook, or shutdown timeout.
    pub fn bind_with_options(
        addr: SocketAddr,
        db: impl AsRef<Path>,
        identity: Option<ActionIdentity>,
        options: ServerOptions,
    ) -> io::Result<Self> {
        let db = db.as_ref();
        let actions = identity
            .map(|id| actions::Actions::github(id, db))
            .transpose()?;
        Self::start(addr, db, actions, options)
    }

    fn start(
        addr: SocketAddr,
        db: &Path,
        actions: Option<actions::Actions>,
        options: ServerOptions,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "API bind address must be loopback",
            ));
        }
        let storage =
            StorageConfig::load(&StorageConfig::data_root(Some(db))).map_err(io::Error::other)?;
        let listener = TcpListener::bind(addr)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(|err| io::Error::other(err.to_string()))?;
        let token = entropy
            .iter()
            .fold(String::with_capacity(64), |mut token, byte| {
                write!(token, "{byte:02x}").expect("write to String");
                token
            });
        drop(SqliteStore::open(db).map_err(io::Error::other)?);
        let state = Arc::new(State {
            host: addr.to_string(),
            origin: format!("http://{addr}"),
            token,
            db: db.to_owned(),
            storage,
            stop: Arc::new(AtomicBool::new(false)),
            actions,
            poll_interval_ms: options.poll_interval_ms.max(1),
            shutdown_drain_timeout: options.shutdown_drain_timeout,
            host_sync: options.host_sync,
        });
        let thread = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("sup-api".into())
                .spawn(move || accept(listener, &state))?
        };
        Ok(Self {
            addr,
            state,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn session_token(&self) -> &str {
        &self.state.token
    }

    /// Return a cloneable, thread-safe handle that can trigger graceful shutdown
    /// from another thread or OS signal watcher without owning [`Server`].
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            stop: Arc::clone(&self.state.stop),
        }
    }

    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.state.stop.store(true, Ordering::Release);
        self.join()
    }

    fn join(&mut self) -> io::Result<()> {
        self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("API server thread panicked"))?
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        let _ = self.join();
    }
}

fn current_time_ms() -> u64 {
    u64::try_from(claims::now_ms()).unwrap_or(0)
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let backup_running = Arc::new(AtomicBool::new(false));
    let mut last_backup_check: Option<Instant> = None;
    let poll_running = Arc::new(AtomicBool::new(false));
    let poll_interval = Duration::from_millis(state.poll_interval_ms);
    let initial_catch_up_due = SqliteStore::open_readonly(&state.db)
        .and_then(|store| store.load_service_checkpoint())
        .ok()
        .flatten()
        .is_some_and(|record| {
            ServiceCheckpoint::from_record(&record)
                .plan_catch_up(current_time_ms(), state.poll_interval_ms)
                .needs_catch_up
        });
    let mut last_host_poll: Option<Instant> = if initial_catch_up_due {
        None
    } else {
        Some(Instant::now())
    };
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if !poll_running.load(Ordering::Acquire)
            && last_host_poll.is_none_or(|t| t.elapsed() >= poll_interval)
            && poll_running
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            last_host_poll = Some(Instant::now());
            let state = Arc::clone(state);
            let flag = Arc::clone(&poll_running);
            if let Ok(worker) =
                thread::Builder::new()
                    .name("sup-host-poll".into())
                    .spawn(move || {
                        run_host_poll_pass(&state);
                        flag.store(false, Ordering::Release);
                    })
            {
                workers.push(worker);
            } else {
                poll_running.store(false, Ordering::Release);
            }
        }
        if !backup_running.load(Ordering::Acquire)
            && last_backup_check.is_none_or(|t| t.elapsed() >= BACKUP_POLL)
        {
            last_backup_check = Some(Instant::now());
            let data_root = StorageConfig::data_root(Some(&state.db));
            if let Ok(Some(backup_state)) =
                forge_store::backup::BackupState::load_optional(&data_root)
                && backup_state.is_due(claims::now_ms())
                && backup_running
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let db = state.db.clone();
                let flag = Arc::clone(&backup_running);
                if let Ok(worker) = thread::Builder::new().spawn(move || {
                    let source = forge_store::export::ExportSource::with_database(data_root, db);
                    let _ = forge_store::backup::run_scheduled_backup(
                        &source,
                        claims::now_ms(),
                        false,
                        None,
                    );
                    flag.store(false, Ordering::Release);
                }) {
                    workers.push(worker);
                } else {
                    backup_running.store(false, Ordering::Release);
                }
            }
        }
        if workers.len() >= MAX_CONNECTIONS {
            thread::park_timeout(POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                let state = Arc::clone(state);
                let worker = thread::Builder::new().spawn(move || {
                    let _ = serve(stream, &state);
                });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => break Err(error),
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::park_timeout(POLL),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    state.stop.store(true, Ordering::Release);
    drain_workers(workers, state.shutdown_drain_timeout);
    flush_checkpoint_on_shutdown(&state.db);
    result
}

fn drain_workers(mut workers: Vec<JoinHandle<()>>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !workers.is_empty() {
        let mut remaining = Vec::with_capacity(workers.len());
        for worker in workers {
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                remaining.push(worker);
            }
        }
        workers = remaining;
        if workers.is_empty() || Instant::now() >= deadline {
            break;
        }
        let step =
            Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now()));
        if !step.is_zero() {
            thread::park_timeout(step);
        }
    }
}

fn run_host_poll_pass(state: &State) {
    let started = Instant::now();
    let now_ms = current_time_ms();
    let (existing, latest_seq) = match SqliteStore::open_readonly(&state.db) {
        Ok(store) => {
            let existing = store.load_service_checkpoint().ok().flatten();
            let latest_seq = store.latest_observation_seq().unwrap_or(0);
            (existing, latest_seq)
        }
        Err(_) => return,
    };
    let mut checkpoint = existing
        .as_ref()
        .map(ServiceCheckpoint::from_record)
        .unwrap_or_else(|| ServiceCheckpoint::new(now_ms, latest_seq));
    let plan = checkpoint.plan_catch_up(now_ms, state.poll_interval_ms);

    let sync_result = match &state.host_sync {
        Some(hook) => hook(&state.db, &plan, &state.stop),
        None => Ok(HostSyncOutcome::default()),
    };

    let catch_up_status = match &sync_result {
        Ok(outcome) => {
            if let Some(profile) = Profile::from_database(&state.db) {
                let mut notifier = ProfileNotifications::new(profile);
                for clear in &outcome.cleared {
                    let _ = notifier.clear(&clear.account, clear.kind.clone(), &clear.key);
                }
                for candidate in &outcome.notifications {
                    let _ = notifier.consider(
                        &candidate.account,
                        candidate.kind.clone(),
                        &candidate.key,
                        &candidate.summary,
                    );
                }
            }
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if elapsed_ms > HOST_SYNC_BUDGET_MS {
                "budget_exceeded".to_owned()
            } else {
                "ok".to_owned()
            }
        }
        Err(err) => format!("error: {}", views::redact_secrets(&err.to_string())),
    };

    let committed_seq = SqliteStore::open_readonly(&state.db)
        .and_then(|store| store.latest_observation_seq())
        .unwrap_or(latest_seq);
    let finished_ms = current_time_ms();
    checkpoint.advance(finished_ms, committed_seq);
    let record = ServiceCheckpointRecord {
        last_poll_ms: checkpoint.last_poll_ms,
        last_observation_seq: checkpoint.last_observation_seq,
        last_catch_up_ms: plan.needs_catch_up.then_some(finished_ms),
        last_catch_up_gap_ms: plan.needs_catch_up.then_some(plan.gap_ms),
        last_catch_up_status: plan.needs_catch_up.then_some(catch_up_status),
    };
    let _ = SqliteStore::save_service_checkpoint_transactional(&state.db, &record);
}

fn flush_checkpoint_on_shutdown(db: &Path) {
    let Ok(store) = SqliteStore::open_readonly(db) else {
        return;
    };
    let Ok(Some(mut record)) = store.load_service_checkpoint() else {
        return;
    };
    let latest_seq = store
        .latest_observation_seq()
        .unwrap_or(record.last_observation_seq);
    if latest_seq > record.last_observation_seq {
        record.last_observation_seq = latest_seq;
        record.last_poll_ms = record.last_poll_ms.max(current_time_ms());
        let _ = SqliteStore::save_service_checkpoint_transactional(db, &record);
    }
}

fn serve(mut stream: TcpStream, state: &State) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let handled: Result<io::Result<()>> = (|| {
        let (request, buffered) = Request::head(&mut stream)?;
        check_access(&request, state)?;
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((&request.target, ""));
        let route = contract::route(&request.method, path)?;
        let params = http::Query::parse(query)?;
        if route == contract::Route::Events {
            let after = params.sequence("after")?;
            let last_id = request
                .header("last-event-id")
                .map(http::sequence)
                .transpose()?;
            let once = params.flag("once")?;
            params.only(&["after", "once"])?;
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let end = if once {
                store.latest_api_event().map_err(Fault::store)?
            } else {
                i64::MAX
            };
            return Ok(events(
                &mut stream,
                state,
                &store,
                last_id.or(after).unwrap_or(0),
                end,
                once,
            ));
        }
        let response = reply(route, &request, path, params, buffered, &mut stream, state)?;
        Ok(http::json_reply(&mut stream, response.0, &response.1))
    })();
    match handled {
        Ok(result) => result,
        Err(fault) => http::json_reply(&mut stream, fault.status, &fault.json()),
    }
}

fn check_access(request: &Request, state: &State) -> Result<()> {
    if request.header("host") != Some(&state.host)
        || request
            .header("origin")
            .is_some_and(|origin| origin != state.origin)
        || request
            .header("sec-fetch-site")
            .is_some_and(|site| !matches!(site, "same-origin" | "none"))
        || request.method == "OPTIONS"
    {
        return Err(Fault::new(
            403,
            "forbidden_origin",
            "request is not from the loopback origin",
        ));
    }
    let token = request
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "));
    if !token.is_some_and(|token| bool::from(token.as_bytes().ct_eq(state.token.as_bytes()))) {
        return Err(Fault::new(
            401,
            "invalid_token",
            "valid session bearer token required",
        ));
    }
    Ok(())
}

fn reply(
    route: contract::Route<'_>,
    request: &Request,
    path: &str,
    params: http::Query,
    buffered: Vec<u8>,
    stream: &mut TcpStream,
    state: &State,
) -> Result<(u16, Value)> {
    use contract::Route::*;
    if let Repos(route) = route {
        let actor = state
            .actions
            .as_ref()
            .map_or("local", actions::Actions::actor);
        return crate::hosted_repo::reply(route, &state.db, actor, request, params, || {
            request.body(stream, buffered)
        });
    }
    let page = match route {
        Next | Incidents | Claims | Actions | Reviews | ReviewDrafts => Some(Page::parse(&params)?),
        DeleteReviewDraft => {
            params.only(&["id"])?;
            None
        }
        _ => {
            params.only(&[])?;
            None
        }
    };
    let value = match route {
        Trunk => views::trunk(),
        Next => views::next(page.map(|page| page.limit)),
        Why => views::why(&decode(path.trim_start_matches("/api/v1/why/"))?),
        Incidents => views::incidents(),
        Doctor => views::doctor(
            SqliteStore::open_readonly(&state.db).and_then(|s| s.queue_pause_warnings()),
            Ok(&state.storage),
            forge_store::backup::BackupState::load_optional(&StorageConfig::data_root(Some(
                &state.db,
            ))),
            SqliteStore::open_readonly(&state.db).and_then(|s| s.load_service_checkpoint()),
        ),
        Landing => views::landing_report(),
        OpenApi => openapi_document(),
        Claims => {
            let store = SqliteStore::open_claims(&state.db).map_err(Fault::store)?;
            let items = store.list_claims(claims::now_ms()).map_err(Fault::store)?;
            let items = items
                .into_iter()
                .map(|item| (format!("{:019}", item.id), claims::claim_json(item)));
            views::envelope("claims", true, page.expect("claims page").apply(items))
        }
        Reviews => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let items = store.list_review_items().map_err(Fault::store)?;
            let items = items.into_iter().map(|item| {
                let source = &item.target.source;
                let key = json!([
                    item.kind.next_action() as u8,
                    source.provider,
                    source.instance,
                    source.account,
                    item.id,
                ])
                .to_string();
                (key, review_item_json(&item))
            });
            views::envelope("reviews", true, page.expect("reviews page").apply(items))
        }
        ReviewDrafts => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let drafts = store.list_review_drafts().map_err(Fault::store)?;
            let items = drafts
                .into_iter()
                .map(|draft| (draft.id.clone(), review_draft_json(&draft)));
            views::envelope(
                "reviews draft list",
                true,
                page.expect("drafts page").apply(items),
            )
        }
        SaveReviewDraft => {
            let draft = parse_review_draft(&request.body(stream, buffered)?)
                .map_err(|_| Fault::bad_request("invalid review draft"))?;
            let store = SqliteStore::open(&state.db).map_err(Fault::store)?;
            store.save_review_draft(&draft).map_err(Fault::store)?;
            views::envelope("reviews draft save", true, review_draft_json(&draft))
        }
        DeleteReviewDraft => {
            let id = params
                .get("id")
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| Fault::bad_request("review draft id is required"))?;
            let store = SqliteStore::open(&state.db).map_err(Fault::store)?;
            if !store.delete_review_draft(id).map_err(Fault::store)? {
                return Err(Fault::new(404, "not_found", "unknown review draft"));
            }
            views::envelope(
                "reviews draft delete",
                true,
                json!({"id": id, "deleted": true}),
            )
        }
        Actions => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let items = store.list_actions().map_err(Fault::store)?;
            let items = items
                .into_iter()
                .map(|item| (item.id.clone(), actions::action_json(&item)));
            views::envelope("actions", true, page.expect("actions page").apply(items))
        }
        SubmitAction => return actions::submit(state, request, stream, buffered),
        Events | Repos(_) => unreachable!(),
    };
    Ok((200, value))
}

struct Page {
    limit: usize,
    cursor: Option<String>,
}

impl Page {
    fn parse(query: &http::Query) -> Result<Self> {
        query.only(&["limit", "cursor"])?;
        let limit = query.sequence("limit")?.unwrap_or(MAX_PAGE as i64);
        if !(1..=MAX_PAGE as i64).contains(&limit) {
            return Err(Fault::bad_request("limit must be between 1 and 100"));
        }
        let cursor = query.get("cursor").map(decode_cursor).transpose()?;
        Ok(Self {
            limit: limit as usize,
            cursor,
        })
    }

    fn apply(self, items: impl Iterator<Item = (String, Value)>) -> Value {
        let mut items = items
            .filter(|(key, _)| self.cursor.as_ref().is_none_or(|cursor| key > cursor))
            .collect::<Vec<_>>();
        items.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let has_more = items.len() > self.limit;
        items.truncate(self.limit);
        let next_cursor = has_more.then(|| encode_cursor(&items.last().expect("nonempty page").0));
        json!({"items": items.into_iter().map(|(_, value)| value).collect::<Vec<_>>(),
            "next_cursor": next_cursor, "has_more": has_more})
    }
}

fn encode_cursor(key: &str) -> String {
    key.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
}

fn decode_cursor(value: &str) -> Result<String> {
    let invalid = || Fault::bad_request("invalid cursor");
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

fn events(
    stream: &mut TcpStream,
    state: &State,
    store: &SqliteStore,
    mut after: i64,
    end: i64,
    once: bool,
) -> io::Result<()> {
    http::headers(stream, 200, "text/event-stream", None)?;
    let mut last_write = Instant::now();
    while !state.stop.load(Ordering::Acquire) {
        let batch = store
            .api_events_after(after, MAX_PAGE as u32)
            .map_err(io::Error::other)?;
        let mut wrote = false;
        for event in batch.into_iter().take_while(|event| event.seq <= end) {
            let data = json!({
                "seq": event.seq, "source_seq": event.source_seq,
                "id": views::redact_secrets(&event.changed_id), "state": event.state,
            });
            write!(
                stream,
                "id: {}\nevent: {}\ndata: {}\n\n",
                event.seq, event.kind, data
            )?;
            after = event.seq;
            wrote = true;
        }
        if once && (!wrote || after >= end) {
            break;
        }
        if wrote {
            last_write = Instant::now();
        } else {
            if last_write.elapsed() >= Duration::from_secs(5) {
                stream.write_all(b": keep-alive\n\n")?;
                last_write = Instant::now();
            }
            thread::park_timeout(POLL);
        }
    }
    Ok(())
}
