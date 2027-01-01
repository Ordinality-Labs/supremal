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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ctutils::CtEq;
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::{claims, views};
use http::{Fault, Request, Result, decode};

pub use actions::ActionIdentity;
pub use contract::openapi_document;

const POLL: Duration = Duration::from_millis(50);
const BACKUP_POLL: Duration = Duration::from_secs(5);
const BACKUP_BACKOFF_INITIAL: Duration = Duration::from_secs(30);
const BACKUP_BACKOFF_MAX: Duration = Duration::from_secs(3600);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 32;
const MAX_PAGE: usize = 100;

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
    stop: AtomicBool,
    actions: Option<actions::Actions>,
}

impl Server {
    pub fn bind(addr: SocketAddr, db: impl AsRef<Path>) -> io::Result<Self> {
        Self::start(addr, db.as_ref(), None)
    }

    /// Bind a write-enabled session to a trusted, launch-time actor and account.
    pub fn bind_with_actions(
        addr: SocketAddr,
        db: impl AsRef<Path>,
        identity: ActionIdentity,
    ) -> io::Result<Self> {
        let db = db.as_ref();
        Self::start(addr, db, Some(actions::Actions::github(identity, db)?))
    }

    fn start(addr: SocketAddr, db: &Path, actions: Option<actions::Actions>) -> io::Result<Self> {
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
            stop: AtomicBool::new(false),
            actions,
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

    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.state.stop.store(true, Ordering::Relaxed);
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
        self.state.stop.store(true, Ordering::Relaxed);
        let _ = self.join();
    }
}

#[derive(Debug, Default)]
struct BackupBackoff {
    consecutive_failures: u32,
    next_retry_at: Option<Instant>,
}

impl BackupBackoff {
    fn can_attempt_at(&self, now: Instant) -> bool {
        self.next_retry_at.is_none_or(|retry_at| now >= retry_at)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.next_retry_at = None;
    }

    fn record_failure_at(&mut self, now: Instant, schedule_interval_secs: Option<u64>) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = compute_backup_backoff(self.consecutive_failures, schedule_interval_secs);
        self.next_retry_at = Some(now + delay);
        delay
    }
}

fn compute_backup_backoff(
    consecutive_failures: u32,
    schedule_interval_secs: Option<u64>,
) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let shift = (consecutive_failures - 1).min(16);
    let delay = BACKUP_BACKOFF_INITIAL.saturating_mul(1u32 << shift);
    let cap = schedule_interval_secs
        .map(Duration::from_secs)
        .map_or(BACKUP_BACKOFF_MAX, |interval| {
            interval.min(BACKUP_BACKOFF_MAX)
        });
    delay.min(cap)
}

struct BackupWorkerGuard {
    running: Arc<AtomicBool>,
    backoff: Arc<Mutex<BackupBackoff>>,
    schedule_interval_secs: Option<u64>,
    outcome_recorded: bool,
}

impl BackupWorkerGuard {
    fn new(
        running: Arc<AtomicBool>,
        backoff: Arc<Mutex<BackupBackoff>>,
        schedule_interval_secs: Option<u64>,
    ) -> Self {
        Self {
            running,
            backoff,
            schedule_interval_secs,
            outcome_recorded: false,
        }
    }

    fn record_success(&mut self) {
        self.outcome_recorded = true;
        if let Ok(mut guard) = self.backoff.lock() {
            guard.record_success();
        }
    }

    fn record_failure(&mut self) {
        self.outcome_recorded = true;
        if let Ok(mut guard) = self.backoff.lock() {
            guard.record_failure_at(Instant::now(), self.schedule_interval_secs);
        }
    }
}

impl Drop for BackupWorkerGuard {
    fn drop(&mut self) {
        if !self.outcome_recorded
            && let Ok(mut guard) = self.backoff.lock()
        {
            guard.record_failure_at(Instant::now(), self.schedule_interval_secs);
        }
        self.running.store(false, Ordering::Release);
    }
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let backup_running = Arc::new(AtomicBool::new(false));
    let backup_backoff = Arc::new(Mutex::new(BackupBackoff::default()));
    let mut last_backup_check: Option<Instant> = None;
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        let now = Instant::now();
        let can_attempt_backup = backup_backoff
            .lock()
            .map(|guard| guard.can_attempt_at(now))
            .unwrap_or(true);
        if !backup_running.load(Ordering::Acquire)
            && can_attempt_backup
            && last_backup_check.is_none_or(|t| t.elapsed() >= BACKUP_POLL)
        {
            last_backup_check = Some(now);
            let data_root = StorageConfig::data_root(Some(&state.db));
            if let Ok(Some(backup_state)) =
                forge_store::backup::BackupState::load_optional(&data_root)
                && backup_state.is_due(claims::now_ms())
                && backup_running
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let db = state.db.clone();
                let schedule_interval_secs =
                    backup_state.schedule.as_ref().map(|s| s.interval_secs);
                let mut guard = BackupWorkerGuard::new(
                    Arc::clone(&backup_running),
                    Arc::clone(&backup_backoff),
                    schedule_interval_secs,
                );
                if let Ok(worker) = thread::Builder::new().spawn(move || {
                    let source = forge_store::export::ExportSource::with_database(data_root, db);
                    match forge_store::backup::run_scheduled_backup(
                        &source,
                        claims::now_ms(),
                        false,
                        None,
                    ) {
                        Ok(_) => guard.record_success(),
                        Err(_) => guard.record_failure(),
                    }
                }) {
                    workers.push(worker);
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
    state.stop.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    result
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
            claims::now_ms(),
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
    while !state.stop.load(Ordering::Relaxed) {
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
