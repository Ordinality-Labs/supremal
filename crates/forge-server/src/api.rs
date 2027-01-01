//! Authenticated HTTP/1.1 on a literal loopback socket.

mod actions;
mod contract;
pub(crate) mod http;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ctutils::CtEq;
use forge_store::review::{
    parse_review_draft, review_draft_json, review_item_json, review_item_sort_key,
};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::hosted_repo::StoreAccess;
use crate::{claims, views};
use http::{Fault, Request, Result, decode};

pub use actions::ActionIdentity;
pub use contract::openapi_document;

const BACKUP_POLL: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const KEEP_ALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_KEEP_ALIVE_REQUESTS: usize = 100;
const MAX_CONNECTIONS: usize = 32;
const MAX_QUEUED_CONNECTIONS: usize = 128;
const MAX_READ_POOL: usize = 32;
const MAX_SSE_SUBSCRIBERS: usize = 128;
const MAX_SSE_SUBSCRIBER_BUFFER: usize = 256 * 1024;
const SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
const SSE_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_PAGE: usize = 100;

pub struct Server {
    addr: SocketAddr,
    state: Arc<State>,
    accept_thread: Option<JoinHandle<io::Result<()>>>,
    backup_thread: Option<JoinHandle<()>>,
    events_thread: Option<JoinHandle<()>>,
}

struct ReadPool {
    db: PathBuf,
    max: usize,
    idle: Mutex<Vec<SqliteStore>>,
}

impl ReadPool {
    fn new(db: PathBuf, max: usize) -> Self {
        Self {
            db,
            max,
            idle: Mutex::new(Vec::with_capacity(max.min(8))),
        }
    }

    fn checkout(&self) -> std::result::Result<PooledStore<'_>, forge_store::StoreError> {
        let store = self
            .idle
            .lock()
            .ok()
            .and_then(|mut idle| idle.pop())
            .map(Ok)
            .unwrap_or_else(|| SqliteStore::open_readonly(&self.db))?;
        Ok(PooledStore {
            pool: self,
            store: Some(store),
        })
    }
}

struct PooledStore<'a> {
    pool: &'a ReadPool,
    store: Option<SqliteStore>,
}

impl std::ops::Deref for PooledStore<'_> {
    type Target = SqliteStore;

    fn deref(&self) -> &Self::Target {
        self.store.as_ref().expect("pooled store present")
    }
}

impl Drop for PooledStore<'_> {
    fn drop(&mut self) {
        if let Some(store) = self.store.take()
            && let Ok(mut idle) = self.pool.idle.lock()
            && idle.len() < self.pool.max
        {
            idle.push(store);
        }
    }
}

struct SseSubscriber {
    stream: TcpStream,
    pending: VecDeque<u8>,
    last_seq: i64,
    last_write: Instant,
}

impl SseSubscriber {
    fn enqueue(&mut self, bytes: &[u8]) {
        self.pending.extend(bytes);
    }

    fn flush(&mut self) -> bool {
        while !self.pending.is_empty() {
            let (front, _) = self.pending.as_slices();
            match self.stream.write(front) {
                Ok(0) => return false,
                Ok(written) => {
                    self.pending.drain(..written);
                    self.last_write = Instant::now();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        self.pending.len() <= MAX_SSE_SUBSCRIBER_BUFFER
    }
}

struct EventBroadcaster {
    subscribers: Mutex<Vec<SseSubscriber>>,
    cvar: Condvar,
}

impl EventBroadcaster {
    fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            cvar: Condvar::new(),
        }
    }

    fn register(&self, stream: TcpStream, after: i64) -> Result<()> {
        let mut subs = self
            .subscribers
            .lock()
            .map_err(|_| Fault::new(503, "events_unavailable", "event broadcaster unavailable"))?;
        if subs.len() >= MAX_SSE_SUBSCRIBERS {
            return Err(Fault::new(
                503,
                "too_many_subscribers",
                "event stream subscriber limit reached",
            ));
        }
        stream.set_nonblocking(true).map_err(|_| {
            Fault::new(
                503,
                "events_unavailable",
                "could not configure event stream",
            )
        })?;
        subs.push(SseSubscriber {
            stream,
            pending: VecDeque::new(),
            last_seq: after,
            last_write: Instant::now(),
        });
        self.cvar.notify_one();
        Ok(())
    }

    pub(super) fn notify(&self) {
        self.cvar.notify_all();
    }
}

struct WorkQueue {
    streams: VecDeque<TcpStream>,
    closed: bool,
}

struct WorkerPool {
    queue: Mutex<WorkQueue>,
    not_empty: Condvar,
    not_full: Condvar,
    capacity: usize,
}

impl WorkerPool {
    fn new(capacity: usize) -> Self {
        Self {
            queue: Mutex::new(WorkQueue {
                streams: VecDeque::with_capacity(capacity.min(32)),
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            capacity,
        }
    }

    fn push(&self, stream: TcpStream, stop: &AtomicBool) -> bool {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        while queue.streams.len() >= self.capacity && !queue.closed && !stop.load(Ordering::Acquire)
        {
            queue = self.not_full.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
        if queue.closed || stop.load(Ordering::Acquire) {
            return false;
        }
        queue.streams.push_back(stream);
        self.not_empty.notify_one();
        true
    }

    fn pop(&self) -> Option<TcpStream> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(stream) = queue.streams.pop_front() {
                self.not_full.notify_one();
                return Some(stream);
            }
            if queue.closed {
                return None;
            }
            queue = self
                .not_empty
                .wait(queue)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.closed = true;
        queue.streams.clear();
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

struct State {
    host: String,
    origin: String,
    token: String,
    db: PathBuf,
    storage: StorageConfig,
    stop: AtomicBool,
    shutdown_lock: Mutex<()>,
    shutdown_cvar: Condvar,
    readers: ReadPool,
    writer: Mutex<()>,
    events: EventBroadcaster,
    actions: Option<actions::Actions>,
}

impl StoreAccess for State {
    fn with_readonly<T>(&self, f: impl FnOnce(&SqliteStore) -> Result<T>) -> Result<T> {
        let store = self.readers.checkout().map_err(Fault::store)?;
        f(&store)
    }

    fn with_writer<T>(&self, f: impl FnOnce(&mut SqliteStore) -> Result<T>) -> Result<T> {
        let _guard = self
            .writer
            .lock()
            .map_err(|_| Fault::new(503, "store_unavailable", "the local store is unavailable"))?;
        let mut store = SqliteStore::open(&self.db).map_err(Fault::store)?;
        f(&mut store)
    }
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
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(|err| io::Error::other(err.to_string()))?;
        let token = entropy
            .iter()
            .fold(String::with_capacity(64), |mut token, byte| {
                write!(token, "{byte:02x}").expect("write to String");
                token
            });
        drop(SqliteStore::open(db).map_err(io::Error::other)?);
        let events_store = SqliteStore::open_readonly(db).map_err(io::Error::other)?;
        let state = Arc::new(State {
            host: addr.to_string(),
            origin: format!("http://{addr}"),
            token,
            db: db.to_owned(),
            storage,
            stop: AtomicBool::new(false),
            shutdown_lock: Mutex::new(()),
            shutdown_cvar: Condvar::new(),
            readers: ReadPool::new(db.to_owned(), MAX_READ_POOL),
            writer: Mutex::new(()),
            events: EventBroadcaster::new(),
            actions,
        });
        let backup_thread = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("sup-api-backup".into())
                .spawn(move || run_backup_loop(&state))?
        };
        let events_thread = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("sup-api-events".into())
                .spawn(move || run_event_broadcaster(&state, events_store))?
        };
        let accept_thread = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("sup-api".into())
                .spawn(move || accept(listener, &state))?
        };
        Ok(Self {
            addr,
            state,
            accept_thread: Some(accept_thread),
            backup_thread: Some(backup_thread),
            events_thread: Some(events_thread),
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
        self.signal_stop();
        self.join()
    }

    fn signal_stop(&self) {
        self.state.stop.store(true, Ordering::Release);
        self.state.shutdown_cvar.notify_all();
        self.state.events.notify();
        // Wake the blocking TcpListener::accept call with a loopback connection.
        if let Ok(stream) = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100)) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn join(&mut self) -> io::Result<()> {
        let accept_result = self.accept_thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("API server thread panicked"))?
        });
        self.state.stop.store(true, Ordering::Release);
        self.state.shutdown_cvar.notify_all();
        self.state.events.notify();
        if let Some(thread) = self.backup_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.events_thread.take() {
            let _ = thread.join();
        }
        accept_result
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.signal_stop();
        let _ = self.join();
    }
}

fn run_backup_loop(state: &State) {
    let mut guard = state
        .shutdown_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    loop {
        if state.stop.load(Ordering::Acquire) {
            break;
        }
        let data_root = StorageConfig::data_root(Some(&state.db));
        if let Ok(Some(backup_state)) = forge_store::backup::BackupState::load_optional(&data_root)
            && backup_state.is_due(claims::now_ms())
        {
            drop(guard);
            let source =
                forge_store::export::ExportSource::with_database(data_root, state.db.clone());
            let _ =
                forge_store::backup::run_scheduled_backup(&source, claims::now_ms(), false, None);
            guard = state
                .shutdown_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.stop.load(Ordering::Acquire) {
                break;
            }
        }
        let (next_guard, _) = state
            .shutdown_cvar
            .wait_timeout(guard, BACKUP_POLL)
            .unwrap_or_else(|e| e.into_inner());
        guard = next_guard;
    }
}

fn run_event_broadcaster(state: &State, store: SqliteStore) {
    loop {
        let min_seq = {
            let mut subs = state
                .events
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            loop {
                if state.stop.load(Ordering::Acquire) {
                    subs.clear();
                    return;
                }
                if let Some(min_seq) = subs.iter().map(|s| s.last_seq).min() {
                    break min_seq;
                }
                subs = state
                    .events
                    .cvar
                    .wait(subs)
                    .unwrap_or_else(|e| e.into_inner());
            }
        };

        let batch = store
            .api_events_after(min_seq, MAX_PAGE as u32)
            .unwrap_or_default();
        let full_batch = batch.len() == MAX_PAGE;
        let frames: Vec<(i64, String)> = batch
            .into_iter()
            .map(|event| {
                let data = json!({
                    "seq": event.seq,
                    "source_seq": event.source_seq,
                    "id": views::redact_secrets(&event.changed_id),
                    "state": event.state,
                });
                let frame = format!(
                    "id: {}\nevent: {}\ndata: {}\n\n",
                    event.seq, event.kind, data
                );
                (event.seq, frame)
            })
            .collect();

        let mut subs = state
            .events
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.stop.load(Ordering::Acquire) {
            subs.clear();
            return;
        }
        subs.retain_mut(|sub| {
            for (seq, frame) in &frames {
                if *seq > sub.last_seq {
                    sub.enqueue(frame.as_bytes());
                    sub.last_seq = *seq;
                }
            }
            if sub.pending.is_empty() && sub.last_write.elapsed() >= SSE_KEEP_ALIVE_INTERVAL {
                sub.enqueue(b": keep-alive\n\n");
            }
            sub.flush()
        });
        if !full_batch && !subs.is_empty() {
            let _ = state
                .events
                .cvar
                .wait_timeout(subs, SSE_POLL_INTERVAL)
                .unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let pool = Arc::new(WorkerPool::new(MAX_QUEUED_CONNECTIONS));
    let mut workers = Vec::with_capacity(MAX_CONNECTIONS);
    for index in 0..MAX_CONNECTIONS {
        let pool = Arc::clone(&pool);
        let state = Arc::clone(state);
        workers.push(
            thread::Builder::new()
                .name(format!("sup-api-worker-{index}"))
                .spawn(move || {
                    while let Some(stream) = pool.pop() {
                        let _ = serve(stream, &state);
                    }
                })?,
        );
    }

    let result = loop {
        if state.stop.load(Ordering::Acquire) {
            break Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if state.stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                if !peer.ip().is_loopback() {
                    continue;
                }
                if !pool.push(stream, &state.stop) {
                    break Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };

    state.stop.store(true, Ordering::Release);
    pool.close();
    for worker in workers {
        let _ = worker.join();
    }
    result
}

enum ServeStep {
    KeepAlive,
    Close(io::Result<()>),
    SubscribeEvents(i64),
}

fn serve(mut stream: TcpStream, state: &State) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut buffered = Vec::new();
    let mut requests = 0usize;
    while !state.stop.load(Ordering::Acquire) {
        let allow_idle_eof = requests > 0;
        let request = match Request::head_keep_alive(
            &mut stream,
            &mut buffered,
            KEEP_ALIVE_IDLE_TIMEOUT,
            &state.stop,
            allow_idle_eof,
        ) {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(fault) => return http::json_reply(&mut stream, fault.status, &fault.json()),
        };
        requests += 1;
        let handled: Result<ServeStep> = (|| {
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
                let start_after = last_id.or(after).unwrap_or(0);
                if once {
                    let result = state.with_readonly(|store| {
                        let end = store.latest_api_event().map_err(Fault::store)?;
                        Ok(events_once(&mut stream, state, store, start_after, end))
                    })?;
                    return Ok(ServeStep::Close(result));
                }
                // Check subscriber budget before sending headers so 503 is clean JSON.
                {
                    let subs = state.events.subscribers.lock().map_err(|_| {
                        Fault::new(503, "events_unavailable", "event broadcaster unavailable")
                    })?;
                    if subs.len() >= MAX_SSE_SUBSCRIBERS {
                        return Err(Fault::new(
                            503,
                            "too_many_subscribers",
                            "event stream subscriber limit reached",
                        ));
                    }
                }
                return Ok(ServeStep::SubscribeEvents(start_after));
            }
            let has_unread_body = request
                .header("content-length")
                .is_some_and(|len| len != "0")
                && !matches!(
                    route,
                    contract::Route::SaveReviewDraft
                        | contract::Route::SubmitAction
                        | contract::Route::Repos(_)
                );
            let keep_alive = request.wants_keep_alive()
                && !has_unread_body
                && requests < MAX_KEEP_ALIVE_REQUESTS
                && !state.stop.load(Ordering::Acquire);
            let response = reply(
                route,
                &request,
                path,
                params,
                &mut buffered,
                &mut stream,
                state,
            )?;
            let write_result =
                http::json_reply_connection(&mut stream, response.0, &response.1, keep_alive);
            if keep_alive && write_result.is_ok() {
                Ok(ServeStep::KeepAlive)
            } else {
                Ok(ServeStep::Close(write_result))
            }
        })();
        match handled {
            Ok(ServeStep::KeepAlive) => continue,
            Ok(ServeStep::Close(result)) => return result,
            Ok(ServeStep::SubscribeEvents(start_after)) => {
                http::headers(&mut stream, 200, "text/event-stream", None)?;
                let _ = state.events.register(stream, start_after);
                return Ok(());
            }
            Err(fault) => return http::json_reply(&mut stream, fault.status, &fault.json()),
        }
    }
    Ok(())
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
    buffered: &mut Vec<u8>,
    stream: &mut TcpStream,
    state: &State,
) -> Result<(u16, Value)> {
    use contract::Route::*;
    if let Repos(route) = route {
        let actor = state
            .actions
            .as_ref()
            .map_or("local", actions::Actions::actor);
        return crate::hosted_repo::reply(route, &state.db, state, actor, request, params, || {
            request.body_from_buffer(stream, buffered)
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
            state
                .readers
                .checkout()
                .and_then(|s| s.queue_pause_warnings()),
            Ok(&state.storage),
            forge_store::backup::BackupState::load_optional(&StorageConfig::data_root(Some(
                &state.db,
            ))),
        ),
        Landing => views::landing_report(),
        OpenApi => openapi_document(),
        Claims => {
            let page = page.expect("claims page");
            let items = match page.cursor.as_deref().map(claim_cursor_after_id) {
                Some(ClaimCursor::Exhausted) => Vec::new(),
                cursor => {
                    let after_id = match cursor {
                        Some(ClaimCursor::After(id)) => Some(id),
                        None | Some(ClaimCursor::BeforeAll) => None,
                        Some(ClaimCursor::Exhausted) => unreachable!(),
                    };
                    let now_ms = claims::now_ms();
                    let fetch = page.limit + 1;
                    state.with_readonly(|store| {
                        store
                            .list_claims_page(now_ms, after_id, fetch)
                            .map_err(Fault::store)
                    })?
                }
            };
            let items = items
                .into_iter()
                .map(|item| (format!("{:019}", item.id), claims::claim_json(item)))
                .collect();
            views::envelope("claims", true, page.finish(items))
        }
        Reviews => {
            let page = page.expect("reviews page");
            let fetch = page.limit + 1;
            let items = state.with_readonly(|store| {
                store
                    .list_review_items_page(page.cursor.as_deref(), fetch)
                    .map_err(Fault::store)
            })?;
            let items = items
                .into_iter()
                .map(|item| (review_item_sort_key(&item), review_item_json(&item)))
                .collect();
            views::envelope("reviews", true, page.finish(items))
        }
        ReviewDrafts => {
            let page = page.expect("drafts page");
            let fetch = page.limit + 1;
            let drafts = state.with_readonly(|store| {
                store
                    .list_review_drafts_page(page.cursor.as_deref(), fetch)
                    .map_err(Fault::store)
            })?;
            let items = drafts
                .into_iter()
                .map(|draft| (draft.id.clone(), review_draft_json(&draft)))
                .collect();
            views::envelope("reviews draft list", true, page.finish(items))
        }
        SaveReviewDraft => {
            let draft = parse_review_draft(&request.body_from_buffer(stream, buffered)?)
                .map_err(|_| Fault::bad_request("invalid review draft"))?;
            state.with_writer(|store| store.save_review_draft(&draft).map_err(Fault::store))?;
            views::envelope("reviews draft save", true, review_draft_json(&draft))
        }
        DeleteReviewDraft => {
            let id = params
                .get("id")
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| Fault::bad_request("review draft id is required"))?;
            let deleted =
                state.with_writer(|store| store.delete_review_draft(id).map_err(Fault::store))?;
            if !deleted {
                return Err(Fault::new(404, "not_found", "unknown review draft"));
            }
            views::envelope(
                "reviews draft delete",
                true,
                json!({"id": id, "deleted": true}),
            )
        }
        Actions => {
            let page = page.expect("actions page");
            let fetch = page.limit + 1;
            let items = state.with_readonly(|store| {
                store
                    .list_actions_page(page.cursor.as_deref(), fetch)
                    .map_err(Fault::store)
            })?;
            let items = items
                .into_iter()
                .map(|item| (item.id.clone(), actions::action_json(&item)))
                .collect();
            views::envelope("actions", true, page.finish(items))
        }
        SubmitAction => return actions::submit(state, request, stream, buffered),
        Events | Repos(_) => unreachable!(),
    };
    Ok((200, value))
}

enum ClaimCursor {
    BeforeAll,
    After(i64),
    Exhausted,
}

fn claim_cursor_after_id(cursor: &str) -> ClaimCursor {
    const MIN_KEY: &str = "0000000000000000000";
    const MAX_KEY: &str = "9223372036854775807";
    if cursor < MIN_KEY {
        return ClaimCursor::BeforeAll;
    }
    if cursor >= MAX_KEY {
        return ClaimCursor::Exhausted;
    }
    if cursor.len() == 19
        && cursor.bytes().all(|b| b.is_ascii_digit())
        && let Ok(id) = cursor.parse::<i64>()
    {
        return ClaimCursor::After(id);
    }
    // Find the greatest 19-digit numeric ID whose zero-padded string is <= cursor.
    let prefix: String = cursor
        .bytes()
        .take(19)
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if prefix.len() == 19
        && let Ok(id) = prefix.parse::<i64>()
    {
        return ClaimCursor::After(id);
    }
    let mut padded = prefix;
    while padded.len() < 19 {
        padded.push('0');
    }
    match padded.parse::<i64>() {
        Ok(id) if id > 0 => ClaimCursor::After(id - 1),
        _ => ClaimCursor::BeforeAll,
    }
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

    fn finish(self, mut items: Vec<(String, Value)>) -> Value {
        let has_more = items.len() > self.limit;
        items.truncate(self.limit);
        let next_cursor = has_more.then(|| encode_cursor(&items.last().expect("nonempty page").0));
        json!({
            "items": items.into_iter().map(|(_, value)| value).collect::<Vec<_>>(),
            "next_cursor": next_cursor,
            "has_more": has_more,
        })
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

fn events_once(
    stream: &mut TcpStream,
    state: &State,
    store: &SqliteStore,
    mut after: i64,
    end: i64,
) -> io::Result<()> {
    http::headers(stream, 200, "text/event-stream", None)?;
    while !state.stop.load(Ordering::Acquire) && after < end {
        let batch = store
            .api_events_after(after, MAX_PAGE as u32)
            .map_err(io::Error::other)?;
        if batch.is_empty() {
            break;
        }
        let mut wrote = false;
        for event in batch.into_iter().take_while(|event| event.seq <= end) {
            let data = json!({
                "seq": event.seq,
                "source_seq": event.source_seq,
                "id": views::redact_secrets(&event.changed_id),
                "state": event.state,
            });
            write!(
                stream,
                "id: {}\nevent: {}\ndata: {}\n\n",
                event.seq, event.kind, data
            )?;
            after = event.seq;
            wrote = true;
        }
        if !wrote {
            break;
        }
    }
    Ok(())
}
