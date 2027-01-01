//! Authenticated HTTP/1.1 on a literal loopback socket.

mod actions;
mod contract;
pub(crate) mod http;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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

const SSE_POLL: Duration = Duration::from_millis(50);
const BACKUP_POLL: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REQUESTS_PER_CONNECTION: usize = 1000;
const MAX_CONNECTIONS: usize = 32;
const MAX_SSE_CONNECTIONS: usize = 8;
const MAX_JSON_WORKERS: usize = MAX_CONNECTIONS - MAX_SSE_CONNECTIONS;
const MAX_PAGE: usize = 100;

#[derive(Clone, Copy)]
struct ServerConfig {
    backup_poll: Duration,
    idle_timeout: Duration,
    max_requests_per_connection: usize,
    max_json_workers: usize,
    max_sse_connections: usize,
    max_queued_connections: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            backup_poll: BACKUP_POLL,
            idle_timeout: IDLE_TIMEOUT,
            max_requests_per_connection: MAX_REQUESTS_PER_CONNECTION,
            max_json_workers: MAX_JSON_WORKERS,
            max_sse_connections: MAX_SSE_CONNECTIONS,
            max_queued_connections: MAX_CONNECTIONS,
        }
    }
}

pub struct Server {
    addr: SocketAddr,
    state: Arc<State>,
    thread: Option<JoinHandle<io::Result<()>>>,
    backup_thread: Option<JoinHandle<()>>,
}

struct State {
    host: String,
    origin: String,
    token: String,
    db: PathBuf,
    storage: StorageConfig,
    stop: AtomicBool,
    shutdown_lock: Mutex<bool>,
    shutdown_cv: Condvar,
    config: ServerConfig,
    json_pool: Pool<TcpStream>,
    sse_pool: Pool<SseJob>,
    actions: Option<actions::Actions>,
}

impl State {
    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut stopped = self
                .shutdown_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *stopped = true;
            self.shutdown_cv.notify_all();
        }
        self.json_pool.shutdown();
        self.sse_pool.shutdown();
    }

    fn wait_for_stop(&self, timeout: Duration) -> bool {
        if self.stop.load(Ordering::Acquire) {
            return true;
        }
        let guard = self
            .shutdown_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (stopped, _) = self
            .shutdown_cv
            .wait_timeout_while(guard, timeout, |stopped| !*stopped)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *stopped || self.stop.load(Ordering::Acquire)
    }
}

struct SseJob {
    stream: TcpStream,
    store: SqliteStore,
    after: i64,
    end: i64,
}

struct PoolQueue<T> {
    queue: VecDeque<T>,
    closed: bool,
    active: usize,
    spawned: usize,
}

struct Pool<T> {
    name: &'static str,
    cap: usize,
    max_queue: usize,
    inner: Mutex<PoolQueue<T>>,
    available: Condvar,
    space: Condvar,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl<T> Pool<T> {
    fn new(name: &'static str, cap: usize, max_queue: usize) -> Self {
        Self {
            name,
            cap: cap.max(1),
            max_queue: max_queue.max(1),
            inner: Mutex::new(PoolQueue {
                queue: VecDeque::new(),
                closed: false,
                active: 0,
                spawned: 0,
            }),
            available: Condvar::new(),
            space: Condvar::new(),
            workers: Mutex::new(Vec::new()),
        }
    }

    fn submit_blocking<F>(&self, job: T, spawn_worker: F) -> io::Result<bool>
    where
        F: FnOnce(&'static str) -> io::Result<JoinHandle<()>>,
    {
        let need_spawn = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !guard.closed && guard.queue.len() >= self.max_queue {
                guard = self
                    .space
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if guard.closed {
                return Ok(false);
            }
            guard.queue.push_back(job);
            let need_spawn =
                guard.active + guard.queue.len() > guard.spawned && guard.spawned < self.cap;
            if need_spawn {
                guard.spawned += 1;
            }
            need_spawn
        };
        if need_spawn {
            match spawn_worker(self.name) {
                Ok(handle) => {
                    self.workers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(handle);
                }
                Err(error) => {
                    let mut guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.spawned = guard.spawned.saturating_sub(1);
                    return Err(error);
                }
            }
        }
        self.available.notify_one();
        Ok(true)
    }

    fn try_submit<F>(&self, job: T, spawn_worker: F) -> std::result::Result<(), T>
    where
        F: FnOnce(&'static str) -> io::Result<JoinHandle<()>>,
    {
        let need_spawn = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.closed || guard.active + guard.queue.len() >= self.cap {
                return Err(job);
            }
            guard.queue.push_back(job);
            let need_spawn =
                guard.active + guard.queue.len() > guard.spawned && guard.spawned < self.cap;
            if need_spawn {
                guard.spawned += 1;
            }
            need_spawn
        };
        if need_spawn {
            match spawn_worker(self.name) {
                Ok(handle) => {
                    self.workers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(handle);
                }
                Err(_) => {
                    let mut guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.spawned = guard.spawned.saturating_sub(1);
                    if let Some(job) = guard.queue.pop_back() {
                        return Err(job);
                    }
                    return Ok(());
                }
            }
        }
        self.available.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<T> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.queue.is_empty() && !guard.closed {
            guard = self
                .available
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if guard.closed {
            return None;
        }
        let job = guard.queue.pop_front()?;
        guard.active += 1;
        self.space.notify_one();
        Some(job)
    }

    fn finish(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active = guard.active.saturating_sub(1);
        self.space.notify_one();
    }

    fn is_saturated(&self) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !guard.queue.is_empty()
    }

    fn shutdown(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        guard.queue.clear();
        self.available.notify_all();
        self.space.notify_all();
    }

    fn join(&self) {
        self.shutdown();
        let workers = std::mem::take(
            &mut *self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for worker in workers {
            let _ = worker.join();
        }
    }

    #[cfg(test)]
    fn spawned_workers(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .spawned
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
        Self::start_with_config(addr, db, actions, ServerConfig::default())
    }

    fn start_with_config(
        addr: SocketAddr,
        db: &Path,
        actions: Option<actions::Actions>,
        config: ServerConfig,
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
            shutdown_lock: Mutex::new(false),
            shutdown_cv: Condvar::new(),
            config,
            json_pool: Pool::new(
                "sup-api-worker",
                config.max_json_workers,
                config.max_queued_connections,
            ),
            sse_pool: Pool::new(
                "sup-api-sse",
                config.max_sse_connections,
                config.max_sse_connections,
            ),
            actions,
        });
        let backup_thread = {
            let state = Arc::clone(&state);
            thread::Builder::new()
                .name("sup-api-backup".into())
                .spawn(move || backup_loop(&state))?
        };
        let thread = {
            let accept_state = Arc::clone(&state);
            match thread::Builder::new()
                .name("sup-api".into())
                .spawn(move || accept(listener, &accept_state))
            {
                Ok(thread) => thread,
                Err(error) => {
                    state.signal_stop();
                    let _ = backup_thread.join();
                    return Err(error);
                }
            }
        };
        Ok(Self {
            addr,
            state,
            thread: Some(thread),
            backup_thread: Some(backup_thread),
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
        self.stop();
        self.join()
    }

    fn stop(&self) {
        self.state.signal_stop();
        if self.thread.is_some() {
            let _ = TcpStream::connect(self.addr);
        }
    }

    fn join(&mut self) -> io::Result<()> {
        let accept_result = self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("API server thread panicked"))?
        });
        self.state.signal_stop();
        self.state.json_pool.join();
        self.state.sse_pool.join();
        if let Some(backup) = self.backup_thread.take() {
            let _ = backup.join();
        }
        accept_result
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
        let _ = self.join();
    }
}

fn backup_loop(state: &State) {
    let data_root = StorageConfig::data_root(Some(&state.db));
    loop {
        if state.stop.load(Ordering::Acquire) {
            break;
        }
        if let Ok(Some(backup_state)) = forge_store::backup::BackupState::load_optional(&data_root)
            && backup_state.is_due(claims::now_ms())
        {
            let source = forge_store::export::ExportSource::with_database(
                data_root.clone(),
                state.db.clone(),
            );
            let _ =
                forge_store::backup::run_scheduled_backup(&source, claims::now_ms(), false, None);
        }
        if state.wait_for_stop(state.config.backup_poll) {
            break;
        }
    }
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let result = loop {
        if state.stop.load(Ordering::Acquire) {
            break Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if state.stop.load(Ordering::Acquire) {
                    drop(stream);
                    break Ok(());
                }
                if !peer.ip().is_loopback() {
                    continue;
                }
                let worker_state = Arc::clone(state);
                match state.json_pool.submit_blocking(stream, move |name| {
                    thread::Builder::new()
                        .name(name.into())
                        .spawn(move || json_worker(&worker_state))
                }) {
                    Ok(true) => {}
                    Ok(false) => break Ok(()),
                    Err(error) => break Err(error),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                if state.stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                break Err(e);
            }
        }
    };
    state.signal_stop();
    result
}

fn json_worker(state: &Arc<State>) {
    while let Some(stream) = state.json_pool.pop() {
        let _ = serve(stream, state);
        state.json_pool.finish();
    }
}

fn sse_worker(state: &Arc<State>) {
    while let Some(mut job) = state.sse_pool.pop() {
        let _ = events(
            &mut job.stream,
            state,
            &job.store,
            job.after,
            job.end,
            false,
        );
        state.sse_pool.finish();
    }
}

fn serve(mut stream: TcpStream, state: &Arc<State>) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut buffered = Vec::new();
    let mut requests_served = 0usize;
    loop {
        if state.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let idle = if requests_served == 0 {
            None
        } else {
            Some(state.config.idle_timeout)
        };
        let request = match Request::read_head(&mut stream, &mut buffered, idle, Some(&state.stop))
        {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(fault) => {
                return http::json_reply_with_connection(
                    &mut stream,
                    fault.status,
                    &fault.json(),
                    false,
                );
            }
        };
        requests_served += 1;
        let mut body_consumed = false;
        let handled: Result<ServeAction> = (|| {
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
                return Ok(ServeAction::Events {
                    store,
                    after: last_id.or(after).unwrap_or(0),
                    end,
                    once,
                });
            }
            let mut conn = RequestStream {
                stream: &mut stream,
                buffered: &mut buffered,
                body_consumed: &mut body_consumed,
            };
            let response = reply(route, &request, path, params, &mut conn, state)?;
            Ok(ServeAction::Json(response.0, response.1))
        })();

        let (status, body) = match handled {
            Ok(ServeAction::Events {
                store,
                after,
                end,
                once: true,
            }) => {
                return events(&mut stream, state, &store, after, end, true);
            }
            Ok(ServeAction::Events {
                store,
                after,
                end,
                once: false,
            }) => {
                let worker_state = Arc::clone(state);
                let job = SseJob {
                    stream,
                    store,
                    after,
                    end,
                };
                return match state.sse_pool.try_submit(job, move |name| {
                    thread::Builder::new()
                        .name(name.into())
                        .spawn(move || sse_worker(&worker_state))
                }) {
                    Ok(()) => Ok(()),
                    Err(mut job) => {
                        let fault = Fault::new(
                            503,
                            "sse_limit_reached",
                            "too many concurrent event streams",
                        );
                        http::json_reply_with_connection(
                            &mut job.stream,
                            fault.status,
                            &fault.json(),
                            false,
                        )
                    }
                };
            }
            Ok(ServeAction::Json(status, value)) => (status, value),
            Err(fault) => (fault.status, fault.json()),
        };

        let framing_fault = matches!(status, 400 | 408 | 413 | 431);
        let unconsumed_body = request.has_body() && !body_consumed;
        let keep_alive = !framing_fault
            && !unconsumed_body
            && !request.wants_close()
            && !state.stop.load(Ordering::Acquire)
            && requests_served < state.config.max_requests_per_connection
            && !state.json_pool.is_saturated();
        http::json_reply_with_connection(&mut stream, status, &body, keep_alive)?;
        if !keep_alive {
            return Ok(());
        }
    }
}

enum ServeAction {
    Json(u16, Value),
    Events {
        store: SqliteStore,
        after: i64,
        end: i64,
        once: bool,
    },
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

struct RequestStream<'a> {
    stream: &'a mut TcpStream,
    buffered: &'a mut Vec<u8>,
    body_consumed: &'a mut bool,
}

fn reply(
    route: contract::Route<'_>,
    request: &Request,
    path: &str,
    params: http::Query,
    conn: &mut RequestStream<'_>,
    state: &State,
) -> Result<(u16, Value)> {
    use contract::Route::*;
    if let Repos(route) = route {
        let actor = state
            .actions
            .as_ref()
            .map_or("local", actions::Actions::actor);
        return crate::hosted_repo::reply(route, &state.db, actor, request, params, || {
            let value = request.read_body(conn.stream, conn.buffered, Some(&state.stop))?;
            *conn.body_consumed = true;
            Ok(value)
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
            let body = request.read_body(conn.stream, conn.buffered, Some(&state.stop))?;
            *conn.body_consumed = true;
            let draft = parse_review_draft(&body)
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
        SubmitAction => {
            return actions::submit(
                state,
                request,
                conn.stream,
                conn.buffered,
                conn.body_consumed,
            );
        }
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
    http::headers(stream, 200, "text/event-stream", None, false)?;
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
            if state.wait_for_stop(SSE_POLL) {
                break;
            }
        }
    }
    Ok(())
}
