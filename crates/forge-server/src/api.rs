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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ctutils::CtEq;
use forge_store::review::{parse_review_draft, review_draft_json, review_item_json};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::accept::{AcceptBackoff, is_transient_accept_error};
use crate::{claims, views};
use http::{Fault, Request, Result, decode};

pub use actions::ActionIdentity;
pub use contract::openapi_document;

const POLL: Duration = Duration::from_millis(50);
const BACKUP_POLL: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HTTP_CONNECTIONS: usize = 32;
const MAX_SSE_CONNECTIONS: usize = 64;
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
    http_connections: Arc<AtomicUsize>,
    sse_connections: Arc<AtomicUsize>,
    actions: Option<actions::Actions>,
}

struct SlotPermit {
    active: Arc<AtomicUsize>,
}

impl SlotPermit {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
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
            http_connections: Arc::new(AtomicUsize::new(0)),
            sse_connections: Arc::new(AtomicUsize::new(0)),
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

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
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

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    accept_with(|| listener.accept(), state)
}

fn accept_with(
    mut accept_fn: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    state: &Arc<State>,
) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let mut backup_worker: Option<JoinHandle<()>> = None;
    let backup_running = Arc::new(AtomicBool::new(false));
    let mut last_backup_check: Option<Instant> = None;
    let mut backoff = AcceptBackoff::default();
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if backup_worker.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(worker) = backup_worker.take()
        {
            let _ = worker.join();
        }
        if state.stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if !backup_running.load(Ordering::Acquire)
            && backup_worker.is_none()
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
                    backup_worker = Some(worker);
                } else {
                    backup_running.store(false, Ordering::Release);
                }
            }
        }
        if state.http_connections.load(Ordering::Acquire) >= MAX_HTTP_CONNECTIONS {
            thread::park_timeout(POLL);
            continue;
        }
        match accept_fn() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                backoff.reset();
                let Some(permit) =
                    SlotPermit::try_acquire(&state.http_connections, MAX_HTTP_CONNECTIONS)
                else {
                    thread::park_timeout(POLL);
                    continue;
                };
                let state = Arc::clone(state);
                let worker = thread::Builder::new().spawn(move || {
                    let _ = serve_with_permit(stream, &state, Some(permit));
                });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(_) => backoff.wait(),
                }
            }
            Ok(_) => backoff.reset(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                backoff.reset();
                thread::park_timeout(POLL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if is_transient_accept_error(&e) => backoff.wait(),
            Err(e) => break Err(e),
        }
    };
    state.stop.store(true, Ordering::Release);
    for worker in workers {
        let _ = worker.join();
    }
    if let Some(worker) = backup_worker {
        let _ = worker.join();
    }
    result
}

#[cfg(test)]
fn serve(stream: TcpStream, state: &State) -> io::Result<()> {
    serve_with_permit(stream, state, None)
}

fn serve_with_permit(
    mut stream: TcpStream,
    state: &State,
    http_permit: Option<SlotPermit>,
) -> io::Result<()> {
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
            let _sse_permit = if !once {
                let permit = SlotPermit::try_acquire(&state.sse_connections, MAX_SSE_CONNECTIONS)
                    .ok_or_else(|| {
                    Fault::new(
                        503,
                        "sse_limit_reached",
                        "too many concurrent event streams",
                    )
                })?;
                drop(http_permit);
                Some(permit)
            } else {
                None
            };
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
        drop(http_permit);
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
        ),
        Landing => views::landing_report(),
        OpenApi => openapi_document(),
        Claims => {
            let store = SqliteStore::open_claims_readonly(&state.db).map_err(Fault::store)?;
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
