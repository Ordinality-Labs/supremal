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

use crate::{claims, views, web};
use http::{Fault, Request, Result, decode};

pub use actions::ActionIdentity;
pub use contract::openapi_document;

const POLL: Duration = Duration::from_millis(50);
const BACKUP_POLL: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 32;
const MAX_SSE_CONNECTIONS: usize = 16;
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
    session_cookie_name: String,
    db: PathBuf,
    storage: StorageConfig,
    stop: AtomicBool,
    active_requests: AtomicUsize,
    active_sse: AtomicUsize,
    actions: Option<actions::Actions>,
}

struct SlotGuard<'a>(&'a AtomicUsize);

impl<'a> SlotGuard<'a> {
    fn try_acquire(counter: &'a AtomicUsize, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum Access {
    Authorized,
    SessionBootstrap,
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
        let session_cookie_name = format!("sup_session_{}", addr.port());
        drop(SqliteStore::open(db).map_err(io::Error::other)?);
        let state = Arc::new(State {
            host: addr.to_string(),
            origin: format!("http://{addr}"),
            token,
            session_cookie_name,
            db: db.to_owned(),
            storage,
            stop: AtomicBool::new(false),
            active_requests: AtomicUsize::new(0),
            active_sse: AtomicUsize::new(0),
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

    pub fn url(&self) -> String {
        format!("{}/?token={}", self.state.origin, self.state.token)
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

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let backup_running = Arc::new(AtomicBool::new(false));
    let mut last_backup_check: Option<Instant> = None;
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        if !backup_running.load(Ordering::Relaxed)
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
        if state.active_requests.load(Ordering::Acquire) >= MAX_CONNECTIONS {
            thread::park_timeout(POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                if state.active_requests.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                    state.active_requests.fetch_sub(1, Ordering::AcqRel);
                    thread::park_timeout(POLL);
                    continue;
                }
                let worker_state = Arc::clone(state);
                let worker = thread::Builder::new().spawn(move || {
                    let slot = SlotGuard(&worker_state.active_requests);
                    let _ = serve_with_slot(stream, &worker_state, Some(slot));
                });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        state.active_requests.fetch_sub(1, Ordering::AcqRel);
                        break Err(error);
                    }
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

#[cfg(test)]
fn serve(stream: TcpStream, state: &State) -> io::Result<()> {
    serve_with_slot(stream, state, None)
}

fn serve_with_slot(
    mut stream: TcpStream,
    state: &State,
    request_slot: Option<SlotGuard<'_>>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let handled: Result<io::Result<()>> = (|| {
        let (request, buffered) = Request::head(&mut stream)?;
        if matches!(check_access(&request, state)?, Access::SessionBootstrap) {
            return Ok(http::session_redirect(
                &mut stream,
                &state.session_cookie_name,
                &state.token,
            ));
        }
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((&request.target, ""));
        let route = contract::route(&request.method, path)?;
        let params = http::Query::parse(query)?;
        match route {
            contract::Route::WebIndex => {
                params.only(&[])?;
                return Ok(http::asset_reply(
                    &mut stream,
                    "text/html; charset=utf-8",
                    web::INDEX,
                ));
            }
            contract::Route::WebTokens => {
                params.only(&[])?;
                return Ok(http::asset_reply(
                    &mut stream,
                    "text/css; charset=utf-8",
                    web::TOKENS,
                ));
            }
            contract::Route::WebCss => {
                params.only(&[])?;
                return Ok(http::asset_reply(
                    &mut stream,
                    "text/css; charset=utf-8",
                    web::CSS,
                ));
            }
            contract::Route::WebMessages => {
                params.only(&[])?;
                return Ok(http::asset_reply(
                    &mut stream,
                    "text/javascript; charset=utf-8",
                    web::MESSAGES,
                ));
            }
            contract::Route::WebScript => {
                params.only(&[])?;
                return Ok(http::asset_reply(
                    &mut stream,
                    "text/javascript; charset=utf-8",
                    web::SCRIPT,
                ));
            }
            contract::Route::Events => {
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
                let _sse_slot = if !once {
                    let sse_slot = SlotGuard::try_acquire(&state.active_sse, MAX_SSE_CONNECTIONS)
                        .ok_or_else(|| {
                        Fault::new(
                            503,
                            "sse_limit_reached",
                            "too many concurrent event streams",
                        )
                    })?;
                    // Release the short-lived request slot so SSE streams never starve /api/v1.
                    drop(request_slot);
                    Some(sse_slot)
                } else {
                    None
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
            _ => {}
        }
        let response = reply(route, &request, path, params, buffered, &mut stream, state)?;
        Ok(http::json_reply(&mut stream, response.0, &response.1))
    })();
    match handled {
        Ok(result) => result,
        Err(fault) => http::json_reply(&mut stream, fault.status, &fault.json()),
    }
}

fn check_access(request: &Request, state: &State) -> Result<Access> {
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
    if let Some(token) = request.target.strip_prefix("/?token=") {
        if request.method == "GET" && bool::from(token.as_bytes().ct_eq(state.token.as_bytes())) {
            return Ok(Access::SessionBootstrap);
        }
        return Err(Fault::new(
            401,
            "invalid_token",
            "valid session bearer token required",
        ));
    }
    let bearer_ok = request
        .header("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(state.token.as_bytes())));
    let cookie_ok = request.header("cookie").is_some_and(|value| {
        value.split(';').any(|cookie| {
            cookie.trim().split_once('=').is_some_and(|(name, val)| {
                name == state.session_cookie_name
                    && bool::from(val.as_bytes().ct_eq(state.token.as_bytes()))
            })
        })
    });
    if !bearer_ok && !cookie_ok {
        return Err(Fault::new(
            401,
            "invalid_token",
            "valid session bearer token required",
        ));
    }
    Ok(Access::Authorized)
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
        ViewLanding => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            web::LandingView::from_store(&store)
                .map_err(Fault::store)?
                .to_json()
        }
        ViewTrunk => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            web::TrunkView::from_store(&store)
                .map_err(Fault::store)?
                .to_json()
        }
        ViewReviews => Value::Null,
        Trunk => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            views::trunk_from_store(&store).map_err(Fault::store)?
        }
        Next => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let page = page.expect("next page");
            views::next_from_store(&store, Some(page.limit), page.cursor.as_deref())
                .map_err(Fault::store)?
        }
        Why => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            views::why_from_store(&store, &decode(path.trim_start_matches("/api/v1/why/"))?)
                .map_err(Fault::store)?
        }
        Incidents => {
            let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
            let page = page.expect("incidents page");
            views::incidents_from_store(&store, Some(page.limit), page.cursor.as_deref())
                .map_err(Fault::store)?
        }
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
        WebIndex | WebTokens | WebCss | WebMessages | WebScript | Events | Repos(_) => {
            unreachable!()
        }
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
