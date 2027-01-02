//! Embedded forge views and local repository management.

use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ctutils::CtEq;
use forge_core::trunk::{CheckVerdict, TrunkHealth};
use serde_json::{Value, json};

mod redaction;
use crate::api::http::{self, Query, Request};
use crate::hosted_repo;
mod snapshot;
#[cfg(test)]
mod tests;
mod token;

const INDEX: &str = include_str!("../../../web/index.html");
const TOKENS: &str = include_str!("../../../docs/prototypes/tokens.css");
const CSS: &str = include_str!("../../../web/app.css");
const MESSAGES: &str = include_str!("../../../web/messages.js");
const SCRIPT: &str = include_str!("../../../web/app.js");
const CSP: &str = "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const POLL: Duration = Duration::from_millis(50);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 32;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DataStatus {
    Ready,
    #[default]
    Empty,
    Partial,
    Offline,
}

impl DataStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Empty => "empty",
            Self::Partial => "partial",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeBucket {
    Decide,
    Repair,
    Wait,
    Unknown,
}

impl ChangeBucket {
    pub const ORDER: [Self; 4] = [Self::Decide, Self::Repair, Self::Wait, Self::Unknown];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Decide => "decide",
            Self::Repair => "repair",
            Self::Wait => "wait",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitState {
    Blocked,
    InProgress,
}

impl WaitState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::InProgress => "in_progress",
        }
    }

    pub fn from_reason_code(reason_code: &str) -> Option<Self> {
        match reason_code {
            "open_incident" | "queued_sibling_conflict" => Some(Self::Blocked),
            "queued_or_running" => Some(Self::InProgress),
            _ => None,
        }
    }
}

// Ages are Unix milliseconds of the source event, not a frozen relative duration.
#[derive(Debug, Clone)]
pub struct ChangeRow {
    pub bucket: ChangeBucket,
    pub change: String,
    pub account: String,
    pub repository: String,
    pub reason: String,
    pub age: Option<i64>,
    pub wait_state: Option<WaitState>,
}

#[derive(Debug, Clone)]
pub struct OpenIncidentView {
    pub id: String,
    pub check: String,
    pub culprit_landing: Option<String>,
    pub batch: Option<String>,
    pub batch_ran_check: Option<bool>,
    pub affected_count: Option<usize>,
    pub age: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct TrunkSummary {
    pub verdict: TrunkHealth,
    pub branch: Option<String>,
    pub commit: Option<String>,
    pub passed: usize,
    pub failed: usize,
    pub not_evaluated: usize,
    pub age: Option<i64>,
}

#[derive(Debug, Default, Clone)]
pub struct LandingView {
    pub data_status: DataStatus,
    pub missing_sources: Vec<String>,
    pub trunk: Option<TrunkSummary>,
    pub open_incident: Option<OpenIncidentView>,
    pub changes: Vec<ChangeRow>,
}

#[derive(Debug, Clone)]
pub struct CheckHistoryEntry {
    pub commit: String,
    pub verdict: CheckVerdict,
    pub age: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct TrunkCheckView {
    pub name: String,
    pub account: Option<String>,
    pub repository: Option<String>,
    pub reason: Option<String>,
    pub verdict: CheckVerdict,
    pub age: Option<i64>,
    pub history: Vec<CheckHistoryEntry>,
}

#[derive(Debug, Clone)]
pub struct BreakageView {
    pub id: String,
    pub check: String,
    pub account: Option<String>,
    pub repository: Option<String>,
    pub reason: Option<String>,
    pub culprit_landing: Option<String>,
    pub batch: Option<String>,
    pub batch_ran_check: Option<bool>,
    pub repairing_change: Option<String>,
    pub status: String,
    pub age: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ExposureView {
    pub check: String,
    pub account: Option<String>,
    pub repository: Option<String>,
    pub skipped_paths: Vec<String>,
    pub static_paths: Vec<String>,
    pub observed_skipped_paths: Vec<String>,
    pub reason: String,
    pub source: Option<String>,
    pub age: Option<i64>,
    pub observed_skips: Option<usize>,
    pub observed_runs: Option<usize>,
    pub skip_rate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleSource {
    pub source: String,
    pub age_ms: i64,
    pub reason: String,
}

#[derive(Debug, Default, Clone)]
pub struct TrunkView {
    pub data_status: DataStatus,
    pub missing_sources: Vec<String>,
    pub stale_sources: Vec<StaleSource>,
    pub checks: Vec<TrunkCheckView>,
    pub breakages: Vec<BreakageView>,
    pub exposure: Vec<ExposureView>,
}

#[derive(Debug, Default, Clone)]
pub struct Views {
    pub landing: LandingView,
    pub trunk: TrunkView,
    pub diff: Option<Value>,
}

impl LandingView {
    pub fn to_json(&self) -> Value {
        let mut groups = ChangeBucket::ORDER.map(|bucket| (bucket, Vec::new()));
        for change in &self.changes {
            let mut row = json!({
                "change": change.change, "account": change.account, "repository": change.repository,
                "reason": change.reason, "age": change.age,
            });
            if let Some(wait_state) = change.wait_state {
                row["wait_state"] = json!(wait_state.as_str());
            }
            groups[change.bucket as usize].1.push(row);
        }
        redaction::redacted(json!({
            "data_status": self.data_status.as_str(),
            "missing_sources": self.missing_sources,
            "trunk": self.trunk.as_ref().map(|trunk| json!({
                "verdict": match trunk.verdict {
                    TrunkHealth::Working => "working",
                    TrunkHealth::Broken => "broken",
                    TrunkHealth::Unknown => "unknown",
                },
                "branch": trunk.branch, "commit": trunk.commit, "passed": trunk.passed,
                "failed": trunk.failed, "not_evaluated": trunk.not_evaluated, "age": trunk.age,
            })),
            "open_incident": self.open_incident.as_ref().map(|incident| json!({
                "id": incident.id, "check": incident.check, "culprit_landing": incident.culprit_landing,
                "batch": incident.batch, "batch_ran_check": incident.batch_ran_check,
                "affected_count": incident.affected_count, "age": incident.age,
            })),
            "groups": groups.map(|(bucket, changes)| json!({
                "bucket": bucket.as_str(), "count": changes.len(), "changes": changes,
            })),
        }))
    }
}

const fn verdict_name(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

impl ExposureView {
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("check".into(), json!(self.check));
        obj.insert("account".into(), json!(self.account));
        obj.insert("repository".into(), json!(self.repository));
        obj.insert("skipped_paths".into(), json!(self.skipped_paths));
        if !self.static_paths.is_empty() {
            obj.insert("static_paths".into(), json!(self.static_paths));
        }
        if !self.observed_skipped_paths.is_empty() {
            obj.insert(
                "observed_skipped_paths".into(),
                json!(self.observed_skipped_paths),
            );
        }
        obj.insert("reason".into(), json!(self.reason));
        if let Some(source) = &self.source {
            obj.insert("source".into(), json!(source));
        }
        obj.insert("age".into(), json!(self.age));
        if let Some(observed_skips) = self.observed_skips {
            obj.insert("observed_skips".into(), json!(observed_skips));
        }
        if let Some(observed_runs) = self.observed_runs {
            obj.insert("observed_runs".into(), json!(observed_runs));
        }
        if let Some(skip_rate) = &self.skip_rate {
            obj.insert("skip_rate".into(), json!(skip_rate));
        }
        Value::Object(obj)
    }
}

impl TrunkView {
    pub fn to_json(&self) -> Value {
        let checks: Vec<_> = self
            .checks
            .iter()
            .map(|check| {
                let history: Vec<_> = check.history.iter().map(|entry| json!({
                "commit": entry.commit, "verdict": verdict_name(entry.verdict), "age": entry.age,
            })).collect();
                json!({
                "name": check.name, "verdict": verdict_name(check.verdict), "age": check.age,
                "account": check.account, "repository": check.repository, "reason": check.reason,
                "history": history,
                })
            })
            .collect();
        let breakages: Vec<_> = self.breakages.iter().map(|breakage| json!({
                "id": breakage.id, "check": breakage.check, "culprit_landing": breakage.culprit_landing,
                "account": breakage.account, "repository": breakage.repository, "reason": breakage.reason,
            "batch": breakage.batch, "batch_ran_check": breakage.batch_ran_check,
            "repairing_change": breakage.repairing_change, "status": breakage.status, "age": breakage.age,
        })).collect();
        let exposure: Vec<_> = self.exposure.iter().map(ExposureView::to_json).collect();
        let mut trunk = json!({
            "data_status": self.data_status.as_str(), "missing_sources": self.missing_sources,
            "checks": checks, "breakages": breakages, "exposure": exposure,
        });
        if !self.stale_sources.is_empty() {
            let stale_sources: Vec<_> = self
                .stale_sources
                .iter()
                .map(|entry| {
                    json!({
                        "source": entry.source,
                        "age_ms": entry.age_ms,
                        "reason": entry.reason,
                    })
                })
                .collect();
            trunk["stale_sources"] = Value::Array(stale_sources);
        }
        redaction::redacted(trunk)
    }
}

impl Views {
    pub fn to_json(&self) -> Value {
        let mut value = json!({ "landing": self.landing.to_json(), "trunk": self.trunk.to_json() });
        if let Some(diff) = &self.diff {
            value["diff"] = redaction::redacted(diff.clone());
        }
        value
    }
}

pub struct WebServer {
    listener: TcpListener,
    state: Arc<State>,
}

struct State {
    port: u16,
    host: String,
    origin: String,
    session_token: String,
    session_cookie_name: String,
    database: Option<PathBuf>,
    landing: String,
    trunk: String,
    diff: String,
    views: String,
    stop: AtomicBool,
}

impl WebServer {
    pub fn bind(port: u16, views: &Views) -> io::Result<Self> {
        Self::start(port, views, None)
    }

    pub fn bind_with_repositories(port: u16, views: &Views, database: &Path) -> io::Result<Self> {
        Self::start(port, views, Some(database.to_owned()))
    }

    fn start(port: u16, views: &Views, database: Option<PathBuf>) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let address = listener.local_addr()?;
        let host = address.to_string();
        let origin = format!("http://{host}");
        let session_token = token::generate()?;
        let session_cookie_name = format!("sup_session_{}", address.port());
        let payload = views.to_json();
        let state = Arc::new(State {
            port: address.port(),
            host,
            origin,
            session_token,
            session_cookie_name,
            database,
            landing: payload["landing"].to_string(),
            trunk: payload["trunk"].to_string(),
            diff: payload["diff"].to_string(),
            views: payload.to_string(),
            stop: AtomicBool::new(false),
        });
        Ok(Self { listener, state })
    }

    pub fn session_token(&self) -> &str {
        &self.state.session_token
    }

    pub fn url(&self) -> String {
        format!("{}/?token={}", self.state.origin, self.session_token())
    }

    pub fn serve(&self) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let result = loop {
            workers.retain(|worker| !worker.is_finished());
            if self.state.stop.load(Ordering::Relaxed) {
                break Ok(());
            }
            if workers.len() >= MAX_CONNECTIONS {
                thread::park_timeout(POLL);
                continue;
            }
            match self.listener.accept() {
                Ok((stream, peer)) if peer.ip().is_loopback() => {
                    let state = Arc::clone(&self.state);
                    let worker = thread::Builder::new().spawn(move || {
                        // A malformed or disconnected client must not stop the listener.
                        let _ = state.handle(stream);
                    });
                    match worker {
                        Ok(worker) => workers.push(worker),
                        Err(error) => break Err(error),
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::park_timeout(POLL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        let _ = self.listener.set_nonblocking(false);
        for worker in workers {
            let _ = worker.join();
        }
        result
    }

    #[cfg(test)]
    fn stop(&self) {
        self.state.stop.store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    fn handle(&self, stream: TcpStream) -> io::Result<()> {
        self.state.handle(stream)
    }

    #[cfg(test)]
    fn route(&self, request: &str) -> Response<'_> {
        self.state.route(request)
    }
}

impl State {
    fn handle(&self, mut stream: TcpStream) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
        stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        let response = match Request::head(&mut stream) {
            Ok((request, buffered)) => match self.authorize(&request) {
                Err(response) => response,
                Ok(()) => {
                    let (path, query) = request
                        .target
                        .split_once('?')
                        .unwrap_or((&request.target, ""));
                    if let Some(db) = &self.database
                        && let Some(route) = hosted_repo::route(&request.method, path)
                    {
                        let result = route.and_then(|route| {
                            hosted_repo::reply(
                                route,
                                db,
                                "local",
                                &request,
                                Query::parse(query)?,
                                || request.body(&mut stream, buffered),
                            )
                        });
                        return match result {
                            Ok((status, value)) => http::json_reply(&mut stream, status, &value),
                            Err(error) => {
                                http::json_reply(&mut stream, error.status, &error.json())
                            }
                        };
                    }
                    self.view(&request)
                }
            },
            Err(error) => Self::head_error(error),
        };
        let (status, content_type, body, start_session) = response;
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Security-Policy: {CSP}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n",
            body.len()
        )?;
        if start_session {
            write!(
                stream,
                "Location: /\r\nSet-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
                self.session_cookie_name, self.session_token
            )?;
        }
        stream.write_all(b"\r\n")?;
        stream.write_all(body.as_bytes())
    }

    #[cfg(test)]
    fn route(&self, request: &str) -> Response<'_> {
        match Request::parse_head(format!("{request}\r\n\r\n").as_bytes()) {
            Ok(Some((request, _))) => self
                .authorize(&request)
                .map_or_else(|error| error, |()| self.view(&request)),
            Err(error) => Self::head_error(error),
            Ok(None) => BAD_REQUEST,
        }
    }

    fn head_error(error: http::Fault) -> Response<'static> {
        if error.status == 403 {
            FORBIDDEN
        } else {
            BAD_REQUEST
        }
    }

    fn token_matches(&self, candidate: &str) -> bool {
        bool::from(candidate.as_bytes().ct_eq(self.session_token.as_bytes()))
    }

    fn authorize(&self, request: &Request) -> Result<(), Response<'static>> {
        let Some(host) = request
            .header("host")
            .and_then(|host| self.loopback_authority(host))
        else {
            return Err(FORBIDDEN);
        };
        if request
            .header("sec-fetch-site")
            .is_some_and(|site| !matches!(site, "same-origin" | "none"))
            || request.header("origin").is_some_and(|origin| {
                origin
                    .strip_prefix("http://")
                    .and_then(|authority| self.loopback_authority(authority))
                    != Some(host)
            })
            || request.method == "OPTIONS"
        {
            return Err(FORBIDDEN);
        }
        if let Some(token) = request.target.strip_prefix("/?token=") {
            return Err(if request.method == "GET" && self.token_matches(token) {
                ("303 See Other", TEXT, "", true)
            } else {
                UNAUTHORIZED
            });
        }
        if request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| self.token_matches(token))
            || request.header("cookie").is_some_and(|value| {
                value.split(';').any(|cookie| {
                    cookie.trim().split_once('=').is_some_and(|(name, value)| {
                        name == self.session_cookie_name && self.token_matches(value)
                    })
                })
            })
        {
            Ok(())
        } else {
            Err(UNAUTHORIZED)
        }
    }

    fn view(&self, request: &Request) -> Response<'_> {
        if request.method != "GET" {
            return (
                "405 Method Not Allowed",
                TEXT,
                "Only GET is supported.",
                false,
            );
        }
        let (content_type, body) = match request.target.as_str() {
            "/" | "/index.html" => ("text/html; charset=utf-8", INDEX),
            "/tokens.css" => ("text/css; charset=utf-8", TOKENS),
            "/app.css" => ("text/css; charset=utf-8", CSS),
            "/messages.js" => ("text/javascript; charset=utf-8", MESSAGES),
            "/app.js" => ("text/javascript; charset=utf-8", SCRIPT),
            "/api/v1/views/landing" => ("application/json", self.landing.as_str()),
            "/api/v1/views/trunk" => ("application/json", self.trunk.as_str()),
            "/api/v1/views/reviews" | "/api/diff" => ("application/json", self.diff.as_str()),
            "/api/views" => ("application/json", self.views.as_str()),
            _ => return ("404 Not Found", TEXT, "Not found.", false),
        };
        ("200 OK", content_type, body, false)
    }

    fn loopback_authority<'a>(&self, value: &'a str) -> Option<&'a str> {
        if self.port == 80 {
            let bare = value.strip_suffix(":80").unwrap_or(value);
            match bare {
                "127.0.0.1" | "[::1]" => Some(bare),
                name if name.eq_ignore_ascii_case("localhost") => Some("localhost"),
                _ => None,
            }
        } else {
            (value == self.host).then_some(value)
        }
    }
}

type Response<'a> = (&'static str, &'static str, &'a str, bool);
const TEXT: &str = "text/plain; charset=utf-8";
const BAD_REQUEST: Response<'static> = ("400 Bad Request", TEXT, "Invalid request.", false);
const FORBIDDEN: Response<'static> = ("403 Forbidden", TEXT, "Request origin not allowed.", false);
const UNAUTHORIZED: Response<'static> = (
    "401 Unauthorized",
    TEXT,
    "Open the Supremal URL printed at startup.",
    false,
);
