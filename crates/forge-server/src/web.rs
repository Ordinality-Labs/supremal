//! Embedded forge views and local repository management.

use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forge_core::trunk::{CheckVerdict, TrunkHealth};
use serde_json::{Value, json};

mod redaction;
use crate::api::http::{self, Query, Request};
use crate::hosted_repo;
use crate::refusal::Refusal;
mod snapshot;
pub use snapshot::SnapshotParseError;
#[cfg(test)]
mod tests;
mod token;

const INDEX: &str = include_str!("../../../web/index.html");
const TOKENS: &str = include_str!("../../../docs/prototypes/tokens.css");
const CSS: &str = include_str!("../../../web/app.css");
const MESSAGES: &str = include_str!("../../../web/messages.js");
const SCRIPT: &str = include_str!("../../../web/app.js");
const CSP: &str = "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEAD: usize = 8192;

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

// Ages are Unix milliseconds of the source event, not a frozen relative duration.
#[derive(Debug, Clone)]
pub struct ChangeRow {
    pub bucket: ChangeBucket,
    pub change: String,
    pub account: String,
    pub repository: String,
    pub reason: String,
    pub age: Option<i64>,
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
    pub reason: String,
    pub age: Option<i64>,
}

#[derive(Debug, Default, Clone)]
pub struct TrunkView {
    pub data_status: DataStatus,
    pub missing_sources: Vec<String>,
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
            groups[change.bucket as usize].1.push(json!({
                "change": change.change, "account": change.account, "repository": change.repository,
                "reason": change.reason, "age": change.age,
            }));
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
        let exposure: Vec<_> = self.exposure.iter().map(|entry| json!({
                "check": entry.check, "account": entry.account, "repository": entry.repository,
                "skipped_paths": entry.skipped_paths, "reason": entry.reason, "age": entry.age,
        })).collect();
        redaction::redacted(json!({
            "data_status": self.data_status.as_str(), "missing_sources": self.missing_sources,
            "checks": checks, "breakages": breakages, "exposure": exposure,
        }))
    }
}

impl Views {
    pub fn to_json(&self) -> Value {
        let mut value = json!({ "landing": self.landing.to_json(), "trunk": self.trunk.to_json() });
        if let Some(diff) = &self.diff {
            value["diff"] = diff.clone();
        }
        redaction::redacted(value)
    }
}

pub struct WebServer {
    listener: TcpListener,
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
    request_timeout: Duration,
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
        Ok(Self {
            listener,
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
            request_timeout: REQUEST_TIMEOUT,
        })
    }

    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    pub fn url(&self) -> String {
        format!("{}/?token={}", self.origin, self.session_token())
    }

    pub fn serve(&self) -> io::Result<()> {
        for stream in self.listener.incoming() {
            // A malformed or disconnected client must not stop the listener.
            let _ = self.handle(stream?);
        }
        Ok(())
    }

    fn handle(&self, mut stream: TcpStream) -> io::Result<()> {
        stream.set_write_timeout(Some(self.request_timeout))?;
        let response = match self.read_head(&mut stream) {
            Ok(None) => return Ok(()),
            Ok(Some((request, buffered))) => match self.authorize(&request) {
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
            Err(response) => response,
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
                self.session_cookie_name,
                self.session_token()
            )?;
        }
        stream.write_all(b"\r\n")?;
        stream.write_all(body.as_bytes())
    }

    fn read_head(
        &self,
        stream: &mut TcpStream,
    ) -> Result<Option<(Request, Vec<u8>)>, Response<'static>> {
        let mut bytes = Vec::new();
        let start = Instant::now();
        let mut buffer = [0u8; 1024];
        loop {
            let remaining = MAX_HEAD - bytes.len();
            if remaining == 0 {
                return Err(refusal_response(
                    "431 Request Header Fields Too Large",
                    Refusal::new(
                        "header_too_large",
                        "HTTP request headers exceed the 8192-byte limit.",
                        "web_server",
                        "Reduce the size of the HTTP request headers and retry.",
                    ),
                    raw_head_wants_json(&bytes),
                ));
            }
            let remaining_time = self.request_timeout.saturating_sub(start.elapsed());
            if remaining_time.is_zero() {
                return Err(timeout_response(&bytes));
            }
            stream
                .set_read_timeout(Some(remaining_time))
                .map_err(|_| timeout_response(&bytes))?;
            let capacity = buffer.len().min(remaining);
            match stream.read(&mut buffer[..capacity]) {
                Ok(0) if bytes.is_empty() => return Ok(None),
                Ok(0) => {
                    return Err(refusal_response(
                        "400 Bad Request",
                        Refusal::new(
                            "incomplete_request",
                            "Connection closed before complete HTTP request headers were received.",
                            "web_server",
                            "Send a complete HTTP/1.1 request terminated by CRLF CRLF before closing the socket.",
                        ),
                        raw_head_wants_json(&bytes),
                    ));
                }
                Ok(count) => bytes.extend_from_slice(&buffer[..count]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(timeout_response(&bytes));
                }
                Err(_) => {
                    return Err(refusal_response(
                        "400 Bad Request",
                        Refusal::new(
                            "read_error",
                            "Could not read HTTP request headers from the socket.",
                            "web_server",
                            "Retry the request over a healthy loopback connection.",
                        ),
                        raw_head_wants_json(&bytes),
                    ));
                }
            }
            if inspect_raw_head(&bytes)?.is_some() {
                let (request, end) = Self::parse_request_head(&bytes)?;
                return Ok(Some((request, bytes.split_off(end))));
            }
        }
    }

    fn parse_request_head(bytes: &[u8]) -> Result<(Request, usize), Response<'static>> {
        let wants_json = raw_head_wants_json(bytes);
        match Request::parse_head(bytes) {
            Ok(Some(parsed)) => Ok(parsed),
            Ok(None) => Err(refusal_response(
                "400 Bad Request",
                Refusal::new(
                    "incomplete_request",
                    "HTTP request headers are incomplete.",
                    "web_server",
                    "Send a complete HTTP/1.1 request terminated by CRLF CRLF.",
                ),
                wants_json,
            )),
            Err(error) => Err(Self::head_error(&error, wants_json)),
        }
    }

    #[cfg(test)]
    fn route(&self, request: &str) -> Response<'_> {
        let raw = format!("{request}\r\n\r\n");
        let bytes = raw.as_bytes();
        match inspect_raw_head(bytes) {
            Err(response) => response,
            Ok(None) => refusal_response(
                "400 Bad Request",
                Refusal::new(
                    "incomplete_request",
                    "HTTP request headers are incomplete.",
                    "web_server",
                    "Send a complete HTTP/1.1 request terminated by CRLF CRLF.",
                ),
                raw_head_wants_json(bytes),
            ),
            Ok(Some(_)) => match Self::parse_request_head(bytes) {
                Ok((request, _)) => self
                    .authorize(&request)
                    .map_or_else(|error| error, |()| self.view(&request)),
                Err(response) => response,
            },
        }
    }

    fn head_error(error: &http::Fault, wants_json: bool) -> Response<'static> {
        if error.status == 403 {
            refusal_response(
                "403 Forbidden",
                Refusal::new(
                    "forbidden_origin",
                    "Request origin or host headers are not allowed.",
                    "web_server",
                    "Send a single loopback Host header and a matching Origin header if present.",
                ),
                wants_json,
            )
        } else {
            refusal_response(
                "400 Bad Request",
                Refusal::new(
                    "invalid_request",
                    "HTTP request target, headers, or framing are invalid.",
                    "web_server",
                    "Send a valid HTTP/1.1 origin-form request without duplicate headers or unsupported framing.",
                ),
                wants_json,
            )
        }
    }

    fn authorize(&self, request: &Request) -> Result<(), Response<'static>> {
        let wants_json = request_wants_json(request);
        let Some(host) = request
            .header("host")
            .and_then(|host| self.loopback_authority(host))
        else {
            return Err(refusal_response(
                "403 Forbidden",
                Refusal::new(
                    "invalid_host",
                    "Request Host header is missing or does not match the loopback server address.",
                    "web_server",
                    "Send a Host header matching the loopback address printed at startup.",
                ),
                wants_json,
            ));
        };
        if request
            .header("sec-fetch-site")
            .is_some_and(|site| matches!(site, "cross-site" | "same-site"))
        {
            return Err(refusal_response(
                "403 Forbidden",
                Refusal::new(
                    "cross_site_request",
                    "Cross-site or same-site browser fetch metadata is not allowed.",
                    "web_server",
                    "Open Supremal directly in a top-level browser tab or send a same-origin request.",
                ),
                wants_json,
            ));
        }
        if request.header("origin").is_some_and(|origin| {
            origin
                .strip_prefix("http://")
                .and_then(|authority| self.loopback_authority(authority))
                != Some(host)
        }) {
            return Err(refusal_response(
                "403 Forbidden",
                Refusal::new(
                    "origin_mismatch",
                    "Request Origin header does not match the loopback server origin.",
                    "web_server",
                    "Send requests from the loopback origin printed at startup or omit Origin for non-browser clients.",
                ),
                wants_json,
            ));
        }
        if let Some(token) = request.target.strip_prefix("/?token=") {
            return Err(
                if request.method == "GET" && token == self.session_token() {
                    ("303 See Other", TEXT, Cow::Borrowed(""), true)
                } else {
                    refusal_response(
                        "401 Unauthorized",
                        Refusal::new(
                            "invalid_session_token",
                            "Session bootstrap token is invalid or used with a non-GET method.",
                            "web_server",
                            "Open the exact Supremal URL printed at startup using GET.",
                        ),
                        wants_json,
                    )
                },
            );
        }
        if request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            == Some(self.session_token())
            || request.header("cookie").is_some_and(|value| {
                value.split(';').any(|cookie| {
                    cookie.trim().split_once('=')
                        == Some((self.session_cookie_name.as_str(), self.session_token()))
                })
            })
        {
            Ok(())
        } else {
            Err(refusal_response(
                "401 Unauthorized",
                Refusal::new(
                    "unauthorized",
                    "Request is missing a valid Supremal session cookie or Bearer token.",
                    "web_server",
                    "Open the Supremal URL printed at startup or supply the session Bearer token.",
                ),
                wants_json,
            ))
        }
    }

    fn view(&self, request: &Request) -> Response<'_> {
        let wants_json = request_wants_json(request);
        if request.method != "GET" {
            return refusal_response(
                "405 Method Not Allowed",
                Refusal::new(
                    "method_not_allowed",
                    "Only GET requests are supported on this view route.",
                    "web_server",
                    "Retry the request using the GET method.",
                ),
                wants_json,
            );
        }
        let (content_type, body) = match request.target.as_str() {
            "/" | "/index.html" => ("text/html; charset=utf-8", INDEX),
            "/tokens.css" => ("text/css; charset=utf-8", TOKENS),
            "/app.css" => ("text/css; charset=utf-8", CSS),
            "/messages.js" => ("text/javascript; charset=utf-8", MESSAGES),
            "/app.js" => ("text/javascript; charset=utf-8", SCRIPT),
            "/api/v1/views/landing" => (JSON, self.landing.as_str()),
            "/api/v1/views/trunk" => (JSON, self.trunk.as_str()),
            "/api/v1/views/reviews" | "/api/diff" => (JSON, self.diff.as_str()),
            "/api/views" => (JSON, self.views.as_str()),
            _ => {
                return refusal_response(
                    "404 Not Found",
                    Refusal::new(
                        "not_found",
                        "The requested web route does not exist.",
                        "web_server",
                        "Request /, /api/v1/views/landing, /api/v1/views/trunk, /api/v1/views/reviews, /api/diff, or /api/views.",
                    ),
                    wants_json,
                );
            }
        };
        ("200 OK", content_type, Cow::Borrowed(body), false)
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

type Response<'a> = (&'static str, &'static str, Cow<'a, str>, bool);
const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

fn refusal_response(status: &'static str, refusal: Refusal, wants_json: bool) -> Response<'static> {
    if wants_json {
        (
            status,
            JSON,
            Cow::Owned(refusal.to_envelope_json("web")),
            false,
        )
    } else {
        (status, TEXT, Cow::Owned(refusal.to_plain_text()), false)
    }
}

fn timeout_response(bytes: &[u8]) -> Response<'static> {
    refusal_response(
        "408 Request Timeout",
        Refusal::new(
            "request_timeout",
            "Timed out waiting for complete HTTP request headers.",
            "web_server",
            "Send complete HTTP/1.1 request headers within the request timeout and retry.",
        ),
        raw_head_wants_json(bytes),
    )
}

fn path_wants_json(target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    path.starts_with("/api/v1/views/")
        || matches!(path, "/api/diff" | "/api/views")
        || path.starts_with("/api/")
}

fn accept_wants_json(accept: Option<&str>) -> bool {
    accept.is_some_and(|value| {
        value.split(',').any(|part| {
            part.split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
    })
}

fn request_wants_json(request: &Request) -> bool {
    path_wants_json(&request.target) || accept_wants_json(request.header("accept"))
}

fn raw_head_wants_json(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines();
    if let Some(first) = lines.next()
        && let Some(target) = first.split_whitespace().nth(1)
        && path_wants_json(target)
    {
        return true;
    }
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("accept")
            && accept_wants_json(Some(value))
        {
            return true;
        }
    }
    false
}

fn inspect_raw_head(bytes: &[u8]) -> Result<Option<usize>, Response<'static>> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    let end = match request.parse(bytes) {
        Ok(httparse::Status::Partial) => return Ok(None),
        Ok(httparse::Status::Complete(end)) => end,
        Err(_) => {
            return Err(refusal_response(
                "400 Bad Request",
                Refusal::new(
                    "invalid_request",
                    "HTTP request line or headers are malformed.",
                    "web_server",
                    "Send a valid HTTP/1.1 request line and headers.",
                ),
                raw_head_wants_json(bytes),
            ));
        }
    };
    let mut host_count = 0usize;
    let mut origin_count = 0usize;
    let mut accept_json = false;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("host") {
            host_count += 1;
        } else if header.name.eq_ignore_ascii_case("origin") {
            origin_count += 1;
        } else if header.name.eq_ignore_ascii_case("accept")
            && let Ok(value) = std::str::from_utf8(header.value)
            && accept_wants_json(Some(value))
        {
            accept_json = true;
        }
    }
    let wants_json = accept_json || request.path.is_some_and(path_wants_json);
    if host_count > 1 {
        return Err(refusal_response(
            "403 Forbidden",
            Refusal::new(
                "duplicate_host_header",
                "Request included multiple Host headers.",
                "web_server",
                "Send a single Host header matching the loopback server address.",
            ),
            wants_json,
        ));
    }
    if origin_count > 1 {
        return Err(refusal_response(
            "403 Forbidden",
            Refusal::new(
                "duplicate_origin_header",
                "Request included multiple Origin headers.",
                "web_server",
                "Send at most one Origin header matching the loopback server origin.",
            ),
            wants_json,
        ));
    }
    Ok(Some(end))
}
