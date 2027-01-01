//! Embedded forge views and local repository management.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ctutils::CtEq;
use forge_core::trunk::{CheckVerdict, TrunkHealth};
use forge_store::sha256_hex;
use serde_json::{Map, Value, json};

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
const MAX_REVIEW_PAGE: usize = 500;
const DETAIL_FIELDS: [&str; 3] = ["hunks", "image_old", "image_new"];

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

struct ReviewFileEntry {
    header: String,
    detail: String,
}

struct ReviewStore {
    meta_fields: Vec<String>,
    files: Vec<ReviewFileEntry>,
    index_json: String,
    etag: String,
}

impl ReviewStore {
    fn from_value(diff: &Value) -> Self {
        let mut meta_fields = Vec::new();
        let mut files = Vec::new();

        if let Some(obj) = diff.as_object() {
            let mut non_files = Map::with_capacity(obj.len());
            for (key, value) in obj {
                if key != "files" {
                    non_files.insert(key.clone(), value.clone());
                }
            }
            let redacted_meta = redaction::redacted_object_ref(&non_files);
            meta_fields.reserve(redacted_meta.len());
            for (key, value) in redacted_meta {
                let encoded_key = serde_json::to_string(&key).expect("serialize JSON key");
                meta_fields.push(format!("{encoded_key}:{value}"));
            }
            if let Some(raw_files) = obj.get("files").and_then(Value::as_array) {
                files.reserve(raw_files.len());
                for file in raw_files {
                    if let Some(file_obj) = file.as_object() {
                        let mut redacted_file = redaction::redacted_object_ref(file_obj);
                        let mut detail_map = Map::with_capacity(DETAIL_FIELDS.len());
                        for field in DETAIL_FIELDS {
                            if let Some(value) = redacted_file.remove(field) {
                                detail_map.insert(field.to_owned(), value);
                            }
                        }
                        let header = Value::Object(redacted_file).to_string();
                        let detail = Value::Object(detail_map).to_string();
                        files.push(ReviewFileEntry { header, detail });
                    } else {
                        files.push(ReviewFileEntry {
                            header: redaction::redacted_ref(file).to_string(),
                            detail: "{}".to_owned(),
                        });
                    }
                }
            }
        }

        let index_json = Self::format_index(&meta_fields, &files, 0, files.len(), false, None);
        let mut digest_input = String::with_capacity(64 * (files.len() + 1));
        digest_input.push_str(&sha256_hex(index_json.as_bytes()));
        for file in &files {
            digest_input.push_str(&sha256_hex(file.detail.as_bytes()));
        }
        let etag = format_etag(&sha256_hex(digest_input.as_bytes()));

        Self {
            meta_fields,
            files,
            index_json,
            etag,
        }
    }

    fn etag_stem(&self) -> &str {
        self.etag
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(&self.etag)
    }

    fn format_index(
        meta_fields: &[String],
        files: &[ReviewFileEntry],
        start: usize,
        end: usize,
        has_more: bool,
        next_cursor: Option<&str>,
    ) -> String {
        let slice = &files[start..end];
        let capacity = 64
            + meta_fields.iter().map(|f| f.len() + 1).sum::<usize>()
            + slice.iter().map(|f| f.header.len() + 1).sum::<usize>();
        let mut out = String::with_capacity(capacity);
        out.push('{');
        let mut first = true;
        for field in meta_fields {
            if field.starts_with("\"next_cursor\":") || field.starts_with("\"has_more\":") {
                continue;
            }
            if !first {
                out.push(',');
            }
            out.push_str(field);
            first = false;
        }
        if !first {
            out.push(',');
        }
        out.push_str("\"files\":[");
        for (index, file) in slice.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&file.header);
        }
        out.push_str("],\"next_cursor\":");
        match next_cursor {
            Some(cursor) => {
                out.push('"');
                out.push_str(cursor);
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"has_more\":");
        out.push_str(if has_more { "true" } else { "false" });
        out.push('}');
        out
    }

    fn assemble_full_diff(&self) -> String {
        let capacity = 16
            + self.meta_fields.iter().map(|f| f.len() + 1).sum::<usize>()
            + self
                .files
                .iter()
                .map(|f| f.header.len() + f.detail.len() + 2)
                .sum::<usize>();
        let mut out = String::with_capacity(capacity);
        out.push('{');
        for (index, field) in self.meta_fields.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(field);
        }
        if !self.meta_fields.is_empty() {
            out.push(',');
        }
        out.push_str("\"files\":[");
        for (index, file) in self.files.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            write_merged_file(&mut out, file);
        }
        out.push_str("]}");
        out
    }
}

fn write_merged_file(out: &mut String, entry: &ReviewFileEntry) {
    if entry.detail == "{}" {
        out.push_str(&entry.header);
    } else if entry.header == "{}" {
        out.push_str(&entry.detail);
    } else {
        out.push_str(&entry.header[..entry.header.len() - 1]);
        out.push(',');
        out.push_str(&entry.detail[1..]);
    }
}

fn format_etag(hex: &str) -> String {
    format!("\"{}\"", &hex[..32])
}

fn encode_review_cursor(offset: usize) -> String {
    let decimal = offset.to_string();
    decimal.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
}

fn decode_review_cursor(value: &str) -> Option<usize> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn etag_matches(header: &str, etag: &str) -> bool {
    let trimmed = header.trim();
    if trimmed == "*" {
        return true;
    }
    trimmed.split(',').any(|candidate| {
        let candidate = candidate.trim();
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        candidate == etag
    })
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
    landing_etag: String,
    trunk: String,
    trunk_etag: String,
    review: Option<ReviewStore>,
    empty_review_etag: String,
    views_etag: String,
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
        let landing = views.landing.to_json().to_string();
        let landing_etag = format_etag(&sha256_hex(landing.as_bytes()));
        let trunk = views.trunk.to_json().to_string();
        let trunk_etag = format_etag(&sha256_hex(trunk.as_bytes()));
        let review = views.diff.as_ref().map(ReviewStore::from_value);
        let empty_review_etag = format_etag(&sha256_hex(b"null"));
        let review_tag = review
            .as_ref()
            .map_or(empty_review_etag.as_str(), |store| store.etag.as_str());
        let views_etag = format_etag(&sha256_hex(
            format!("{landing_etag}:{trunk_etag}:{review_tag}").as_bytes(),
        ));
        let state = Arc::new(State {
            port: address.port(),
            host,
            origin,
            session_token,
            session_cookie_name,
            database,
            landing,
            landing_etag,
            trunk,
            trunk_etag,
            review,
            empty_review_etag,
            views_etag,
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
    fn route(&self, request: &str) -> HttpResponse<'_> {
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
        write!(stream, "HTTP/1.1 {}\r\n", response.status)?;
        if let Some(content_type) = response.content_type {
            write!(
                stream,
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                response.body.len()
            )?;
        }
        if let Some(etag) = response.etag {
            write!(stream, "ETag: {etag}\r\n")?;
        }
        write!(
            stream,
            "Content-Security-Policy: {CSP}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n"
        )?;
        if response.start_session {
            write!(
                stream,
                "Location: /\r\nSet-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
                self.session_cookie_name, self.session_token
            )?;
        }
        stream.write_all(b"\r\n")?;
        if !response.body.is_empty() {
            stream.write_all(response.body.as_bytes())?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn route(&self, request: &str) -> HttpResponse<'_> {
        match Request::parse_head(format!("{request}\r\n\r\n").as_bytes()) {
            Ok(Some((request, _))) => self
                .authorize(&request)
                .map_or_else(|error| error, |()| self.view(&request)),
            Err(error) => Self::head_error(error),
            Ok(None) => BAD_REQUEST,
        }
    }

    fn head_error(error: http::Fault) -> HttpResponse<'static> {
        if error.status == 403 {
            FORBIDDEN
        } else {
            BAD_REQUEST
        }
    }

    fn token_matches(&self, candidate: &str) -> bool {
        bool::from(candidate.as_bytes().ct_eq(self.session_token.as_bytes()))
    }

    fn authorize(&self, request: &Request) -> Result<(), HttpResponse<'static>> {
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
                HttpResponse {
                    status: "303 See Other",
                    content_type: Some(TEXT),
                    body: Cow::Borrowed(""),
                    etag: None,
                    start_session: true,
                }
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

    fn view(&self, request: &Request) -> HttpResponse<'_> {
        if request.method != "GET" {
            return HttpResponse::plain("405 Method Not Allowed", "Only GET is supported.");
        }
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((&request.target, ""));
        if path == "/api/v1/views/reviews" {
            return self.review_index(request, query);
        }
        if !query.is_empty() {
            return NOT_FOUND;
        }
        if let Some(raw_index) = path.strip_prefix("/api/v1/views/reviews/files/") {
            return self.review_file(request, raw_index);
        }
        match path {
            "/" | "/index.html" => HttpResponse::static_asset("text/html; charset=utf-8", INDEX),
            "/tokens.css" => HttpResponse::static_asset("text/css; charset=utf-8", TOKENS),
            "/app.css" => HttpResponse::static_asset("text/css; charset=utf-8", CSS),
            "/messages.js" => {
                HttpResponse::static_asset("text/javascript; charset=utf-8", MESSAGES)
            }
            "/app.js" => HttpResponse::static_asset("text/javascript; charset=utf-8", SCRIPT),
            "/api/v1/views/landing" => {
                Self::cached_json(request, Cow::Borrowed(&self.landing_etag), || {
                    Cow::Borrowed(&self.landing)
                })
            }
            "/api/v1/views/trunk" => {
                Self::cached_json(request, Cow::Borrowed(&self.trunk_etag), || {
                    Cow::Borrowed(&self.trunk)
                })
            }
            "/api/diff" => {
                let etag = self
                    .review
                    .as_ref()
                    .map_or(Cow::Borrowed(self.empty_review_etag.as_str()), |store| {
                        Cow::Owned(format!("\"{}-full\"", store.etag_stem()))
                    });
                Self::cached_json(request, etag, || match &self.review {
                    Some(store) => Cow::Owned(store.assemble_full_diff()),
                    None => Cow::Borrowed("null"),
                })
            }
            "/api/views" => Self::cached_json(request, Cow::Borrowed(&self.views_etag), || {
                Cow::Owned(self.assemble_views())
            }),
            _ => NOT_FOUND,
        }
    }

    fn review_index(&self, request: &Request, query: &str) -> HttpResponse<'_> {
        if query.is_empty() {
            let etag = self
                .review
                .as_ref()
                .map_or(Cow::Borrowed(self.empty_review_etag.as_str()), |store| {
                    Cow::Borrowed(store.etag.as_str())
                });
            return Self::cached_json(request, etag, || match &self.review {
                Some(store) => Cow::Borrowed(store.index_json.as_str()),
                None => Cow::Borrowed("null"),
            });
        }
        let Ok(parsed) = Query::parse(query) else {
            return BAD_REQUEST;
        };
        if parsed.only(&["limit", "cursor"]).is_err() {
            return BAD_REQUEST;
        }
        let limit = match parsed.sequence("limit") {
            Ok(Some(value)) if (1..=MAX_REVIEW_PAGE as i64).contains(&value) => value as usize,
            Ok(None) => MAX_REVIEW_PAGE,
            _ => return BAD_REQUEST,
        };
        let cursor = match parsed.get("cursor") {
            Some(raw) => match decode_review_cursor(raw) {
                Some(offset) => Some(offset),
                None => return BAD_REQUEST,
            },
            None => None,
        };
        let Some(store) = &self.review else {
            return Self::cached_json(request, Cow::Borrowed(&self.empty_review_etag), || {
                Cow::Borrowed("null")
            });
        };
        let start = cursor.unwrap_or(0).min(store.files.len());
        let end = start.saturating_add(limit).min(store.files.len());
        let has_more = end < store.files.len();
        let next_cursor = has_more.then(|| encode_review_cursor(end));
        let etag = Cow::Owned(format!("\"{}-p{start}-{limit}\"", store.etag_stem()));
        Self::cached_json(request, etag, || {
            Cow::Owned(ReviewStore::format_index(
                &store.meta_fields,
                &store.files,
                start,
                end,
                has_more,
                next_cursor.as_deref(),
            ))
        })
    }

    fn review_file(&self, request: &Request, raw_index: &str) -> HttpResponse<'_> {
        if raw_index.is_empty() || !raw_index.bytes().all(|b| b.is_ascii_digit()) {
            return NOT_FOUND;
        }
        let Ok(index) = raw_index.parse::<usize>() else {
            return NOT_FOUND;
        };
        let Some(store) = &self.review else {
            return NOT_FOUND;
        };
        let Some(entry) = store.files.get(index) else {
            return NOT_FOUND;
        };
        let etag = Cow::Owned(format!("\"{}-f{index}\"", store.etag_stem()));
        Self::cached_json(request, etag, || Cow::Borrowed(entry.detail.as_str()))
    }

    fn assemble_views(&self) -> String {
        match &self.review {
            Some(store) => {
                let diff = store.assemble_full_diff();
                format!(
                    "{{\"landing\":{},\"trunk\":{},\"diff\":{diff}}}",
                    self.landing, self.trunk
                )
            }
            None => format!("{{\"landing\":{},\"trunk\":{}}}", self.landing, self.trunk),
        }
    }

    fn cached_json<'a>(
        request: &Request,
        etag: Cow<'a, str>,
        body: impl FnOnce() -> Cow<'a, str>,
    ) -> HttpResponse<'a> {
        if request
            .header("if-none-match")
            .is_some_and(|header| etag_matches(header, &etag))
        {
            return HttpResponse {
                status: "304 Not Modified",
                content_type: None,
                body: Cow::Borrowed(""),
                etag: Some(etag),
                start_session: false,
            };
        }
        HttpResponse {
            status: "200 OK",
            content_type: Some("application/json"),
            body: body(),
            etag: Some(etag),
            start_session: false,
        }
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

#[derive(Debug, PartialEq, Eq)]
struct HttpResponse<'a> {
    status: &'static str,
    content_type: Option<&'static str>,
    body: Cow<'a, str>,
    etag: Option<Cow<'a, str>>,
    start_session: bool,
}

impl<'a> HttpResponse<'a> {
    const fn plain(status: &'static str, body: &'static str) -> HttpResponse<'static> {
        HttpResponse {
            status,
            content_type: Some(TEXT),
            body: Cow::Borrowed(body),
            etag: None,
            start_session: false,
        }
    }

    const fn static_asset(content_type: &'static str, body: &'static str) -> HttpResponse<'static> {
        HttpResponse {
            status: "200 OK",
            content_type: Some(content_type),
            body: Cow::Borrowed(body),
            etag: None,
            start_session: false,
        }
    }
}

const TEXT: &str = "text/plain; charset=utf-8";
const BAD_REQUEST: HttpResponse<'static> =
    HttpResponse::plain("400 Bad Request", "Invalid request.");
const FORBIDDEN: HttpResponse<'static> =
    HttpResponse::plain("403 Forbidden", "Request origin not allowed.");
const NOT_FOUND: HttpResponse<'static> = HttpResponse::plain("404 Not Found", "Not found.");
const UNAUTHORIZED: HttpResponse<'static> = HttpResponse::plain(
    "401 Unauthorized",
    "Open the Supremal URL printed at startup.",
);
