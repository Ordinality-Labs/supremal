//! Embedded forge views and local repository management.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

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
    pub why: BTreeMap<String, Value>,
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
        if !self.why.is_empty() {
            value["why"] = json!(self.why);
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
    why: BTreeMap<String, Value>,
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
        let why = payload["why"]
            .as_object()
            .map(|map| {
                map.iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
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
            why,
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
                self.session_cookie_name,
                self.session_token()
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

    fn authorize(&self, request: &Request) -> Result<(), Response<'static>> {
        let Some(host) = request
            .header("host")
            .and_then(|host| self.loopback_authority(host))
        else {
            return Err(FORBIDDEN);
        };
        if request
            .header("sec-fetch-site")
            .is_some_and(|site| matches!(site, "cross-site" | "same-site"))
            || request.header("origin").is_some_and(|origin| {
                origin
                    .strip_prefix("http://")
                    .and_then(|authority| self.loopback_authority(authority))
                    != Some(host)
            })
        {
            return Err(FORBIDDEN);
        }
        if let Some(token) = request.target.strip_prefix("/?token=") {
            return Err(
                if request.method == "GET" && token == self.session_token() {
                    ("303 See Other", TEXT, Cow::Borrowed(""), true)
                } else {
                    UNAUTHORIZED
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
            Err(UNAUTHORIZED)
        }
    }

    fn view(&self, request: &Request) -> Response<'_> {
        if request.method != "GET" {
            return (
                "405 Method Not Allowed",
                TEXT,
                Cow::Borrowed("Only GET is supported."),
                false,
            );
        }
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((&request.target, ""));
        if let Some(rest) = path
            .strip_prefix("/api/v1/views/why/")
            .or_else(|| path.strip_prefix("/api/v1/why/"))
        {
            return self.why_view(rest, query);
        }
        if !query.is_empty() {
            return ("404 Not Found", TEXT, Cow::Borrowed("Not found."), false);
        }
        let (content_type, body) = match path {
            "/" | "/index.html" => ("text/html; charset=utf-8", INDEX),
            "/tokens.css" => ("text/css; charset=utf-8", TOKENS),
            "/app.css" => ("text/css; charset=utf-8", CSS),
            "/messages.js" => ("text/javascript; charset=utf-8", MESSAGES),
            "/app.js" => ("text/javascript; charset=utf-8", SCRIPT),
            "/api/v1/views/landing" => ("application/json", self.landing.as_str()),
            "/api/v1/views/trunk" => ("application/json", self.trunk.as_str()),
            "/api/v1/views/reviews" | "/api/diff" => ("application/json", self.diff.as_str()),
            "/api/views" => ("application/json", self.views.as_str()),
            _ => return ("404 Not Found", TEXT, Cow::Borrowed("Not found."), false),
        };
        ("200 OK", content_type, Cow::Borrowed(body), false)
    }

    fn why_view(&self, raw_segment: &str, query: &str) -> Response<'_> {
        if raw_segment.is_empty()
            || !raw_segment
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        {
            return ("404 Not Found", TEXT, Cow::Borrowed("Not found."), false);
        }
        let Ok(decoded) = http::decode(raw_segment) else {
            return BAD_REQUEST;
        };
        let Ok(params) = Query::parse(query) else {
            return BAD_REQUEST;
        };
        if params.only(&["repo"]).is_err() {
            return BAD_REQUEST;
        }
        let repo = params
            .get("repo")
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let lookup_key = match repo {
            Some(repo) if !decoded.contains('/') => {
                let trimmed = decoded
                    .strip_prefix("PR #")
                    .or_else(|| decoded.strip_prefix("pr #"))
                    .or_else(|| decoded.strip_prefix('#'))
                    .unwrap_or(&decoded);
                format!("{repo}#{trimmed}")
            }
            _ => decoded.clone(),
        };
        if let Some(snapshot) = self.lookup_why_snapshot(&lookup_key, &decoded, repo) {
            return (
                "200 OK",
                "application/json",
                Cow::Owned(snapshot.to_string()),
                false,
            );
        }
        let explanation = if let Some(db) = &self.database {
            match crate::why::explain_from_db_path(db, &lookup_key) {
                Ok(explanation) => explanation,
                Err(_) => {
                    return (
                        "503 Service Unavailable",
                        "application/json",
                        Cow::Owned(
                            json!({
                                "schema": crate::SCHEMA,
                                "command": "why",
                                "ok": false,
                                "error": {
                                    "code": "store_unavailable",
                                    "message": "the local store is unavailable",
                                    "status": 503,
                                    "retryable": true
                                }
                            })
                            .to_string(),
                        ),
                        false,
                    );
                }
            }
        } else {
            crate::why::unknown(&lookup_key)
        };
        (
            "200 OK",
            "application/json",
            Cow::Owned(crate::why::render_change_json(&explanation)),
            false,
        )
    }

    fn lookup_why_snapshot(
        &self,
        qualified: &str,
        raw: &str,
        repo: Option<&str>,
    ) -> Option<&Value> {
        if let Some(value) = self.why.get(qualified).or_else(|| self.why.get(raw)) {
            return Some(value);
        }
        let stripped = raw
            .strip_prefix("PR #")
            .or_else(|| raw.strip_prefix("pr #"))
            .or_else(|| raw.strip_prefix('#'))
            .unwrap_or(raw);
        if let Some(repo) = repo
            && let Some(value) = self
                .why
                .get(&format!("{repo}#{stripped}"))
                .or_else(|| self.why.get(&format!("{repo} {raw}")))
        {
            return Some(value);
        }
        self.why
            .get(&format!("#{stripped}"))
            .or_else(|| self.why.get(&format!("PR #{stripped}")))
            .or_else(|| self.why.get(stripped))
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
const BAD_REQUEST: Response<'static> = (
    "400 Bad Request",
    TEXT,
    Cow::Borrowed("Invalid request."),
    false,
);
const FORBIDDEN: Response<'static> = (
    "403 Forbidden",
    TEXT,
    Cow::Borrowed("Request origin not allowed."),
    false,
);
const UNAUTHORIZED: Response<'static> = (
    "401 Unauthorized",
    TEXT,
    Cow::Borrowed("Open the Supremal URL printed at startup."),
    false,
);
