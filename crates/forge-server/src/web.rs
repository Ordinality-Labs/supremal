//! Embedded forge views and local repository management.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use forge_core::diff::{DiffLimits, DiffMode};
use forge_core::review::{ReviewAccount, ReviewTarget};
use forge_core::trunk::{CheckVerdict, TrunkHealth};
use forge_git::diff::{compare_revisions, compare_since_last_review, read_derived_config};
use forge_store::SqliteStore;
use forge_store::review::{
    review_checkpoint_json, review_diff_json, review_draft_json, review_item_json,
};
use serde_json::{Value, json};

mod redaction;
use crate::api::actions::{ActionIdentity, Actions};
use crate::api::http::{self, Fault, Query, Request};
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
    static_reviews: bool,
    actions: Option<Actions>,
    landing: String,
    trunk: String,
    diff: String,
    views: String,
}

impl WebServer {
    pub fn bind(port: u16, views: &Views) -> io::Result<Self> {
        Self::start(port, views, None, true, None)
    }

    pub fn bind_with_repositories(port: u16, views: &Views, database: &Path) -> io::Result<Self> {
        let static_reviews = views.diff.is_some();
        Self::start(port, views, Some(database.to_owned()), static_reviews, None)
    }

    pub fn bind_snapshot_with_repositories(
        port: u16,
        views: &Views,
        database: &Path,
    ) -> io::Result<Self> {
        Self::start(port, views, Some(database.to_owned()), true, None)
    }

    pub fn bind_with_actions(
        port: u16,
        views: &Views,
        database: &Path,
        identity: ActionIdentity,
    ) -> io::Result<Self> {
        let actions = Actions::github(identity, database)?;
        let static_reviews = views.diff.is_some();
        Self::start(
            port,
            views,
            Some(database.to_owned()),
            static_reviews,
            Some(actions),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_actions(mut self, actions: Actions) -> Self {
        self.actions = Some(actions);
        self
    }

    fn start(
        port: u16,
        views: &Views,
        database: Option<PathBuf>,
        static_reviews: bool,
        actions: Option<Actions>,
    ) -> io::Result<Self> {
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
            static_reviews,
            actions,
            landing: payload["landing"].to_string(),
            trunk: payload["trunk"].to_string(),
            diff: payload["diff"].to_string(),
            views: payload.to_string(),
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
        let result = self.handle_inner(&mut stream);
        finish_response(&mut stream);
        result
    }

    fn handle_inner(&self, stream: &mut TcpStream) -> io::Result<()> {
        stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        let response = match Request::head(stream) {
            Ok((request, buffered)) => match self.authorize(&request) {
                Err(response) => response,
                Ok(()) => {
                    let (path, query) = request
                        .target
                        .split_once('?')
                        .unwrap_or((&request.target, ""));
                    if path == "/api/v1/actions" && request.method == "POST" {
                        let result = match &self.database {
                            Some(db) => crate::api::actions::submit_with(
                                self.actions.as_ref(),
                                db,
                                &request,
                                stream,
                                buffered,
                            ),
                            None => Err(Fault::new(
                                403,
                                "actions_disabled",
                                "no action identity configured for this session",
                            )),
                        };
                        return match result {
                            Ok((status, value)) => self.write_json(stream, status, &value),
                            Err(error) => self.write_json(stream, error.status, &error.json()),
                        };
                    }
                    if let Some(db) = &self.database
                        && !self.static_reviews
                        && request.method == "GET"
                        && path == "/api/v1/views/reviews"
                    {
                        return match live_reviews_json(db, self.actions.is_some()) {
                            Ok(value) => self.write_json(stream, 200, &value),
                            Err(error) => self.write_json(stream, error.status, &error.json()),
                        };
                    }
                    if request.method == "GET" && path == "/api/v1/views/reviews/diff" {
                        let result = Query::parse(query).and_then(|params| {
                            live_review_diff_json(self.database.as_deref(), &params)
                        });
                        return match result {
                            Ok(value) => self.write_json(stream, 200, &value),
                            Err(error) => self.write_json(stream, error.status, &error.json()),
                        };
                    }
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
                                || request.body(stream, buffered),
                            )
                        });
                        return match result {
                            Ok((status, value)) => http::json_reply(stream, status, &value),
                            Err(error) => http::json_reply(stream, error.status, &error.json()),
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

    fn write_json(&self, stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
        let body = value.to_string();
        let reason = match status {
            200 => "200 OK",
            201 => "201 Created",
            400 => "400 Bad Request",
            401 => "401 Unauthorized",
            403 => "403 Forbidden",
            404 => "404 Not Found",
            405 => "405 Method Not Allowed",
            409 => "409 Conflict",
            503 => "503 Service Unavailable",
            _ => "500 Internal Server Error",
        };
        write!(
            stream,
            "HTTP/1.1 {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Security-Policy: {CSP}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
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
                    ("303 See Other", TEXT, "", true)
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

fn finish_response(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    if stream.set_nonblocking(true).is_ok() {
        let mut discard = [0u8; 1024];
        for _ in 0..16 {
            match stream.read(&mut discard) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

fn live_reviews_json(db: &Path, actions_enabled: bool) -> http::Result<Value> {
    if !db.exists() {
        return Ok(redaction::redacted(json!({
            "mode": "live",
            "actions_enabled": actions_enabled,
            "items": [],
            "checkpoints": [],
            "drafts": [],
        })));
    }
    let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
    let items: Vec<Value> = store
        .list_review_items()
        .map_err(Fault::store)?
        .iter()
        .map(review_item_json)
        .collect();
    let checkpoints: Vec<Value> = store
        .list_review_checkpoints()
        .map_err(Fault::store)?
        .iter()
        .map(review_checkpoint_json)
        .collect();
    let drafts: Vec<Value> = store
        .list_review_drafts()
        .map_err(Fault::store)?
        .iter()
        .map(review_draft_json)
        .collect();
    Ok(redaction::redacted(json!({
        "mode": "live",
        "actions_enabled": actions_enabled,
        "items": items,
        "checkpoints": checkpoints,
        "drafts": drafts,
    })))
}

fn live_review_diff_json(db: Option<&Path>, params: &Query) -> http::Result<Value> {
    params.only(&[
        "provider",
        "instance",
        "account",
        "repository",
        "change",
        "base",
        "head",
        "repo_path",
        "since_base",
        "since_head",
        "mode",
    ])?;
    let base = params
        .get("base")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| Fault::bad_request("base revision is required"))?;
    let head = params
        .get("head")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| Fault::bad_request("head revision is required"))?;
    let mode = match params.get("mode") {
        None | Some("unified") => DiffMode::Unified,
        Some("split") => DiffMode::Split,
        Some(_) => return Err(Fault::bad_request("invalid diff mode")),
    };
    let repo_path = Path::new(params.get("repo_path").unwrap_or("."));
    let mut since = match (params.get("since_base"), params.get("since_head")) {
        (Some(old_base), Some(old_head))
            if !old_base.trim().is_empty() && !old_head.trim().is_empty() =>
        {
            Some((old_base.to_owned(), old_head.to_owned()))
        }
        (None, None) => None,
        _ => {
            return Err(Fault::bad_request(
                "since_base and since_head must both be provided",
            ));
        }
    };
    let mut anchors = Vec::new();
    if let (
        Some(db),
        Some(provider),
        Some(instance),
        Some(account),
        Some(repository),
        Some(change),
    ) = (
        db.filter(|path| path.exists()),
        params.get("provider"),
        params.get("instance"),
        params.get("account"),
        params.get("repository"),
        params.get("change"),
    ) {
        let target = ReviewTarget {
            source: ReviewAccount {
                provider: provider.to_owned(),
                instance: instance.to_owned(),
                account: account.to_owned(),
            },
            repository: repository.to_owned(),
            change: change.to_owned(),
        };
        let store = SqliteStore::open_readonly(db).map_err(Fault::store)?;
        if since.is_none()
            && let Some(checkpoint) = store.get_review_checkpoint(&target).map_err(Fault::store)?
        {
            since = Some((checkpoint.base_rev, checkpoint.head_rev));
        }
        anchors = store
            .list_review_comment_anchors(&target)
            .map_err(Fault::store)?;
    }
    let limits = DiffLimits::default();
    let derived = read_derived_config(repo_path, base)
        .map_err(|_| Fault::bad_request("could not read repository diff configuration"))?;
    let review = match since.as_ref() {
        Some((old_base, old_head)) => compare_since_last_review(
            repo_path, old_base, old_head, base, head, &derived, &limits, &anchors,
        ),
        None => compare_revisions(repo_path, base, head, &derived, &limits, &anchors),
    }
    .map_err(|_| Fault::bad_request("could not compute review diff"))?;
    Ok(redaction::redacted(review_diff_json(&review, mode)))
}
