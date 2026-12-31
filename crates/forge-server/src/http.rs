//! Loopback HTTP/1.1 request handler, strict Host/Origin/token validation,
//! and minimal loopback HTTP client for CLI dispatch.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forge_store::{EmergencyStopRequest, SqliteStore};

use crate::discovery::{ServerDescriptor, generate_session_token};
use crate::events::EventStream;
use crate::supervisor::WorkerSupervisor;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Request payload sent to `POST /api/v1/emergency-stop`.
#[derive(Debug, Clone)]
pub struct HttpStopRequest {
    pub reason: String,
    pub actor: String,
    pub idempotency_key: Option<String>,
}

/// Response payload returned by `POST /api/v1/emergency-stop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpStopResponse {
    pub id: String,
    pub idempotency_key: String,
    pub reason: String,
    pub actor: String,
    pub mode: String,
    pub stopped: bool,
    pub idempotent_replay: bool,
    pub revoked_grants: usize,
    pub released_claims: usize,
    pub halted_workers: usize,
    pub forced_kills: usize,
    pub created_at_ms: i64,
}

/// Errors returned by the loopback HTTP client.
#[derive(Debug)]
pub enum ClientError {
    Connect(io::Error),
    Timeout(io::Error),
    Io(io::Error),
    HttpStatus { status: u16, body: String },
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(err) => write!(f, "failed to connect to local server: {err}"),
            Self::Timeout(err) => write!(f, "local server did not respond in time: {err}"),
            Self::Io(err) => write!(f, "local server I/O error: {err}"),
            Self::HttpStatus { status, body } => {
                write!(f, "local server returned HTTP {status}: {body}")
            }
            Self::Protocol(msg) => write!(f, "invalid HTTP response from local server: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl ClientError {
    /// Returns `true` when the local server could not be reached or did not reply.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Connect(_) | Self::Timeout(_) | Self::Io(_))
    }
}

pub(crate) struct ServerContext {
    pub bound_port: u16,
    pub token: String,
    pub grace_timeout: Duration,
    pub store: Mutex<SqliteStore>,
    pub supervisor: Arc<WorkerSupervisor>,
    pub events: Arc<EventStream>,
    pub shutdown: AtomicBool,
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// Constant-time comparison for session tokens.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_host(host: Option<&str>, bound_port: u16) -> Result<(), &'static str> {
    let Some(host) = host.map(str::trim) else {
        return Err("missing Host header");
    };
    let expected_ip = format!("127.0.0.1:{bound_port}");
    let expected_local = format!("localhost:{bound_port}");
    if host.eq_ignore_ascii_case(&expected_ip) || host.eq_ignore_ascii_case(&expected_local) {
        Ok(())
    } else {
        Err("disallowed Host header")
    }
}

fn validate_origin(origin: Option<&str>, bound_port: u16) -> Result<(), &'static str> {
    let Some(origin) = origin.map(str::trim) else {
        return Ok(());
    };
    let expected_ip = format!("http://127.0.0.1:{bound_port}");
    let expected_local = format!("http://localhost:{bound_port}");
    if origin.eq_ignore_ascii_case(&expected_ip) || origin.eq_ignore_ascii_case(&expected_local) {
        Ok(())
    } else {
        Err("disallowed Origin header")
    }
}

fn validate_auth(auth: Option<&str>, expected_token: &str) -> bool {
    let Some(header) = auth.map(str::trim) else {
        return false;
    };
    let Some(provided) = header.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.trim().as_bytes(), expected_token.as_bytes())
}

pub(crate) fn handle_connection(mut stream: TcpStream, ctx: Arc<ServerContext>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let request = match parse_request(&mut stream) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(status_and_msg) => {
            let _ = write_json_response(
                &mut stream,
                status_and_msg.0,
                status_and_msg.1,
                &serde_json::json!({ "error": status_and_msg.2 }),
            );
            return;
        }
    };

    if let Err(msg) = validate_host(
        request.headers.get("host").map(String::as_str),
        ctx.bound_port,
    ) {
        let _ = write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &serde_json::json!({ "error": msg }),
        );
        return;
    }

    if let Err(msg) = validate_origin(
        request.headers.get("origin").map(String::as_str),
        ctx.bound_port,
    ) {
        let _ = write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &serde_json::json!({ "error": msg }),
        );
        return;
    }

    if !validate_auth(
        request.headers.get("authorization").map(String::as_str),
        &ctx.token,
    ) {
        let _ = write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &serde_json::json!({ "error": "missing or invalid session token" }),
        );
        return;
    }

    let (path, query) = match request.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (request.target.as_str(), None),
    };

    match (request.method.as_str(), path) {
        ("GET", "/api/v1/health") => {
            let body = serde_json::json!({
                "status": "ok",
                "stopped": ctx.supervisor.is_stopped(),
                "active_workers": ctx.supervisor.active_count(),
            });
            let _ = write_json_response(&mut stream, 200, "OK", &body);
        }
        ("POST", "/api/v1/emergency-stop") => {
            handle_emergency_stop(&mut stream, &request, &ctx);
        }
        ("GET", "/api/v1/events") => {
            handle_events(&mut stream, &request, query, &ctx);
        }
        _ => {
            let _ = write_json_response(
                &mut stream,
                404,
                "Not Found",
                &serde_json::json!({ "error": "not found" }),
            );
        }
    }
}

fn handle_emergency_stop(stream: &mut TcpStream, request: &ParsedRequest, ctx: &ServerContext) {
    let body_value: serde_json::Value = if request.body.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(v) => v,
            Err(err) => {
                let _ = write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &serde_json::json!({ "error": format!("invalid JSON body: {err}") }),
                );
                return;
            }
        }
    };

    let reason = body_value
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("operator emergency stop")
        .to_owned();
    let actor = body_value
        .get("actor")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("operator")
        .to_owned();
    let idempotency_key = request
        .headers
        .get("idempotency-key")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            body_value
                .get("idempotency_key")
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| format!("stop-{}", &generate_session_token()[..16]));

    let Ok(mut store) = ctx.store.lock() else {
        let _ = write_json_response(
            stream,
            500,
            "Internal Server Error",
            &serde_json::json!({ "error": "store lock poisoned" }),
        );
        return;
    };

    // Fast path: idempotent replay returns the stored outcome without re-halting or mutating.
    match store.find_emergency_stop(&idempotency_key) {
        Ok(Some(existing)) => {
            let body = stop_record_to_json(&existing, true);
            let _ = write_json_response(stream, 200, "OK", &body);
            return;
        }
        Ok(None) => {}
        Err(err) => {
            let _ = write_json_response(
                stream,
                500,
                "Internal Server Error",
                &serde_json::json!({ "error": err.to_string() }),
            );
            return;
        }
    }

    let report = ctx.supervisor.stop_all(ctx.grace_timeout);
    let stop_req = EmergencyStopRequest {
        idempotency_key,
        reason,
        actor,
        mode: "server".to_owned(),
        halted_workers: report.halted_workers,
        forced_kills: report.forced_kills,
        timestamp_ms: None,
    };

    match store.commit_emergency_stop(&stop_req) {
        Ok(outcome) => {
            let body = stop_record_to_json(&outcome.record, outcome.idempotent_replay);
            if !outcome.idempotent_replay {
                ctx.events.publish("emergency_stop", body.clone());
            }
            let _ = write_json_response(stream, 200, "OK", &body);
        }
        Err(err) => {
            let _ = write_json_response(
                stream,
                500,
                "Internal Server Error",
                &serde_json::json!({ "error": err.to_string() }),
            );
        }
    }
}

fn handle_events(
    stream: &mut TcpStream,
    request: &ParsedRequest,
    query: Option<&str>,
    ctx: &ServerContext,
) {
    let since_seq = request
        .headers
        .get("last-event-id")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .or_else(|| {
            query.and_then(|q| {
                q.split('&')
                    .find_map(|pair| pair.strip_prefix("since="))
                    .and_then(|v| v.parse::<u64>().ok())
            })
        });

    let (replay, rx) = ctx.events.subscribe(since_seq);
    let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n: connected\n\n";
    if stream.write_all(headers.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    for event in replay {
        let frame = event.to_sse_frame();
        if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
    }

    while !ctx.shutdown.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(event) => {
                let frame = event.to_sse_frame();
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn stop_record_to_json(
    record: &forge_store::EmergencyStopRecord,
    idempotent_replay: bool,
) -> serde_json::Value {
    serde_json::json!({
        "id": record.id,
        "idempotency_key": record.idempotency_key,
        "reason": record.reason,
        "actor": record.actor,
        "mode": record.mode,
        "stopped": true,
        "idempotent_replay": idempotent_replay,
        "revoked_grants": record.revoked_grants,
        "released_claims": record.released_claims,
        "halted_workers": record.halted_workers,
        "forced_kills": record.forced_kills,
        "created_at_ms": record.created_at_ms,
    })
}

fn parse_request(
    stream: &mut TcpStream,
) -> Result<Option<ParsedRequest>, (u16, &'static str, &'static str)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|_| (400, "Bad Request", "failed to read request line"))?;
    if n == 0 {
        return Ok(None);
    }

    let mut total_header_bytes = n;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 {
        return Err((400, "Bad Request", "malformed HTTP request line"));
    }
    let method = parts[0].to_owned();
    let target = parts[1].to_owned();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|_| (400, "Bad Request", "failed to read HTTP headers"))?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err((431, "Request Header Fields Too Large", "headers too large"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        } else {
            return Err((400, "Bad Request", "malformed HTTP header"));
        }
    }

    let content_length = match headers.get("content-length") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| (400, "Bad Request", "invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err((413, "Payload Too Large", "request body too large"));
    }

    let mut body = vec![0_u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| (400, "Bad Request", "truncated request body"))?;
    }

    Ok(Some(ParsedRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &serde_json::Value,
) -> io::Result<()> {
    let encoded = body.to_string();
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        encoded.len(),
        encoded
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

/// Send an authenticated `POST /api/v1/emergency-stop` request to a running local server.
pub fn send_emergency_stop(
    descriptor: &ServerDescriptor,
    req: &HttpStopRequest,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<HttpStopResponse, ClientError> {
    let addr: SocketAddr = descriptor
        .addr
        .parse()
        .map_err(|err| ClientError::Protocol(format!("invalid server address: {err}")))?;
    if !addr.ip().is_loopback() {
        return Err(ClientError::Protocol(
            "refusing to connect to non-loopback server address".to_owned(),
        ));
    }

    let mut stream =
        TcpStream::connect_timeout(&addr, connect_timeout).map_err(ClientError::Connect)?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(ClientError::Io)?;
    stream
        .set_write_timeout(Some(connect_timeout))
        .map_err(ClientError::Io)?;

    let payload = serde_json::json!({
        "reason": req.reason,
        "actor": req.actor,
        "idempotency_key": req.idempotency_key,
    })
    .to_string();

    let mut raw_req = format!(
        "POST /api/v1/emergency-stop HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        descriptor.addr,
        descriptor.token,
        payload.len()
    );
    if let Some(key) = &req.idempotency_key {
        raw_req.push_str(&format!("Idempotency-Key: {key}\r\n"));
    }
    raw_req.push_str("\r\n");
    raw_req.push_str(&payload);

    stream
        .write_all(raw_req.as_bytes())
        .map_err(map_io_or_timeout)?;
    stream.flush().map_err(map_io_or_timeout)?;

    let mut raw_resp = String::new();
    stream
        .read_to_string(&mut raw_resp)
        .map_err(map_io_or_timeout)?;

    let (head, body) = raw_resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| ClientError::Protocol("missing HTTP header/body separator".to_owned()))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| ClientError::Protocol("empty HTTP response".to_owned()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ClientError::Protocol(format!("invalid status line: {status_line}")))?;

    if status_code != 200 {
        return Err(ClientError::HttpStatus {
            status: status_code,
            body: body.to_owned(),
        });
    }

    let json: serde_json::Value = serde_json::from_str(body)
        .map_err(|err| ClientError::Protocol(format!("invalid JSON response: {err}")))?;

    Ok(HttpStopResponse {
        id: json_str(&json, "id")?,
        idempotency_key: json_str(&json, "idempotency_key")?,
        reason: json_str(&json, "reason")?,
        actor: json_str(&json, "actor")?,
        mode: json_str(&json, "mode")?,
        stopped: json
            .get("stopped")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true),
        idempotent_replay: json
            .get("idempotent_replay")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        revoked_grants: json_usize(&json, "revoked_grants")?,
        released_claims: json_usize(&json, "released_claims")?,
        halted_workers: json_usize(&json, "halted_workers")?,
        forced_kills: json_usize(&json, "forced_kills")?,
        created_at_ms: json
            .get("created_at_ms")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| ClientError::Protocol("missing created_at_ms".to_owned()))?,
    })
}

fn map_io_or_timeout(err: io::Error) -> ClientError {
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ClientError::Timeout(err)
    } else {
        ClientError::Io(err)
    }
}

fn json_str(value: &serde_json::Value, key: &str) -> Result<String, ClientError> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ClientError::Protocol(format!("missing string field {key}")))
}

fn json_usize(value: &serde_json::Value, key: &str) -> Result<usize, ClientError> {
    value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| ClientError::Protocol(format!("missing integer field {key}")))
}
