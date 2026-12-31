//! Loopback-only HTTP/1.1 server for `/api/v1` and embedded Preact web UI (Design §18, §20).
//!
//! Security controls:
//! - Strictly binds to loopback addresses (`127.0.0.1` or `::1`).
//! - Validates `Host` header against exact loopback host + port.
//! - Validates `Origin` header (when present) against exact loopback origin.
//! - Requires per-session token (`X-Supremal-Token` or `Authorization: Bearer`) on `/api/v1/*`.
//! - Refuses all mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) on `/api/v1/*` with `403`.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use forge_query::OfflineQueryEngine;
use forge_query::model::Envelope;
use serde_json::json;

use crate::assets;

/// Generate a high-entropy loopback session token without external crates or `SystemTime::now`.
pub fn generate_session_token() -> String {
    let mut out = String::with_capacity(48);
    let pid = u64::from(std::process::id());
    for i in 0_u64..3 {
        let h = RandomState::new().hash_one((pid, i));
        out.push_str(&format!("{h:016x}"));
    }
    out
}

/// Ensure the bind address is strictly loopback (`127.0.0.1` or `::1`).
pub fn validate_loopback_addr(addr: SocketAddr) -> Result<(), String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing to bind non-loopback address {addr}: Supremal HTTP must bind strictly to loopback"
        ));
    }
    Ok(())
}

/// Parsed HTTP/1.1 request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
}

/// HTTP/1.1 response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body: body.into_bytes(),
        }
    }

    fn text(status: u16, reason: &'static str, content_type: &'static str, body: String) -> Self {
        Self {
            status,
            reason,
            content_type,
            body: body.into_bytes(),
        }
    }

    fn write_to<W: Write>(&self, mut w: W) -> std::io::Result<()> {
        write!(
            w,
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'\r\n\
             Connection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        )?;
        w.write_all(&self.body)?;
        w.flush()
    }
}

/// Loopback HTTP server instance.
pub struct LoopbackServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    session_token: String,
    engine: Arc<OfflineQueryEngine>,
    shutdown: Arc<AtomicBool>,
}

/// Handle to a background [`LoopbackServer`] thread.
pub struct ServerHandle {
    local_addr: SocketAddr,
    session_token: String,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl LoopbackServer {
    /// Bind a new loopback-only HTTP server. Rejects non-loopback addresses.
    pub fn bind(
        addr: SocketAddr,
        engine: Arc<OfflineQueryEngine>,
        session_token: Option<String>,
    ) -> Result<Self, String> {
        validate_loopback_addr(addr)?;
        let listener =
            TcpListener::bind(addr).map_err(|err| format!("failed to bind {addr}: {err}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| format!("failed to read local addr: {err}"))?;
        let session_token = session_token.unwrap_or_else(generate_session_token);
        Ok(Self {
            listener,
            local_addr,
            session_token,
            engine,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Run the accept loop in the current thread until `shutdown` is triggered.
    pub fn serve_forever(self) {
        let port = self.local_addr.port();
        for stream in self.listener.incoming() {
            if self.shutdown.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = stream {
                let engine = Arc::clone(&self.engine);
                let token = self.session_token.clone();
                thread::spawn(move || {
                    handle_connection(stream, port, &token, &engine);
                });
            }
        }
    }

    /// Spawn the server on a background thread and return a [`ServerHandle`].
    pub fn spawn(self) -> ServerHandle {
        let local_addr = self.local_addr;
        let session_token = self.session_token.clone();
        let shutdown = Arc::clone(&self.shutdown);
        let join = thread::spawn(move || self.serve_forever());
        ServerHandle {
            local_addr,
            session_token,
            shutdown,
            join: Some(join),
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    port: u16,
    session_token: &str,
    engine: &OfflineQueryEngine,
) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let Some(req) = parse_request(&mut reader) else {
        return;
    };
    let resp = route_request(&req, port, session_token, engine);
    let _ = resp.write_to(&mut writer);
}

fn parse_request<R: BufRead>(reader: &mut R) -> Option<HttpRequest> {
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    Some(HttpRequest {
        method,
        target,
        headers,
    })
}

/// Route and validate one HTTP request (pure function for direct testing).
pub fn route_request(
    req: &HttpRequest,
    port: u16,
    session_token: &str,
    engine: &OfflineQueryEngine,
) -> HttpResponse {
    // 1. Strict Host validation (prevents DNS rebinding attacks).
    let Some(host) = req.headers.get("host") else {
        return HttpResponse::json(
            403,
            "Forbidden",
            json!({"error": "missing_host_header"}).to_string(),
        );
    };
    if !is_allowed_loopback_host(host, port) {
        return HttpResponse::json(
            403,
            "Forbidden",
            json!({"error": "invalid_host_header"}).to_string(),
        );
    }

    // 2. Strict Origin validation when Origin is present.
    if let Some(origin) = req.headers.get("origin")
        && !is_allowed_loopback_origin(origin, port)
    {
        return HttpResponse::json(
            403,
            "Forbidden",
            json!({"error": "invalid_origin_header"}).to_string(),
        );
    }

    let (path, query) = req
        .target
        .split_once('?')
        .map_or((req.target.as_str(), ""), |(p, q)| (p, q));

    // 3. `/api/v1/*` routes require session token and refuse all writes.
    if path.starts_with("/api/v1/") || path == "/api/v1" {
        if !has_valid_token(&req.headers, session_token) {
            return HttpResponse::json(
                401,
                "Unauthorized",
                json!({"error": "invalid_or_missing_session_token"}).to_string(),
            );
        }

        if req.method != "GET" && req.method != "HEAD" {
            let refusal = engine.refuse_offline_write(&format!("{} {}", req.method, path));
            let env = Envelope::err("write", refusal);
            return HttpResponse::json(
                403,
                "Forbidden",
                serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
            );
        }

        return match path {
            "/api/v1/health" => {
                let doctor = engine.query_doctor();
                HttpResponse::json(
                    200,
                    "OK",
                    json!({
                        "schema": "ordinality.forge.v1",
                        "command": "health",
                        "ok": true,
                        "data": {
                            "status": "ok",
                            "offline": true,
                            "read_only": true,
                            "data_age": doctor.data_age
                        }
                    })
                    .to_string(),
                )
            }
            "/api/v1/trunk" => {
                let env = Envelope::ok("trunk", engine.query_trunk());
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            "/api/v1/next" => {
                let limit = parse_query_limit(query);
                let data = engine.query_next(limit);
                let env = if data.partial {
                    Envelope::err("next", data)
                } else {
                    Envelope::ok("next", data)
                };
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            "/api/v1/incidents" => {
                let env = Envelope::ok("incident", engine.query_incidents());
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            "/api/v1/doctor" => {
                let env = Envelope::ok("doctor", engine.query_doctor());
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            _ if path.starts_with("/api/v1/why/") => {
                let raw = percent_decode(&path["/api/v1/why/".len()..]);
                let env = Envelope::ok("why", engine.query_why(&raw));
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            _ if path.starts_with("/api/v1/changes/") => {
                let raw = percent_decode(&path["/api/v1/changes/".len()..]);
                let env = Envelope::ok("why", engine.query_why(&raw));
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            _ if path.starts_with("/api/v1/packet/") => {
                let raw = percent_decode(&path["/api/v1/packet/".len()..]);
                let env = Envelope::ok("packet", engine.query_packet(&raw, None));
                HttpResponse::json(
                    200,
                    "OK",
                    serde_json::to_string(&env).unwrap_or_else(|_| "{}".to_owned()),
                )
            }
            _ => HttpResponse::json(404, "Not Found", json!({"error": "not_found"}).to_string()),
        };
    }

    // 4. Embedded static Preact web UI routes (GET only).
    if req.method != "GET" && req.method != "HEAD" {
        return HttpResponse::json(
            405,
            "Method Not Allowed",
            json!({"error": "method_not_allowed"}).to_string(),
        );
    }

    match path {
        "/" | "/index.html" | "/trunk" => HttpResponse::text(
            200,
            "OK",
            "text/html; charset=utf-8",
            assets::render_index_html(session_token),
        ),
        _ if path.starts_with("/changes/") => HttpResponse::text(
            200,
            "OK",
            "text/html; charset=utf-8",
            assets::render_index_html(session_token),
        ),
        "/assets/app.js" => HttpResponse::text(
            200,
            "OK",
            "application/javascript; charset=utf-8",
            assets::APP_JS.to_owned(),
        ),
        "/assets/app.css" => HttpResponse::text(
            200,
            "OK",
            "text/css; charset=utf-8",
            assets::APP_CSS.to_owned(),
        ),
        _ => HttpResponse::json(404, "Not Found", json!({"error": "not_found"}).to_string()),
    }
}

fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if allowed.iter().any(|a| a == &lower) {
        return true;
    }
    port == 80 && matches!(lower.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

fn is_allowed_loopback_origin(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let allowed = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ];
    allowed.iter().any(|a| a == &lower)
}

fn has_valid_token(headers: &HashMap<String, String>, expected: &str) -> bool {
    if let Some(tok) = headers.get("x-supremal-token")
        && constant_time_eq(tok.as_bytes(), expected.as_bytes())
    {
        return true;
    }
    if let Some(auth) = headers.get("authorization")
        && let Some(bearer) = auth.strip_prefix("Bearer ")
        && constant_time_eq(bearer.as_bytes(), expected.as_bytes())
    {
        return true;
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_query_limit(query: &str) -> Option<usize> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "limit"
            && let Ok(n) = v.parse::<usize>()
            && n > 0
        {
            return Some(n);
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_query::QueryConfig;
    use forge_query::clock::FixedClock;

    fn test_engine() -> OfflineQueryEngine {
        OfflineQueryEngine::new(
            QueryConfig::default(),
            Arc::new(FixedClock::new(1_700_000_000_000)),
        )
    }

    #[test]
    fn rejects_non_loopback_bind_address() {
        let addr: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        assert!(validate_loopback_addr(addr).is_err());

        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(validate_loopback_addr(loopback).is_ok());
    }

    #[test]
    fn enforces_host_origin_token_and_offline_write_refusal() {
        let engine = test_engine();
        let token = "test-session-token";
        let port = 8787;

        // Bad Host header -> 403
        let bad_host = HttpRequest {
            method: "GET".to_owned(),
            target: "/api/v1/trunk".to_owned(),
            headers: HashMap::from([
                ("host".to_owned(), "evil.example:8787".to_owned()),
                ("x-supremal-token".to_owned(), token.to_owned()),
            ]),
        };
        assert_eq!(route_request(&bad_host, port, token, &engine).status, 403);

        // Bad Origin header -> 403
        let bad_origin = HttpRequest {
            method: "GET".to_owned(),
            target: "/api/v1/trunk".to_owned(),
            headers: HashMap::from([
                ("host".to_owned(), "127.0.0.1:8787".to_owned()),
                ("origin".to_owned(), "https://evil.example".to_owned()),
                ("x-supremal-token".to_owned(), token.to_owned()),
            ]),
        };
        assert_eq!(route_request(&bad_origin, port, token, &engine).status, 403);

        // Missing token -> 401
        let no_token = HttpRequest {
            method: "GET".to_owned(),
            target: "/api/v1/trunk".to_owned(),
            headers: HashMap::from([("host".to_owned(), "127.0.0.1:8787".to_owned())]),
        };
        assert_eq!(route_request(&no_token, port, token, &engine).status, 401);

        // Valid GET -> 200 with ordinality.forge.v1
        let ok_req = HttpRequest {
            method: "GET".to_owned(),
            target: "/api/v1/trunk".to_owned(),
            headers: HashMap::from([
                ("host".to_owned(), "127.0.0.1:8787".to_owned()),
                ("origin".to_owned(), "http://127.0.0.1:8787".to_owned()),
                ("x-supremal-token".to_owned(), token.to_owned()),
            ]),
        };
        let ok_resp = route_request(&ok_req, port, token, &engine);
        assert_eq!(ok_resp.status, 200);
        let body = String::from_utf8(ok_resp.body).unwrap();
        assert!(body.contains("ordinality.forge.v1"));
        assert!(body.contains("data_age"));

        // Mutating POST -> 403 offline_write_refused
        let post_req = HttpRequest {
            method: "POST".to_owned(),
            target: "/api/v1/trunk".to_owned(),
            headers: HashMap::from([
                ("host".to_owned(), "127.0.0.1:8787".to_owned()),
                ("x-supremal-token".to_owned(), token.to_owned()),
            ]),
        };
        let post_resp = route_request(&post_req, port, token, &engine);
        assert_eq!(post_resp.status, 403);
        let post_body = String::from_utf8(post_resp.body).unwrap();
        assert!(post_body.contains("offline_write_refused"));
        assert!(post_body.contains(r#""queued":false"#));

        // Embedded UI root injects session token
        let ui_req = HttpRequest {
            method: "GET".to_owned(),
            target: "/".to_owned(),
            headers: HashMap::from([("host".to_owned(), "127.0.0.1:8787".to_owned())]),
        };
        let ui_resp = route_request(&ui_req, port, token, &engine);
        assert_eq!(ui_resp.status, 200);
        let html = String::from_utf8(ui_resp.body).unwrap();
        assert!(html.contains(token));
    }
}
