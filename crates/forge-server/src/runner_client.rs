//! HTTP/1.1 client used by runner workers to communicate with the control plane.
//! Workers never access SQLite directly or receive host status-writing credentials.

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use forge_core::runner::{HashedBlobRef, JobOutcome, LogStream};
use forge_store::runner::wire;
use serde_json::{Value, json};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct RunnerClientError {
    pub status: Option<u16>,
    pub code: Option<String>,
    pub message: String,
}

impl fmt::Display for RunnerClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.status, &self.code) {
            (Some(status), Some(code)) => write!(f, "HTTP {status} ({code}): {}", self.message),
            (Some(status), None) => write!(f, "HTTP {status}: {}", self.message),
            _ => write!(f, "{}", self.message),
        }
    }
}

impl std::error::Error for RunnerClientError {}

#[derive(Clone, Debug)]
pub struct RunnerClient {
    scheme: Scheme,
    host: String,
    port: u16,
    host_header: String,
    token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

impl RunnerClient {
    pub fn new(base_url: &str, token: impl Into<String>) -> Result<Self, RunnerClientError> {
        let trimmed = base_url.trim_end_matches('/');
        let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else {
            return Err(RunnerClientError {
                status: None,
                code: None,
                message: "server URL must start with http:// or https://".into(),
            });
        };
        if rest.contains('/') || rest.is_empty() {
            return Err(RunnerClientError {
                status: None,
                code: None,
                message: "server URL must be an origin without a path".into(),
            });
        }
        let default_port = match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };
        let (host, port) = parse_host_port(rest, default_port)?;
        Ok(Self {
            scheme,
            host,
            port,
            host_header: rest.to_owned(),
            token: token.into(),
        })
    }

    pub fn me(&self) -> Result<Value, RunnerClientError> {
        self.request("GET", "/api/v1/runner/me", None)
    }

    pub fn lease(&self, duration_ms: u64) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            "/api/v1/runner/lease",
            Some(&json!({"duration_ms": duration_ms})),
        )
    }

    pub fn renew(
        &self,
        job_id: &str,
        fence: u64,
        duration_ms: u64,
        spent_cost_micro_usd: u64,
    ) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/renew", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "duration_ms": duration_ms,
                "spent_cost_micro_usd": spent_cost_micro_usd,
            })),
        )
    }

    pub fn append_log(
        &self,
        job_id: &str,
        fence: u64,
        stream: LogStream,
        text: &str,
    ) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/logs", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "stream": wire::stream(stream),
                "text": text,
            })),
        )
    }

    pub fn upload_artifact(
        &self,
        job_id: &str,
        fence: u64,
        reference: &HashedBlobRef,
        bytes: &[u8],
    ) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/artifacts", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "name": reference.name,
                "sha256": reference.sha256,
                "size_bytes": reference.size_bytes,
                "content_base64": BASE64.encode(bytes),
            })),
        )
    }

    pub fn put_cache(
        &self,
        job_id: &str,
        fence: u64,
        key: &str,
        bytes: &[u8],
    ) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/cache/put", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "key": key,
                "content_base64": BASE64.encode(bytes),
            })),
        )
    }

    pub fn get_cache(
        &self,
        job_id: &str,
        fence: u64,
        key: &str,
    ) -> Result<Value, RunnerClientError> {
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/cache/get", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "key": key,
            })),
        )
    }

    pub fn submit_result(
        &self,
        job_id: &str,
        fence: u64,
        outcome: JobOutcome,
        artifacts: &[HashedBlobRef],
        spent_cost_micro_usd: u64,
    ) -> Result<Value, RunnerClientError> {
        let artifacts: Vec<Value> = artifacts.iter().map(wire::artifact).collect();
        self.request(
            "POST",
            &format!("/api/v1/runner/jobs/{}/result", encode_segment(job_id)),
            Some(&json!({
                "fence": fence,
                "outcome": wire::outcome(outcome),
                "artifacts": artifacts,
                "spent_cost_micro_usd": spent_cost_micro_usd,
            })),
        )
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, RunnerClientError> {
        let body_bytes = body.map(|value| value.to_string().into_bytes());
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
            self.host_header, self.token
        );
        if let Some(bytes) = &body_bytes {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        }
        req.push_str("\r\n");

        let addr = format!("{}:{}", self.host, self.port);
        let tcp = TcpStream::connect(&addr).map_err(|err| RunnerClientError {
            status: None,
            code: None,
            message: format!("failed to connect to {addr}: {err}"),
        })?;
        let _ = tcp.set_read_timeout(Some(CLIENT_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(CLIENT_TIMEOUT));

        let raw = match self.scheme {
            Scheme::Http => send_and_read(tcp, req.as_bytes(), body_bytes.as_deref())?,
            Scheme::Https => {
                let connector =
                    native_tls::TlsConnector::new().map_err(|err| RunnerClientError {
                        status: None,
                        code: None,
                        message: format!("TLS setup failed: {err}"),
                    })?;
                let tls = connector
                    .connect(&self.host, tcp)
                    .map_err(|err| RunnerClientError {
                        status: None,
                        code: None,
                        message: format!("TLS handshake failed: {err}"),
                    })?;
                send_and_read(tls, req.as_bytes(), body_bytes.as_deref())?
            }
        };

        parse_response(&raw)
    }
}

fn send_and_read<S: Read + Write>(
    mut stream: S,
    head: &[u8],
    body: Option<&[u8]>,
) -> Result<Vec<u8>, RunnerClientError> {
    stream.write_all(head).map_err(io_err)?;
    if let Some(bytes) = body {
        stream.write_all(bytes).map_err(io_err)?;
    }
    let _ = stream.flush();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(io_err)?;
    Ok(response)
}

fn io_err(err: std::io::Error) -> RunnerClientError {
    RunnerClientError {
        status: None,
        code: None,
        message: format!("HTTP I/O error: {err}"),
    }
}

fn parse_response(raw: &[u8]) -> Result<Value, RunnerClientError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RunnerClientError {
            status: None,
            code: None,
            message: "malformed HTTP response".into(),
        })?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| RunnerClientError {
        status: None,
        code: None,
        message: "non-UTF-8 HTTP headers".into(),
    })?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| RunnerClientError {
            status: None,
            code: None,
            message: "missing HTTP status code".into(),
        })?;
    let body: Value = serde_json::from_slice(&raw[split + 4..]).map_err(|_| RunnerClientError {
        status: Some(status),
        code: None,
        message: "invalid JSON response body".into(),
    })?;
    if (200..300).contains(&status) && body["ok"].as_bool() == Some(true) {
        Ok(body["data"].clone())
    } else {
        let code = body["error"]["code"].as_str().map(String::from);
        let message = body["error"]["message"]
            .as_str()
            .unwrap_or("runner request failed")
            .to_owned();
        Err(RunnerClientError {
            status: Some(status),
            code,
            message,
        })
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), RunnerClientError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| RunnerClientError {
            status: None,
            code: None,
            message: "invalid IPv6 host".into(),
        })?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse().map_err(|_| RunnerClientError {
                status: None,
                code: None,
                message: "invalid port".into(),
            })?
        } else {
            default_port
        };
        return Ok((format!("[{host}]"), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port.parse().map_err(|_| RunnerClientError {
            status: None,
            code: None,
            message: "invalid port".into(),
        })?;
        Ok((host.to_owned(), port))
    } else {
        Ok((authority.to_owned(), default_port))
    }
}

fn encode_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}
