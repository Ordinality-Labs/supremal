//! Loopback HTTP/1.1 client for routing mutating CLI commands through `sup serve`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use forge_server::api::discovery;
use serde_json::Value;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(1);
const REQUEST_IO_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct ServeClient {
    addr: SocketAddr,
    token: String,
}

pub(crate) struct ApiResponse {
    pub(crate) status: u16,
    pub(crate) body: Value,
}

impl ApiResponse {
    pub(crate) fn is_ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn data(&self) -> &Value {
        &self.body["data"]
    }

    pub(crate) fn error_code(&self) -> Option<&str> {
        self.body["error"]["code"].as_str()
    }

    pub(crate) fn error_message(&self) -> String {
        self.body["error"]["message"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("HTTP {}", self.status))
    }

    pub(crate) fn error_details(&self) -> Option<&Value> {
        self.body["error"].get("details")
    }
}

impl ServeClient {
    /// Discover a live `sup serve` instance owning `db`.
    ///
    /// Returns `None` if no discovery file exists or if the target server is
    /// unreachable/stale (removing the stale discovery file before returning).
    pub(crate) fn connect(db: &Path) -> Option<Self> {
        let info = discovery::read_discovery(db)?;
        let client = Self {
            addr: info.address,
            token: info.session_token.clone(),
        };
        match client.request_with_timeout("GET", "/api/v1/health", None, HEALTH_IO_TIMEOUT) {
            Ok(resp) if resp.status == 200 && resp.body["ok"] == true => {
                let server_db = resp.data()["db"].as_str().map(Path::new);
                if server_db.is_some_and(|p| {
                    discovery::canonical_db_path(p) == discovery::canonical_db_path(db)
                }) {
                    return Some(client);
                }
                discovery::remove_stale_discovery(db, &info.session_token);
                None
            }
            _ => {
                discovery::remove_stale_discovery(db, &info.session_token);
                None
            }
        }
    }

    pub(crate) fn post(&self, path: &str, body: &Value) -> Result<ApiResponse, String> {
        self.request_with_timeout("POST", path, Some(body), REQUEST_IO_TIMEOUT)
    }

    pub(crate) fn delete(&self, path: &str) -> Result<ApiResponse, String> {
        self.request_with_timeout("DELETE", path, None, REQUEST_IO_TIMEOUT)
    }

    fn request_with_timeout(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        io_timeout: Duration,
    ) -> Result<ApiResponse, String> {
        let mut stream = TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT)
            .map_err(|err| format!("failed to connect to sup serve at {}: {err}", self.addr))?;
        stream
            .set_read_timeout(Some(io_timeout))
            .map_err(|err| format!("failed to configure read timeout: {err}"))?;
        stream
            .set_write_timeout(Some(io_timeout))
            .map_err(|err| format!("failed to configure write timeout: {err}"))?;

        let payload = body.map(Value::to_string);
        let mut raw_request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
            self.addr, self.token
        );
        if let Some(ref json_body) = payload {
            raw_request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                json_body.len()
            ));
        }
        raw_request.push_str("\r\n");
        stream
            .write_all(raw_request.as_bytes())
            .map_err(|err| format!("failed to send request headers: {err}"))?;
        if let Some(ref json_body) = payload {
            stream
                .write_all(json_body.as_bytes())
                .map_err(|err| format!("failed to send request body: {err}"))?;
        }
        stream
            .flush()
            .map_err(|err| format!("failed to flush request: {err}"))?;

        let mut response_bytes = Vec::new();
        stream
            .read_to_end(&mut response_bytes)
            .map_err(|err| format!("failed to read response from sup serve: {err}"))?;

        let response = String::from_utf8(response_bytes)
            .map_err(|_| "sup serve returned non-UTF-8 response".to_owned())?;
        let (head, body_str) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from sup serve".to_owned())?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| "malformed HTTP status line from sup serve".to_owned())?;
        let parsed: Value = serde_json::from_str(body_str)
            .map_err(|err| format!("invalid JSON response from sup serve: {err}"))?;
        Ok(ApiResponse {
            status,
            body: parsed,
        })
    }
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}
