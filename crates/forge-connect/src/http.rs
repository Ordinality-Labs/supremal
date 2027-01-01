//! Shared hardened `curl` HTTP transport and response framing for `forge-connect`.
//!
//! All `curl` invocations in `forge-connect` flow through this module so security
//! controls (`--disable`, `--silent`, `--globoff`, timeouts, `--max-filesize`,
//! `SSLKEYLOGFILE` scrubbing, HTTPS-only by default, and stdin-only credential
//! delivery via `--config -`) are enforced uniformly.

use std::io::Write;
use std::process::{Child, Command, ExitStatus, Stdio};

use crate::model::TransportError;

pub(crate) const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;
pub(crate) const DEFAULT_MAX_TIME_SECS: u64 = 30;
pub(crate) const DEFAULT_MAX_FILESIZE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestBody {
    Json(String),
    Form(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpRequest {
    pub method: String,
    pub url: String,
    /// HTTPS-only (`--proto =https`) by default. Set to `true` only for explicit
    /// self-hosted opt-ins (Forgejo/Gitea or self-managed GitLab).
    pub allow_http: bool,
    pub connect_timeout_secs: u64,
    pub max_time_secs: u64,
    pub max_filesize_bytes: u64,
    pub headers: Vec<(String, String)>,
    /// Sensitive headers (e.g. `Authorization`) passed only through `--config -`.
    pub secret_headers: Vec<(String, String)>,
    /// Optional `curl` `user = "..."` credential passed only through `--config -`.
    pub basic_auth_user: Option<String>,
    pub body: Option<RequestBody>,
}

impl HttpRequest {
    pub(crate) fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            allow_http: false,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            max_time_secs: DEFAULT_MAX_TIME_SECS,
            max_filesize_bytes: DEFAULT_MAX_FILESIZE_BYTES,
            headers: Vec::new(),
            secret_headers: Vec::new(),
            basic_auth_user: None,
            body: None,
        }
    }

    pub(crate) fn allow_http(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }

    pub(crate) fn max_time_secs(mut self, secs: u64) -> Self {
        self.max_time_secs = secs;
        self
    }

    pub(crate) fn max_filesize_bytes(mut self, bytes: u64) -> Self {
        self.max_filesize_bytes = bytes;
        self
    }

    pub(crate) fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub(crate) fn secret_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.secret_headers.push((name.into(), value.into()));
        self
    }

    pub(crate) fn basic_auth_user(mut self, user: impl Into<String>) -> Self {
        self.basic_auth_user = Some(user.into());
        self
    }

    pub(crate) fn json_body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(RequestBody::Json(body.into()));
        self
    }

    pub(crate) fn form_body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(RequestBody::Form(body.into()));
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpResponse {
    pub status: u16,
    /// Normalized `(lowercase_name, trimmed_value)` headers from the final response.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Build the hardened `curl` CLI arguments for `request`.
///
/// Credentials, headers, URLs, and request bodies are never placed on the command
/// line; they are written to stdin via `--config -`.
pub(crate) fn build_curl_args(request: &HttpRequest) -> Vec<String> {
    let proto = if request.allow_http {
        "=http,https"
    } else {
        "=https"
    };
    let max_time = request.max_time_secs.max(1);
    let connect_timeout = request.connect_timeout_secs.min(max_time).max(1);
    vec![
        "--disable".to_owned(),
        "--silent".to_owned(),
        "--globoff".to_owned(),
        "--proto".to_owned(),
        proto.to_owned(),
        "--connect-timeout".to_owned(),
        connect_timeout.to_string(),
        "--max-time".to_owned(),
        max_time.to_string(),
        "--max-filesize".to_owned(),
        request.max_filesize_bytes.to_string(),
        "--include".to_owned(),
        "--suppress-connect-headers".to_owned(),
        "--request".to_owned(),
        request.method.clone(),
        "--config".to_owned(),
        "-".to_owned(),
    ]
}

/// Build the `--config -` stdin payload for `request`.
pub(crate) fn build_curl_config(request: &HttpRequest) -> Result<String, TransportError> {
    if !valid_single_line(&request.url) {
        return Err(failed("invalid request URL"));
    }
    let mut config = format!("url = {}\n", quote_curl_value(&request.url));
    for (name, value) in request.headers.iter().chain(request.secret_headers.iter()) {
        if name.is_empty() || !valid_single_line(name) || !valid_single_line(value) {
            return Err(failed("invalid HTTP header"));
        }
        config.push_str(&format!(
            "header = {}\n",
            quote_curl_value(&format!("{name}: {value}"))
        ));
    }
    if let Some(user) = &request.basic_auth_user {
        if !valid_single_line(user) {
            return Err(failed("invalid HTTP credential"));
        }
        config.push_str(&format!("user = {}\n", quote_curl_value(user)));
    }
    match &request.body {
        Some(RequestBody::Json(payload)) => {
            config.push_str("header = \"Content-Type: application/json\"\n");
            config.push_str(&format!("data-binary = {}\n", quote_curl_value(payload)));
        }
        Some(RequestBody::Form(payload)) => {
            config.push_str("header = \"Content-Type: application/x-www-form-urlencoded\"\n");
            config.push_str(&format!("data-binary = {}\n", quote_curl_value(payload)));
        }
        None => {}
    }
    Ok(config)
}

/// Spawn a hardened `curl` child process with stdin config written and closed.
///
/// Callers needing cancellable dispatch (such as Mergify queue pause) can wait on
/// the returned [`Child`] and pass its exit status and stdout to [`finish_response`].
pub(crate) fn spawn(request: &HttpRequest) -> Result<Child, TransportError> {
    let args = build_curl_args(request);
    let config = build_curl_config(request)?;
    let mut child = Command::new("curl")
        .args(&args)
        .env_remove("SSLKEYLOGFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("could not start curl"))?;
    let write_result = child
        .stdin
        .take()
        .ok_or_else(|| failed("missing curl stdin"))
        .and_then(|mut stdin| {
            stdin
                .write_all(config.as_bytes())
                .map_err(|_| failed("could not configure curl request"))
        });
    if let Err(err) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok(child)
}

/// Execute `request` synchronously and return the parsed final HTTP response.
pub(crate) fn send(request: &HttpRequest) -> Result<HttpResponse, TransportError> {
    let child = spawn(request)?;
    let output = child
        .wait_with_output()
        .map_err(|_| failed("could not wait for curl"))?;
    finish_response(output.status, &output.stdout)
}

/// Classify a completed `curl` process's exit status and parse its stdout response.
pub(crate) fn finish_response(
    status: ExitStatus,
    stdout: &[u8],
) -> Result<HttpResponse, TransportError> {
    if !status.success() {
        return Err(classify_exit_code(status.code()));
    }
    parse_response(stdout)
}

/// Map `curl` exit codes into [`TransportError::Offline`] vs [`TransportError::Failed`].
pub(crate) fn classify_exit_code(code: Option<i32>) -> TransportError {
    match code {
        Some(code @ (5 | 6 | 7 | 28 | 52 | 55 | 56)) => {
            TransportError::Offline(format!("curl exit code {code}"))
        }
        Some(code) => failed(&format!("curl exit code {code}")),
        None => failed("curl did not exit normally"),
    }
}

/// Parse an HTTP response captured with `--include --suppress-connect-headers`,
/// skipping any `1xx` interim responses and normalizing header names to lowercase.
pub(crate) fn parse_response(bytes: &[u8]) -> Result<HttpResponse, TransportError> {
    let mut response = std::str::from_utf8(bytes).map_err(|_| failed("non-UTF-8 HTTP response"))?;
    while let Some((header_block, body)) = response.split_once("\r\n\r\n") {
        let mut lines = header_block.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| {
                let mut parts = line.split_ascii_whitespace();
                parts.next()?.starts_with("HTTP/").then_some(())?;
                parts
                    .next()?
                    .parse::<u16>()
                    .ok()
                    .filter(|status| (100..600).contains(status))
            })
            .ok_or_else(|| failed("missing HTTP status"))?;
        if status < 200 {
            response = body;
            continue;
        }
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        return Ok(HttpResponse {
            status,
            headers,
            body: body.to_owned(),
        });
    }
    Err(failed("missing HTTP response headers"))
}

fn valid_single_line(value: &str) -> bool {
    !value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

fn quote_curl_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_curl_args_enforce_hardening_and_keep_secrets_off_cli() {
        let req = HttpRequest::new("POST", "https://api.example.com/v1/items")
            .secret_header("Authorization", "Bearer top-secret-token")
            .header("Accept", "application/json")
            .json_body("{\"ok\":true}");

        let args = build_curl_args(&req);
        assert!(args.contains(&"--disable".to_owned()));
        assert!(args.contains(&"--silent".to_owned()));
        assert!(args.contains(&"--globoff".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--connect-timeout", "5"]));
        assert!(args.windows(2).any(|w| w == ["--max-time", "30"]));
        assert!(args.windows(2).any(|w| w == ["--max-filesize", "16777216"]));
        assert!(args.contains(&"--include".to_owned()));
        assert!(args.contains(&"--suppress-connect-headers".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--config", "-"]));
        assert!(args.iter().all(|arg| !arg.contains("top-secret-token")));

        let config = build_curl_config(&req).expect("valid config");
        assert!(config.contains("url = \"https://api.example.com/v1/items\"\n"));
        assert!(config.contains("header = \"Authorization: Bearer top-secret-token\"\n"));
        assert!(config.contains("header = \"Content-Type: application/json\"\n"));
        assert!(config.contains("data-binary = \"{\\\"ok\\\":true}\"\n"));
    }

    #[test]
    fn allow_http_opt_in_and_timeout_clamping() {
        let req = HttpRequest::new("GET", "http://forgejo.local/api/v1/version")
            .allow_http(true)
            .max_time_secs(2)
            .max_filesize_bytes(1_048_576);
        let args = build_curl_args(&req);
        assert!(args.windows(2).any(|w| w == ["--proto", "=http,https"]));
        assert!(args.windows(2).any(|w| w == ["--connect-timeout", "2"]));
        assert!(args.windows(2).any(|w| w == ["--max-time", "2"]));
        assert!(args.windows(2).any(|w| w == ["--max-filesize", "1048576"]));
    }

    #[test]
    fn rejects_crlf_injection_in_url_and_headers() {
        let bad_url = HttpRequest::new("GET", "https://example.com\r\nheader = evil");
        assert!(build_curl_config(&bad_url).is_err());

        let bad_header = HttpRequest::new("GET", "https://example.com")
            .secret_header("Authorization", "Bearer abc\nurl = https://evil.test");
        assert!(build_curl_config(&bad_header).is_err());

        let bad_user = HttpRequest::new("GET", "https://example.com").basic_auth_user(":abc\rdef");
        assert!(build_curl_config(&bad_user).is_err());
    }

    #[test]
    fn classifies_all_offline_curl_exit_codes() {
        for code in [5, 6, 7, 28, 52, 55, 56] {
            assert!(
                matches!(classify_exit_code(Some(code)), TransportError::Offline(_)),
                "expected exit code {code} to classify as Offline"
            );
        }
        for code in [1, 22, 35, 60, 63] {
            assert!(
                matches!(classify_exit_code(Some(code)), TransportError::Failed(_)),
                "expected exit code {code} to classify as Failed"
            );
        }
        assert!(matches!(
            classify_exit_code(None),
            TransportError::Failed(_)
        ));
    }

    #[test]
    fn strips_interim_1xx_headers_and_normalizes_final_response() {
        let raw = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
            "HTTP/2 200\r\n",
            "X-Total-Count: 42\r\n",
            "Link: <https://host/p?page=2>; rel=\"next\"\r\n",
            "Link: <https://host/p?page=3>; rel=\"last\"\r\n",
            "\r\n",
            "{\"ok\":true}\n"
        );
        let response = parse_response(raw.as_bytes()).expect("valid HTTP response");
        assert_eq!(response.status, 200);
        assert_eq!(response.header("x-total-count"), Some("42"));
        assert_eq!(response.header("X-TOTAL-COUNT"), Some("42"));
        assert_eq!(response.header_values("link").count(), 2);
        assert_eq!(response.body, "{\"ok\":true}\n");

        let empty = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").expect("empty response");
        assert_eq!(empty.status, 204);
        assert!(empty.body.is_empty());

        assert!(parse_response(b"not HTTP").is_err());
        assert!(parse_response(b"HTTP/1.1 100 Continue\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 999 Invalid\r\n\r\n").is_err());
        assert!(parse_response(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn live_curl_enforces_https_default_and_executes_hardened_request() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let url = format!("http://{addr}/v1/test");

        // HTTPS-only default must reject plain HTTP without contacting the server.
        let https_only = HttpRequest::new("GET", &url);
        assert!(matches!(send(&https_only), Err(TransportError::Failed(_))));

        // Explicit allow_http opt-in sends headers/body via stdin config and parses 1xx + final response.
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = concat!(
                "HTTP/1.1 100 Continue\r\n\r\n",
                "HTTP/1.1 200 OK\r\n",
                "X-Custom-Header: ok\r\n",
                "Content-Length: 11\r\n",
                "\r\n",
                "{\"ok\":true}"
            );
            stream.write_all(resp.as_bytes()).expect("write response");
            req
        });

        let req = HttpRequest::new("POST", &url)
            .allow_http(true)
            .header("Accept", "application/json")
            .secret_header("Authorization", "Bearer test-secret")
            .json_body("{\"a\":1}");
        let response = send(&req).expect("loopback HTTP response");
        let received = server.join().expect("server thread");

        assert!(received.starts_with("POST /v1/test HTTP/1.1\r\n"));
        assert!(received.contains("Authorization: Bearer test-secret\r\n"));
        assert!(received.contains("Content-Type: application/json\r\n"));
        assert!(received.ends_with("{\"a\":1}"));
        assert_eq!(response.status, 200);
        assert_eq!(response.header("x-custom-header"), Some("ok"));
        assert_eq!(response.body, "{\"ok\":true}");
    }
}
