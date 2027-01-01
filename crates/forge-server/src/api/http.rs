use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::{SCHEMA, claims, views};

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 8192;
const READ_BUDGET: Duration = Duration::from_secs(2);

pub(crate) type Result<T> = std::result::Result<T, Fault>;

pub(crate) struct Fault {
    pub status: u16,
    code: &'static str,
    message: String,
    cause: String,
    source: &'static str,
    observed_at_ms: i64,
    next_step: String,
    retryable: bool,
}

impl Fault {
    pub fn new(
        status: u16,
        code: &'static str,
        message: impl Into<String>,
        cause: impl Into<String>,
        source: &'static str,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            cause: cause.into(),
            source,
            observed_at_ms: claims::now_ms(),
            next_step: next_step.into(),
            retryable: matches!(status, 408 | 503),
        }
    }

    pub fn with_observed_at(mut self, observed_at_ms: i64) -> Self {
        self.observed_at_ms = observed_at_ms;
        self
    }

    pub fn non_retryable(mut self) -> Self {
        self.retryable = false;
        self
    }

    pub fn bad_request(
        message: impl Into<String>,
        cause: impl Into<String>,
        source: &'static str,
        next_step: impl Into<String>,
    ) -> Self {
        Self::new(400, "invalid_request", message, cause, source, next_step)
    }

    pub fn store(error: forge_store::StoreError) -> Self {
        use forge_store::StoreError;
        let cause = error.to_string();
        match error {
            StoreError::AutomationStopped => Self::new(
                403,
                "automation_stopped",
                "automation is stopped or its authorization was revoked",
                cause,
                "local_store",
                "run sup resume interactively when ready to reenable automation",
            ),
            StoreError::DispatchBusy => Self::new(
                503,
                "dispatch_busy",
                "a dispatch or automation control operation is in progress",
                cause,
                "local_store",
                "retry the request after the active dispatch or control operation finishes",
            ),
            StoreError::WriterLocked { .. } => Self::new(
                503,
                "writer_locked",
                "the local store is locked by another writer",
                cause,
                "local_store",
                "wait for the other Supremal writer process to finish and retry",
            ),
            StoreError::SchemaTooNew { found, supported } => Self::new(
                503,
                "schema_too_new",
                "the local store schema is newer than this binary supports",
                cause,
                "local_store",
                format!(
                    "upgrade Supremal to a version that supports store schema v{found} (this binary supports up to v{supported})"
                ),
            )
            .non_retryable(),
            StoreError::DiskFull { .. } => Self::new(
                503,
                "disk_full",
                "the local store cannot write because disk space is full",
                cause,
                "local_store",
                "free disk space or raise the configured database page limit before retrying",
            )
            .non_retryable(),
            StoreError::Migration { version, .. } => Self::new(
                503,
                "store_migration_failed",
                "the local store failed a schema migration",
                cause,
                "local_store",
                format!("inspect migration v{version} failure and restore from backup or run sup doctor"),
            )
            .non_retryable(),
            StoreError::InvalidInput(_) => Self::bad_request(
                "invalid store input",
                cause,
                "local_store",
                "fix the invalid input fields and retry the request",
            ),
            StoreError::Io(_) => Self::new(
                503,
                "store_io_error",
                "the local store encountered an I/O error",
                cause,
                "local_store",
                "check filesystem permissions and availability for the Supremal store path, then retry",
            ),
            StoreError::Backend { .. } => Self::new(
                503,
                "store_unavailable",
                "the local store is unavailable",
                cause,
                "local_store",
                "run sup doctor to inspect the local store backend and retry",
            ),
            StoreError::MissingGuarantee {
                role, guarantee, ..
            } => Self::new(
                503,
                "missing_storage_guarantee",
                "the configured storage backend is missing a required guarantee",
                cause,
                "local_store",
                format!(
                    "configure a storage backend for role {role} that provides guarantee {guarantee} and restart sup serve"
                ),
            )
            .non_retryable(),
            StoreError::UnknownBackend { role, .. } => Self::new(
                503,
                "unknown_storage_backend",
                "the configured storage backend is unknown",
                cause,
                "local_store",
                format!(
                    "update the storage configuration for role {role} to a supported backend and restart sup serve"
                ),
            )
            .non_retryable(),
        }
    }

    pub fn json(&self) -> Value {
        json!({
            "schema": SCHEMA,
            "ok": false,
            "error": {
                "code": self.code,
                "message": views::redact_secrets(&self.message),
                "cause": views::redact_secrets(&self.cause),
                "source": self.source,
                "observed_at_ms": self.observed_at_ms,
                "next_step": views::redact_secrets(&self.next_step),
                "status": self.status,
                "retryable": self.retryable,
            }
        })
    }
}

pub(crate) struct Request {
    pub method: String,
    pub target: String,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub fn head(stream: &mut TcpStream) -> Result<(Self, Vec<u8>)> {
        let mut bytes = Vec::new();
        let start = Instant::now();
        let mut buffer = [0; 1024];
        loop {
            let remaining = MAX_HEAD - bytes.len();
            if remaining == 0 {
                return Err(Fault::new(
                    431,
                    "header_too_large",
                    "request headers exceed the size limit",
                    format!("request headers exceeded the {MAX_HEAD}-byte limit"),
                    "http_request",
                    "reduce request header size below 8192 bytes and retry",
                ));
            }
            let capacity = buffer.len().min(remaining);
            let count = read(stream, &mut buffer[..capacity], start)?;
            bytes.extend_from_slice(&buffer[..count]);
            if let Some((request, end)) = Self::parse_head(&bytes)? {
                return Ok((request, bytes.split_off(end)));
            }
        }
    }

    pub fn parse_head(bytes: &[u8]) -> Result<Option<(Self, usize)>> {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut headers);
        let end = match request.parse(bytes) {
            Ok(httparse::Status::Partial) => return Ok(None),
            Ok(httparse::Status::Complete(end)) => end,
            Err(err) => {
                return Err(Fault::bad_request(
                    "malformed HTTP request",
                    format!("HTTP head parser error: {err:?}"),
                    "http_request",
                    "send a valid HTTP/1.1 request line and headers",
                ));
            }
        };
        let target = request.path.expect("complete request target");
        if !target.starts_with('/') || target.starts_with("//") || target.contains('#') {
            return Err(Fault::bad_request(
                "expected an origin-form HTTP target",
                "request target must start with a single '/' and omit fragments",
                "http_request",
                "use an origin-form request path such as /api/v1/trunk",
            ));
        }
        let mut fields = BTreeMap::new();
        for header in request.headers {
            let name = header.name.to_ascii_lowercase();
            let value = std::str::from_utf8(header.value).map_err(|_| {
                Fault::bad_request(
                    "invalid header value",
                    format!("header '{name}' is not valid UTF-8"),
                    "http_request",
                    "send UTF-8 header values and retry",
                )
            })?;
            let origin_field = matches!(name.as_str(), "host" | "origin");
            if fields.insert(name.clone(), value.to_owned()).is_some() {
                if origin_field {
                    return Err(Fault::new(
                        403,
                        "forbidden_origin",
                        "duplicate origin header",
                        format!("request contained duplicate '{name}' header"),
                        "http_auth",
                        "send at most one Host and one Origin header matching the loopback address",
                    ));
                }
                return Err(Fault::bad_request(
                    "duplicate request header",
                    format!("request contained duplicate '{name}' header"),
                    "http_request",
                    "remove duplicate request headers and retry",
                ));
            }
        }
        let request = Self {
            method: request.method.expect("complete request method").to_owned(),
            target: target.to_owned(),
            headers: fields,
        };
        if request.header("transfer-encoding").is_some() || request.header("expect").is_some() {
            return Err(Fault::bad_request(
                "unsupported request framing",
                "Transfer-Encoding and Expect headers are not supported",
                "http_request",
                "send a fixed-length body with Content-Length and omit Transfer-Encoding and Expect",
            ));
        }
        Ok(Some((request, end)))
    }

    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).map(String::as_str)
    }

    pub fn body(&self, stream: &mut TcpStream, mut buffered: Vec<u8>) -> Result<Value> {
        if self
            .header("content-type")
            .and_then(|t| t.split(';').next())
            .is_none_or(|media| !media.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(Fault::new(
                415,
                "invalid_content_type",
                "expected application/json",
                "Content-Type header is missing or not application/json",
                "http_request",
                "set Content-Type: application/json and retry",
            ));
        }
        let count = self.header("content-length").ok_or_else(|| {
            Fault::bad_request(
                "missing Content-Length",
                "request with JSON body did not include a Content-Length header",
                "http_request",
                "include a nonnegative integer Content-Length header",
            )
        })?;
        let count = sequence(count)?;
        if count > MAX_BODY as i64 {
            return Err(Fault::new(
                413,
                "body_too_large",
                "request body exceeds the size limit",
                format!("Content-Length {count} exceeds the {MAX_BODY}-byte limit"),
                "http_request",
                "reduce the JSON request body below 8192 bytes and retry",
            ));
        }
        let count = count as usize;
        let start = Instant::now();
        let mut read_to = buffered.len().min(count);
        buffered.resize(count, 0);
        while read_to < count {
            read_to += read(stream, &mut buffered[read_to..], start)?;
        }
        serde_json::from_slice(&buffered).map_err(|err| {
            Fault::bad_request(
                "invalid JSON body",
                format!("JSON parse error: {err}"),
                "http_request",
                "send a valid UTF-8 JSON object matching the endpoint schema",
            )
        })
    }
}

fn read(stream: &mut TcpStream, buffer: &mut [u8], start: Instant) -> Result<usize> {
    let remaining = READ_BUDGET.saturating_sub(start.elapsed());
    let timeout = || {
        Fault::new(
            408,
            "request_timeout",
            "request read timed out",
            "client did not finish sending the HTTP request within the 2s read budget",
            "http_request",
            "send the complete request headers and body within 2 seconds and retry",
        )
    };
    if remaining.is_zero() {
        return Err(timeout());
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| timeout())?;
    match stream.read(buffer) {
        Ok(0) => Err(Fault::bad_request(
            "incomplete HTTP request",
            "connection closed before the complete HTTP request was received",
            "http_request",
            "send the full HTTP request headers and body before closing the connection",
        )),
        Ok(n) => Ok(n),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(timeout())
        }
        Err(error) => Err(Fault::bad_request(
            "could not read HTTP request",
            format!("socket read error: {error}"),
            "http_request",
            "reconnect to the loopback API socket and resend the request",
        )),
    }
}

pub(super) fn sequence(value: &str) -> Result<i64> {
    if !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seq) = value.parse()
    {
        return Ok(seq);
    }
    Err(Fault::bad_request(
        "expected a nonnegative integer",
        "numeric parameter or Content-Length is not a nonnegative base-10 integer",
        "http_request",
        "supply a nonnegative integer value (0 or greater)",
    ))
}

pub(crate) struct Query(BTreeMap<String, String>);

impl Query {
    pub fn parse(query: &str) -> Result<Self> {
        let mut map = BTreeMap::new();
        for pair in query.split('&').filter(|_| !query.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or_else(|| {
                Fault::bad_request(
                    "invalid query parameter",
                    "query parameter is missing an '=' key-value separator",
                    "http_request",
                    "format query parameters as key=value pairs separated by '&'",
                )
            })?;
            let key = decode(key)?;
            let value = decode(value)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(Fault::bad_request(
                    "duplicate query parameter",
                    format!("query parameter '{key}' was supplied more than once"),
                    "http_request",
                    "supply each query parameter at most once",
                ));
            }
        }
        Ok(Self(map))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn only(&self, keys: &[&str]) -> Result<()> {
        if let Some(unknown) = self.0.keys().find(|key| !keys.contains(&key.as_str())) {
            let next_step = if keys.is_empty() {
                "remove all query parameters from this request".to_owned()
            } else {
                format!("use only supported query parameters: {}", keys.join(", "))
            };
            Err(Fault::bad_request(
                "unknown query parameter",
                format!("query parameter '{unknown}' is not supported on this endpoint"),
                "http_request",
                next_step,
            ))
        } else {
            Ok(())
        }
    }

    pub fn sequence(&self, key: &str) -> Result<Option<i64>> {
        self.get(key).map(sequence).transpose()
    }

    pub fn flag(&self, key: &str) -> Result<bool> {
        match self.get(key) {
            None | Some("0") => Ok(false),
            Some("1") => Ok(true),
            Some(_) => Err(Fault::bad_request(
                "expected a 0 or 1 flag",
                format!("query parameter '{key}' must be 0 or 1"),
                "http_request",
                format!("set {key}=0 or {key}=1"),
            )),
        }
    }
}

pub(crate) fn decode(input: &str) -> Result<String> {
    let invalid = || {
        Fault::bad_request(
            "invalid URL encoding",
            "percent-encoded path or query component is malformed or not valid UTF-8",
            "http_request",
            "percent-encode UTF-8 bytes with two hexadecimal digits per byte",
        )
    };
    let mut bytes = input.bytes();
    let mut output = Vec::with_capacity(input.len());
    while let Some(byte) = bytes.next() {
        let byte = if byte == b'%' {
            let mut nibble = || {
                bytes
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .map(|digit| digit as u8)
                    .ok_or_else(invalid)
            };
            nibble()? * 16 + nibble()?
        } else {
            byte
        };
        output.push(byte);
    }
    String::from_utf8(output).map_err(|_| invalid())
}

pub(crate) fn json_reply(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let body = value.to_string();
    headers(stream, status, "application/json", Some(body.len()))?;
    stream.write_all(body.as_bytes())
}

pub(super) fn headers(
    stream: &mut TcpStream,
    status: u16,
    media: &str,
    len: Option<usize>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let length = len.map_or_else(String::new, |length| {
        format!("Content-Length: {length}\r\n")
    });
    let authenticate = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {media}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n{authenticate}{length}\r\n"
    )
}
