use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::SCHEMA;

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 8192;
const READ_BUDGET: Duration = Duration::from_secs(2);
const SHUTDOWN_POLL: Duration = Duration::from_millis(25);

pub(crate) type Result<T> = std::result::Result<T, Fault>;

pub(crate) struct Fault {
    pub status: u16,
    code: &'static str,
    message: &'static str,
    retryable: bool,
}

impl Fault {
    pub fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            retryable: matches!(status, 408 | 503),
        }
    }

    pub fn non_retryable(mut self) -> Self {
        self.retryable = false;
        self
    }

    pub fn bad_request(message: &'static str) -> Self {
        Self::new(400, "invalid_request", message)
    }

    pub fn store(_: forge_store::StoreError) -> Self {
        Self::new(503, "store_unavailable", "the local store is unavailable")
    }

    pub fn json(&self) -> Value {
        json!({"schema": SCHEMA, "ok": false, "error": {
            "code": self.code, "message": self.message, "status": self.status,
            "retryable": self.retryable
        }})
    }
}

pub(crate) struct Request {
    pub method: String,
    pub target: String,
    pub version: u8,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub fn head(stream: &mut TcpStream) -> Result<(Self, Vec<u8>)> {
        let mut buffered = Vec::new();
        let request = Self::read_head(stream, &mut buffered, None, None)?
            .ok_or_else(|| Fault::bad_request("incomplete HTTP request"))?;
        Ok((request, buffered))
    }

    pub fn read_head(
        stream: &mut TcpStream,
        buffered: &mut Vec<u8>,
        idle_timeout: Option<Duration>,
        stop: Option<&AtomicBool>,
    ) -> Result<Option<Self>> {
        if !buffered.is_empty() {
            if let Some((request, end)) = Self::parse_head(buffered)? {
                buffered.drain(..end);
                return Ok(Some(request));
            }
        } else if let Some(idle) = idle_timeout {
            let Some(chunk) = read_idle(stream, idle, stop)? else {
                return Ok(None);
            };
            buffered.extend_from_slice(&chunk);
            if let Some((request, end)) = Self::parse_head(buffered)? {
                buffered.drain(..end);
                return Ok(Some(request));
            }
        }

        let start = Instant::now();
        let mut buffer = [0; 1024];
        loop {
            let remaining = MAX_HEAD.saturating_sub(buffered.len());
            if remaining == 0 {
                return Err(Fault::new(
                    431,
                    "header_too_large",
                    "request headers exceed the size limit",
                ));
            }
            let capacity = buffer.len().min(remaining);
            let at_boundary = buffered.is_empty();
            match read(stream, &mut buffer[..capacity], start, stop, at_boundary)? {
                ReadOutcome::Data(count) => {
                    buffered.extend_from_slice(&buffer[..count]);
                    if let Some((request, end)) = Self::parse_head(buffered)? {
                        buffered.drain(..end);
                        return Ok(Some(request));
                    }
                }
                ReadOutcome::Closed => return Ok(None),
            }
        }
    }

    pub fn parse_head(bytes: &[u8]) -> Result<Option<(Self, usize)>> {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut headers);
        let end = match request.parse(bytes) {
            Ok(httparse::Status::Partial) => return Ok(None),
            Ok(httparse::Status::Complete(end)) => end,
            Err(_) => return Err(Fault::bad_request("malformed HTTP request")),
        };
        let target = request.path.expect("complete request target");
        if !target.starts_with('/') || target.starts_with("//") || target.contains('#') {
            return Err(Fault::bad_request("expected an origin-form HTTP target"));
        }
        let mut fields = BTreeMap::new();
        for header in request.headers {
            let name = header.name.to_ascii_lowercase();
            let value = std::str::from_utf8(header.value)
                .map_err(|_| Fault::bad_request("invalid header value"))?;
            let origin_field = matches!(name.as_str(), "host" | "origin");
            if fields.insert(name, value.to_owned()).is_some() {
                if origin_field {
                    return Err(Fault::new(
                        403,
                        "forbidden_origin",
                        "duplicate origin header",
                    ));
                }
                return Err(Fault::bad_request("duplicate request header"));
            }
        }
        let request = Self {
            method: request.method.expect("complete request method").to_owned(),
            target: target.to_owned(),
            version: request.version.unwrap_or(1),
            headers: fields,
        };
        if request.header("transfer-encoding").is_some() || request.header("expect").is_some() {
            return Err(Fault::bad_request("unsupported request framing"));
        }
        Ok(Some((request, end)))
    }

    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers.get(key).map(String::as_str)
    }

    pub fn wants_close(&self) -> bool {
        let has_token = |target: &str| {
            self.header("connection").is_some_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case(target))
            })
        };
        if self.version == 0 {
            !has_token("keep-alive")
        } else {
            has_token("close")
        }
    }

    pub fn has_body(&self) -> bool {
        self.header("content-length")
            .is_some_and(|value| sequence(value).map_or(true, |count| count > 0))
    }

    pub fn body(&self, stream: &mut TcpStream, mut buffered: Vec<u8>) -> Result<Value> {
        self.read_body(stream, &mut buffered, None)
    }

    pub fn read_body(
        &self,
        stream: &mut TcpStream,
        buffered: &mut Vec<u8>,
        stop: Option<&AtomicBool>,
    ) -> Result<Value> {
        if self
            .header("content-type")
            .and_then(|t| t.split(';').next())
            .is_none_or(|media| !media.trim().eq_ignore_ascii_case("application/json"))
        {
            return Err(Fault::new(
                415,
                "invalid_content_type",
                "expected application/json",
            ));
        }
        let count = self
            .header("content-length")
            .ok_or_else(|| Fault::bad_request("missing Content-Length"))?;
        let count = sequence(count)?;
        if count > MAX_BODY as i64 {
            return Err(Fault::new(
                413,
                "body_too_large",
                "request body exceeds the size limit",
            ));
        }
        let count = count as usize;
        let start = Instant::now();
        let mut buffer = [0; 1024];
        while buffered.len() < count {
            let need = (count - buffered.len()).min(buffer.len());
            match read(stream, &mut buffer[..need], start, stop, false)? {
                ReadOutcome::Data(n) => buffered.extend_from_slice(&buffer[..n]),
                ReadOutcome::Closed => {
                    return Err(Fault::bad_request("incomplete HTTP request"));
                }
            }
        }
        let parsed = serde_json::from_slice(&buffered[..count])
            .map_err(|_| Fault::bad_request("invalid JSON body"));
        buffered.drain(..count);
        parsed
    }
}

enum ReadOutcome {
    Data(usize),
    Closed,
}

fn is_stopped(stop: Option<&AtomicBool>) -> bool {
    stop.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn read_idle(
    stream: &mut TcpStream,
    idle_timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Option<Vec<u8>>> {
    let start = Instant::now();
    let mut buffer = [0; 1024];
    loop {
        if is_stopped(stop) {
            return Ok(None);
        }
        let remaining = idle_timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(None);
        }
        let slice = if stop.is_some() {
            remaining.min(SHUTDOWN_POLL)
        } else {
            remaining
        };
        if stream.set_read_timeout(Some(slice)).is_err() {
            return Ok(None);
        }
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some(buffer[..n].to_vec())),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Ok(None),
        }
    }
}

fn read(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    start: Instant,
    stop: Option<&AtomicBool>,
    allow_clean_eof: bool,
) -> Result<ReadOutcome> {
    let timeout = || Fault::new(408, "request_timeout", "request read timed out");
    loop {
        if is_stopped(stop) {
            return Ok(ReadOutcome::Closed);
        }
        let remaining = READ_BUDGET.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(timeout());
        }
        let slice = if stop.is_some() {
            remaining.min(SHUTDOWN_POLL)
        } else {
            remaining
        };
        stream
            .set_read_timeout(Some(slice))
            .map_err(|_| timeout())?;
        match stream.read(buffer) {
            Ok(0) => {
                if allow_clean_eof {
                    return Ok(ReadOutcome::Closed);
                }
                return Err(Fault::bad_request("incomplete HTTP request"));
            }
            Ok(n) => return Ok(ReadOutcome::Data(n)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if stop.is_none() || start.elapsed() >= READ_BUDGET {
                    return Err(timeout());
                }
            }
            Err(_) => return Err(Fault::bad_request("could not read HTTP request")),
        }
    }
}

pub(super) fn sequence(value: &str) -> Result<i64> {
    if !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seq) = value.parse()
    {
        return Ok(seq);
    }
    Err(Fault::bad_request("expected a nonnegative integer"))
}

pub(crate) struct Query(BTreeMap<String, String>);

impl Query {
    pub fn parse(query: &str) -> Result<Self> {
        let mut map = BTreeMap::new();
        for pair in query.split('&').filter(|_| !query.is_empty()) {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| Fault::bad_request("invalid query parameter"))?;
            if map.insert(decode(key)?, decode(value)?).is_some() {
                return Err(Fault::bad_request("duplicate query parameter"));
            }
        }
        Ok(Self(map))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn only(&self, keys: &[&str]) -> Result<()> {
        if self.0.keys().all(|key| keys.contains(&key.as_str())) {
            Ok(())
        } else {
            Err(Fault::bad_request("unknown query parameter"))
        }
    }

    pub fn sequence(&self, key: &str) -> Result<Option<i64>> {
        self.get(key).map(sequence).transpose()
    }

    pub fn flag(&self, key: &str) -> Result<bool> {
        match self.get(key) {
            None | Some("0") => Ok(false),
            Some("1") => Ok(true),
            Some(_) => Err(Fault::bad_request("expected a 0 or 1 flag")),
        }
    }
}

pub(crate) fn decode(input: &str) -> Result<String> {
    let invalid = || Fault::bad_request("invalid URL encoding");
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
    json_reply_with_connection(stream, status, value, false)
}

pub(crate) fn json_reply_with_connection(
    stream: &mut TcpStream,
    status: u16,
    value: &Value,
    keep_alive: bool,
) -> io::Result<()> {
    let body = value.to_string();
    let mut response = String::with_capacity(256 + body.len());
    format_headers(
        &mut response,
        status,
        "application/json",
        Some(body.len()),
        keep_alive,
    );
    response.push_str(&body);
    stream.write_all(response.as_bytes())
}

pub(super) fn headers(
    stream: &mut TcpStream,
    status: u16,
    media: &str,
    len: Option<usize>,
    keep_alive: bool,
) -> io::Result<()> {
    let mut response = String::with_capacity(256);
    format_headers(&mut response, status, media, len, keep_alive);
    stream.write_all(response.as_bytes())
}

fn format_headers(
    out: &mut String,
    status: u16,
    media: &str,
    len: Option<usize>,
    keep_alive: bool,
) {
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
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let authenticate = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    write!(
        out,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {media}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: {connection}\r\n{authenticate}"
    )
    .expect("write to String");
    if let Some(length) = len {
        write!(out, "Content-Length: {length}\r\n").expect("write to String");
    }
    out.push_str("\r\n");
}
