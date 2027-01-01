use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::SCHEMA;

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 8192;
const READ_BUDGET: Duration = Duration::from_secs(2);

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
        let mut read_to = buffered.len().min(count);
        buffered.resize(count, 0);
        while read_to < count {
            read_to += read(stream, &mut buffered[read_to..], start)?;
        }
        serde_json::from_slice(&buffered).map_err(|_| Fault::bad_request("invalid JSON body"))
    }
}

fn read(stream: &mut TcpStream, buffer: &mut [u8], start: Instant) -> Result<usize> {
    let remaining = READ_BUDGET.saturating_sub(start.elapsed());
    let timeout = || Fault::new(408, "request_timeout", "request read timed out");
    if remaining.is_zero() {
        return Err(timeout());
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|_| timeout())?;
    match stream.read(buffer) {
        Ok(0) => Err(Fault::bad_request("incomplete HTTP request")),
        Ok(n) => Ok(n),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err(timeout())
        }
        Err(_) => Err(Fault::bad_request("could not read HTTP request")),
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
    let body = value.to_string();
    headers(stream, status, "application/json", Some(body.len()))?;
    stream.write_all(body.as_bytes())
}

pub(crate) fn raw_json_reply(stream: &mut TcpStream, status: u16, body: &str) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Security-Policy: {}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len(),
        crate::web::CSP
    )?;
    stream.write_all(body.as_bytes())
}

pub(crate) fn static_reply(
    stream: &mut TcpStream,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nContent-Security-Policy: {}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len(),
        crate::web::CSP
    )?;
    stream.write_all(body.as_bytes())
}

pub(crate) fn session_redirect(
    stream: &mut TcpStream,
    cookie_name: &str,
    token: &str,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 303 See Other\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\nContent-Security-Policy: {}\r\nCross-Origin-Resource-Policy: same-origin\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\nLocation: /\r\nSet-Cookie: {cookie_name}={token}; HttpOnly; SameSite=Strict; Path=/\r\n\r\n",
        crate::web::CSP
    )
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
