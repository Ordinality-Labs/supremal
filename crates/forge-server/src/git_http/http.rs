use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use flate2::bufread::MultiGzDecoder;
use forge_core::git_http::GitAction;
use native_tls::TlsStream;

use super::TlsConfig;

pub(super) type Result<T> = std::result::Result<T, Fault>;
const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 48;
const MAX_CHUNK_LINE: usize = 1024;
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_RETRY_AFTER_SECS: u64 = 5;
pub(super) const RESPONSE_PAYLOAD: usize = 64 * 1024;
pub(super) const RESPONSE_OVERHEAD: usize = 9;
pub(super) const RESPONSE_PREFIX: usize = 7;

#[derive(Debug)]
pub(super) struct Fault(Box<FaultDetails>);

#[derive(Debug)]
pub(super) struct FaultDetails {
    pub status: u16,
    pub code: &'static str,
    pub cause: String,
    pub source: Option<String>,
    pub age: Option<String>,
    pub next_step: String,
    pub detail: Option<String>,
    pub retry_after_secs: Option<u64>,
}

impl std::ops::Deref for Fault {
    type Target = FaultDetails;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Fault {
    pub fn new(
        status: u16,
        code: &'static str,
        cause: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self(Box::new(FaultDetails {
            status,
            code,
            cause: cause.into(),
            source: None,
            age: None,
            next_step: next_step.into(),
            detail: None,
            retry_after_secs: None,
        }))
    }

    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.0.source = Some(source.into());
        self
    }

    pub fn with_age(mut self, age: impl Into<String>) -> Self {
        self.0.age = Some(age.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.0.detail = Some(detail.into());
        self
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.0.retry_after_secs = Some(secs);
        self
    }

    pub fn io(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::new(
                408,
                "request_timeout",
                "Request exceeded the server I/O or transfer timeout.",
                "Retry the Git operation or increase --transfer-timeout-secs on the server.",
            )
            .with_source("transfer_deadline")
            .with_detail(format!("I/O timeout ({:?}): {error}", error.kind())),
            io::ErrorKind::InvalidData => {
                let message = error.to_string();
                let (code, cause) = if message.contains("chunked") {
                    (
                        "bad_request_chunked_encoding",
                        "Malformed chunked Transfer-Encoding in Git request body.",
                    )
                } else {
                    (
                        "bad_request_body",
                        "Git request body has invalid framing or compression.",
                    )
                };
                Self::new(
                    400,
                    code,
                    cause,
                    "Verify the HTTP request body encoding and retry the Git command.",
                )
                .with_source("request_body")
                .with_detail(format!("invalid request data: {message}"))
            }
            kind => Self::new(
                400,
                "bad_request_io",
                "Connection or request stream failed while reading or writing HTTP data.",
                "Check network connectivity and retry the Git command.",
            )
            .with_source("http_transport")
            .with_detail(format!("I/O error ({kind:?}): {error}")),
        }
    }

    pub fn render_body(&self) -> String {
        let mut body = format!("error: {}\ncause: {}\n", self.code, self.cause);
        if let Some(source) = &self.source {
            body.push_str(&format!("source: {source}\n"));
        }
        if let Some(age) = &self.age {
            body.push_str(&format!("age: {age}\n"));
        }
        body.push_str(&format!("next: {}\n", self.next_step));
        body
    }

    pub fn log_detail(&self) -> String {
        self.detail.clone().unwrap_or_else(|| self.cause.clone())
    }
}

pub(super) enum Stream {
    Plain(DeadlineSocket),
    Tls(Box<TlsStream<DeadlineSocket>>),
}

impl Stream {
    pub fn open(
        socket: TcpStream,
        tls: Option<&TlsConfig>,
        start: Instant,
        duration: Duration,
        io_timeout: Duration,
    ) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        let socket = DeadlineSocket {
            socket,
            start,
            duration,
            io_timeout,
            authenticated: false,
        };
        socket.socket.set_read_timeout(Some(io_timeout))?;
        socket.socket.set_write_timeout(Some(io_timeout))?;
        match tls {
            Some(tls) => tls
                .0
                .accept(socket)
                .map(Box::new)
                .map(Self::Tls)
                .map_err(|error| {
                    let detail = match error {
                        native_tls::HandshakeError::Failure(err) => err.to_string(),
                        native_tls::HandshakeError::WouldBlock(_) => {
                            "handshake timed out or would block".to_owned()
                        }
                    };
                    io::Error::other(format!("Git TLS handshake failed: {detail}"))
                }),
            None => Ok(Self::Plain(socket)),
        }
    }

    pub fn authenticated(&mut self) -> io::Result<()> {
        let socket = match self {
            Self::Plain(socket) => socket,
            Self::Tls(tls) => tls.get_mut(),
        };
        socket.remaining()?;
        socket.socket.set_read_timeout(Some(socket.io_timeout))?;
        socket.socket.set_write_timeout(Some(socket.io_timeout))?;
        socket.authenticated = true;
        Ok(())
    }

    pub fn close(&mut self) {
        let socket = match self {
            Self::Plain(socket) => socket,
            Self::Tls(tls) => {
                let _ = tls.shutdown();
                tls.get_ref()
            }
        };
        let _ = socket.socket.shutdown(Shutdown::Write);
    }

    pub fn success(&mut self, action: GitAction, advertise: bool) -> Result<()> {
        let kind = if advertise { "advertisement" } else { "result" };
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Type: application/x-{}-{kind}\r\nTransfer-Encoding: chunked\r\n\r\n",
            action.service()
        );
        self.write_all(head.as_bytes()).map_err(Fault::io)
    }

    pub fn error(&mut self, fault: &Fault) -> io::Result<()> {
        let reason = match fault.status {
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            408 => "Request Timeout",
            411 => "Length Required",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            417 => "Expectation Failed",
            429 => "Too Many Requests",
            431 => "Request Header Fields Too Large",
            503 => "Service Unavailable",
            _ => "Internal Server Error",
        };
        let auth = if fault.status == 401 {
            "WWW-Authenticate: Basic realm=\"Supremal Git\"\r\n"
        } else {
            ""
        };
        let retry_after = match fault.status {
            429 | 503 => format!(
                "Retry-After: {}\r\n",
                fault.retry_after_secs.unwrap_or(DEFAULT_RETRY_AFTER_SECS)
            ),
            _ => String::new(),
        };
        let body = fault.render_body();
        write!(
            self,
            "HTTP/1.1 {} {reason}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Type: text/plain; charset=utf-8\r\n{auth}{retry_after}Content-Length: {}\r\n\r\n{body}",
            fault.status,
            body.len()
        )
    }

    pub fn chunk(&mut self, data: &[u8], sent: &mut u64) -> Result<()> {
        let head = format!("{:x}\r\n", data.len());
        self.write_all(head.as_bytes()).map_err(Fault::io)?;
        self.write_all(data).map_err(Fault::io)?;
        *sent += data.len() as u64;
        self.write_all(b"\r\n").map_err(Fault::io)
    }

    pub fn response_chunk(&mut self, frame: &mut [u8], count: usize, sent: &mut u64) -> Result<()> {
        let mut prefix = &mut frame[..RESPONSE_PREFIX];
        write!(prefix, "{count:05x}\r\n").map_err(Fault::io)?;
        let end = RESPONSE_PREFIX + count;
        frame[end..end + 2].copy_from_slice(b"\r\n");
        self.write_all(&frame[..end + 2]).map_err(Fault::io)?;
        *sent += count as u64;
        Ok(())
    }

    pub fn end_chunks(&mut self) -> Result<()> {
        self.write_all(b"0\r\n\r\n").map_err(Fault::io)
    }
}

#[derive(Debug)]
pub(super) struct DeadlineSocket {
    socket: TcpStream,
    start: Instant,
    duration: Duration,
    io_timeout: Duration,
    authenticated: bool,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Option<Duration>> {
        let duration = if self.authenticated {
            self.duration
        } else {
            self.duration.min(PRE_AUTH_TIMEOUT)
        };
        let remaining = duration.saturating_sub(self.start.elapsed());
        if remaining.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok((remaining < self.io_timeout).then_some(remaining))
        }
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(remaining) = self.remaining()? {
            self.socket.set_read_timeout(Some(remaining))?;
        }
        self.socket.read(bytes)
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(remaining) = self.remaining()? {
            self.socket.set_write_timeout(Some(remaining))?;
        }
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Read for Stream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(bytes),
            Self::Tls(stream) => stream.read(bytes),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(bytes),
            Self::Tls(stream) => stream.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

pub(super) struct Request {
    pub method: String,
    pub target: String,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub fn read(buffered: &mut impl BufRead) -> Result<Self> {
        let mut head = Vec::new();
        loop {
            let remaining = MAX_HEAD - head.len();
            let count = buffered
                .take(remaining as u64)
                .read_until(b'\n', &mut head)
                .map_err(Fault::io)?;
            if count == 0 {
                return Err(if remaining == 0 {
                    Fault::new(
                        431,
                        "headers_too_large",
                        format!(
                            "HTTP request headers exceed the server limit of {MAX_HEAD} bytes."
                        ),
                        "Reduce the size of HTTP request headers and retry.",
                    )
                    .with_source("request_headers")
                } else {
                    Fault::new(
                        400,
                        "bad_request_incomplete",
                        "HTTP request headers ended unexpectedly before CRLF CRLF.",
                        "Send a complete HTTP/1.1 request with CRLF-terminated headers.",
                    )
                    .with_source("request_headers")
                });
            }
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&head) {
            Ok(httparse::Status::Complete(end)) if end == head.len() => {}
            Err(httparse::Error::TooManyHeaders) => {
                return Err(Fault::new(
                    431,
                    "too_many_headers",
                    format!("HTTP request exceeds the server limit of {MAX_HEADERS} headers."),
                    format!(
                        "Reduce the number of HTTP request headers to {MAX_HEADERS} or fewer and retry."
                    ),
                )
                .with_source("request_headers"));
            }
            _ => {
                return Err(Fault::new(
                    400,
                    "bad_request_malformed",
                    "HTTP request line or headers are malformed.",
                    "Verify the HTTP/1.1 request syntax and retry with a standard Git client.",
                )
                .with_source("request_headers"));
            }
        }
        let mut fields = BTreeMap::new();
        for header in request.headers {
            let value = std::str::from_utf8(header.value).map_err(|_| {
                Fault::new(
                    400,
                    "bad_request_header_encoding",
                    "HTTP request contains a non-UTF-8 header value.",
                    "Send valid UTF-8 HTTP headers and retry.",
                )
                .with_source("request_headers")
            })?;
            let name = header.name.to_ascii_lowercase();
            if fields.insert(name.clone(), value.to_owned()).is_some() {
                return Err(Fault::new(
                    400,
                    "bad_request_duplicate_header",
                    format!("Duplicate HTTP header '{name}' is not allowed."),
                    "Remove duplicate headers from the request and retry.",
                )
                .with_source("request_headers"));
            }
        }
        Ok(Self {
            method: request.method.unwrap().to_owned(),
            target: request.path.unwrap().to_owned(),
            headers: fields,
        })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn protocol(&self) -> Result<Option<&str>> {
        match self.header("git-protocol") {
            protocol @ (None | Some("version=0" | "version=1" | "version=2")) => Ok(protocol),
            _ => Err(Fault::new(
                400,
                "bad_request_git_protocol",
                "Unsupported Git-Protocol header value; expected version=0, version=1, or version=2.",
                "Configure Git to use protocol.version 0, 1, or 2 and retry.",
            )
            .with_source("Git-Protocol")),
        }
    }

    pub fn body(&self, advertise: bool, action: GitAction, max_bytes: u64) -> Result<Body> {
        let length = self
            .header("content-length")
            .map(|value| {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(Fault::new(
                        400,
                        "bad_request_content_length",
                        "Content-Length header must be a non-negative decimal integer.",
                        "Send a valid numeric Content-Length header and retry.",
                    )
                    .with_source("Content-Length"));
                }
                value.parse::<u64>().map_err(|_| {
                    Fault::new(
                        413,
                        "body_too_large",
                        format!(
                            "Request Content-Length exceeds the server limit of {max_bytes} bytes."
                        ),
                        "Reduce the push or request size, or raise the server request body limit.",
                    )
                    .with_source("Content-Length")
                })
            })
            .transpose()?;
        let framing = match (length, self.header("transfer-encoding")) {
            (Some(_), Some(_)) => {
                return Err(Fault::new(
                    400,
                    "bad_request_conflicting_framing",
                    "Request cannot specify both Content-Length and Transfer-Encoding headers.",
                    "Send either Content-Length or Transfer-Encoding: chunked, not both.",
                )
                .with_source("request_framing"));
            }
            (None, Some(encoding)) if !advertise && encoding.eq_ignore_ascii_case("chunked") => {
                Framing::Chunked
            }
            (Some(0) | None, None) if advertise => Framing::Length(0),
            (Some(length), None) if length > max_bytes => {
                return Err(Fault::new(
                    413,
                    "body_too_large",
                    format!(
                        "Request body size ({length} bytes) exceeds the server limit of {max_bytes} bytes."
                    ),
                    "Reduce the push or request size, or raise the server request body limit.",
                )
                .with_source("Content-Length"));
            }
            (Some(length), None) if !advertise => Framing::Length(length),
            (None, None) => {
                return Err(Fault::new(
                    411,
                    "length_required",
                    "Git RPC POST requests require either a Content-Length header or Transfer-Encoding: chunked.",
                    "Add a Content-Length header or use Transfer-Encoding: chunked and retry.",
                )
                .with_source("request_framing"));
            }
            _ => {
                let cause = if advertise {
                    "Info/refs discovery requests must not include a request body or Transfer-Encoding."
                } else {
                    "Unsupported Transfer-Encoding; only 'chunked' is supported for Git RPC requests."
                };
                return Err(Fault::new(
                    400,
                    "bad_request_framing",
                    cause,
                    "Use Content-Length or Transfer-Encoding: chunked for POST RPC requests and no body for GET discovery.",
                )
                .with_source("request_framing"));
            }
        };
        let expected_content_type = format!("application/x-{}-request", action.service());
        if !advertise && self.header("content-type") != Some(expected_content_type.as_str()) {
            return Err(Fault::new(
                415,
                "unsupported_media_type",
                format!("Unsupported Content-Type; expected '{expected_content_type}'."),
                format!("Set Content-Type to '{expected_content_type}' and retry."),
            )
            .with_source("Content-Type"));
        }
        let gzip = match self.header("content-encoding") {
            None => false,
            Some(value) if !advertise && value.eq_ignore_ascii_case("gzip") => true,
            _ => {
                return Err(Fault::new(
                    415,
                    "unsupported_content_encoding",
                    "Unsupported Content-Encoding; only 'gzip' is supported for Git RPC POST requests.",
                    "Send an uncompressed body or use Content-Encoding: gzip on POST RPC requests.",
                )
                .with_source("Content-Encoding"));
            }
        };
        let expect_continue = match self.header("expect") {
            None => false,
            Some(value) if !advertise && value.eq_ignore_ascii_case("100-continue") => true,
            _ => {
                return Err(Fault::new(
                    417,
                    "expectation_failed",
                    "Unsupported Expect header; only '100-continue' is supported on Git RPC POST requests.",
                    "Remove the Expect header or send 'Expect: 100-continue' on POST requests only.",
                )
                .with_source("Expect"));
            }
        };
        Ok(Body {
            framing,
            gzip,
            expect_continue,
        })
    }
}

enum Framing {
    Length(u64),
    Chunked,
}

pub(super) struct Body {
    framing: Framing,
    gzip: bool,
    pub expect_continue: bool,
}

impl Body {
    pub fn copy(
        self,
        reader: &mut impl BufRead,
        max_bytes: u64,
        received: &mut u64,
        mut write: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut framed = match self.framing {
            Framing::Length(remaining) => BodyReader::Length { reader, remaining },
            Framing::Chunked => BodyReader::Chunked(Chunks {
                reader,
                remaining: 0,
                budget: max_bytes,
                ended: false,
                need_crlf: false,
            }),
        };
        let mut reader: &mut dyn Read = &mut framed;
        let mut gzip;
        if self.gzip {
            gzip = MultiGzDecoder::new(io::BufReader::new(reader));
            reader = &mut gzip;
        }
        let mut buffer = [0; 16 * 1024];
        loop {
            let count = reader.read(&mut buffer).map_err(|error| {
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<BodyTooLarge>())
                {
                    Fault::new(
                        413,
                        "body_too_large",
                        format!(
                            "Chunked request body exceeds the server limit of {max_bytes} bytes."
                        ),
                        "Reduce the push or request size, or raise the server request body limit.",
                    )
                    .with_source("request_body")
                } else {
                    Fault::io(error)
                }
            })?;
            *received += count as u64;
            if *received > max_bytes {
                let kind = if self.gzip {
                    "Decompressed request body"
                } else {
                    "Request body"
                };
                return Err(Fault::new(
                    413,
                    "body_too_large",
                    format!("{kind} exceeds the server limit of {max_bytes} bytes."),
                    "Reduce the push or request size, or raise the server request body limit.",
                )
                .with_source("request_body"));
            }
            if count == 0 {
                return Ok(());
            }
            write(&buffer[..count])?;
        }
    }
}

enum BodyReader<R> {
    Length { reader: R, remaining: u64 },
    Chunked(Chunks<R>),
}

impl<R: BufRead> Read for BodyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Length { reader, remaining } => read_data(reader, remaining, buf),
            Self::Chunked(chunks) => chunks.read(buf),
        }
    }
}

fn read_data(reader: &mut impl Read, remaining: &mut u64, buf: &mut [u8]) -> io::Result<usize> {
    let len = (*remaining).min(buf.len() as u64) as usize;
    if len == 0 {
        return Ok(0);
    }
    let count = reader.read(&mut buf[..len])?;
    if count == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    *remaining -= count as u64;
    Ok(count)
}

#[derive(Debug)]
struct BodyTooLarge;

impl std::fmt::Display for BodyTooLarge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Git request body exceeds the byte limit")
    }
}

impl std::error::Error for BodyTooLarge {}

struct Chunks<R> {
    reader: R,
    remaining: u64,
    budget: u64,
    ended: bool,
    need_crlf: bool,
}

impl<R: BufRead> Chunks<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ended || buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            if self.need_crlf {
                require_crlf(&mut self.reader)?;
            }
            let mut line = Vec::new();
            self.reader
                .by_ref()
                .take(MAX_CHUNK_LINE as u64)
                .read_until(b'\n', &mut line)?;
            let line = line.strip_suffix(b"\r\n").ok_or_else(invalid_chunk)?;
            let size = line.split(|&byte| byte == b';').next().unwrap();
            if size.is_empty() || !size.iter().all(u8::is_ascii_hexdigit) {
                return Err(invalid_chunk());
            }
            let size =
                u64::from_str_radix(std::str::from_utf8(size).map_err(|_| invalid_chunk())?, 16)
                    .map_err(|_| invalid_chunk())?;
            if size > self.budget {
                return Err(io::Error::other(BodyTooLarge));
            }
            if size == 0 {
                require_crlf(&mut self.reader)?;
                self.ended = true;
                return Ok(0);
            }
            self.budget -= size;
            self.remaining = size;
            self.need_crlf = true;
        }
        read_data(&mut self.reader, &mut self.remaining, buf)
    }
}

fn invalid_chunk() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid chunked Git request")
}

fn require_crlf(reader: &mut impl Read) -> io::Result<()> {
    let mut end = [0; 2];
    reader.read_exact(&mut end)?;
    if end == *b"\r\n" {
        Ok(())
    } else {
        Err(invalid_chunk())
    }
}
