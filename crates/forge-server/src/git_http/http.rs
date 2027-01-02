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
const MAX_CHUNK_LINE: usize = 1024;
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const RESPONSE_PAYLOAD: usize = 64 * 1024;
pub(super) const RESPONSE_OVERHEAD: usize = 9;
pub(super) const RESPONSE_PREFIX: usize = 7;

#[derive(Debug)]
pub(super) struct Fault(pub u16);

impl Fault {
    pub fn io(error: io::Error) -> Self {
        Self(match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => 408,
            _ => 400,
        })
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
            idle: false,
        };
        socket.socket.set_read_timeout(Some(io_timeout))?;
        socket.socket.set_write_timeout(Some(io_timeout))?;
        match tls {
            Some(tls) => tls
                .0
                .accept(socket)
                .map(Box::new)
                .map(Self::Tls)
                .map_err(|_| io::Error::other("Git TLS handshake failed")),
            None => Ok(Self::Plain(socket)),
        }
    }

    pub fn authenticated(&mut self) -> io::Result<()> {
        let socket = self.socket_mut();
        socket.remaining()?;
        socket.socket.set_read_timeout(Some(socket.io_timeout))?;
        socket.socket.set_write_timeout(Some(socket.io_timeout))?;
        socket.authenticated = true;
        Ok(())
    }

    pub fn begin_idle(&mut self, now: Instant) -> io::Result<()> {
        let socket = self.socket_mut();
        socket.start = now;
        socket.idle = true;
        let idle = socket.io_timeout.min(IDLE_TIMEOUT);
        socket.socket.set_read_timeout(Some(idle))
    }

    pub fn begin_request(&mut self, now: Instant) -> io::Result<()> {
        let socket = self.socket_mut();
        socket.start = now;
        socket.idle = false;
        socket.socket.set_read_timeout(Some(socket.io_timeout))?;
        socket.socket.set_write_timeout(Some(socket.io_timeout))
    }

    fn socket_mut(&mut self) -> &mut DeadlineSocket {
        match self {
            Self::Plain(socket) => socket,
            Self::Tls(tls) => tls.get_mut(),
        }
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

    pub fn success(&mut self, action: GitAction, advertise: bool, keep_alive: bool) -> Result<()> {
        let kind = if advertise { "advertisement" } else { "result" };
        let connection = if keep_alive { "keep-alive" } else { "close" };
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: {connection}\r\nCache-Control: no-cache\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Type: application/x-{}-{kind}\r\nTransfer-Encoding: chunked\r\n\r\n",
            action.service()
        );
        self.write_all(head.as_bytes()).map_err(Fault::io)
    }

    pub fn error(&mut self, status: u16) -> io::Result<()> {
        let (reason, auth) = match status {
            400 => ("Bad Request", ""),
            401 => (
                "Unauthorized",
                "WWW-Authenticate: Basic realm=\"Supremal Git\"\r\n",
            ),
            403 => ("Forbidden", ""),
            404 => ("Not Found", ""),
            408 => ("Request Timeout", ""),
            411 => ("Length Required", ""),
            413 => ("Content Too Large", ""),
            415 => ("Unsupported Media Type", ""),
            417 => ("Expectation Failed", ""),
            429 => ("Too Many Requests", ""),
            431 => ("Request Header Fields Too Large", ""),
            503 => ("Service Unavailable", ""),
            _ => ("Internal Server Error", ""),
        };
        write!(
            self,
            "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\n{auth}Content-Length: 0\r\n\r\n"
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
        self.write_all(b"0\r\n\r\n").map_err(Fault::io)?;
        self.flush().map_err(Fault::io)
    }
}

pub(super) struct DeadlineSocket {
    socket: TcpStream,
    start: Instant,
    duration: Duration,
    io_timeout: Duration,
    authenticated: bool,
    idle: bool,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Option<Duration>> {
        let duration = if self.idle {
            self.io_timeout.min(IDLE_TIMEOUT)
        } else if self.authenticated {
            self.duration
        } else {
            self.duration.min(PRE_AUTH_TIMEOUT)
        };
        let remaining = duration.saturating_sub(self.start.elapsed());
        if remaining.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else if self.idle {
            Ok(Some(remaining))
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
    pub keep_alive: bool,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub fn read_next(buffered: &mut impl BufRead, allow_eof: bool) -> Result<Option<Self>> {
        let mut head = Vec::new();
        loop {
            let remaining = MAX_HEAD - head.len();
            let count = match buffered.take(remaining as u64).read_until(b'\n', &mut head) {
                Ok(count) => count,
                Err(error)
                    if allow_eof
                        && head.is_empty()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::UnexpectedEof
                        ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(Fault::io(error)),
            };
            if count == 0 {
                if allow_eof && head.is_empty() {
                    return Ok(None);
                }
                return Err(Fault(if remaining == 0 { 431 } else { 400 }));
            }
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&head) {
            Ok(httparse::Status::Complete(end)) if end == head.len() => {}
            Err(httparse::Error::TooManyHeaders) => return Err(Fault(431)),
            _ => return Err(Fault(400)),
        }
        let mut fields = BTreeMap::new();
        for header in request.headers {
            let value = std::str::from_utf8(header.value).map_err(|_| Fault(400))?;
            if fields
                .insert(header.name.to_ascii_lowercase(), value.to_owned())
                .is_some()
            {
                return Err(Fault(400));
            }
        }
        let connection = fields.get("connection").map(String::as_str);
        let has_token = |needle: &str| {
            connection.is_some_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case(needle))
            })
        };
        let keep_alive = match request.version {
            Some(1) => !has_token("close"),
            Some(0) => has_token("keep-alive"),
            _ => false,
        };
        Ok(Some(Self {
            method: request.method.unwrap().to_owned(),
            target: request.path.unwrap().to_owned(),
            keep_alive,
            headers: fields,
        }))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn protocol(&self) -> Result<Option<&str>> {
        match self.header("git-protocol") {
            protocol @ (None | Some("version=0" | "version=1" | "version=2")) => Ok(protocol),
            _ => Err(Fault(400)),
        }
    }

    pub fn body(&self, advertise: bool, action: GitAction, max_bytes: u64) -> Result<Body> {
        let length = self
            .header("content-length")
            .map(|value| {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(Fault(400));
                }
                value.parse::<u64>().map_err(|_| Fault(413))
            })
            .transpose()?;
        let framing = match (length, self.header("transfer-encoding")) {
            (Some(_), Some(_)) => return Err(Fault(400)),
            (None, Some(encoding)) if !advertise && encoding.eq_ignore_ascii_case("chunked") => {
                Framing::Chunked
            }
            (Some(0) | None, None) if advertise => Framing::Length(0),
            (Some(length), None) if length > max_bytes => return Err(Fault(413)),
            (Some(length), None) if !advertise => Framing::Length(length),
            (None, None) => return Err(Fault(411)),
            _ => return Err(Fault(400)),
        };
        if !advertise
            && self.header("content-type")
                != Some(&format!("application/x-{}-request", action.service()))
        {
            return Err(Fault(415));
        }
        let gzip = match self.header("content-encoding") {
            None => false,
            Some(value) if !advertise && value.eq_ignore_ascii_case("gzip") => true,
            _ => return Err(Fault(415)),
        };
        let expect_continue = match self.header("expect") {
            None => false,
            Some(value) if !advertise && value.eq_ignore_ascii_case("100-continue") => true,
            _ => return Err(Fault(417)),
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
                    Fault(413)
                } else {
                    Fault::io(error)
                }
            })?;
            *received += count as u64;
            if *received > max_bytes {
                return Err(Fault(413));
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
