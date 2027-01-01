//! Shared crate-internal HTTP/1.1 parser and bounded loopback transport.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::SCHEMA;

pub(crate) const POLL: Duration = Duration::from_millis(50);
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const MAX_CONNECTIONS: usize = 32;

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 8192;
const READ_BUDGET: Duration = Duration::from_secs(2);

pub(crate) type Result<T> = std::result::Result<T, Fault>;

/// Configure an accepted loopback socket for blocking I/O with bounded timeouts.
pub(crate) fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))
}

/// Run a bounded multi-threaded accept loop on a loopback TCP listener.
///
/// At most [`MAX_CONNECTIONS`] worker threads run concurrently. Non-loopback
/// peers are dropped immediately, finished workers are reaped on every pass,
/// and all active workers are joined before returning.
pub(crate) fn accept_loop<S, F, T>(
    listener: &TcpListener,
    stop: &AtomicBool,
    state: &Arc<S>,
    handle: F,
    mut on_tick: T,
) -> io::Result<()>
where
    S: Send + Sync + 'static,
    F: Fn(TcpStream, &S) + Copy + Send + 'static,
    T: FnMut(&mut Vec<JoinHandle<()>>),
{
    listener.set_nonblocking(true)?;
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        on_tick(&mut workers);
        if workers.len() >= MAX_CONNECTIONS {
            thread::park_timeout(POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                let state = Arc::clone(state);
                let worker = thread::Builder::new().spawn(move || {
                    handle(stream, &state);
                });
                match worker {
                    Ok(worker) => workers.push(worker),
                    Err(error) => break Err(error),
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::park_timeout(POLL),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    result
}

#[derive(Debug)]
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

#[derive(Debug)]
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

pub(crate) fn sequence(value: &str) -> Result<i64> {
    if !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(seq) = value.parse()
    {
        return Ok(seq);
    }
    Err(Fault::bad_request("expected a nonnegative integer"))
}

#[derive(Debug)]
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

pub(crate) fn headers(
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

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn parse_head_accepts_valid_request_and_lowercases_headers() {
        let raw = b"GET /api/v1/trunk?limit=5 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Custom-Header: Val\r\n\r\nextra";
        let (req, end) = Request::parse_head(raw).unwrap().unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.target, "/api/v1/trunk?limit=5");
        assert_eq!(req.header("host"), Some("127.0.0.1:8080"));
        assert_eq!(req.header("x-custom-header"), Some("Val"));
        assert_eq!(&raw[end..], b"extra");
    }

    #[test]
    fn parse_head_returns_none_for_partial_and_rejects_invalid_requests() {
        assert!(
            Request::parse_head(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                .unwrap()
                .is_none()
        );
        assert_eq!(Request::parse_head(b"BAD\r\n\r\n").unwrap_err().status, 400);

        for target in ["http://127.0.0.1/", "//evil.test/x", "/path#frag"] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let err = Request::parse_head(raw.as_bytes()).unwrap_err();
            assert_eq!(err.status, 400, "{target}");
        }

        // Duplicate origin/host header -> 403; other duplicate header -> 400
        let dup_host = b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n";
        assert_eq!(Request::parse_head(dup_host).unwrap_err().status, 403);
        let dup_origin =
            b"GET / HTTP/1.1\r\nHost: a\r\nOrigin: http://a\r\nOrigin: http://b\r\n\r\n";
        assert_eq!(Request::parse_head(dup_origin).unwrap_err().status, 403);
        let dup_other = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\nX-A: 2\r\n\r\n";
        assert_eq!(Request::parse_head(dup_other).unwrap_err().status, 400);

        // Unsupported framing
        for header in ["Transfer-Encoding: chunked", "Expect: 100-continue"] {
            let raw = format!("POST / HTTP/1.1\r\nHost: a\r\n{header}\r\n\r\n");
            assert_eq!(Request::parse_head(raw.as_bytes()).unwrap_err().status, 400);
        }

        // Non-UTF8 header value
        let mut bad_utf8 = b"GET / HTTP/1.1\r\nHost: a\r\nX-Bad: ".to_vec();
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        bad_utf8.extend_from_slice(b"\r\n\r\n");
        assert_eq!(Request::parse_head(&bad_utf8).unwrap_err().status, 400);
    }

    #[test]
    fn head_rejects_oversized_headers_with_431_and_eof_with_400() {
        let (mut client, mut server) = socket_pair();
        let huge = format!("GET / HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        let writer = thread::spawn(move || {
            let _ = client.write_all(huge.as_bytes());
        });
        let err = Request::head(&mut server).unwrap_err();
        assert_eq!(err.status, 431);
        writer.join().unwrap();

        let (client, mut server) = socket_pair();
        drop(client);
        let err = Request::head(&mut server).unwrap_err();
        assert_eq!(err.status, 400);
    }

    #[test]
    fn body_validates_content_type_length_limit_and_json() {
        let (mut client, mut server) = socket_pair();
        client
            .write_all(
                b"POST /x HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
            )
            .unwrap();
        let (req, buffered) = Request::head(&mut server).unwrap();
        let body = req.body(&mut server, buffered).unwrap();
        assert_eq!(body, json!({"ok": true}));

        // Wrong content-type -> 415
        let (req, _) = Request::parse_head(
            b"POST /x HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        let (_, mut server) = socket_pair();
        assert_eq!(req.body(&mut server, Vec::new()).unwrap_err().status, 415);

        // Missing content-length -> 400
        let (req, _) =
            Request::parse_head(b"POST /x HTTP/1.1\r\nContent-Type: application/json\r\n\r\n")
                .unwrap()
                .unwrap();
        assert_eq!(req.body(&mut server, Vec::new()).unwrap_err().status, 400);

        // Too large -> 413
        let raw = format!(
            "POST /x HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let (req, _) = Request::parse_head(raw.as_bytes()).unwrap().unwrap();
        assert_eq!(req.body(&mut server, Vec::new()).unwrap_err().status, 413);

        // Invalid JSON -> 400
        let (req, _) = Request::parse_head(
            b"POST /x HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            req.body(&mut server, b"not".to_vec()).unwrap_err().status,
            400
        );
    }

    #[test]
    fn query_decode_and_sequence_cover_valid_and_invalid_inputs() {
        let empty = Query::parse("").unwrap();
        assert!(empty.only(&[]).is_ok());
        assert!(!empty.flag("once").unwrap());
        assert_eq!(empty.sequence("after").unwrap(), None);

        let q = Query::parse("limit=42&once=1&name=a%20b%2Fc").unwrap();
        assert_eq!(q.sequence("limit").unwrap(), Some(42));
        assert!(q.flag("once").unwrap());
        assert_eq!(q.get("name"), Some("a b/c"));
        assert!(q.only(&["limit", "once", "name"]).is_ok());
        assert_eq!(q.only(&["limit"]).unwrap_err().status, 400);

        let q0 = Query::parse("once=0").unwrap();
        assert!(!q0.flag("once").unwrap());
        let qbad = Query::parse("once=true").unwrap();
        assert_eq!(qbad.flag("once").unwrap_err().status, 400);

        assert_eq!(Query::parse("no_equals").unwrap_err().status, 400);
        assert_eq!(Query::parse("a=1&a=2").unwrap_err().status, 400);

        assert_eq!(decode("%2F%3f").unwrap(), "/?");
        assert_eq!(decode("%2").unwrap_err().status, 400);
        assert_eq!(decode("%zz").unwrap_err().status, 400);
        assert_eq!(decode("%ff").unwrap_err().status, 400);

        assert_eq!(sequence("0").unwrap(), 0);
        assert_eq!(sequence("999").unwrap(), 999);
        for bad in ["", "-1", "+1", "12a", "99999999999999999999999"] {
            assert_eq!(sequence(bad).unwrap_err().status, 400, "{bad}");
        }
    }

    #[test]
    fn fault_json_and_headers_format_expected_status_and_retryable() {
        let retryable = Fault::new(503, "down", "unavailable");
        assert_eq!(retryable.json()["error"]["retryable"], true);
        assert_eq!(
            retryable.non_retryable().json()["error"]["retryable"],
            false
        );

        let (mut client, mut server) = socket_pair();
        json_reply(&mut server, 401, &json!({"ok": false})).unwrap();
        drop(server);
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(resp.contains("WWW-Authenticate: Bearer\r\n"));
        assert!(resp.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(resp.ends_with("\r\n\r\n{\"ok\":false}"));
    }

    #[test]
    fn accept_loop_serves_concurrent_clients_without_blocking_on_slow_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));

        let server_stop = Arc::clone(&stop);
        let server_state = Arc::clone(&barrier);
        let server_thread = thread::spawn(move || {
            accept_loop(
                &listener,
                &server_stop,
                &server_state,
                |mut stream, barrier| {
                    let _ = configure_stream(&stream);
                    let mut buf = [0_u8; 4];
                    if stream.read_exact(&mut buf).is_ok() {
                        if &buf == b"HOLD" {
                            barrier.wait();
                            let _ = stream.write_all(b"HELD");
                        } else {
                            let _ = stream.write_all(b"FAST");
                        }
                    }
                },
                |_| {},
            )
            .unwrap();
        });

        let mut slow = TcpStream::connect(addr).unwrap();
        slow.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        slow.write_all(b"HOLD").unwrap();

        let mut fast = TcpStream::connect(addr).unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        fast.write_all(b"PING").unwrap();
        let mut reply = [0_u8; 4];
        fast.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"FAST");

        barrier.wait();
        slow.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"HELD");

        stop.store(true, Ordering::Relaxed);
        server_thread.join().unwrap();
    }
}
