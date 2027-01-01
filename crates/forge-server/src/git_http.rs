mod http;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ctutils::CtEq;
use forge_core::git_http::{
    GitAccessLogEntry, GitAccessToken, GitAction, GitAuthError, GitHttpRoute, GitTransferLimits,
    authorize_git_request, parse_git_http_route, validate_repo_path,
};
use native_tls::{Identity, Protocol, TlsAcceptor};
use serde_json::{Value, json};

use self::http::{Fault, RESPONSE_OVERHEAD, RESPONSE_PAYLOAD, RESPONSE_PREFIX, Request, Stream};

const MAX_CONNECTIONS: usize = 64;
const MAX_PRE_AUTH_CONNECTIONS: usize = 16;
const POLL: Duration = Duration::from_millis(5);
const MAX_STDERR_BYTES: usize = 4 * 1024;
const RETRY_AFTER_SECS: u64 = 5;

pub struct TlsConfig(TlsAcceptor);

impl TlsConfig {
    pub fn from_pem(cert: impl AsRef<Path>, key: impl AsRef<Path>) -> io::Result<Self> {
        let cert = fs::read(cert)?;
        let cert = cert.as_slice();
        #[cfg(windows)]
        let cert = first_certificate(cert)?;
        let identity = Identity::from_pkcs8(cert, &fs::read(key)?).map_err(|_| {
            invalid(if cfg!(windows) {
                "invalid Git TLS leaf certificate or PKCS#8 key (Windows PEM requires RSA)"
            } else {
                "invalid Git TLS certificate chain or PKCS#8 key"
            })
        })?;
        TlsAcceptor::builder(identity)
            .min_protocol_version(Some(Protocol::Tlsv12))
            .build()
            .map(Self)
            .map_err(|_| invalid("could not configure Git TLS listener"))
    }
}

#[cfg(windows)]
fn first_certificate(pem: &[u8]) -> io::Result<&[u8]> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let start = pem.windows(BEGIN.len()).position(|bytes| bytes == BEGIN);
    let leaf = start
        .map(|start| &pem[start..])
        .ok_or_else(|| invalid("missing Git TLS leaf certificate"))?;
    let body = &leaf[BEGIN.len()..];
    let end = body
        .windows(END.len())
        .position(|bytes| bytes == END)
        .ok_or_else(|| invalid("incomplete Git TLS leaf certificate"))?;
    if body[..end].windows(BEGIN.len()).any(|bytes| bytes == BEGIN) {
        return Err(invalid("incomplete Git TLS leaf certificate"));
    }
    Ok(&leaf[..BEGIN.len() + end + END.len()])
}

struct Token {
    id: String,
    user: String,
    repo: String,
    secret: String,
    allowed_action: GitAction,
    expires_at_ms: u64,
}

impl Token {
    fn parse(mut fields: serde_json::Map<String, Value>) -> io::Result<Self> {
        fn text(fields: &mut serde_json::Map<String, Value>, field: &str) -> io::Result<String> {
            match fields.remove(field) {
                Some(Value::String(value)) if !value.is_empty() => Ok(value),
                _ => Err(invalid(
                    "Git token record is missing a required string field",
                )),
            }
        }
        let id = text(&mut fields, "id")?;
        let user = text(&mut fields, "user")?;
        let repo = text(&mut fields, "repo")?;
        let secret = text(&mut fields, "secret")?;
        let allowed_action = match text(&mut fields, "allowed_action")?.as_str() {
            "read" => GitAction::Read,
            "write" => GitAction::Write,
            _ => return Err(invalid("Git token action must be read or write")),
        };
        let expires_at_ms = fields
            .remove("expires_at_ms")
            .and_then(|value| value.as_u64())
            .ok_or_else(|| invalid("Git token expiration must be Unix milliseconds"))?;
        if !fields.is_empty()
            || user.contains(':')
            || user.chars().any(char::is_control)
            || !secret
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b':')
        {
            return Err(invalid("invalid Git token record"));
        }
        let repo = validate_repo_path(&repo)
            .ok_or_else(|| invalid("invalid Git token repository scope"))?
            .to_owned();
        Ok(Self {
            id,
            user,
            repo,
            secret,
            allowed_action,
            expires_at_ms,
        })
    }

    fn scope(&self) -> GitAccessToken<'_> {
        GitAccessToken {
            id: &self.id,
            user: &self.user,
            repo: &self.repo,
            allowed_action: self.allowed_action,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

#[derive(Default)]
pub struct GitTokenStore(Vec<Token>);

impl GitTokenStore {
    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::from_reader(BufReader::new(File::open(path)?))
    }

    pub fn from_reader(reader: impl io::Read) -> io::Result<Self> {
        let records: Vec<serde_json::Map<String, Value>> = serde_json::from_reader(reader)
            .map_err(|_| invalid("expected a JSON array of Git token records"))?;
        let tokens = records
            .into_iter()
            .map(Token::parse)
            .collect::<io::Result<Vec<_>>>()?;
        for (index, token) in tokens.iter().enumerate() {
            if tokens[..index]
                .iter()
                .any(|prior| prior.id == token.id || prior.secret == token.secret)
            {
                return Err(invalid("duplicate Git token ID or secret"));
            }
        }
        Ok(Self(tokens))
    }

    fn authenticate(&self, authorization: Option<&str>) -> Option<&Token> {
        let (scheme, credential) = authorization?.split_once(' ')?;
        let decoded;
        let (user, secret) = if scheme.eq_ignore_ascii_case("basic") {
            decoded = STANDARD.decode(credential).ok()?;
            let (user, secret) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
            (Some(user), secret)
        } else if scheme.eq_ignore_ascii_case("bearer") {
            (None, credential)
        } else {
            return None;
        };
        let mut found = None;
        for token in &self.0 {
            let matches = bool::from(secret.as_bytes().ct_eq(token.secret.as_bytes()));
            if matches && user.is_none_or(|user| token.user == user) {
                found = Some(token);
            }
        }
        found
    }
}

pub type AccessLogger = Arc<dyn Fn(&GitAccessLogEntry<'_>) + Send + Sync>;

pub fn jsonl_access_log(path: impl AsRef<Path>) -> io::Result<AccessLogger> {
    Ok(jsonl_access_writer(
        OpenOptions::new().create(true).append(true).open(path)?,
    ))
}

pub fn jsonl_access_writer(writer: impl Write + Send + 'static) -> AccessLogger {
    let writer = Mutex::new(writer);
    Arc::new(move |entry| {
        let mut line = json!({
            "timestamp_ms": entry.timestamp_ms,
            "remote_addr": entry.remote_addr,
            "user": entry.user,
            "repo": entry.repo,
            "service": entry.service,
            "method": entry.method,
            "path": entry.path,
            "status": entry.status,
            "bytes_in": entry.bytes_in,
            "bytes_out": entry.bytes_out,
            "duration_ms": entry.duration_ms,
            "outcome": entry.outcome,
        });
        if let Some(code) = entry.error_code {
            line["error_code"] = Value::String(code.to_owned());
        }
        if let Some(detail) = entry.error_detail {
            line["error_detail"] = Value::String(detail.to_owned());
        }
        if writeln!(writer.lock().unwrap(), "{line}").is_err() {
            eprintln!("sup serve: could not write Git access log");
        }
    })
}

pub struct GitHttpConfig {
    pub bind: SocketAddr,
    pub repos_root: PathBuf,
    pub tls: Option<TlsConfig>,
    pub limits: GitTransferLimits,
    pub tokens: Arc<GitTokenStore>,
    pub access_log: Option<AccessLogger>,
}

pub struct GitHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct State {
    addr: SocketAddr,
    config: GitHttpConfig,
    users: Mutex<HashMap<String, usize>>,
    staged_bytes: AtomicU64,
    stop: Arc<AtomicBool>,
}

impl GitHttpServer {
    pub fn bind(mut config: GitHttpConfig) -> io::Result<Self> {
        if config.tls.is_none() && !config.bind.ip().is_loopback() {
            return Err(invalid("Git HTTP requires TLS on non-loopback addresses"));
        }
        let limits = config.limits;
        if limits.io_timeout_ms == 0
            || limits.max_transfer_duration_ms == 0
            || limits.max_memory_bytes < 1024 * 1024
            || limits.max_concurrent_per_user == 0
            || limits.max_request_body_bytes == 0
        {
            return Err(invalid(
                "Git transfer limits must be positive; memory must be at least 1 MiB",
            ));
        }
        config.repos_root = config.repos_root.canonicalize()?;
        if !config.repos_root.is_dir() {
            return Err(invalid("Git repository root must be a directory"));
        }
        let listener = TcpListener::bind(config.bind)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State {
            addr,
            config,
            users: Mutex::default(),
            staged_bytes: AtomicU64::new(0),
            stop: Arc::clone(&stop),
        });
        let thread = thread::Builder::new()
            .name("sup-git-http".into())
            .spawn(move || accept(listener, &state))?;
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Relaxed);
        self.join()
    }

    fn join(&mut self) -> io::Result<()> {
        self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("Git HTTP server thread panicked"))?
        })
    }
}

impl Drop for GitHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.join();
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let pre_auth_connections = Arc::new(AtomicUsize::new(0));
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Relaxed) {
            break Ok(());
        }
        if workers.len() >= MAX_CONNECTIONS
            || pre_auth_connections.load(Ordering::Relaxed) >= MAX_PRE_AUTH_CONNECTIONS
        {
            thread::park_timeout(POLL);
            continue;
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if state.addr.ip().is_loopback() && !peer.ip().is_loopback() {
                    continue;
                }
                let state = Arc::clone(state);
                pre_auth_connections.fetch_add(1, Ordering::Relaxed);
                let permit = PreAuthPermit(Arc::clone(&pre_auth_connections));
                match thread::Builder::new().spawn(move || serve(stream, peer, &state, permit)) {
                    Ok(worker) => workers.push(worker),
                    Err(error) => break Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::park_timeout(POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(error),
        }
    };
    state.stop.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    result
}

struct PreAuthPermit(Arc<AtomicUsize>);

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct UserTransfer<'a> {
    users: &'a Mutex<HashMap<String, usize>>,
    user: &'a str,
}

impl<'a> UserTransfer<'a> {
    fn acquire(state: &'a State, user: &'a str) -> http::Result<Self> {
        let mut users = state.users.lock().unwrap();
        let count = users.entry(user.to_owned()).or_default();
        let limit = state.config.limits.max_concurrent_per_user;
        if *count >= limit {
            return Err(Fault::new(
                429,
                "concurrency_limit_exceeded",
                format!(
                    "User already has {limit} concurrent Git transfer(s), which is the maximum allowed."
                ),
                "Wait for an active Git transfer to finish, retry later, or raise --max-concurrent-per-user.",
            )
            .with_source("user_transfer_quota")
            .with_retry_after(RETRY_AFTER_SECS)
            .with_detail(format!(
                "user '{user}' reached max_concurrent_per_user limit ({limit})"
            )));
        }
        *count += 1;
        Ok(Self {
            users: &state.users,
            user,
        })
    }
}

impl Drop for UserTransfer<'_> {
    fn drop(&mut self) {
        let mut users = self.users.lock().unwrap();
        let count = users.get_mut(self.user).unwrap();
        *count -= 1;
        if *count == 0 {
            users.remove(self.user);
        }
    }
}

#[derive(Default)]
struct Transfer {
    child: Mutex<Option<Child>>,
    stderr: Mutex<Option<JoinHandle<String>>>,
    cancelled: AtomicBool,
}

impl Transfer {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    fn start(&self, mut command: Command) -> http::Result<std::process::ChildStdout> {
        let mut slot = self.child.lock().unwrap();
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(Fault::new(
                408,
                "transfer_cancelled",
                "Transfer exceeded the maximum transfer duration or was cancelled by server shutdown.",
                "Retry the Git operation or increase --transfer-timeout-secs on the server.",
            )
            .with_source("transfer_deadline"));
        }
        let mut child = command.spawn().map_err(|error| {
            Fault::new(
                500,
                "git_spawn_failed",
                "Server failed to start the Git subprocess.",
                "Retry the request or inspect the server access log and Git installation.",
            )
            .with_source("git_subprocess")
            .with_detail(format!("failed to spawn git subprocess: {error}"))
        })?;
        let stdout = child.stdout.take().expect("Git stdout is piped");
        let stderr = child.stderr.take().expect("Git stderr is piped");
        let stderr_thread = match thread::Builder::new()
            .name("sup-git-stderr".into())
            .spawn(move || drain_bounded_stderr(stderr, MAX_STDERR_BYTES))
        {
            Ok(handle) => handle,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Fault::new(
                    500,
                    "git_stderr_reader_failed",
                    "Server failed to start the Git diagnostic reader.",
                    "Retry the request or inspect the server access log.",
                )
                .with_source("git_subprocess")
                .with_detail(format!("failed to spawn git stderr reader: {error}")));
            }
        };
        *slot = Some(child);
        *self.stderr.lock().unwrap() = Some(stderr_thread);
        Ok(stdout)
    }

    fn finish(&self, service: &str) -> http::Result<()> {
        let (status, stderr) = self.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(git_subprocess_fault(
                service,
                status,
                &stderr,
                "git_subprocess_failed",
                "Git subprocess exited with an error.",
            ))
        }
    }

    fn wait(&self) -> http::Result<(ExitStatus, String)> {
        let status = loop {
            {
                let mut child = self.child.lock().unwrap();
                if let Some(status) = child.as_mut().unwrap().try_wait().map_err(|error| {
                    Fault::new(
                        500,
                        "git_wait_failed",
                        "Server failed while waiting for the Git subprocess.",
                        "Inspect the server access log and retry the request.",
                    )
                    .with_source("git_subprocess")
                    .with_detail(format!("failed waiting on git subprocess: {error}"))
                })? {
                    child.take();
                    break status;
                }
            }
            thread::park_timeout(POLL);
        };
        let stderr = self.take_stderr();
        Ok((status, stderr))
    }

    fn take_stderr(&self) -> String {
        self.stderr
            .lock()
            .unwrap()
            .take()
            .and_then(|handle| handle.join().ok())
            .unwrap_or_default()
    }

    fn reap(&self) -> String {
        self.cancel();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.wait();
        }
        self.take_stderr()
    }
}

struct StagingReservation<'a> {
    total: &'a AtomicU64,
    limit: u64,
    reserved: u64,
}

impl StagingReservation<'_> {
    fn reserve(&mut self, bytes: u64) -> http::Result<()> {
        let mut used = self.total.load(Ordering::Relaxed);
        loop {
            let next = used
                .checked_add(bytes)
                .filter(|&next| next <= self.limit)
                .ok_or_else(|| {
                    Fault::new(
                        503,
                        "staging_capacity_exceeded",
                        format!(
                            "Shared server request staging capacity ({} bytes) is full.",
                            self.limit
                        ),
                        "Wait for concurrent uploads to finish and retry the Git request.",
                    )
                    .with_source("staging_budget")
                    .with_retry_after(RETRY_AFTER_SECS)
                    .with_detail(format!(
                        "shared staging budget exhausted ({used} + {bytes} > {} bytes)",
                        self.limit
                    ))
                })?;
            match self
                .total
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.reserved += bytes;
                    return Ok(());
                }
                Err(actual) => used = actual,
            }
        }
    }
}

impl Drop for StagingReservation<'_> {
    fn drop(&mut self) {
        self.total.fetch_sub(self.reserved, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[test]
fn staging_reservations_share_a_limit_and_release_on_drop() {
    let total = AtomicU64::new(0);
    let reservation = || StagingReservation {
        total: &total,
        limit: 128,
        reserved: 0,
    };
    let mut first = reservation();
    let mut second = reservation();
    first.reserve(80).unwrap();
    second.reserve(48).unwrap();
    let err = second.reserve(1).unwrap_err();
    assert_eq!(err.status, 503);
    assert_eq!(err.code, "staging_capacity_exceeded");
    assert!(err.retry_after_secs.is_some());
    drop(reservation());
    let err = second.reserve(1).unwrap_err();
    assert_eq!(err.status, 503);
    drop(first);
    second.reserve(80).unwrap();
    drop(second);
    assert_eq!(total.load(Ordering::Relaxed), 0);
}

#[cfg(test)]
#[test]
fn drain_bounded_stderr_caps_and_drains_verbose_output() {
    let verbose = "e".repeat(MAX_STDERR_BYTES + 2048);
    let captured = drain_bounded_stderr(verbose.as_bytes(), MAX_STDERR_BYTES);
    assert!(captured.ends_with("...[truncated]"));
    assert!(captured.len() <= MAX_STDERR_BYTES + "...[truncated]".len());
}

#[cfg(test)]
#[test]
fn format_age_ms_formats_human_readable_durations() {
    assert_eq!(format_age_ms(0), "0s");
    assert_eq!(format_age_ms(45_000), "45s");
    assert_eq!(format_age_ms(125_000), "2m 5s");
    assert_eq!(format_age_ms(3_660_000), "1h 1m");
    assert_eq!(format_age_ms(90_000_000), "1d 1h");
}

fn serve(socket: TcpStream, peer: SocketAddr, state: &State, permit: PreAuthPermit) {
    let start = Instant::now();
    let peer = peer.to_string();
    let mut entry = GitAccessLogEntry {
        timestamp_ms: now_ms(),
        remote_addr: &peer,
        user: None,
        repo: None,
        service: None,
        method: None,
        path: None,
        status: 0,
        bytes_in: 0,
        bytes_out: 0,
        duration_ms: 0,
        outcome: "connection_closed",
        error_code: None,
        error_detail: None,
    };
    let mut error_code: Option<&'static str> = None;
    let mut error_detail: Option<String> = None;
    let timeout = Duration::from_millis(state.config.limits.io_timeout_ms);
    let mut staging = StagingReservation {
        total: &state.staged_bytes,
        limit: state.config.limits.max_request_body_bytes,
        reserved: 0,
    };
    let transfer = Transfer::default();
    match socket.try_clone() {
        Ok(interrupt) => {
            let duration = Duration::from_millis(state.config.limits.max_transfer_duration_ms);
            let (done, wait) = mpsc::channel::<()>();
            thread::scope(|scope| {
                let transfer = &transfer;
                scope.spawn(move || {
                    loop {
                        let remaining = duration.saturating_sub(start.elapsed());
                        if remaining.is_zero() || state.stop.load(Ordering::Relaxed) {
                            let _ = interrupt.shutdown(Shutdown::Both);
                            transfer.cancel();
                            break;
                        }
                        if wait.recv_timeout(remaining.min(Duration::from_millis(100)))
                            != Err(mpsc::RecvTimeoutError::Timeout)
                        {
                            break;
                        }
                    }
                });
                match Stream::open(socket, state.config.tls.as_ref(), start, duration, timeout) {
                    Ok(mut stream) => {
                        let result = handle(
                            &mut stream,
                            state,
                            transfer,
                            &mut entry,
                            permit,
                            &mut staging,
                        );
                        if let Err(fault) = result {
                            if entry.status == 0 {
                                entry.status = fault.status;
                                let _ = stream.error(&fault);
                            }
                            entry.outcome = if entry.status == 200 {
                                "interrupted"
                            } else {
                                "rejected"
                            };
                            error_code = Some(fault.code);
                            error_detail = Some(sanitize_log_detail(&fault.log_detail()));
                        } else {
                            entry.outcome = "served";
                        }
                        stream.close();
                    }
                    Err(error) => {
                        entry.outcome = "tls_failed";
                        error_code = Some("tls_handshake_failed");
                        error_detail = Some(sanitize_log_detail(&error.to_string()));
                    }
                }
                drop(done);
            });
            if transfer.cancelled.load(Ordering::Relaxed) {
                if entry.status == 0 {
                    entry.status = 408;
                }
                entry.outcome = "cancelled";
                if error_code.is_none() {
                    error_code = Some("transfer_cancelled");
                }
                if error_detail.is_none() {
                    error_detail = Some(if state.stop.load(Ordering::Relaxed) {
                        "transfer cancelled due to server shutdown".to_owned()
                    } else {
                        format!(
                            "transfer exceeded max_transfer_duration_ms ({} ms)",
                            state.config.limits.max_transfer_duration_ms
                        )
                    });
                }
            }
            let _ = transfer.reap();
        }
        Err(error) => {
            error_code = Some("connection_init_failed");
            error_detail = Some(sanitize_log_detail(&format!(
                "failed to clone client socket: {error}"
            )));
        }
    }
    drop(staging);
    entry.error_code = error_code;
    entry.error_detail = error_detail.as_deref();
    entry.duration_ms = millis(start.elapsed());
    if let Some(log) = &state.config.access_log {
        log(&entry);
    }
}

fn handle<'a>(
    stream: &mut Stream,
    state: &'a State,
    transfer: &Transfer,
    entry: &mut GitAccessLogEntry<'a>,
    permit: PreAuthPermit,
    staging: &mut StagingReservation<'_>,
) -> http::Result<()> {
    let mut buffered = BufReader::new(&mut *stream);
    let request = Request::read(&mut buffered)?;
    check_access(&request, state)?;
    let route = parse_git_http_route(&request.method, &request.target).ok_or_else(|| {
        Fault::new(
            404,
            "route_not_found",
            "Request does not match a supported Smart HTTP Git endpoint.",
            "Use a valid Smart HTTP Git URL such as /<repo>.git/info/refs?service=git-upload-pack.",
        )
        .with_source("request_target")
    })?;
    let (repo, action) = route.scope();
    let advertise = matches!(route, GitHttpRoute::InfoRefs { .. });
    entry.service = Some(action.service());
    entry.method = Some(if advertise { "GET" } else { "POST" });
    entry.path = Some(match route {
        GitHttpRoute::InfoRefs { .. } => "/:repo/info/refs",
        GitHttpRoute::ServiceRpc {
            action: GitAction::Read,
            ..
        } => "/:repo/git-upload-pack",
        GitHttpRoute::ServiceRpc {
            action: GitAction::Write,
            ..
        } => "/:repo/git-receive-pack",
    });
    let token = state
        .config
        .tokens
        .authenticate(request.header("authorization"))
        .ok_or_else(auth_required_fault)?;
    let scope = token.scope();
    entry.user = Some(scope.user);
    if scope.repo == repo {
        entry.repo = Some(scope.repo);
    }
    let now = now_ms();
    authorize_git_request(Some(&scope), repo, action, now)
        .map_err(|error| auth_error_fault(error, &scope, repo, now))?;
    buffered.get_mut().authenticated().map_err(Fault::io)?;
    drop(permit);
    let _permit = UserTransfer::acquire(state, scope.user)?;
    let path = repository(&state.config.repos_root, repo)?;
    let limits = &state.config.limits;
    let body = request.body(advertise, action, limits.max_request_body_bytes)?;
    let protocol = request.protocol()?;
    if action == GitAction::Write {
        check_receive_pack(&path, transfer)?;
    }
    let mut command = git_command(&path, action, advertise, protocol, limits);
    if !advertise {
        if body.expect_continue {
            buffered
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .map_err(Fault::io)?;
        }
        let mut input = tempfile::tempfile().map_err(|error| {
            Fault::new(
                500,
                "staging_io_error",
                "Server failed to stage the Git request body.",
                "Retry the request or inspect the server access log and disk space.",
            )
            .with_source("staging_storage")
            .with_detail(format!("failed to create staging tempfile: {error}"))
        })?;
        body.copy(
            &mut buffered,
            limits.max_request_body_bytes,
            &mut entry.bytes_in,
            |bytes| {
                staging.reserve(bytes.len() as u64)?;
                input.write_all(bytes).map_err(|error| {
                    Fault::new(
                        500,
                        "staging_io_error",
                        "Server failed to stage the Git request body.",
                        "Retry the request or inspect the server access log and disk space.",
                    )
                    .with_source("staging_storage")
                    .with_detail(format!("failed writing staging tempfile: {error}"))
                })
            },
        )?;
        input.rewind().map_err(|error| {
            Fault::new(
                500,
                "staging_io_error",
                "Server failed to rewind the staged Git request body.",
                "Retry the request or inspect the server access log.",
            )
            .with_source("staging_storage")
            .with_detail(format!("failed rewinding staging tempfile: {error}"))
        })?;
        command.stdin(Stdio::from(input));
        if action == GitAction::Write {
            check_receive_pack(&path, transfer)?;
        }
    }
    let mut stdout = transfer.start(command)?;
    let mut frame = [0; RESPONSE_PAYLOAD + RESPONSE_OVERHEAD];
    let payload = RESPONSE_PREFIX..RESPONSE_PREFIX + RESPONSE_PAYLOAD;
    let first = stdout.read(&mut frame[payload.clone()]).map_err(|error| {
        let stderr = transfer.reap();
        git_output_fault(action.service(), error, &stderr)
    })?;
    if first == 0 && advertise {
        let (status, stderr) = transfer.wait()?;
        return Err(git_subprocess_fault(
            action.service(),
            status,
            &stderr,
            "git_output_failed",
            "Git subprocess produced no ref advertisement output.",
        ));
    }
    if first == 0 {
        transfer.finish(action.service())?;
        stream.success(action, advertise)?;
        entry.status = 200;
        return stream.end_chunks();
    }
    stream.success(action, advertise)?;
    entry.status = 200;
    if advertise && (action == GitAction::Write || protocol != Some("version=2")) {
        let announcement = format!("# service={}\n", action.service());
        let prelude = format!("{:04x}{announcement}0000", 4 + announcement.len());
        stream.chunk(prelude.as_bytes(), &mut entry.bytes_out)?;
    }
    let mut count = first;
    while count != 0 {
        stream.response_chunk(&mut frame, count, &mut entry.bytes_out)?;
        count = stdout.read(&mut frame[payload.clone()]).map_err(|error| {
            let stderr = transfer.reap();
            git_output_fault(action.service(), error, &stderr)
        })?;
    }
    transfer.finish(action.service())?;
    stream.end_chunks()
}

fn auth_required_fault() -> Fault {
    Fault::new(
        401,
        "auth_required",
        "Authentication is required for Git HTTP access, or the provided credentials are invalid.",
        "Provide a valid Git access token using HTTP Basic or Bearer authentication.",
    )
    .with_source("authorization")
    .with_detail("missing or unrecognized Authorization credentials")
}

fn auth_error_fault(
    error: GitAuthError,
    scope: &GitAccessToken<'_>,
    repo: &str,
    now_ms: u64,
) -> Fault {
    match error {
        GitAuthError::Unauthorized => auth_required_fault(),
        GitAuthError::Expired => {
            let age = format_age_ms(now_ms.saturating_sub(scope.expires_at_ms));
            Fault::new(
                403,
                "token_expired",
                "Git access token has expired.",
                "Issue a new Git access token with a future expiration and retry.",
            )
            .with_source(format!("token '{}'", scope.id))
            .with_age(format!("expired {age} ago"))
            .with_detail(format!(
                "token '{}' expired {age} ago (expires_at_ms={})",
                scope.id, scope.expires_at_ms
            ))
        }
        GitAuthError::ForbiddenRepository => Fault::new(
            403,
            "forbidden_repository",
            format!(
                "Git access token is scoped to '{}' and cannot access '{}'.",
                scope.repo, repo
            ),
            "Use a token scoped to the target repository or verify the remote URL.",
        )
        .with_source(format!("token '{}'", scope.id))
        .with_detail(format!(
            "token '{}' scoped to '{}' cannot access '{}'",
            scope.id, scope.repo, repo
        )),
        GitAuthError::ForbiddenAction => Fault::new(
            403,
            "forbidden_action",
            "Git access token only allows read access; write access (git-receive-pack) is forbidden.",
            "Use a token with allowed_action set to 'write' to push to this repository.",
        )
        .with_source(format!("token '{}'", scope.id))
        .with_detail(format!(
            "token '{}' allows read only; denied write for '{}'",
            scope.id, repo
        )),
    }
}

fn check_access(request: &Request, state: &State) -> http::Result<()> {
    if request.method.eq_ignore_ascii_case("OPTIONS")
        || request.header("origin").is_some()
        || request.header("sec-fetch-site").is_some_and(|site| {
            let site = site.trim();
            !site.eq_ignore_ascii_case("none") && !site.eq_ignore_ascii_case("same-origin")
        })
    {
        return Err(Fault::new(
            403,
            "cross_origin_forbidden",
            "Cross-origin or browser preflight requests are not allowed for Git HTTP access.",
            "Send the request directly from a Git client without browser Origin or cross-site fetch headers.",
        )
        .with_source("request_headers")
        .with_detail("rejected OPTIONS preflight or cross-origin request header"));
    }
    if state.addr.ip().is_loopback()
        && !request.header("host").is_some_and(|host| {
            is_allowed_loopback_host(host, state.addr, state.config.tls.is_some())
        })
    {
        return Err(Fault::new(
            403,
            "invalid_host",
            "Request Host header is not an allowed loopback address for this Git HTTP server.",
            "Use the server's loopback Host header (localhost, 127.0.0.1, or [::1]) matching the listening port.",
        )
        .with_source("host_header")
        .with_detail("rejected missing or non-loopback Host header on loopback listener"));
    }
    Ok(())
}

fn is_allowed_loopback_host(host: &str, bound: SocketAddr, tls: bool) -> bool {
    let host = host.trim();
    if host.is_empty() {
        return false;
    }
    let (is_loopback_name, port) = if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        let port = match after {
            "" => None,
            _ => match after.strip_prefix(':').and_then(parse_port) {
                Some(port) => Some(port),
                None => return false,
            },
        };
        (
            addr.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback()),
            port,
        )
    } else {
        let (name, port) = match host.split_once(':') {
            Some((name, port)) => match parse_port(port) {
                Some(port) => (name, Some(port)),
                None => return false,
            },
            None => (host, None),
        };
        let is_loopback = name.eq_ignore_ascii_case("localhost")
            || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback());
        (is_loopback, port)
    };
    if !is_loopback_name {
        return false;
    }
    let default_port = if tls { 443 } else { 80 };
    port.unwrap_or(default_port) == bound.port()
}

fn parse_port(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn repository(root: &Path, repo: &str) -> http::Result<PathBuf> {
    let path = root.join(format!("{repo}.git"));
    if path.canonicalize().ok().as_deref() != Some(&path)
        || !path.join("HEAD").is_file()
        || !path.join("objects").is_dir()
        || !path.join("refs").is_dir()
    {
        return Err(Fault::new(
            404,
            "repository_not_found",
            format!("Git repository '{repo}' was not found on this server."),
            "Verify the repository path or initialize a bare Git repository on the server.",
        )
        .with_source("repository_store")
        .with_detail(format!("bare Git repository '{repo}' not found or invalid")));
    }
    Ok(path)
}

fn repository_git(path: &Path) -> Command {
    let mut git = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            git.env_remove(name);
        }
    }
    git.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .current_dir(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    git
}

fn check_receive_pack(path: &Path, transfer: &Transfer) -> http::Result<()> {
    let mut command = repository_git(path);
    command.args([
        "config",
        "--local",
        "--includes",
        "--bool",
        "--get",
        "http.receivepack",
    ]);
    let stdout = transfer.start(command)?;
    let mut value = String::new();
    stdout.take(8).read_to_string(&mut value).map_err(|error| {
        let stderr = transfer.reap();
        git_output_fault("git config", error, &stderr)
    })?;
    let (status, stderr) = transfer.wait()?;
    match (status.code(), value.trim()) {
        (Some(0), "true") | (Some(1), "") => Ok(()),
        (Some(0), "false") => Err(Fault::new(
            403,
            "receive_pack_disabled",
            "Pushes are disabled for this repository by its Git configuration (http.receivepack=false).",
            "Enable http.receivepack in the repository configuration on the server or push to a writable repository.",
        )
        .with_source("git config http.receivepack")
        .with_detail("repository git config http.receivepack is false")),
        _ => Err(git_subprocess_fault(
            "git config http.receivepack",
            status,
            &stderr,
            "receive_pack_config_failed",
            "Server could not read repository http.receivepack configuration.",
        )),
    }
}

fn git_subprocess_fault(
    command: &str,
    status: ExitStatus,
    stderr: &str,
    code: &'static str,
    cause: &'static str,
) -> Fault {
    let status_text = format_exit_status(status);
    let detail = if stderr.is_empty() {
        format!("{command} failed ({status_text})")
    } else {
        format!("{command} failed ({status_text}): {stderr}")
    };
    Fault::new(
        500,
        code,
        cause,
        "Inspect the server access log for Git stderr diagnostics and verify the repository state.",
    )
    .with_source("git_subprocess")
    .with_detail(detail)
}

fn git_output_fault(command: &str, error: io::Error, stderr: &str) -> Fault {
    let detail = if stderr.is_empty() {
        format!("failed reading stdout from {command}: {error}")
    } else {
        format!("failed reading stdout from {command}: {error}; stderr: {stderr}")
    };
    Fault::new(
        500,
        "git_output_failed",
        "Git subprocess produced unreadable output.",
        "Inspect the server access log for Git stderr diagnostics and verify the repository state.",
    )
    .with_source("git_subprocess")
    .with_detail(detail)
}

fn drain_bounded_stderr(mut stderr: impl Read, limit: usize) -> String {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 1024];
    loop {
        match stderr.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => {
                if captured.len() < limit {
                    let take = (limit - captured.len()).min(count);
                    captured.extend_from_slice(&buf[..take]);
                    if take < count {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let mut text = String::from_utf8_lossy(&captured).trim().to_owned();
    if truncated && !text.is_empty() {
        text.push_str("...[truncated]");
    }
    text
}

fn sanitize_log_detail(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_STDERR_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_STDERR_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = trimmed[..end].to_owned();
    out.push_str("...[truncated]");
    out
}

fn format_exit_status(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => "terminated by signal".to_owned(),
    }
}

fn format_age_ms(age_ms: u64) -> String {
    let secs = age_ms / 1000;
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        let rem = secs % 60;
        return if rem == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m {rem}s")
        };
    }
    let hours = mins / 60;
    if hours < 24 {
        let rem = mins % 60;
        return if rem == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem}m")
        };
    }
    let days = hours / 24;
    let rem = hours % 24;
    if rem == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem}h")
    }
}

fn git_command(
    path: &Path,
    action: GitAction,
    advertise: bool,
    protocol: Option<&str>,
    limits: &GitTransferLimits,
) -> Command {
    let mut git = repository_git(path);
    let pack_memory = limits.max_memory_bytes / 2;
    git.args([
        "-c",
        &format!("pack.windowMemory={pack_memory}"),
        "-c",
        &format!("core.packedGitLimit={pack_memory}"),
        "-c",
        "pack.threads=1",
    ])
    .arg(action.service().trim_start_matches("git-"))
    .arg("--stateless-rpc");
    if advertise {
        git.arg("--advertise-refs");
    }
    if let Some(protocol) = protocol {
        git.env("GIT_PROTOCOL", protocol);
    }
    git.arg(".");
    git
}

fn millis(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for Git token expiry and access log timestamps"
)]
fn now_ms() -> u64 {
    millis(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_validation_handles_names_addresses_and_default_ports() {
        let http_custom: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(is_allowed_loopback_host(
            "127.0.0.1:8080",
            http_custom,
            false
        ));
        assert!(is_allowed_loopback_host(
            "127.0.0.2:8080",
            http_custom,
            false
        ));
        assert!(is_allowed_loopback_host(
            "localhost:8080",
            http_custom,
            false
        ));
        assert!(is_allowed_loopback_host(
            "LOCALHOST:8080",
            http_custom,
            false
        ));
        assert!(is_allowed_loopback_host("[::1]:8080", http_custom, false));
        assert!(!is_allowed_loopback_host("127.0.0.1", http_custom, false));
        assert!(!is_allowed_loopback_host("localhost", http_custom, false));
        assert!(!is_allowed_loopback_host("[::1]", http_custom, false));
        assert!(!is_allowed_loopback_host(
            "127.0.0.1:9090",
            http_custom,
            false
        ));
        assert!(!is_allowed_loopback_host(
            "evil.example:8080",
            http_custom,
            false
        ));
        assert!(!is_allowed_loopback_host(
            "192.168.1.1:8080",
            http_custom,
            false
        ));
        assert!(!is_allowed_loopback_host("[::2]:8080", http_custom, false));
        assert!(!is_allowed_loopback_host("", http_custom, false));
        assert!(!is_allowed_loopback_host("[::1", http_custom, false));
        assert!(!is_allowed_loopback_host("127.0.0.1:", http_custom, false));
        assert!(!is_allowed_loopback_host(
            "127.0.0.1:8080:8080",
            http_custom,
            false
        ));
        assert!(!is_allowed_loopback_host(
            "127.0.0.1:+8080",
            http_custom,
            false
        ));

        let http_default: SocketAddr = "127.0.0.1:80".parse().unwrap();
        assert!(is_allowed_loopback_host("localhost", http_default, false));
        assert!(is_allowed_loopback_host(
            "localhost:80",
            http_default,
            false
        ));
        assert!(is_allowed_loopback_host("127.0.0.1", http_default, false));
        assert!(is_allowed_loopback_host(
            "127.0.0.1:80",
            http_default,
            false
        ));
        assert!(is_allowed_loopback_host("[::1]", http_default, false));
        assert!(is_allowed_loopback_host("[::1]:80", http_default, false));
        assert!(!is_allowed_loopback_host(
            "localhost:443",
            http_default,
            false
        ));
        assert!(!is_allowed_loopback_host("localhost", http_default, true));
        assert!(is_allowed_loopback_host("localhost:80", http_default, true));

        let https_default: SocketAddr = "[::1]:443".parse().unwrap();
        assert!(is_allowed_loopback_host("localhost", https_default, true));
        assert!(is_allowed_loopback_host(
            "localhost:443",
            https_default,
            true
        ));
        assert!(is_allowed_loopback_host("127.0.0.1", https_default, true));
        assert!(is_allowed_loopback_host("[::1]", https_default, true));
        assert!(is_allowed_loopback_host("[::1]:443", https_default, true));
        assert!(!is_allowed_loopback_host(
            "localhost:80",
            https_default,
            true
        ));
        assert!(!is_allowed_loopback_host("localhost", https_default, false));
        assert!(is_allowed_loopback_host(
            "localhost:443",
            https_default,
            false
        ));
    }
}
