mod http;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ctutils::CtEq;
use forge_core::git_http::{
    GitAccessLogEntry, GitAccessToken, GitAction, GitHttpRoute, GitTransferLimits,
    authorize_git_request, parse_git_http_route, validate_repo_path,
};
use native_tls::{Identity, Protocol, TlsAcceptor};
use serde_json::{Value, json};

use self::http::{Fault, RESPONSE_OVERHEAD, RESPONSE_PAYLOAD, RESPONSE_PREFIX, Request, Stream};

const MAX_CONNECTIONS: usize = 64;
const MAX_PRE_AUTH_CONNECTIONS: usize = 16;
const STDOUT_CHANNEL_CHUNKS: usize = 16;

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
        let line = json!({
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
    capacity: Arc<ConnectionCapacity>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct State {
    addr: SocketAddr,
    config: GitHttpConfig,
    users: Mutex<HashMap<String, usize>>,
    capacity: Arc<ConnectionCapacity>,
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
        let stop = Arc::new(AtomicBool::new(false));
        let capacity = Arc::new(ConnectionCapacity::default());
        let state = Arc::new(State {
            addr,
            config,
            users: Mutex::default(),
            capacity: Arc::clone(&capacity),
            stop: Arc::clone(&stop),
        });
        let thread = thread::Builder::new()
            .name("sup-git-http".into())
            .spawn(move || accept(listener, &state))?;
        Ok(Self {
            addr,
            stop,
            capacity,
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
        self.signal_stop();
        self.join()
    }

    fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.capacity.notify_stop();
        let _ = TcpStream::connect_timeout(&wake_addr(self.addr), Duration::from_millis(100));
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
        self.signal_stop();
        let _ = self.join();
    }
}

fn wake_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::from((Ipv4Addr::LOCALHOST, v4.port()))
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::from((Ipv6Addr::LOCALHOST, v6.port()))
        }
        other => other,
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Default)]
struct CapacityState {
    active: usize,
    pre_auth: usize,
    stop: bool,
}

#[derive(Default)]
struct ConnectionCapacity {
    state: Mutex<CapacityState>,
    available: Condvar,
}

impl ConnectionCapacity {
    fn wait_for_slot(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        while !state.stop
            && (state.active >= MAX_CONNECTIONS || state.pre_auth >= MAX_PRE_AUTH_CONNECTIONS)
        {
            state = self.available.wait(state).unwrap();
        }
        !state.stop
    }

    fn acquire(self: &Arc<Self>) -> (ConnectionPermit, PreAuthPermit) {
        let mut state = self.state.lock().unwrap();
        state.active += 1;
        state.pre_auth += 1;
        (
            ConnectionPermit(Arc::clone(self)),
            PreAuthPermit(Arc::clone(self)),
        )
    }

    fn notify_stop(&self) {
        let mut state = self.state.lock().unwrap();
        state.stop = true;
        self.available.notify_all();
    }
}

struct ConnectionPermit(Arc<ConnectionCapacity>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.active -= 1;
        self.0.available.notify_one();
    }
}

struct PreAuthPermit(Arc<ConnectionCapacity>);

impl Drop for PreAuthPermit {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.pre_auth -= 1;
        self.0.available.notify_one();
    }
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Acquire) || !state.capacity.wait_for_slot() {
            break Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if state.stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                if state.addr.ip().is_loopback() && !peer.ip().is_loopback() {
                    continue;
                }
                let state = Arc::clone(state);
                let (conn_permit, pre_auth_permit) = state.capacity.acquire();
                match thread::Builder::new()
                    .spawn(move || serve(stream, peer, &state, conn_permit, pre_auth_permit))
                {
                    Ok(worker) => workers.push(worker),
                    Err(error) => break Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(error),
        }
    };
    state.stop.store(true, Ordering::Release);
    state.capacity.notify_stop();
    for worker in workers {
        let _ = worker.join();
    }
    result
}

struct UserTransfer<'a> {
    users: &'a Mutex<HashMap<String, usize>>,
    user: &'a str,
}

impl<'a> UserTransfer<'a> {
    fn acquire(state: &'a State, user: &'a str) -> http::Result<Self> {
        let mut users = state.users.lock().unwrap();
        let count = users.entry(user.to_owned()).or_default();
        if *count >= state.config.limits.max_concurrent_per_user {
            return Err(Fault(429));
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
    cancelled: AtomicBool,
}

impl Transfer {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    fn start(&self, mut command: Command) -> http::Result<ChildStdout> {
        let mut slot = self.child.lock().unwrap();
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Fault(408));
        }
        let mut child = command.spawn().map_err(|_| Fault(500))?;
        let stdout = child.stdout.take().expect("Git stdout is piped");
        *slot = Some(child);
        Ok(stdout)
    }

    fn start_piped(&self, mut command: Command) -> http::Result<(ChildStdin, ChildStdout)> {
        let mut slot = self.child.lock().unwrap();
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Fault(408));
        }
        let mut child = command.spawn().map_err(|_| Fault(500))?;
        let stdin = child.stdin.take().expect("Git stdin is piped");
        let stdout = child.stdout.take().expect("Git stdout is piped");
        *slot = Some(child);
        Ok((stdin, stdout))
    }

    fn finish(&self) -> http::Result<()> {
        if self.wait()?.success() {
            Ok(())
        } else {
            Err(Fault(500))
        }
    }

    fn wait(&self) -> http::Result<ExitStatus> {
        let mut child = self.child.lock().unwrap().take().ok_or(Fault(500))?;
        if self.cancelled.load(Ordering::Acquire) {
            let _ = child.kill();
        }
        child.wait().map_err(|_| Fault(500))
    }

    fn reap(&self) {
        self.cancel();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.wait();
        }
    }
}

fn new_access_log_entry(peer: &str) -> GitAccessLogEntry<'_> {
    GitAccessLogEntry {
        timestamp_ms: now_ms(),
        remote_addr: peer,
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
    }
}

fn log_entry(state: &State, entry: &mut GitAccessLogEntry<'_>, started: Instant) {
    entry.duration_ms = millis(started.elapsed());
    if let Some(log) = &state.config.access_log {
        log(entry);
    }
}

fn serve(
    socket: TcpStream,
    peer: SocketAddr,
    state: &State,
    _conn_permit: ConnectionPermit,
    pre_auth_permit: PreAuthPermit,
) {
    let conn_start = Instant::now();
    let peer = peer.to_string();
    let timeout = Duration::from_millis(state.config.limits.io_timeout_ms);
    let duration = Duration::from_millis(state.config.limits.max_transfer_duration_ms);
    let transfer = Transfer::default();
    let mut pre_auth_permit = Some(pre_auth_permit);

    if let Ok(interrupt) = socket.try_clone() {
        let deadline = Mutex::new(conn_start + duration);
        let (done, wait) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let transfer = &transfer;
            let deadline_ref = &deadline;
            scope.spawn(move || {
                loop {
                    let target = *deadline_ref.lock().unwrap();
                    let remaining = target.saturating_duration_since(Instant::now());
                    if remaining.is_zero() || state.stop.load(Ordering::Acquire) {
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

            if let Ok(stream) = Stream::open(
                socket,
                state.config.tls.as_ref(),
                conn_start,
                duration,
                timeout,
            ) {
                let mut buffered = BufReader::new(stream);
                for request_index in 0u64.. {
                    if request_index > 0 {
                        let idle_start = Instant::now();
                        *deadline.lock().unwrap() = idle_start + duration;
                        if buffered.get_mut().begin_idle(idle_start).is_err() {
                            break;
                        }
                    }

                    let request = match Request::read_next(&mut buffered, request_index > 0) {
                        Ok(Some(request)) => request,
                        Ok(None) => break,
                        Err(Fault(status)) => {
                            let mut entry = new_access_log_entry(&peer);
                            let started = if request_index == 0 {
                                conn_start
                            } else {
                                Instant::now()
                            };
                            entry.status = status;
                            let _ = buffered.get_mut().error(status);
                            entry.outcome = if transfer.cancelled.load(Ordering::Acquire) {
                                "cancelled"
                            } else {
                                "rejected"
                            };
                            log_entry(state, &mut entry, started);
                            break;
                        }
                    };

                    let req_start = if request_index == 0 {
                        conn_start
                    } else {
                        let now = Instant::now();
                        *deadline.lock().unwrap() = now + duration;
                        if buffered.get_mut().begin_request(now).is_err() {
                            break;
                        }
                        now
                    };

                    let mut entry = new_access_log_entry(&peer);
                    let result = handle(
                        &mut buffered,
                        request,
                        state,
                        transfer,
                        &mut entry,
                        &mut pre_auth_permit,
                    );
                    let keep_alive = match result {
                        Ok(keep_alive) => {
                            entry.outcome = "served";
                            keep_alive && !state.stop.load(Ordering::Acquire)
                        }
                        Err(Fault(status)) => {
                            if entry.status == 0 {
                                entry.status = status;
                                let _ = buffered.get_mut().error(status);
                            }
                            entry.outcome = if entry.status == 200 {
                                "interrupted"
                            } else {
                                "rejected"
                            };
                            false
                        }
                    };
                    if transfer.cancelled.load(Ordering::Acquire) {
                        if entry.status == 0 {
                            entry.status = 408;
                        }
                        entry.outcome = "cancelled";
                    }
                    log_entry(state, &mut entry, req_start);
                    if !keep_alive || transfer.cancelled.load(Ordering::Acquire) {
                        break;
                    }
                }
                buffered.get_mut().close();
            } else {
                let mut entry = new_access_log_entry(&peer);
                entry.outcome = "tls_failed";
                log_entry(state, &mut entry, conn_start);
            }
            drop(done);
        });
        transfer.reap();
    } else {
        let mut entry = new_access_log_entry(&peer);
        log_entry(state, &mut entry, conn_start);
    }
}

fn handle<'a>(
    buffered: &mut BufReader<Stream>,
    request: Request,
    state: &'a State,
    transfer: &Transfer,
    entry: &mut GitAccessLogEntry<'a>,
    permit: &mut Option<PreAuthPermit>,
) -> http::Result<bool> {
    check_access(&request, state)?;
    let route = parse_git_http_route(&request.method, &request.target).ok_or(Fault(404))?;
    let (repo, action) = route.scope();
    let advertise = matches!(route, GitHttpRoute::InfoRefs { .. });
    let keep_alive = request.keep_alive;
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
        .ok_or(Fault(401))?;
    let scope = token.scope();
    entry.user = Some(scope.user);
    if scope.repo == repo {
        entry.repo = Some(scope.repo);
    }
    authorize_git_request(Some(&scope), repo, action, now_ms()).map_err(|_| Fault(403))?;
    buffered.get_mut().authenticated().map_err(Fault::io)?;
    permit.take();
    let _permit = UserTransfer::acquire(state, scope.user)?;
    let path = repository(&state.config.repos_root, repo)?;
    let limits = &state.config.limits;
    let body = request.body(advertise, action, limits.max_request_body_bytes)?;
    let protocol = request.protocol()?;
    if action == GitAction::Write {
        check_receive_pack(&path, transfer)?;
    }
    let command = git_command(&path, action, advertise, protocol, limits);
    if advertise {
        let stdout = transfer.start(command)?;
        stream_stdout(
            buffered.get_mut(),
            stdout,
            transfer,
            action,
            true,
            protocol,
            keep_alive,
            entry,
        )?;
        return Ok(keep_alive);
    }
    stream_rpc(
        buffered,
        body,
        command,
        &path,
        action,
        limits.max_request_body_bytes,
        keep_alive,
        transfer,
        entry,
    )?;
    Ok(keep_alive)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal streaming helper keeps response framing and access log accounting together"
)]
fn stream_stdout(
    stream: &mut Stream,
    mut stdout: ChildStdout,
    transfer: &Transfer,
    action: GitAction,
    advertise: bool,
    protocol: Option<&str>,
    keep_alive: bool,
    entry: &mut GitAccessLogEntry<'_>,
) -> http::Result<()> {
    let mut frame = [0; RESPONSE_PAYLOAD + RESPONSE_OVERHEAD];
    let payload = RESPONSE_PREFIX..RESPONSE_PREFIX + RESPONSE_PAYLOAD;
    let first = stdout
        .read(&mut frame[payload.clone()])
        .map_err(|_| Fault(500))?;
    if first == 0 && advertise {
        return Err(Fault(500));
    }
    if first == 0 {
        transfer.finish()?;
        stream.success(action, advertise, keep_alive)?;
        entry.status = 200;
        return stream.end_chunks();
    }
    stream.success(action, advertise, keep_alive)?;
    entry.status = 200;
    if advertise && (action == GitAction::Write || protocol != Some("version=2")) {
        let announcement = format!("# service={}\n", action.service());
        let prelude = format!("{:04x}{announcement}0000", 4 + announcement.len());
        stream.chunk(prelude.as_bytes(), &mut entry.bytes_out)?;
    }
    let mut count = first;
    while count != 0 {
        stream.response_chunk(&mut frame, count, &mut entry.bytes_out)?;
        count = stdout
            .read(&mut frame[payload.clone()])
            .map_err(|_| Fault(500))?;
    }
    transfer.finish()?;
    stream.end_chunks()
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal streaming helper coordinates request body copy, child I/O, and response chunks"
)]
fn stream_rpc(
    buffered: &mut BufReader<Stream>,
    body: http::Body,
    command: Command,
    path: &Path,
    action: GitAction,
    max_body_bytes: u64,
    keep_alive: bool,
    transfer: &Transfer,
    entry: &mut GitAccessLogEntry<'_>,
) -> http::Result<()> {
    let expect_continue = body.expect_continue;
    if expect_continue {
        let stream = buffered.get_mut();
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .map_err(Fault::io)?;
        stream.flush().map_err(Fault::io)?;
    }

    type StdoutChunk = io::Result<(Vec<u8>, usize)>;

    thread::scope(|scope| {
        let mut command = Some(command);
        let mut child_stdin: Option<ChildStdin> = None;
        let mut stdout_rx: Option<mpsc::Receiver<StdoutChunk>> = None;
        let mut stdin_broken = false;

        let copy_result = body.copy(buffered, max_body_bytes, &mut entry.bytes_in, |bytes| {
            if child_stdin.is_none() && !stdin_broken {
                if action == GitAction::Write {
                    check_receive_pack(path, transfer)?;
                }
                let mut cmd = command.take().expect("Git command is spawned once");
                cmd.stdin(Stdio::piped());
                let (stdin, mut stdout) = transfer.start_piped(cmd)?;
                let (tx, rx) = mpsc::sync_channel::<StdoutChunk>(STDOUT_CHANNEL_CHUNKS);
                scope.spawn(move || {
                    let payload = RESPONSE_PREFIX..RESPONSE_PREFIX + RESPONSE_PAYLOAD;
                    loop {
                        let mut frame = vec![0; RESPONSE_PAYLOAD + RESPONSE_OVERHEAD];
                        match stdout.read(&mut frame[payload.clone()]) {
                            Ok(0) => break,
                            Ok(count) => {
                                if tx.send(Ok((frame, count))).is_err() {
                                    break;
                                }
                            }
                            Err(error) => {
                                let _ = tx.send(Err(error));
                                break;
                            }
                        }
                    }
                });
                child_stdin = Some(stdin);
                stdout_rx = Some(rx);
            }
            if let Some(stdin) = child_stdin.as_mut() {
                match stdin.write_all(bytes) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                        child_stdin = None;
                        stdin_broken = true;
                        Ok(())
                    }
                    Err(_) => Err(Fault(500)),
                }
            } else {
                Ok(())
            }
        });

        drop(child_stdin);

        if let Err(fault) = copy_result {
            drop(stdout_rx);
            transfer.reap();
            return Err(fault);
        }

        let Some(rx) = stdout_rx else {
            if action == GitAction::Write && expect_continue {
                check_receive_pack(path, transfer)?;
            }
            let mut cmd = command.take().expect("Git command is spawned once");
            cmd.stdin(Stdio::null());
            let stdout = transfer.start(cmd)?;
            return stream_stdout(
                buffered.get_mut(),
                stdout,
                transfer,
                action,
                false,
                None,
                keep_alive,
                entry,
            );
        };

        let result = (|| -> http::Result<()> {
            let stream = buffered.get_mut();
            let first = match rx.recv() {
                Ok(Ok(chunk)) => Some(chunk),
                Ok(Err(_)) => return Err(Fault(500)),
                Err(_) => None,
            };
            let Some((mut frame, count)) = first else {
                transfer.finish()?;
                stream.success(action, false, keep_alive)?;
                entry.status = 200;
                return stream.end_chunks();
            };
            stream.success(action, false, keep_alive)?;
            entry.status = 200;
            stream.response_chunk(&mut frame, count, &mut entry.bytes_out)?;
            for item in &rx {
                let (mut frame, count) = item.map_err(|_| Fault(500))?;
                stream.response_chunk(&mut frame, count, &mut entry.bytes_out)?;
            }
            transfer.finish()?;
            stream.end_chunks()
        })();

        if result.is_err() {
            drop(rx);
            transfer.reap();
        }
        result
    })
}

fn check_access(request: &Request, state: &State) -> http::Result<()> {
    if request.method.eq_ignore_ascii_case("OPTIONS")
        || request.header("origin").is_some()
        || request.header("sec-fetch-site").is_some_and(|site| {
            let site = site.trim();
            !site.eq_ignore_ascii_case("none") && !site.eq_ignore_ascii_case("same-origin")
        })
    {
        return Err(Fault(403));
    }
    if state.addr.ip().is_loopback()
        && !request.header("host").is_some_and(|host| {
            is_allowed_loopback_host(host, state.addr, state.config.tls.is_some())
        })
    {
        return Err(Fault(403));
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
        return Err(Fault(404));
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
        .stderr(Stdio::null());
    git
}

#[derive(Debug, Eq, PartialEq)]
enum ReceivePackConfig {
    Allowed,
    Denied,
    NeedsGitFallback,
}

fn check_receive_pack(path: &Path, transfer: &Transfer) -> http::Result<()> {
    match fs::read_to_string(path.join("config")) {
        Ok(contents) => match parse_http_receivepack(&contents) {
            ReceivePackConfig::Allowed => Ok(()),
            ReceivePackConfig::Denied => Err(Fault(403)),
            ReceivePackConfig::NeedsGitFallback => check_receive_pack_git(path, transfer),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => check_receive_pack_git(path, transfer),
    }
}

fn parse_http_receivepack(contents: &str) -> ReceivePackConfig {
    let mut in_http = false;
    let mut value: Option<bool> = None;
    for raw_line in contents.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.ends_with('\\') {
            return ReceivePackConfig::NeedsGitFallback;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((header, after)) = rest.split_once(']') else {
                return ReceivePackConfig::NeedsGitFallback;
            };
            let after = after.trim_start();
            if !after.is_empty() && !after.starts_with('#') && !after.starts_with(';') {
                return ReceivePackConfig::NeedsGitFallback;
            }
            let header = header.trim();
            let (section, has_subsection) =
                match header.find(|c: char| c.is_ascii_whitespace() || c == '.') {
                    Some(index) => (&header[..index], true),
                    None => (header, false),
                };
            if section.eq_ignore_ascii_case("include") || section.eq_ignore_ascii_case("includeif")
            {
                return ReceivePackConfig::NeedsGitFallback;
            }
            in_http = !has_subsection && section.eq_ignore_ascii_case("http");
            continue;
        }
        if !in_http {
            continue;
        }
        let (key, raw_value) = match trimmed.split_once('=') {
            Some((key, raw_value)) => (key.trim_end(), Some(raw_value)),
            None => {
                let key = strip_comment(trimmed).trim_end();
                (key, None)
            }
        };
        if !key.eq_ignore_ascii_case("receivepack") {
            continue;
        }
        match raw_value {
            None => value = Some(true),
            Some(raw_value) => match parse_git_bool_value(raw_value) {
                Some(parsed) => value = Some(parsed),
                None => return ReceivePackConfig::NeedsGitFallback,
            },
        }
    }
    match value {
        Some(false) => ReceivePackConfig::Denied,
        Some(true) | None => ReceivePackConfig::Allowed,
    }
}

fn strip_comment(input: &str) -> &str {
    input
        .find(['#', ';'])
        .map_or(input, |index| &input[..index])
}

fn parse_git_bool_value(raw: &str) -> Option<bool> {
    let mut unquoted = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim_start().chars();
    let mut trailing_ws = 0usize;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                trailing_ws = 0;
            }
            '\\' => {
                let escaped = chars.next()?;
                match escaped {
                    '\\' => unquoted.push('\\'),
                    '"' => unquoted.push('"'),
                    'n' => unquoted.push('\n'),
                    't' => unquoted.push('\t'),
                    'b' => unquoted.push('\x08'),
                    _ => return None,
                }
                trailing_ws = 0;
            }
            '#' | ';' if !in_quotes => break,
            c if !in_quotes && c.is_ascii_whitespace() => {
                unquoted.push(c);
                trailing_ws += c.len_utf8();
            }
            c => {
                unquoted.push(c);
                trailing_ws = 0;
            }
        }
    }
    if in_quotes {
        return None;
    }
    unquoted.truncate(unquoted.len() - trailing_ws);
    if unquoted.is_empty()
        || unquoted.eq_ignore_ascii_case("false")
        || unquoted.eq_ignore_ascii_case("no")
        || unquoted.eq_ignore_ascii_case("off")
    {
        return Some(false);
    }
    if unquoted.eq_ignore_ascii_case("true")
        || unquoted.eq_ignore_ascii_case("yes")
        || unquoted.eq_ignore_ascii_case("on")
    {
        return Some(true);
    }
    unquoted.parse::<i64>().ok().map(|number| number != 0)
}

fn check_receive_pack_git(path: &Path, transfer: &Transfer) -> http::Result<()> {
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
    stdout
        .take(8)
        .read_to_string(&mut value)
        .map_err(|_| Fault(500))?;
    match (transfer.wait()?.code(), value.trim()) {
        (Some(0), "true") | (Some(1), "") => Ok(()),
        (Some(0), "false") => Err(Fault(403)),
        _ => Err(Fault(500)),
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

    #[test]
    fn in_process_receive_pack_config_parser_matches_git_semantics() {
        assert_eq!(
            parse_http_receivepack("[core]\n\tbare = true\n"),
            ReceivePackConfig::Allowed
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack = false\n"),
            ReceivePackConfig::Denied
        );
        assert_eq!(
            parse_http_receivepack("[HTTP]\n\tReceivePack = \"off\" # disabled\n"),
            ReceivePackConfig::Denied
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack = false\n\treceivepack = yes\n"),
            ReceivePackConfig::Allowed
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack\n"),
            ReceivePackConfig::Allowed
        );
        assert_eq!(
            parse_http_receivepack("[http \"https://example.com\"]\n\treceivepack = false\n"),
            ReceivePackConfig::Allowed
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack = 0\n"),
            ReceivePackConfig::Denied
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack = 1\n"),
            ReceivePackConfig::Allowed
        );
        assert_eq!(
            parse_http_receivepack("[include]\n\tpath = extra.conf\n"),
            ReceivePackConfig::NeedsGitFallback
        );
        assert_eq!(
            parse_http_receivepack("[includeIf \"gitdir:/tmp/\"]\n\tpath = extra.conf\n"),
            ReceivePackConfig::NeedsGitFallback
        );
        assert_eq!(
            parse_http_receivepack("[http]\n\treceivepack = invalid\n"),
            ReceivePackConfig::NeedsGitFallback
        );
    }
}
