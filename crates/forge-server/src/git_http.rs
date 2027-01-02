mod http;

use std::collections::{HashMap, HashSet};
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
    GitAccessLogEntry, GitAccessToken, GitAction, GitHttpRoute, GitTransferLimits,
    authorize_git_request, parse_git_http_route, validate_repo_path,
};
use native_tls::{Identity, Protocol, TlsAcceptor};
use serde_json::{Value, json};

use self::http::{Fault, RESPONSE_OVERHEAD, RESPONSE_PAYLOAD, RESPONSE_PREFIX, Request, Stream};
use crate::accept::{AcceptBackoff, is_transient_accept_error};

const MAX_CONNECTIONS: usize = 64;
const MAX_PRE_AUTH_CONNECTIONS: usize = 16;
const POLL: Duration = Duration::from_millis(5);
#[cfg(unix)]
const CANCEL_GRACE_PERIOD: Duration = Duration::from_millis(500);

#[cfg(unix)]
const SIGTERM: std::ffi::c_int = 15;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
}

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
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct State {
    addr: SocketAddr,
    config: GitHttpConfig,
    users: Mutex<HashMap<String, usize>>,
    receives: Arc<Mutex<ReceiveTracker>>,
    staged_bytes: AtomicU64,
    stop: Arc<AtomicBool>,
}

#[derive(Default)]
struct ReceiveTracker {
    active: HashMap<PathBuf, usize>,
    dirty: HashSet<PathBuf>,
}

impl ReceiveTracker {
    fn enter(&mut self, repo: &Path) {
        *self.active.entry(repo.to_path_buf()).or_default() += 1;
    }

    fn leave(&mut self, repo: &Path, aborted: bool) {
        if aborted {
            self.dirty.insert(repo.to_path_buf());
        }
        let remaining = match self.active.get_mut(repo) {
            Some(count) => {
                *count -= 1;
                let remaining = *count;
                if remaining == 0 {
                    self.active.remove(repo);
                }
                remaining
            }
            None => 0,
        };
        if remaining == 0 && self.dirty.remove(repo) {
            cleanup_bare_repository(repo);
        }
    }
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
            receives: Arc::default(),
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

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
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
        self.stop.store(true, Ordering::Release);
        let _ = self.join();
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn accept(listener: TcpListener, state: &Arc<State>) -> io::Result<()> {
    accept_with(|| listener.accept(), state)
}

fn accept_with(
    mut accept_fn: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    state: &Arc<State>,
) -> io::Result<()> {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    let pre_auth_connections = Arc::new(AtomicUsize::new(0));
    let mut backoff = AcceptBackoff::default();
    let result = loop {
        workers.retain(|worker| !worker.is_finished());
        if state.stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if workers.len() >= MAX_CONNECTIONS
            || pre_auth_connections.load(Ordering::Relaxed) >= MAX_PRE_AUTH_CONNECTIONS
        {
            thread::park_timeout(POLL);
            continue;
        }
        match accept_fn() {
            Ok((stream, peer)) => {
                backoff.reset();
                if state.addr.ip().is_loopback() && !peer.ip().is_loopback() {
                    continue;
                }
                let state = Arc::clone(state);
                pre_auth_connections.fetch_add(1, Ordering::Relaxed);
                let permit = PreAuthPermit(Arc::clone(&pre_auth_connections));
                match thread::Builder::new().spawn(move || serve(stream, peer, &state, permit)) {
                    Ok(worker) => workers.push(worker),
                    Err(_) => backoff.wait(),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                backoff.reset();
                thread::park_timeout(POLL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if is_transient_accept_error(&error) => backoff.wait(),
            Err(error) => break Err(error),
        }
    };
    state.stop.store(true, Ordering::Release);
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

struct Transfer {
    child: Mutex<Option<Child>>,
    cancelled: AtomicBool,
    #[cfg(unix)]
    grace_period: Duration,
    receive_repo: Mutex<Option<(PathBuf, Arc<Mutex<ReceiveTracker>>)>>,
}

impl Default for Transfer {
    fn default() -> Self {
        Self {
            child: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            #[cfg(unix)]
            grace_period: CANCEL_GRACE_PERIOD,
            receive_repo: Mutex::new(None),
        }
    }
}

impl Transfer {
    fn begin_receive(&self, repo: PathBuf, tracker: Arc<Mutex<ReceiveTracker>>) {
        tracker.lock().unwrap().enter(&repo);
        *self.receive_repo.lock().unwrap() = Some((repo, tracker));
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            let pid = {
                let mut slot = self.child.lock().unwrap();
                let Some(child) = slot.as_mut() else {
                    return;
                };
                if matches!(child.try_wait(), Ok(Some(_))) {
                    slot.take();
                    return;
                }
                match std::ffi::c_int::try_from(child.id()) {
                    Ok(pid) if pid > 0 => pid,
                    _ => {
                        let _ = child.kill();
                        return;
                    }
                }
            };
            // SAFETY: `pid` is a positive PID owned by our unreaped `Child` process.
            let _ = unsafe { kill(pid, SIGTERM) };
            let deadline = Instant::now() + self.grace_period;
            loop {
                {
                    let mut slot = self.child.lock().unwrap();
                    let Some(child) = slot.as_mut() else {
                        return;
                    };
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        slot.take();
                        return;
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        return;
                    }
                }
                thread::park_timeout(POLL);
            }
        }
        #[cfg(not(unix))]
        {
            if let Some(child) = self.child.lock().unwrap().as_mut() {
                let _ = child.kill();
            }
        }
    }

    fn start(&self, mut command: Command) -> http::Result<std::process::ChildStdout> {
        let mut slot = self.child.lock().unwrap();
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Fault(408));
        }
        let mut child = command.spawn().map_err(|_| Fault(500))?;
        let stdout = child.stdout.take().expect("Git stdout is piped");
        *slot = Some(child);
        Ok(stdout)
    }

    fn finish(&self) -> http::Result<()> {
        if self.wait()?.success() {
            Ok(())
        } else {
            Err(Fault(500))
        }
    }

    fn wait(&self) -> http::Result<ExitStatus> {
        loop {
            {
                let mut child = self.child.lock().unwrap();
                let Some(proc) = child.as_mut() else {
                    return Err(Fault(408));
                };
                if let Some(status) = proc.try_wait().map_err(|_| Fault(500))? {
                    child.take();
                    return Ok(status);
                }
            }
            thread::park_timeout(POLL);
        }
    }

    fn reap(&self) {
        let aborted =
            self.cancelled.load(Ordering::Acquire) || self.child.lock().unwrap().is_some();
        if aborted {
            self.cancel();
            if let Some(mut child) = self.child.lock().unwrap().take() {
                let _ = child.wait();
            }
        }
        if let Some((repo, tracker)) = self.receive_repo.lock().unwrap().take() {
            tracker.lock().unwrap().leave(&repo, aborted);
        }
    }
}

fn cleanup_bare_repository(repo: &Path) {
    let objects = repo.join("objects");
    if let Ok(entries) = fs::read_dir(&objects) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("incoming-"))
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    sweep_lock_files(repo);
}

fn sweep_lock_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            sweep_lock_files(&entry.path());
        } else if kind.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".lock"))
        {
            let _ = fs::remove_file(entry.path());
        }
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
                .ok_or(Fault(503))?;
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
    assert!(matches!(second.reserve(1), Err(Fault(503))));
    drop(reservation());
    assert!(matches!(second.reserve(1), Err(Fault(503))));
    drop(first);
    second.reserve(80).unwrap();
    drop(second);
    assert_eq!(total.load(Ordering::Relaxed), 0);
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
    };
    let timeout = Duration::from_millis(state.config.limits.io_timeout_ms);
    let mut staging = StagingReservation {
        total: &state.staged_bytes,
        limit: state.config.limits.max_request_body_bytes,
        reserved: 0,
    };
    let transfer = Transfer::default();
    if let Ok(interrupt) = socket.try_clone() {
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
            if let Ok(mut stream) =
                Stream::open(socket, state.config.tls.as_ref(), start, duration, timeout)
            {
                let result = handle(
                    &mut stream,
                    state,
                    transfer,
                    &mut entry,
                    permit,
                    &mut staging,
                );
                if let Err(Fault(status)) = result {
                    if entry.status == 0 {
                        entry.status = status;
                        let _ = stream.error(status);
                    }
                    entry.outcome = if entry.status == 200 {
                        "interrupted"
                    } else {
                        "rejected"
                    };
                } else {
                    entry.outcome = "served";
                }
                stream.close();
            } else {
                entry.outcome = "tls_failed";
            }
            drop(done);
        });
        if transfer.cancelled.load(Ordering::Relaxed) {
            if entry.status == 0 {
                entry.status = 408;
            }
            entry.outcome = "cancelled";
        }
        transfer.reap();
    }
    drop(staging);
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
    let route = parse_git_http_route(&request.method, &request.target).ok_or(Fault(404))?;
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
        .ok_or(Fault(401))?;
    let scope = token.scope();
    entry.user = Some(scope.user);
    if scope.repo == repo {
        entry.repo = Some(scope.repo);
    }
    authorize_git_request(Some(&scope), repo, action, now_ms()).map_err(|_| Fault(403))?;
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
        let mut input = tempfile::tempfile().map_err(|_| Fault(500))?;
        body.copy(
            &mut buffered,
            limits.max_request_body_bytes,
            &mut entry.bytes_in,
            |bytes| {
                staging.reserve(bytes.len() as u64)?;
                input.write_all(bytes).map_err(|_| Fault(500))
            },
        )?;
        input.rewind().map_err(|_| Fault(500))?;
        command.stdin(Stdio::from(input));
        if action == GitAction::Write {
            check_receive_pack(&path, transfer)?;
        }
    }
    if action == GitAction::Write && !advertise {
        transfer.begin_receive(path.clone(), Arc::clone(&state.receives));
    }
    let mut stdout = transfer.start(command)?;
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
        count = stdout
            .read(&mut frame[payload.clone()])
            .map_err(|_| Fault(500))?;
    }
    transfer.finish()?;
    stream.end_chunks()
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
    fn accept_survives_simulated_transient_errors_without_stopping_state() {
        let root = std::env::temp_dir().join(format!("sup-git-accept-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State {
            addr,
            config: GitHttpConfig {
                bind: addr,
                repos_root: root.canonicalize().unwrap(),
                tls: None,
                limits: GitTransferLimits::default(),
                tokens: Arc::default(),
                access_log: None,
            },
            users: Mutex::default(),
            receives: Arc::default(),
            staged_bytes: AtomicU64::new(0),
            stop: Arc::clone(&stop),
        });

        let mut injected: Vec<io::Error> = vec![
            io::Error::new(io::ErrorKind::ConnectionAborted, "aborted"),
            io::Error::new(io::ErrorKind::ConnectionReset, "reset"),
            io::Error::new(io::ErrorKind::TimedOut, "timed out"),
        ];
        #[cfg(unix)]
        {
            injected.push(io::Error::from_raw_os_error(24)); // EMFILE
            injected.push(io::Error::from_raw_os_error(23)); // ENFILE
        }
        injected.reverse();

        let server_state = Arc::clone(&state);
        let handle = thread::spawn(move || {
            accept_with(
                || {
                    if let Some(err) = injected.pop() {
                        Err(err)
                    } else {
                        listener.accept()
                    }
                },
                &server_state,
            )
        });

        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            conn,
            "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {addr}\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        conn.read_to_string(&mut raw).unwrap();
        assert!(raw.starts_with("HTTP/1.1 401 "), "{raw}");
        assert!(!stop.load(Ordering::Acquire));

        stop.store(true, Ordering::Release);
        handle.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn transfer_cancel_sends_sigterm_before_escalating_to_sigkill() {
        use std::io::BufRead;

        // 1. Process traps SIGTERM and exits cleanly within grace period.
        let transfer = Transfer {
            grace_period: Duration::from_millis(500),
            ..Transfer::default()
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "trap 'echo caught-term; exit 0' TERM; echo ready; while :; do sleep 0.05; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let stdout = transfer.start(cmd).unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");

        transfer.cancel();
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert!(
            rest.contains("caught-term"),
            "expected process to handle SIGTERM cleanly, got: {rest:?}"
        );
        transfer.reap();

        // 2. Process ignores SIGTERM and must be escalated to SIGKILL after grace period.
        let transfer = Transfer {
            grace_period: Duration::from_millis(120),
            ..Transfer::default()
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "trap '' TERM; echo ready; while :; do sleep 0.05; done",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        let stdout = transfer.start(cmd).unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");

        let started = Instant::now();
        transfer.cancel();
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "cancel should wait for grace period before SIGKILL"
        );
        transfer.reap();
        assert!(transfer.child.lock().unwrap().is_none());
    }

    #[test]
    fn aborted_receive_cleans_quarantine_and_locks_without_disturbing_concurrent_push() {
        let root = std::env::temp_dir().join(format!("sup-git-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let repo = root.join("repo.git");
        let outside = root.join("outside.lock");
        let quarantine = repo.join("objects").join("incoming-123456");
        let refs_heads = repo.join("refs").join("heads");
        fs::create_dir_all(&quarantine).unwrap();
        fs::create_dir_all(&refs_heads).unwrap();
        fs::write(quarantine.join("tmp_pack"), b"partial").unwrap();
        fs::write(repo.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(repo.join("packed-refs.lock"), b"lock").unwrap();
        fs::write(
            refs_heads.join("main"),
            b"0000000000000000000000000000000000000000\n",
        )
        .unwrap();
        fs::write(refs_heads.join("main.lock"), b"lock").unwrap();
        fs::write(&outside, b"untouched").unwrap();

        let tracker = Arc::new(Mutex::new(ReceiveTracker::default()));
        let aborted = Transfer::default();
        let concurrent = Transfer::default();
        aborted.begin_receive(repo.clone(), Arc::clone(&tracker));
        concurrent.begin_receive(repo.clone(), Arc::clone(&tracker));

        // Abort first transfer while second is still active: nothing should be deleted yet.
        aborted.cancel();
        aborted.reap();
        assert!(
            quarantine.exists(),
            "must not delete quarantine during concurrent push"
        );
        assert!(refs_heads.join("main.lock").exists());
        assert!(repo.join("packed-refs.lock").exists());

        // Once the concurrent push finishes, deferred cleanup sweeps orphaned state.
        concurrent.reap();
        assert!(!quarantine.exists(), "quarantine dir should be removed");
        assert!(
            !refs_heads.join("main.lock").exists(),
            "ref lock should be removed"
        );
        assert!(
            !repo.join("packed-refs.lock").exists(),
            "packed-refs.lock should be removed"
        );
        assert!(refs_heads.join("main").exists(), "real ref must remain");
        assert!(
            outside.exists(),
            "cleanup must stay strictly scoped to bare repo"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
