mod http;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ctutils::CtEq;
use forge_core::account::AccountId;
use forge_core::git_http::{
    GitAccessLogEntry, GitAccessToken, GitAction, GitHttpRoute, GitTransferLimits,
    authorize_git_request, parse_git_http_route, validate_repo_path,
};
use forge_store::profile::Profile;
use forge_store::{NewActionLogEntry, SqliteStore};
use native_tls::{Identity, Protocol, TlsAcceptor};
use serde_json::{Value, json};

use self::http::{Fault, RESPONSE_OVERHEAD, RESPONSE_PAYLOAD, RESPONSE_PREFIX, Request, Stream};

const MAX_CONNECTIONS: usize = 64;
const MAX_PRE_AUTH_CONNECTIONS: usize = 16;
const POLL: Duration = Duration::from_millis(5);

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
    profile: String,
    account_id: AccountId,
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
        let profile = text(&mut fields, "profile")?;
        Profile::validate_name(&profile).map_err(|_| invalid("invalid Git token profile"))?;
        let account_id_raw = text(&mut fields, "account_id")?;
        let account_id = AccountId::parse(&account_id_raw)
            .ok_or_else(|| invalid("invalid Git token account_id"))?;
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
            profile,
            account_id,
            repo,
            secret,
            allowed_action,
            expires_at_ms,
        })
    }

    fn scope(&self) -> GitAccessToken<'_> {
        GitAccessToken {
            id: &self.id,
            profile: &self.profile,
            account_id: &self.account_id,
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
        let (account, secret) = if scheme.eq_ignore_ascii_case("basic") {
            decoded = STANDARD.decode(credential).ok()?;
            let (account, secret) = std::str::from_utf8(&decoded).ok()?.rsplit_once(':')?;
            (Some(AccountId::parse(account)?), secret)
        } else if scheme.eq_ignore_ascii_case("bearer") {
            (None, credential)
        } else {
            return None;
        };
        let mut found = None;
        for token in &self.0 {
            let matches = bool::from(secret.as_bytes().ct_eq(token.secret.as_bytes()));
            if matches
                && account
                    .as_ref()
                    .is_none_or(|account| token.account_id == *account)
            {
                found = Some(token);
            }
        }
        found
    }

    pub fn is_active_account(
        &self,
        store: &SqliteStore,
        account_id: &AccountId,
    ) -> Result<bool, forge_store::StoreError> {
        store.is_account_active(account_id)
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
            "profile": entry.profile,
            "account_id": entry.account_id.map(ToString::to_string),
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
    pub profile: String,
    pub db_path: PathBuf,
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
    config: GitHttpConfig,
    users: Mutex<HashMap<AccountId, usize>>,
    staged_bytes: AtomicU64,
    action_log_lock: Mutex<()>,
    action_seq: AtomicU64,
    stop: Arc<AtomicBool>,
}

impl GitHttpServer {
    pub fn bind(mut config: GitHttpConfig) -> io::Result<Self> {
        if config.tls.is_none() && !config.bind.ip().is_loopback() {
            return Err(invalid("Git HTTP requires TLS on non-loopback addresses"));
        }
        Profile::validate_name(&config.profile).map_err(|_| invalid("invalid Git profile name"))?;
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
        let profile_root = Profile::new(&config.repos_root, &config.profile)
            .map_err(|_| invalid("invalid Git profile name"))?
            .directory()
            .to_path_buf();
        if !profile_root.exists() {
            fs::create_dir_all(&profile_root)?;
        }
        let profile_root = profile_root.canonicalize()?;
        if !profile_root.is_dir() || !profile_root.starts_with(&config.repos_root) {
            return Err(invalid(
                "Git profile repository root escapes repository root",
            ));
        }
        config.repos_root = profile_root;
        drop(SqliteStore::open(&config.db_path).map_err(io::Error::other)?);
        let listener = TcpListener::bind(config.bind)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State {
            config,
            users: Mutex::default(),
            staged_bytes: AtomicU64::new(0),
            action_log_lock: Mutex::new(()),
            action_seq: AtomicU64::new(1),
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
    users: &'a Mutex<HashMap<AccountId, usize>>,
    account_id: &'a AccountId,
}

impl<'a> UserTransfer<'a> {
    fn acquire(state: &'a State, account_id: &'a AccountId) -> http::Result<Self> {
        let mut users = state.users.lock().unwrap();
        let count = users.entry(account_id.clone()).or_default();
        if *count >= state.config.limits.max_concurrent_per_user {
            return Err(Fault(429));
        }
        *count += 1;
        Ok(Self {
            users: &state.users,
            account_id,
        })
    }
}

impl Drop for UserTransfer<'_> {
    fn drop(&mut self) {
        let mut users = self.users.lock().unwrap();
        let count = users.get_mut(self.account_id).unwrap();
        *count -= 1;
        if *count == 0 {
            users.remove(self.account_id);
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
        self.cancelled.store(true, Ordering::Relaxed);
        if let Some(child) = self.child.lock().unwrap().as_mut() {
            let _ = child.kill();
        }
    }

    fn start(&self, mut command: Command) -> http::Result<std::process::ChildStdout> {
        let mut slot = self.child.lock().unwrap();
        if self.cancelled.load(Ordering::Relaxed) {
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
                if let Some(status) = child.as_mut().unwrap().try_wait().map_err(|_| Fault(500))? {
                    child.take();
                    return Ok(status);
                }
            }
            thread::park_timeout(POLL);
        }
    }

    fn reap(&self) {
        self.cancel();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.wait();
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
        profile: &state.config.profile,
        account_id: None,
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
    entry.account_id = Some(scope.account_id);
    if scope.repo == repo {
        entry.repo = Some(scope.repo);
    }
    let active = SqliteStore::open_readonly(&state.config.db_path)
        .and_then(|store| {
            state
                .config
                .tokens
                .is_active_account(&store, scope.account_id)
        })
        .map_err(|_| Fault(500))?;
    if !active {
        return Err(Fault(403));
    }
    authorize_git_request(
        Some(&scope),
        &state.config.profile,
        scope.account_id,
        repo,
        action,
        now_ms(),
    )
    .map_err(|_| Fault(403))?;
    buffered.get_mut().authenticated().map_err(Fault::io)?;
    drop(permit);
    let _permit = UserTransfer::acquire(state, scope.account_id)?;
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
        if !advertise && action == GitAction::Write {
            record_write_action_log(state, token, repo, entry.bytes_in)?;
        }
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
    if !advertise && action == GitAction::Write {
        record_write_action_log(state, token, repo, entry.bytes_in)?;
    }
    stream.end_chunks()
}

fn record_write_action_log(
    state: &State,
    token: &Token,
    repo: &str,
    bytes_in: u64,
) -> http::Result<()> {
    let _guard = state.action_log_lock.lock().unwrap();
    let seq = state.action_seq.fetch_add(1, Ordering::Relaxed);
    let timestamp_ms = now_ms();
    let account = token.account_id.to_string();
    let action_id = format!("git-http-write-{timestamp_ms}-{seq}");
    let detail = json!({
        "profile": state.config.profile,
        "account_id": account,
        "repo": repo,
        "service": GitAction::Write.service(),
        "bytes_in": bytes_in,
    })
    .to_string();
    let entry = NewActionLogEntry {
        action_id: action_id.clone(),
        idempotency_key: action_id,
        event_kind: "git_http_write".to_owned(),
        state: "confirmed".to_owned(),
        initiator: account.clone(),
        agent: None,
        executor: "git-http-server".to_owned(),
        account,
        grant_id: Some(token.id.clone()),
        detail,
        created_at_ms: i64::try_from(timestamp_ms).unwrap_or(i64::MAX),
    };
    let mut store = SqliteStore::open(&state.config.db_path).map_err(|_| Fault(500))?;
    store.append_action_log(&entry).map_err(|_| Fault(500))?;
    Ok(())
}

fn repository(profile_root: &Path, repo: &str) -> http::Result<PathBuf> {
    let path = profile_root.join(format!("{repo}.git"));
    let canonical = path.canonicalize().map_err(|_| Fault(404))?;
    if canonical != path
        || !canonical.starts_with(profile_root)
        || !canonical.join("HEAD").is_file()
        || !canonical.join("objects").is_dir()
        || !canonical.join("refs").is_dir()
    {
        return Err(Fault(404));
    }
    Ok(canonical)
}

fn repository_git(path: &Path) -> Command {
    let mut git = Command::new("git");
    git.env_clear();
    if let Some(path_var) = std::env::var_os("PATH") {
        git.env("PATH", path_var);
    }
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SYSTEMROOT") {
        git.env("SYSTEMROOT", system_root);
    }
    #[cfg(not(windows))]
    if let Some(home) = std::env::var_os("HOME") {
        git.env("HOME", home);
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
