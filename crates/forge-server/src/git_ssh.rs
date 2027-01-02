//! Embedded Rust SSH Git daemon wired to `forge_core::git_ssh` and `SqliteStore`.
//!
//! All async I/O and Tokio runtime state is isolated on a dedicated background
//! thread so synchronous `GitHttpServer` and `Server` loops remain unchanged.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_core::git_http::{GitAccessLogEntry, GitAction, GitTransferLimits};
use forge_core::git_ssh::{
    SshAuditEvent, SshChannelRequest, SshRefusal, authorize_ssh_request, is_host_key_active,
};
use forge_store::SqliteStore;
use forge_store::git_ssh::{HostKeyRecord, NewHostKey, SshKeyRecord};
use russh::keys::ssh_key::{self, HashAlg, LineEnding, PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as RusshConfig, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio::sync::{Notify, mpsc as tokio_mpsc};

use crate::git_http::AccessLogger;

/// Clock function returning current Unix epoch milliseconds.
pub type SshClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Configuration for [`GitSshServer`].
pub struct GitSshConfig {
    pub bind: SocketAddr,
    pub repos_root: PathBuf,
    pub db_path: PathBuf,
    /// Optional host key files to register in SQLite on startup if not already present.
    pub host_key_paths: Vec<PathBuf>,
    pub limits: GitTransferLimits,
    pub access_log: Option<AccessLogger>,
    /// Optional clock override for deterministic tests; defaults to wall clock.
    pub clock: Option<SshClock>,
}

/// Synchronous handle to the embedded SSH Git daemon.
pub struct GitSshServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown_notify: Arc<Notify>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

struct ServerState {
    repos_root: PathBuf,
    db_path: PathBuf,
    limits: GitTransferLimits,
    access_log: Option<AccessLogger>,
    clock: SshClock,
    stop: AtomicBool,
    user_transfers: Mutex<HashMap<String, usize>>,
}

/// Parse and validate an OpenSSH public key string, returning `(canonical_public_key, sha256_fingerprint)`.
///
/// Rejects private key material unconditionally.
pub fn parse_openssh_public_key(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("SSH public key must not be empty".into());
    }
    if trimmed.contains("PRIVATE KEY") {
        return Err("expected an SSH public key, not private key material".into());
    }
    let pk = PublicKey::from_openssh(trimmed)
        .map_err(|err| format!("invalid OpenSSH public key: {err}"))?;
    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    let canonical = pk
        .to_openssh()
        .map_err(|err| format!("could not encode OpenSSH public key: {err}"))?;
    Ok((canonical, fingerprint))
}

/// Load an existing OpenSSH private host key file and return `(algorithm, sha256_fingerprint)`.
pub fn inspect_host_key_file(path: &Path) -> io::Result<(String, String)> {
    let key = russh::keys::load_secret_key(path, None).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid host key {}: {err}", path.display()),
        )
    })?;
    let algorithm = key.algorithm().as_str().to_owned();
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    Ok((algorithm, fingerprint))
}

/// Generate a new Ed25519 OpenSSH private host key file at `path` and return `(algorithm, sha256_fingerprint)`.
pub fn generate_ed25519_host_key(path: &Path) -> io::Result<(String, String)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|err| io::Error::other(err.to_string()))?;
    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let private_key = PrivateKey::from(keypair);
    let pem = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|err| io::Error::other(format!("failed to serialize host key: {err}")))?;
    write_private_file(path, pem.as_bytes())?;
    let algorithm = private_key.algorithm().as_str().to_owned();
    let fingerprint = private_key.fingerprint(HashAlg::Sha256).to_string();
    Ok((algorithm, fingerprint))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)
    }
}

impl GitSshServer {
    /// Bind and start the embedded SSH Git daemon on a dedicated background runtime thread.
    pub fn bind(config: GitSshConfig) -> io::Result<Self> {
        let repos_root = fs::canonicalize(&config.repos_root)?;
        if !repos_root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Git SSH repos root must be a directory",
            ));
        }
        let clock: SshClock = config.clock.unwrap_or_else(|| Arc::new(now_ms));

        // Ensure SQLite database is initialized/migrated and host keys are registered.
        {
            let mut store = SqliteStore::open(&config.db_path).map_err(io::Error::other)?;
            let now = clock();
            for host_key_path in &config.host_key_paths {
                let canonical_key = fs::canonicalize(host_key_path)?;
                let (algorithm, fingerprint) = inspect_host_key_file(&canonical_key)?;
                if store
                    .get_ssh_host_key_by_fingerprint(&fingerprint)
                    .map_err(io::Error::other)?
                    .is_none()
                {
                    let key_path_str = canonical_key.to_string_lossy().into_owned();
                    store
                        .register_ssh_host_key(
                            NewHostKey {
                                id: None,
                                fingerprint: &fingerprint,
                                algorithm: &algorithm,
                                key_path: &key_path_str,
                                active_from_ms: 0,
                                retire_after_ms: None,
                            },
                            now,
                        )
                        .map_err(io::Error::other)?;
                }
            }
            // If no host keys exist in SQLite at all, generate a persistent Ed25519 host key
            // alongside the database so `sup serve --git --ssh-bind ... --db ...` works immediately.
            if store
                .list_ssh_host_keys()
                .map_err(io::Error::other)?
                .is_empty()
            {
                let default_key_path = default_host_key_path(&config.db_path);
                let (algorithm, fingerprint) = if default_key_path.is_file() {
                    inspect_host_key_file(&default_key_path)?
                } else {
                    generate_ed25519_host_key(&default_key_path)?
                };
                let key_path_str = default_key_path.to_string_lossy().into_owned();
                store
                    .register_ssh_host_key(
                        NewHostKey {
                            id: Some("default-ed25519"),
                            fingerprint: &fingerprint,
                            algorithm: &algorithm,
                            key_path: &key_path_str,
                            active_from_ms: 0,
                            retire_after_ms: None,
                        },
                        now,
                    )
                    .map_err(io::Error::other)?;
            }
        }

        let state = Arc::new(ServerState {
            repos_root,
            db_path: config.db_path,
            limits: config.limits,
            access_log: config.access_log,
            clock,
            stop: AtomicBool::new(false),
            user_transfers: Mutex::new(HashMap::new()),
        });
        let shutdown_notify = Arc::new(Notify::new());
        let (tx, rx) = mpsc::channel::<io::Result<SocketAddr>>();
        let bind_addr = config.bind;

        let thread = {
            let state = Arc::clone(&state);
            let shutdown_notify = Arc::clone(&shutdown_notify);
            thread::Builder::new()
                .name("sup-git-ssh".into())
                .spawn(move || run_runtime(bind_addr, state, shutdown_notify, tx))?
        };

        let addr = rx
            .recv()
            .map_err(|_| io::Error::other("Git SSH server thread exited before binding"))??;

        Ok(Self {
            addr,
            state,
            shutdown_notify,
            thread: Some(thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Return the host keys active at `now_ms` according to `is_host_key_active`.
    pub fn active_host_keys_at(&self, now_ms: u64) -> io::Result<Vec<HostKeyRecord>> {
        let store = SqliteStore::open_readonly(&self.state.db_path).map_err(io::Error::other)?;
        store.active_ssh_host_keys(now_ms).map_err(io::Error::other)
    }

    pub fn wait(mut self) -> io::Result<()> {
        self.join()
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.state.stop.store(true, Ordering::Relaxed);
        self.shutdown_notify.notify_waiters();
        self.join()
    }

    fn join(&mut self) -> io::Result<()> {
        self.thread.take().map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| io::Error::other("Git SSH server thread panicked"))?
        })
    }
}

impl Drop for GitSshServer {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Relaxed);
        self.shutdown_notify.notify_waiters();
        let _ = self.join();
    }
}

fn default_host_key_path(db_path: &Path) -> PathBuf {
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db_path.with_file_name(format!("{file_name}.ssh_host_ed25519_key"))
}

fn run_runtime(
    bind_addr: SocketAddr,
    state: Arc<ServerState>,
    shutdown_notify: Arc<Notify>,
    ready_tx: mpsc::Sender<io::Result<SocketAddr>>,
) -> io::Result<()> {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = ready_tx.send(Err(io::Error::other(err.to_string())));
            return Err(err);
        }
    };

    runtime.block_on(async move {
        let listener = match TcpListener::bind(bind_addr).await {
            Ok(listener) => listener,
            Err(err) => {
                let _ = ready_tx.send(Err(err));
                return Ok(());
            }
        };
        let local_addr = match listener.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                let _ = ready_tx.send(Err(err));
                return Ok(());
            }
        };
        let _ = ready_tx.send(Ok(local_addr));

        loop {
            if state.stop.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let now = (state.clock)();
                        let Ok(keys) = load_active_host_keys(&state.db_path, now) else {
                            return;
                        };
                        if keys.is_empty() {
                            return;
                        }
                        let mut methods = MethodSet::empty();
                        methods.push(MethodKind::PublicKey);
                        let mut cfg = RusshConfig::default();
                        cfg.methods = methods;
                        cfg.auth_rejection_time = Duration::from_millis(50);
                        cfg.auth_rejection_time_initial = Some(Duration::from_millis(0));
                        cfg.inactivity_timeout = Some(Duration::from_millis(
                            state.limits.max_transfer_duration_ms.max(30_000),
                        ));
                        cfg.keys = keys;
                        cfg.preferred.kex = russh::Preferred::DEFAULT.kex;
                        let handler = SshConnectionHandler::new(state, peer);
                        let _ = russh::server::run_stream(Arc::new(cfg), stream, handler).await;
                    });
                }
            }
        }
        Ok(())
    })
}

fn load_active_host_keys(db_path: &Path, now_ms: u64) -> io::Result<Vec<PrivateKey>> {
    let store = SqliteStore::open_readonly(db_path).map_err(io::Error::other)?;
    let records = store.list_ssh_host_keys().map_err(io::Error::other)?;
    let mut keys = Vec::new();
    for record in records {
        if !is_host_key_active(&record.as_core(), now_ms) {
            continue;
        }
        if let Ok(key) = russh::keys::load_secret_key(&record.key_path, None) {
            keys.push(key);
        }
    }
    Ok(keys)
}

struct ActiveChannel {
    stdin_tx: Option<tokio_mpsc::Sender<Vec<u8>>>,
    bytes_in: u64,
    max_bytes_in: u64,
}

struct SshAccessSummary<'a> {
    user: Option<&'a str>,
    repo: Option<&'a str>,
    action: Option<GitAction>,
    status: u16,
    duration_ms: u64,
    outcome: &'static str,
    now_ms: u64,
}

struct SshConnectionHandler {
    state: Arc<ServerState>,
    peer: SocketAddr,
    authenticated_key_id: Option<String>,
    git_protocol: Option<String>,
    channels: HashMap<ChannelId, ActiveChannel>,
}

impl SshConnectionHandler {
    fn new(state: Arc<ServerState>, peer: SocketAddr) -> Self {
        Self {
            state,
            peer,
            authenticated_key_id: None,
            git_protocol: None,
            channels: HashMap::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        (self.state.clock)()
    }

    fn load_authenticated_key(&self) -> Option<SshKeyRecord> {
        let key_id = self.authenticated_key_id.as_deref()?;
        let store = SqliteStore::open_readonly(&self.state.db_path).ok()?;
        store.get_ssh_key(key_id).ok().flatten()
    }

    fn record_audit(&self, event: &SshAuditEvent<'_>, now_ms: u64) {
        let peer = self.peer.to_string();
        let _ =
            SqliteStore::record_ssh_audit_event_at(&self.state.db_path, event, Some(&peer), now_ms);
    }

    fn emit_access_log(&self, summary: SshAccessSummary<'_>) {
        if let Some(log) = &self.state.access_log {
            let peer = self.peer.to_string();
            let entry = GitAccessLogEntry {
                timestamp_ms: summary.now_ms,
                remote_addr: &peer,
                user: summary.user,
                repo: summary.repo,
                service: summary.action.map(GitAction::service),
                method: Some("SSH"),
                path: summary.action.map(|a| match a {
                    GitAction::Read => "/:repo/git-upload-pack",
                    GitAction::Write => "/:repo/git-receive-pack",
                }),
                status: summary.status,
                bytes_in: 0,
                bytes_out: 0,
                duration_ms: summary.duration_ms,
                outcome: summary.outcome,
            };
            log(&entry);
        }
    }

    fn check_publickey(
        &self,
        pk: &PublicKey,
        record_refusal: bool,
    ) -> Result<SshKeyRecord, SshRefusal> {
        let now = self.now_ms();
        let fp = pk.fingerprint(HashAlg::Sha256).to_string();
        let store =
            SqliteStore::open_readonly(&self.state.db_path).map_err(|_| SshRefusal::KeyUnknown)?;
        let Some(record) = store
            .get_ssh_key_by_fingerprint(&fp)
            .map_err(|_| SshRefusal::KeyUnknown)?
        else {
            if record_refusal {
                self.record_audit(
                    &SshAuditEvent {
                        key_id: None,
                        actor: None,
                        repo: None,
                        action: None,
                        allowed: false,
                        refusal: Some(SshRefusal::KeyUnknown),
                    },
                    now,
                );
            }
            return Err(SshRefusal::KeyUnknown);
        };
        if record.revoked_at_ms.is_some() {
            if record_refusal {
                self.record_audit(
                    &SshAuditEvent {
                        key_id: Some(&record.id),
                        actor: Some(&record.owner),
                        repo: None,
                        action: None,
                        allowed: false,
                        refusal: Some(SshRefusal::KeyRevoked),
                    },
                    now,
                );
            }
            return Err(SshRefusal::KeyRevoked);
        }
        if let Some(exp) = record.expires_at_ms
            && exp <= now
        {
            if record_refusal {
                self.record_audit(
                    &SshAuditEvent {
                        key_id: Some(&record.id),
                        actor: Some(&record.owner),
                        repo: None,
                        action: None,
                        allowed: false,
                        refusal: Some(SshRefusal::KeyExpired),
                    },
                    now,
                );
            }
            return Err(SshRefusal::KeyExpired);
        }
        Ok(record)
    }

    fn refuse_non_exec(&self, request: SshChannelRequest<'_>) -> SshRefusal {
        let now = self.now_ms();
        let key_record = self.load_authenticated_key();
        let repo_refs: Vec<&str> = key_record
            .as_ref()
            .map(|r| r.allowed_repos.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let core_key = key_record.as_ref().map(|r| r.as_core(&repo_refs));
        let (res, audit) = authorize_ssh_request(core_key.as_ref(), request, now);
        self.record_audit(&audit, now);
        res.unwrap_err()
    }
}

struct UserTransferGuard {
    state: Arc<ServerState>,
    user: String,
}

impl UserTransferGuard {
    fn acquire(state: Arc<ServerState>, user: &str) -> Option<Self> {
        let mut guard = state
            .user_transfers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let active = guard.entry(user.to_owned()).or_insert(0);
        if *active >= state.limits.max_concurrent_per_user {
            return None;
        }
        *active += 1;
        Some(Self {
            state: Arc::clone(&state),
            user: user.to_owned(),
        })
    }
}

impl Drop for UserTransferGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .user_transfers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = guard.get_mut(&self.user) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                guard.remove(&self.user);
            }
        }
    }
}

impl Handler for SshConnectionHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.check_publickey(offer.public_key, true) {
            Ok(_) => Ok(Auth::Accept),
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match self.check_publickey(key.public_key, true) {
            Ok(record) => {
                self.authenticated_key_id = Some(record.id);
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        // Dropping `reply` rejects the forwarding channel.
        Ok(())
    }

    async fn channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        _reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        _reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        Ok(false)
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let _ = self.refuse_non_exec(SshChannelRequest::Forwarding);
        Ok(false)
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let reason = self.refuse_non_exec(SshChannelRequest::Forwarding);
        let _ = session.extended_data(channel, 1, format!("{}\n", reason.as_str()));
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if variable_name == "GIT_PROTOCOL"
            && variable_value.len() <= 128
            && variable_value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b':' | b'-' | b'_' | b'.'))
        {
            self.git_protocol = Some(variable_value.to_owned());
            let _ = session.channel_success(channel);
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let reason = self.refuse_non_exec(SshChannelRequest::Shell);
        let _ = session.extended_data(channel, 1, format!("{}\n", reason.as_str()));
        let _ = session.exit_status_request(channel, 1);
        let _ = session.channel_failure(channel);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let reason = self.refuse_non_exec(SshChannelRequest::Subsystem(name));
        let _ = session.extended_data(channel, 1, format!("{}\n", reason.as_str()));
        let _ = session.exit_status_request(channel, 1);
        let _ = session.channel_failure(channel);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let now = self.now_ms();
        let started = Instant::now();

        // Always re-read key state from SQLite on every exec request so revoked or
        // expired keys stop working immediately even on already-open connections.
        let key_record = self.load_authenticated_key();
        let repo_refs: Vec<&str> = key_record
            .as_ref()
            .map(|r| r.allowed_repos.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let core_key = key_record.as_ref().map(|r| r.as_core(&repo_refs));

        let raw_cmd = match std::str::from_utf8(data) {
            Ok(cmd) => cmd,
            Err(_) => {
                let (_, audit) =
                    authorize_ssh_request(core_key.as_ref(), SshChannelRequest::Exec(""), now);
                self.record_audit(&audit, now);
                let _ = session.channel_success(channel);
                let _ = session.extended_data(
                    channel,
                    1,
                    format!("fatal: {}\n", SshRefusal::CommandDisallowed.as_str()),
                );
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                return Ok(());
            }
        };

        let (auth_result, audit) =
            authorize_ssh_request(core_key.as_ref(), SshChannelRequest::Exec(raw_cmd), now);
        self.record_audit(&audit, now);

        let git_cmd = match auth_result {
            Ok(cmd) => cmd,
            Err(reason) => {
                self.emit_access_log(SshAccessSummary {
                    user: audit.actor,
                    repo: audit.repo,
                    action: audit.action,
                    status: 403,
                    duration_ms: millis(started.elapsed()),
                    outcome: "rejected",
                    now_ms: now,
                });
                let _ = session.channel_success(channel);
                let _ = session.extended_data(channel, 1, format!("fatal: {}\n", reason.as_str()));
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                return Ok(());
            }
        };

        let key_record = key_record
            .as_ref()
            .expect("authorized request has key record");
        let _ = SqliteStore::record_ssh_key_used_at(&self.state.db_path, &key_record.id, now);

        let Some(transfer_guard) =
            UserTransferGuard::acquire(Arc::clone(&self.state), &key_record.owner)
        else {
            self.emit_access_log(SshAccessSummary {
                user: Some(&key_record.owner),
                repo: Some(git_cmd.repo),
                action: Some(git_cmd.action),
                status: 429,
                duration_ms: millis(started.elapsed()),
                outcome: "rate_limited",
                now_ms: now,
            });
            let _ = session.channel_success(channel);
            let _ = session.extended_data(
                channel,
                1,
                "fatal: too many concurrent transfers for user\n",
            );
            let _ = session.exit_status_request(channel, 1);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        };

        let repo_path = match resolve_bare_repository(&self.state.repos_root, git_cmd.repo) {
            Ok(path) => path,
            Err(msg) => {
                drop(transfer_guard);
                self.emit_access_log(SshAccessSummary {
                    user: Some(&key_record.owner),
                    repo: Some(git_cmd.repo),
                    action: Some(git_cmd.action),
                    status: 404,
                    duration_ms: millis(started.elapsed()),
                    outcome: "not_found",
                    now_ms: now,
                });
                let _ = session.channel_success(channel);
                let _ = session.extended_data(channel, 1, format!("fatal: {msg}\n"));
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                return Ok(());
            }
        };

        let mut command = build_git_ssh_command(
            &repo_path,
            git_cmd.action,
            self.git_protocol.as_deref(),
            &self.state.limits,
        );
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                drop(transfer_guard);
                let _ = session.channel_success(channel);
                let _ = session.extended_data(
                    channel,
                    1,
                    format!("fatal: failed to start git: {err}\n"),
                );
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                return Ok(());
            }
        };

        let Some(mut child_stdin) = child.stdin.take() else {
            let _ = child.kill().await;
            return Ok(());
        };
        let Some(mut child_stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return Ok(());
        };
        let Some(mut child_stderr) = child.stderr.take() else {
            let _ = child.kill().await;
            return Ok(());
        };

        let _ = session.channel_success(channel);

        let (stdin_tx, mut stdin_rx) = tokio_mpsc::channel::<Vec<u8>>(32);
        self.channels.insert(
            channel,
            ActiveChannel {
                stdin_tx: Some(stdin_tx),
                bytes_in: 0,
                max_bytes_in: self.state.limits.max_request_body_bytes,
            },
        );

        let handle = session.handle();
        let state = Arc::clone(&self.state);
        let peer = self.peer.to_string();
        let owner = key_record.owner.clone();
        let repo_owned = git_cmd.repo.to_owned();
        let action = git_cmd.action;
        let max_duration = Duration::from_millis(self.state.limits.max_transfer_duration_ms);

        tokio::spawn(async move {
            let _guard = transfer_guard;
            let bytes_in = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let bytes_out = Arc::new(std::sync::atomic::AtomicU64::new(0));

            let stdin_bytes = Arc::clone(&bytes_in);
            let stdin_task = tokio::spawn(async move {
                while let Some(chunk) = stdin_rx.recv().await {
                    stdin_bytes.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    if child_stdin.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = child_stdin.shutdown().await;
            });

            let stdout_handle = handle.clone();
            let stdout_bytes = Arc::clone(&bytes_out);
            let stdout_task = tokio::spawn(async move {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match child_stdout.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            stdout_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            if stdout_handle
                                .data(channel, buf[..n].to_vec())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });

            let stderr_handle = handle.clone();
            let stderr_task = tokio::spawn(async move {
                let mut buf = [0u8; 4 * 1024];
                loop {
                    match child_stderr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = stderr_handle
                                .extended_data(channel, 1, buf[..n].to_vec())
                                .await;
                        }
                    }
                }
            });

            let (exit_code, outcome) = match tokio::time::timeout(max_duration, child.wait()).await
            {
                Ok(Ok(status)) => {
                    let code = status.code().unwrap_or(1) as u32;
                    let outcome = if code == 0 { "served" } else { "failed" };
                    (code, outcome)
                }
                Ok(Err(_)) => (1, "failed"),
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    let _ = handle
                        .extended_data(channel, 1, "fatal: transfer timed out\n")
                        .await;
                    (124, "cancelled")
                }
            };

            stdin_task.abort();
            let _ = stdout_task.await;
            let _ = stderr_task.await;

            let _ = handle.exit_status_request(channel, exit_code).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;

            if let Some(log) = &state.access_log {
                let entry = GitAccessLogEntry {
                    timestamp_ms: (state.clock)(),
                    remote_addr: &peer,
                    user: Some(&owner),
                    repo: Some(&repo_owned),
                    service: Some(action.service()),
                    method: Some("SSH"),
                    path: Some(match action {
                        GitAction::Read => "/:repo/git-upload-pack",
                        GitAction::Write => "/:repo/git-receive-pack",
                    }),
                    status: if exit_code == 0 { 200 } else { 500 },
                    bytes_in: bytes_in.load(Ordering::Relaxed),
                    bytes_out: bytes_out.load(Ordering::Relaxed),
                    duration_ms: millis(started.elapsed()),
                    outcome,
                };
                log(&entry);
            }
        });

        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut exceeded = false;
        if let Some(active) = self.channels.get_mut(&channel) {
            active.bytes_in = active.bytes_in.saturating_add(data.len() as u64);
            if active.bytes_in > active.max_bytes_in {
                active.stdin_tx = None;
                exceeded = true;
            } else if let Some(tx) = &active.stdin_tx {
                let _ = tx.send(data.to_vec()).await;
            }
        }
        if exceeded {
            let _ = session.extended_data(
                channel,
                1,
                "fatal: transfer exceeded maximum request size\n",
            );
            let _ = session.exit_status_request(channel, 1);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            self.channels.remove(&channel);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(active) = self.channels.get_mut(&channel) {
            active.stdin_tx = None;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }
}

fn resolve_bare_repository(root: &Path, repo: &str) -> Result<PathBuf, &'static str> {
    let mut path = root.to_path_buf();
    let mut segments = repo.split('/').peekable();
    while let Some(seg) = segments.next() {
        if segments.peek().is_none() {
            path.push(format!("{seg}.git"));
        } else {
            path.push(seg);
        }
    }
    let canonical = path.canonicalize().map_err(|_| "repository not found")?;
    if canonical != path
        || !canonical.join("HEAD").is_file()
        || !canonical.join("objects").is_dir()
        || !canonical.join("refs").is_dir()
    {
        return Err("repository not found");
    }
    Ok(strip_verbatim_prefix(canonical))
}

#[cfg(windows)]
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path;
    };
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

#[cfg(not(windows))]
fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

fn build_git_ssh_command(
    path: &Path,
    action: GitAction,
    protocol: Option<&str>,
    limits: &GitTransferLimits,
) -> TokioCommand {
    let mut git = TokioCommand::new("git");
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            git.env_remove(name);
        }
    }
    let pack_memory = limits.max_memory_bytes / 2;
    git.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .current_dir(path)
        .args([
            "-c",
            &format!("pack.windowMemory={pack_memory}"),
            "-c",
            &format!("core.packedGitLimit={pack_memory}"),
            "-c",
            "pack.threads=1",
        ])
        .arg(action.service().trim_start_matches("git-"))
        .arg(".")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(protocol) = protocol {
        git.env("GIT_PROTOCOL", protocol);
    }
    git
}

fn millis(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for SSH key expiry, host-key rotation windows, and audit timestamps"
)]
fn now_ms() -> u64 {
    millis(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}
