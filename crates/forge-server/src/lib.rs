//! Local loopback HTTP `/api/v1` service, in-process worker supervisor,
//! read-only stdio MCP server, web UI, claims, and background service state.

pub mod api;
pub mod claims;
pub mod discovery;
pub mod events;
pub mod git_http;
pub mod hosted_repo;
pub mod http;
pub mod mcp;
pub mod packet;
pub mod service;
pub mod supervisor;
pub mod views;
pub mod web;
pub mod why;

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use forge_store::{SqliteStore, StoreError};

pub use discovery::{
    ServerDescriptor, descriptor_path_for, generate_session_token, read_descriptor,
    remove_descriptor, write_descriptor,
};
pub use events::{EventStream, ServerEvent};
pub use http::{ClientError, HttpStopRequest, HttpStopResponse, send_emergency_stop};
pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, handle_jsonrpc_line, serve_stdio, untrusted_json,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};
pub use supervisor::{CancellationToken, SupervisorStopReport, WorkerGuard, WorkerSupervisor};

/// Configuration for starting a local [`ForgeServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub db_path: PathBuf,
    pub port: u16,
    pub grace_timeout: Duration,
}

impl ServerConfig {
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            port: 0,
            grace_timeout: Duration::from_secs(2),
        }
    }
}

/// Errors returned while starting a [`ForgeServer`].
#[derive(Debug)]
pub enum ServerError {
    Store(StoreError),
    Io(io::Error),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "server I/O error: {err}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<StoreError> for ServerError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<io::Error> for ServerError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Single-writer local HTTP service bound strictly to `127.0.0.1`.
pub struct ForgeServer;

impl ForgeServer {
    /// Open the local store under `WriterLock`, bind to loopback `127.0.0.1`,
    /// write the owner-only discovery descriptor, and start serving `/api/v1`.
    pub fn start(config: ServerConfig) -> Result<RunningServer, ServerError> {
        let store = SqliteStore::open(&config.db_path)?;
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], config.port));
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let token = generate_session_token();

        let descriptor = ServerDescriptor {
            version: 1,
            pid: std::process::id(),
            addr: addr.to_string(),
            token: token.clone(),
            db_path: config.db_path.display().to_string(),
        };
        let descriptor_path = write_descriptor(&config.db_path, &descriptor)?;

        let supervisor = Arc::new(WorkerSupervisor::new());
        let events = Arc::new(EventStream::new());
        let ctx = Arc::new(http::ServerContext {
            bound_port: addr.port(),
            token,
            grace_timeout: config.grace_timeout,
            store: Mutex::new(store),
            supervisor: Arc::clone(&supervisor),
            events: Arc::clone(&events),
            shutdown: AtomicBool::new(false),
        });

        let accept_ctx = Arc::clone(&ctx);
        let accept_thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if accept_ctx.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        let conn_ctx = Arc::clone(&accept_ctx);
                        thread::spawn(move || {
                            http::handle_connection(stream, conn_ctx);
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        Ok(RunningServer {
            addr,
            db_path: config.db_path,
            descriptor_path,
            ctx,
            accept_thread: Some(accept_thread),
        })
    }
}

/// Handle to a running local `forge-server` instance.
pub struct RunningServer {
    addr: SocketAddr,
    db_path: PathBuf,
    descriptor_path: PathBuf,
    ctx: Arc<http::ServerContext>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RunningServer {
    /// Loopback socket address the server is bound to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Path to the SQLite store owned by this server.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Path to the runtime discovery descriptor file.
    pub fn descriptor_path(&self) -> &Path {
        &self.descriptor_path
    }

    /// Access the in-process worker supervisor.
    pub fn supervisor(&self) -> Arc<WorkerSupervisor> {
        Arc::clone(&self.ctx.supervisor)
    }

    /// Access the `/api/v1/events` broadcaster.
    pub fn events(&self) -> Arc<EventStream> {
        Arc::clone(&self.ctx.events)
    }

    /// Shut down the server cleanly, removing the discovery descriptor and
    /// releasing the store's `WriterLock`.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.ctx.shutdown.store(true, Ordering::SeqCst);
        self.ctx.events.close();
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        remove_descriptor(&self.db_path);
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}
