//! Error types for Supremal storage.

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::migrations::CURRENT_SCHEMA_VERSION;
use crate::roles::{Guarantee, StorageRole};

#[derive(Debug)]
pub enum StoreError {
    AutomationStopped,
    DispatchBusy,
    /// Another process or handle currently holds the single-writer lock.
    WriterLocked {
        path: PathBuf,
    },
    /// The database file was created by a newer version of Supremal.
    SchemaTooNew {
        path: PathBuf,
        found: u32,
        supported: u32,
        observed_at_ms: i64,
    },
    /// The disk or configured database page limit is full.
    DiskFull {
        message: String,
    },
    /// A numbered schema migration failed.
    Migration {
        version: u32,
        message: String,
    },
    /// Invalid input supplied by the caller.
    InvalidInput(String),
    /// Filesystem error (lock file, backup, or directory access).
    Io(std::io::Error),
    Backend {
        backend: String,
        message: String,
    },
    MissingGuarantee {
        role: StorageRole,
        backend: String,
        guarantee: Guarantee,
    },
    UnknownBackend {
        role: StorageRole,
        backend: String,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AutomationStopped => {
                f.write_str("automation is stopped or its authorization was revoked")
            }
            Self::DispatchBusy => {
                f.write_str("a dispatch or automation control operation did not release its fence")
            }
            Self::WriterLocked { path } => write!(
                f,
                "store is locked by another writer ({}): only one writer is allowed at a time",
                path.display()
            ),
            Self::SchemaTooNew {
                path,
                found,
                supported,
                observed_at_ms,
            } => write!(
                f,
                "database {} has schema version {found}, which is newer than this program supports (version {supported}) (observed at {observed_at_ms}ms); upgrade Supremal before opening it",
                path.display()
            ),
            Self::DiskFull { message } => {
                write!(f, "store cannot write because disk is full: {message}")
            }
            Self::Migration { version, message } => {
                write!(f, "failed to apply migration v{version}: {message}")
            }
            Self::InvalidInput(message) => write!(f, "invalid store input: {message}"),
            Self::Io(err) => write!(f, "store I/O error: {err}"),
            Self::Backend { backend, message } => write!(f, "{backend} error: {message}"),
            Self::MissingGuarantee {
                role,
                backend,
                guarantee,
            } => write!(
                f,
                "backend {backend} for storage role {role} is missing guarantee {guarantee}"
            ),
            Self::UnknownBackend { role, backend } => {
                write!(f, "unknown backend {backend} for storage role {role}")
            }
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl StoreError {
    /// Construct a [`StoreError::SchemaTooNew`] error with the current wall-clock
    /// observation timestamp and [`CURRENT_SCHEMA_VERSION`].
    pub fn schema_too_new(path: impl Into<PathBuf>, found: u32) -> Self {
        Self::SchemaTooNew {
            path: path.into(),
            found,
            supported: CURRENT_SCHEMA_VERSION,
            observed_at_ms: observed_at_ms(),
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock observation timestamp for schema refusal errors"
)]
fn observed_at_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
