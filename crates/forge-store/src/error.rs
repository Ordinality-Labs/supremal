//! Error types for Supremal's local SQLite store.

use std::fmt;
use std::path::PathBuf;

/// Errors returned by [`crate::SqliteStore`].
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
        found: u32,
        supported: u32,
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
    /// A compare-and-set check or uniqueness constraint failed.
    Conflict(String),
    /// The requested authoritative record does not exist.
    NotFound(String),
    /// Filesystem error (lock file, backup, or directory access).
    Io(std::io::Error),
    /// Underlying SQLite error.
    Sqlite(rusqlite::Error),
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
            Self::SchemaTooNew { found, supported } => write!(
                f,
                "database schema version {found} is newer than this program supports (version {supported}); upgrade Supremal before opening it"
            ),
            Self::DiskFull { message } => {
                write!(f, "store cannot write because disk is full: {message}")
            }
            Self::Migration { version, message } => {
                write!(f, "failed to apply migration v{version}: {message}")
            }
            Self::InvalidInput(message) => write!(f, "invalid store input: {message}"),
            Self::Conflict(message) => write!(f, "store conflict: {message}"),
            Self::NotFound(message) => write!(f, "record not found: {message}"),
            Self::Io(err) => write!(f, "store I/O error: {err}"),
            Self::Sqlite(err) => write!(f, "SQLite error: {err}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Sqlite(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(inner, msg) = &err
            && inner.code == rusqlite::ErrorCode::DiskFull
        {
            return Self::DiskFull {
                message: msg.clone().unwrap_or_else(|| inner.to_string()),
            };
        }
        Self::Sqlite(err)
    }
}
