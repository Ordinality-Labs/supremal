//! Error types for Supremal storage.

use std::fmt;
use std::path::PathBuf;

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
    /// A write was rejected because the target account is disconnected.
    AccountDisconnected {
        provider: String,
        instance: String,
        account: String,
    },
    /// No account matched the supplied identifier.
    AccountNotFound {
        selector: String,
    },
    /// Multiple accounts matched an unqualified account identifier.
    AmbiguousAccount {
        selector: String,
        matches: Vec<String>,
    },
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
            Self::AccountDisconnected {
                provider,
                instance,
                account,
            } => write!(
                f,
                "account {provider}:{instance}:{account} is disconnected; refusing new writes"
            ),
            Self::AccountNotFound { selector } => {
                write!(f, "account not found: {selector}")
            }
            Self::AmbiguousAccount { selector, matches } => write!(
                f,
                "account selector '{selector}' is ambiguous; matches: {}",
                matches.join(", ")
            ),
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

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
