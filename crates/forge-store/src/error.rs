//! Error types for Supremal storage.

use std::fmt;

use crate::roles::{Guarantee, StorageRole};

#[derive(Debug)]
pub enum StoreError {
    AutomationStopped,
    DispatchBusy,
    /// Another process or handle currently holds a conflicting storage lock.
    LockConflict {
        resource: String,
    },
    /// The stored schema version is newer than this program supports.
    UnsupportedSchemaVersion {
        found: u32,
        supported: u32,
    },
    /// The storage medium or configured capacity limit is full.
    DiskFull {
        message: String,
    },
    /// A numbered schema migration failed.
    MigrationFailed {
        version: u32,
        message: String,
    },
    /// Invalid input supplied by the caller.
    InvalidInput(String),
    /// Filesystem or transport I/O error.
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
            Self::LockConflict { resource } => write!(
                f,
                "storage lock conflict ({resource}): another handle currently holds the lock"
            ),
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                f,
                "storage schema version {found} is newer than this program supports (version {supported}); upgrade Supremal before opening it"
            ),
            Self::DiskFull { message } => {
                write!(f, "store cannot write because storage is full: {message}")
            }
            Self::MigrationFailed { version, message } => {
                write!(f, "failed to apply schema migration v{version}: {message}")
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

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
