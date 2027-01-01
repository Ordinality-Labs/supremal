//! Backend-independent, destructive tests for disposable storage fixtures.
//!
//! Never run these suites against user data. Backend authors implement fixture
//! controls in their own test environment; role operations use the normal ports.

mod files;
mod indexes;
mod records;
pub use files::{FilesFixture, files_suite};
pub use indexes::{git_suite, relationships_suite, search_suite};
pub use records::{RecordsFixture, records_suite};

use crate::roles::{BackendDescriptor, Guarantee, StorageRole};
use crate::{StoreError, sha256_hex};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

pub const SUITE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendInfo {
    pub name: String,
    pub version: String,
    /// Describe effective settings, never credentials or connection strings.
    pub settings: Vec<String>,
}

/// An interruption the fixture must actually exercise, not merely acknowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    KillPrepared,
    KillDurable,
    DropConnection,
    StorageFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Check {
    name: &'static str,
    guarantee: Option<Guarantee>,
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    role: StorageRole,
    backend: BackendInfo,
    seed: u64,
    workload_digest: String,
    checks: Vec<Check>,
}

impl Report {
    fn new(role: StorageRole, backend: BackendInfo, seed: u64) -> Self {
        let workload_digest =
            sha256_hex(format!("storage-conformance-v{SUITE_VERSION}:{seed}:{role}").as_bytes());
        let valid =
            !backend.name.is_empty() && !backend.version.is_empty() && !backend.settings.is_empty();
        let mut report = Self {
            role,
            backend,
            seed,
            workload_digest,
            checks: Vec::new(),
        };
        report.check(
            "backend_metadata",
            None,
            ensure(valid, "backend version and effective settings are required"),
        );
        report
    }

    fn check(
        &mut self,
        name: &'static str,
        guarantee: Option<Guarantee>,
        result: Result<(), String>,
    ) {
        self.checks.push(Check {
            name,
            guarantee,
            error: result.err(),
        });
    }

    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.error.is_none())
            && self
                .role
                .required_guarantees()
                .iter()
                .all(|g| self.checks.iter().any(|c| c.guarantee == Some(*g)))
    }

    /// This report can admit only the backend and role it actually tested.
    /// The caller is a trusted test runner, not a provider-supplied JSON report.
    pub fn admit(
        &self,
        descriptor: BackendDescriptor,
        current: &BackendInfo,
    ) -> Result<(), StoreError> {
        descriptor.validate()?;
        if current != &self.backend
            || descriptor.role != self.role
            || descriptor.name != self.backend.name
            || !self.passed()
        {
            return Err(StoreError::InvalidInput(
                "storage conformance failed, is incomplete, or belongs to a different backend/role"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema":"supremal.storage-conformance.v1", "suite_version":SUITE_VERSION,
            "role":self.role.as_str(), "backend":{"name":self.backend.name,"version":self.backend.version,"settings":self.backend.settings},
            "seed":self.seed,"workload_digest":self.workload_digest,"passed":self.passed(),
            "checks":self.checks.iter().map(|c| json!({"name":c.name,"guarantee":c.guarantee.map(|g|g.to_string()),"passed":c.error.is_none(),"error":c.error})).collect::<Vec<_>>()
        })
    }
}

fn ensure(ok: bool, message: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn error(err: StoreError) -> String {
    // Provider errors can contain connection strings or query parameters.
    // A report needs the failing case and error category, never raw credentials.
    match err {
        StoreError::Io(err) => format!("storage I/O error ({:?})", err.kind()),
        StoreError::DiskFull { .. } => "storage full".into(),
        StoreError::LockConflict { .. } => "storage lock conflict".into(),
        StoreError::UnsupportedSchemaVersion { .. } => "unsupported storage schema".into(),
        StoreError::MigrationFailed { .. } => "storage migration failed".into(),
        StoreError::Backend { .. } => "backend operation failed".into(),
        _ => "storage operation refused".into(),
    }
}

struct Random(u64);
impl Random {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e3779b97f4a7c15)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}
