//! Backend-independent storage conformance suites for all six Supremal storage roles.
//!
//! This crate is intended exclusively for `[dev-dependencies]` and test harnesses so
//! production binaries never link conformance runners, fault injectors, or broken
//! adapter fixtures. Never run these suites against real user data.

mod files;
mod git_data;
mod indexes;
mod records;
mod secrets;

pub use files::{FilesFixture, files_suite};
pub use git_data::{GitDataFixture, git_data_suite};
pub use indexes::{RelationshipsFixture, SearchFixture, relationships_suite, search_suite};
pub use records::{RecordsFixture, records_suite};
pub use secrets::{SecretsFixture, secrets_suite};

use forge_store::roles::{BackendDescriptor, Guarantee, StorageRole};
use forge_store::{StoreError, sha256_hex};
use serde_json::{Value, json};

pub const SUITE_VERSION: u32 = 1;

/// Configuration for a deterministic conformance suite run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteConfig {
    /// Deterministic seed controlling randomized keys, payloads, and fault schedules.
    pub seed: u64,
}

impl SuiteConfig {
    pub const fn new(seed: u64) -> Self {
        Self { seed }
    }
}

/// Non-sensitive metadata identifying the storage backend and effective settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendInfo {
    pub name: String,
    pub version: String,
    /// Describe effective settings, never credentials or connection strings.
    pub settings: Vec<String>,
}

/// Fault classes exercised by role conformance fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// Writer process or transaction killed after staging/prepare, before durable commit.
    KillPrepared,
    /// Writer killed after durable commit, losing the reply to the caller.
    KillDurable,
    /// Connection or file handle dropped mid-operation.
    DropConnection,
    /// Storage reports out-of-space / disk-full condition.
    StorageFull,
    /// Wall clock jumps backward or forward abruptly.
    ClockSkew,
    /// Export/snapshot, wipe or replace storage, and restore round-trip.
    ExportRestore,
}

impl FaultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KillPrepared => "kill_prepared",
            Self::KillDurable => "kill_durable",
            Self::DropConnection => "drop_connection",
            Self::StorageFull => "storage_full",
            Self::ClockSkew => "clock_skew",
            Self::ExportRestore => "export_restore",
        }
    }
}

/// Result returned by an optional fault-injection hook on a role fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The fixture actually exercised the requested fault boundary.
    Exercised,
    /// The fixture does not implement this optional fault hook.
    Skipped,
}

/// Recorded execution status for a fault scenario in a conformance report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultStatus {
    Passed,
    Failed,
    Skipped,
}

impl FaultStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub name: &'static str,
    pub guarantee: Option<Guarantee>,
    pub fault: Option<FaultKind>,
    pub passed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuaranteeOutcome {
    pub guarantee: Guarantee,
    pub passed: bool,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultScenarioResult {
    pub scenario: &'static str,
    pub fault: FaultKind,
    pub status: FaultStatus,
    pub diagnostic: Option<String>,
}

/// Machine-readable outcome of running a storage conformance suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    role: StorageRole,
    backend: BackendInfo,
    seed: u64,
    workload_digest: String,
    schedule: Vec<String>,
    checks: Vec<CheckResult>,
    fault_scenarios: Vec<FaultScenarioResult>,
}

impl Report {
    pub(crate) fn new(role: StorageRole, backend: BackendInfo, seed: u64) -> Self {
        let workload_digest =
            sha256_hex(format!("storage-conformance-v{SUITE_VERSION}:{seed}:{role}").as_bytes());
        let valid =
            !backend.name.is_empty() && !backend.version.is_empty() && !backend.settings.is_empty();
        let mut report = Self {
            role,
            backend,
            seed,
            workload_digest,
            schedule: Vec::new(),
            checks: Vec::new(),
            fault_scenarios: Vec::new(),
        };
        report.record_check(
            "backend_metadata",
            None,
            None,
            ensure(valid, "backend version and effective settings are required"),
        );
        report
    }

    pub(crate) fn set_workload_digest(&mut self, digest: String) {
        self.workload_digest = digest;
    }

    pub(crate) fn push_schedule(&mut self, step: impl Into<String>) {
        self.schedule.push(step.into());
    }

    pub(crate) fn record_check(
        &mut self,
        name: &'static str,
        guarantee: Option<Guarantee>,
        fault: Option<FaultKind>,
        result: Result<(), String>,
    ) {
        let passed = result.is_ok();
        self.checks.push(CheckResult {
            name,
            guarantee,
            fault,
            passed,
            error: result.err(),
        });
    }

    pub(crate) fn record_fault(
        &mut self,
        scenario: &'static str,
        fault: FaultKind,
        guarantee: Option<Guarantee>,
        outcome: Result<FaultOutcome, String>,
    ) {
        match outcome {
            Ok(FaultOutcome::Exercised) => {
                self.fault_scenarios.push(FaultScenarioResult {
                    scenario,
                    fault,
                    status: FaultStatus::Passed,
                    diagnostic: None,
                });
                self.checks.push(CheckResult {
                    name: scenario,
                    guarantee,
                    fault: Some(fault),
                    passed: true,
                    error: None,
                });
            }
            Ok(FaultOutcome::Skipped) => {
                self.fault_scenarios.push(FaultScenarioResult {
                    scenario,
                    fault,
                    status: FaultStatus::Skipped,
                    diagnostic: None,
                });
            }
            Err(message) => {
                self.fault_scenarios.push(FaultScenarioResult {
                    scenario,
                    fault,
                    status: FaultStatus::Failed,
                    diagnostic: Some(message.clone()),
                });
                self.checks.push(CheckResult {
                    name: scenario,
                    guarantee,
                    fault: Some(fault),
                    passed: false,
                    error: Some(message),
                });
            }
        }
    }

    pub(crate) fn has_failure(&self) -> bool {
        self.checks.iter().any(|check| !check.passed)
    }

    pub fn role(&self) -> StorageRole {
        self.role
    }

    pub fn backend(&self) -> &BackendInfo {
        &self.backend
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    pub fn workload_digest(&self) -> &str {
        &self.workload_digest
    }

    pub fn schedule(&self) -> &[String] {
        &self.schedule
    }

    pub fn checks(&self) -> &[CheckResult] {
        &self.checks
    }

    pub fn fault_scenarios(&self) -> &[FaultScenarioResult] {
        &self.fault_scenarios
    }

    pub fn guarantee_outcomes(&self) -> Vec<GuaranteeOutcome> {
        self.role
            .required_guarantees()
            .iter()
            .copied()
            .map(|guarantee| {
                let matching: Vec<&CheckResult> = self
                    .checks
                    .iter()
                    .filter(|check| check.guarantee == Some(guarantee))
                    .collect();
                let diagnostics: Vec<String> = matching
                    .iter()
                    .filter_map(|check| check.error.clone())
                    .collect();
                let passed = !matching.is_empty() && diagnostics.is_empty();
                GuaranteeOutcome {
                    guarantee,
                    passed,
                    diagnostics,
                }
            })
            .collect()
    }

    pub fn diagnostics(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter_map(|check| {
                check
                    .error
                    .as_ref()
                    .map(|err| format!("{}: {err}", check.name))
            })
            .collect()
    }

    /// True when every executed check passed and every required guarantee for the role was verified.
    pub fn passed(&self) -> bool {
        !self.has_failure()
            && self
                .guarantee_outcomes()
                .iter()
                .all(|outcome| outcome.passed)
    }

    /// True when every scheduled fault scenario was exercised and passed (none skipped or failed).
    pub fn all_faults_exercised(&self) -> bool {
        !self.fault_scenarios.is_empty()
            && self
                .fault_scenarios
                .iter()
                .all(|scenario| scenario.status == FaultStatus::Passed)
    }

    /// Admit a backend only if this report actually tested the matching role, backend,
    /// and settings, passed every required guarantee, and (for authoritative roles)
    /// exercised every required fault scenario.
    pub fn admit(
        &self,
        descriptor: BackendDescriptor,
        current: &BackendInfo,
    ) -> Result<(), StoreError> {
        descriptor.validate()?;
        let faults_ok = !self.role.authoritative() || self.all_faults_exercised();
        if current != &self.backend
            || descriptor.role != self.role
            || descriptor.name != self.backend.name
            || !self.passed()
            || !faults_ok
        {
            return Err(StoreError::InvalidInput(
                "storage conformance failed, is incomplete, or belongs to a different backend/role"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Serialize this report to a structured, machine-readable JSON document.
    pub fn to_json(&self) -> Value {
        let guarantees: Vec<Value> = self
            .guarantee_outcomes()
            .into_iter()
            .map(|outcome| {
                json!({
                    "guarantee": outcome.guarantee.to_string(),
                    "passed": outcome.passed,
                    "diagnostics": outcome.diagnostics,
                })
            })
            .collect();
        let fault_scenarios: Vec<Value> = self
            .fault_scenarios
            .iter()
            .map(|scenario| {
                json!({
                    "scenario": scenario.scenario,
                    "fault": scenario.fault.as_str(),
                    "status": scenario.status.as_str(),
                    "diagnostic": scenario.diagnostic,
                })
            })
            .collect();
        let checks: Vec<Value> = self
            .checks
            .iter()
            .map(|check| {
                json!({
                    "name": check.name,
                    "guarantee": check.guarantee.map(|g| g.to_string()),
                    "fault": check.fault.map(FaultKind::as_str),
                    "passed": check.passed,
                    "error": check.error,
                })
            })
            .collect();
        json!({
            "schema": "supremal.storage-conformance.v1",
            "suite_version": SUITE_VERSION,
            "role": self.role.as_str(),
            "authoritative": self.role.authoritative(),
            "backend": {
                "name": self.backend.name,
                "version": self.backend.version,
                "settings": self.backend.settings,
            },
            "seed": self.seed,
            "workload_digest": self.workload_digest,
            "schedule": self.schedule,
            "passed": self.passed(),
            "guarantees": guarantees,
            "fault_scenarios": fault_scenarios,
            "checks": checks,
            "diagnostics": self.diagnostics(),
        })
    }
}

pub(crate) fn ensure(ok: bool, message: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(message.into()) }
}

/// Redact provider error details so credentials or connection strings never leak into reports.
pub fn redact_error(err: StoreError) -> String {
    match err {
        StoreError::Io(err) => format!("storage I/O error ({:?})", err.kind()),
        StoreError::DiskFull { .. } => "storage full".into(),
        StoreError::WriterLocked { .. } => "writer locked".into(),
        StoreError::SchemaTooNew { .. } => "unsupported storage schema".into(),
        StoreError::Migration { .. } => "storage migration failed".into(),
        StoreError::Backend { .. } => "backend operation failed".into(),
        _ => "storage operation refused".into(),
    }
}

pub(crate) struct DeterministicRng(u64);

impl DeterministicRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e3779b97f4a7c15)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    pub(crate) fn shuffle<T>(&mut self, items: &mut [T]) {
        for idx in (1..items.len()).rev() {
            let swap = (self.next_u64() as usize) % (idx + 1);
            items.swap(idx, swap);
        }
    }
}
