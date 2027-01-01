//! Shared structured refusal envelope for MCP tools, JSON-RPC errors, web routes,
//! and local snapshot parsing (Principle 8: every answer says why — reason, source,
//! age, and concrete next step).

use forge_core::claim::Refusal as ClaimRefusal;
use forge_core::packet::redact_secrets;
use forge_store::StoreError;
use serde_json::{Map, Value, json};

use crate::SCHEMA;
use crate::claims::now_ms;

/// Structured refusal carrying machine-readable `reason_code`, human-readable
/// redacted `cause`, originating `source`, Unix millisecond `observed_at_ms`,
/// and one concrete `next_step`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason_code: &'static str,
    pub cause: String,
    pub source: &'static str,
    pub observed_at_ms: i64,
    pub next_step: String,
    extra: Map<String, Value>,
}

impl Refusal {
    /// Construct a new refusal using the current wall-clock Unix millisecond timestamp.
    /// Any secret-like tokens in `cause` are automatically redacted.
    pub fn new(
        reason_code: &'static str,
        cause: impl Into<String>,
        source: &'static str,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            reason_code,
            cause: redact_secrets(&cause.into()),
            source,
            observed_at_ms: now_ms(),
            next_step: next_step.into(),
            extra: Map::new(),
        }
    }

    /// Override `observed_at_ms` (useful for deterministic timestamps or tests).
    #[must_use]
    pub fn with_observed_at_ms(mut self, observed_at_ms: i64) -> Self {
        self.observed_at_ms = observed_at_ms;
        self
    }

    /// Attach an additional structured diagnostic field to the serialized `data` object.
    #[must_use]
    pub fn with_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }

    /// Map any `forge_store::StoreError` variant into a structured refusal without
    /// dropping schema version numbers, lock paths, or backend details.
    pub fn from_store_error(error: &StoreError) -> Self {
        let cause = error.to_string();
        match error {
            StoreError::AutomationStopped => Self::new(
                "automation_stopped",
                cause,
                "forge_store",
                "Run sup resume to re-enable automation after verifying it is safe.",
            ),
            StoreError::DispatchBusy => Self::new(
                "dispatch_busy",
                cause,
                "forge_store",
                "Wait for the active dispatch or control operation to finish, or run sup doctor.",
            ),
            StoreError::WriterLocked { path } => Self::new(
                "writer_locked",
                cause,
                "forge_store",
                "Wait for the other Supremal writer to release the lock or stop it, then retry.",
            )
            .with_field(
                "lock_path",
                Value::String(redact_secrets(&path.display().to_string())),
            ),
            StoreError::SchemaTooNew { found, supported } => Self::new(
                "schema_too_new",
                cause,
                "forge_store",
                format!("Upgrade Supremal to a version that supports schema version {found}."),
            )
            .with_field("found_schema_version", json!(found))
            .with_field("supported_schema_version", json!(supported)),
            StoreError::DiskFull { .. } => Self::new(
                "disk_full",
                cause,
                "forge_store",
                "Free disk space or increase the database page limit, then run sup doctor.",
            ),
            StoreError::Migration { version, .. } => Self::new(
                "migration_failed",
                cause,
                "forge_store",
                format!("Inspect the store migration v{version} failure and run sup doctor."),
            )
            .with_field("migration_version", json!(version)),
            StoreError::InvalidInput(_) => Self::new(
                "store_invalid_input",
                cause,
                "forge_store",
                "Correct the store input arguments and retry.",
            ),
            StoreError::Io(_) => Self::new(
                "store_io_error",
                cause,
                "forge_store",
                "Check store file permissions and path availability, then run sup doctor.",
            ),
            StoreError::Backend { .. } => Self::new(
                "store_backend_error",
                cause,
                "forge_store",
                "Run sup doctor to inspect the storage backend state.",
            ),
            StoreError::MissingGuarantee { .. } => Self::new(
                "store_missing_guarantee",
                cause,
                "forge_store",
                "Configure a storage backend that provides the required guarantee.",
            ),
            StoreError::UnknownBackend { .. } => Self::new(
                "store_unknown_backend",
                cause,
                "forge_store",
                "Configure a supported storage backend name and retry.",
            ),
        }
    }

    /// Map any `forge_core::claim::Refusal` variant into a structured refusal while
    /// preserving its `reason_code` and `decision_required` flag.
    pub fn from_claim_refusal(reason: ClaimRefusal) -> Self {
        let (cause, next_step) = match reason {
            ClaimRefusal::InvalidInput => (
                "Claim request contains invalid or out-of-range input values.",
                "Provide a non-empty actor, target, repository, and positive representable TTL or attempt count.",
            ),
            ClaimRefusal::HumanRequired => (
                "This claim operation requires a human actor.",
                "Retry from a human-operated session (for example, sup mcp --human <name> or sup takeover --human <name>).",
            ),
            ClaimRefusal::DelegationRequired => (
                "An active human delegation is required before an agent can claim this work.",
                "Ask a human operator to issue a delegation with sup delegate.",
            ),
            ClaimRefusal::DelegationMismatch => (
                "The supplied delegation does not match the actor, scope, repository, or target.",
                "Use the delegation ID issued for this exact actor, scope, repository, and target.",
            ),
            ClaimRefusal::DelegationExpired => (
                "The delegation for this work has expired.",
                "Ask a human operator to issue a fresh delegation with sup delegate.",
            ),
            ClaimRefusal::DelegationExhausted => (
                "The delegation has used all of its allowed repair attempts.",
                "Escalate to a human operator to review prior attempts or issue a new delegation.",
            ),
            ClaimRefusal::DelegationExists => (
                "A delegation with this ID already exists.",
                "Choose a unique delegation_id or reuse the existing delegation.",
            ),
            ClaimRefusal::Held => (
                "Another active claim already holds this work item.",
                "Run forge_claims to inspect the active owner and wait for release or expiry.",
            ),
            ClaimRefusal::Inactive => (
                "The referenced claim is no longer active.",
                "Run forge_claims to check active claims and acquire a new claim if needed.",
            ),
            ClaimRefusal::NotOwner => (
                "The current actor does not own this claim.",
                "Only the owning actor can heartbeat or release the claim; a human operator can use takeover.",
            ),
            ClaimRefusal::ConcurrentRepairLimit => (
                "The maximum number of concurrent incident repairs is already active.",
                "Wait for an active incident repair claim to finish or be released, then retry.",
            ),
            ClaimRefusal::IncidentAttemptLimit => (
                "This incident has reached the maximum automatic repair attempts.",
                "Escalate to a human operator for a decision before attempting another repair.",
            ),
        };
        Self::new(reason.code(), cause, "claim_policy", next_step)
            .with_field("decision_required", Value::Bool(reason.decision_required()))
    }

    /// Render the `data` object for an `ordinality.forge.v1` envelope.
    pub fn to_data_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "reason_code".to_owned(),
            Value::String(self.reason_code.to_owned()),
        );
        map.insert("cause".to_owned(), Value::String(self.cause.clone()));
        map.insert("source".to_owned(), Value::String(self.source.to_owned()));
        map.insert("observed_at_ms".to_owned(), json!(self.observed_at_ms));
        map.insert(
            "next_step".to_owned(),
            Value::String(self.next_step.clone()),
        );
        for (key, value) in &self.extra {
            map.insert(key.clone(), value.clone());
        }
        Value::Object(map)
    }

    /// Render the full `ordinality.forge.v1` error envelope as a JSON `Value`.
    pub fn to_envelope_value(&self, command: &str) -> Value {
        json!({
            "schema": SCHEMA,
            "command": command,
            "ok": false,
            "data": self.to_data_value(),
        })
    }

    /// Render the full `ordinality.forge.v1` error envelope as a compact JSON string.
    pub fn to_envelope_json(&self, command: &str) -> String {
        self.to_envelope_value(command).to_string()
    }

    /// Render the `error.data` payload for JSON-RPC 2.0 protocol errors.
    pub fn to_jsonrpc_error_data(&self) -> Value {
        self.to_data_value()
    }

    /// Render a human-readable plain text refusal carrying all diagnostic fields.
    pub fn to_plain_text(&self) -> String {
        format!(
            "{}\nreason_code: {}\nsource: {}\nobserved_at_ms: {}\nnext_step: {}",
            self.cause, self.reason_code, self.source, self.observed_at_ms, self.next_step
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use forge_store::roles::{Guarantee, StorageRole};

    use super::*;

    #[test]
    fn maps_all_store_error_variants_with_specific_diagnostics() {
        let cases = vec![
            (StoreError::AutomationStopped, "automation_stopped"),
            (StoreError::DispatchBusy, "dispatch_busy"),
            (
                StoreError::WriterLocked {
                    path: PathBuf::from("/tmp/supremal.db.lock"),
                },
                "writer_locked",
            ),
            (
                StoreError::SchemaTooNew {
                    found: 99,
                    supported: 7,
                },
                "schema_too_new",
            ),
            (
                StoreError::DiskFull {
                    message: "no space left".to_owned(),
                },
                "disk_full",
            ),
            (
                StoreError::Migration {
                    version: 4,
                    message: "syntax error".to_owned(),
                },
                "migration_failed",
            ),
            (
                StoreError::InvalidInput("bad argument".to_owned()),
                "store_invalid_input",
            ),
            (
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                )),
                "store_io_error",
            ),
            (
                StoreError::Backend {
                    backend: "sqlite".to_owned(),
                    message: "corrupt page".to_owned(),
                },
                "store_backend_error",
            ),
            (
                StoreError::MissingGuarantee {
                    role: StorageRole::Records,
                    backend: "memory".to_owned(),
                    guarantee: Guarantee::AtomicMultiRecordCommit,
                },
                "store_missing_guarantee",
            ),
            (
                StoreError::UnknownBackend {
                    role: StorageRole::Records,
                    backend: "bogus".to_owned(),
                },
                "store_unknown_backend",
            ),
        ];

        assert_eq!(cases.len(), 11);
        for (error, expected_code) in cases {
            let refusal = Refusal::from_store_error(&error);
            let data = refusal.to_data_value();
            assert_eq!(data["reason_code"], expected_code);
            assert_eq!(data["source"], "forge_store");
            assert!(data["observed_at_ms"].as_i64().unwrap() > 0);
            assert!(!data["cause"].as_str().unwrap().is_empty());
            assert!(!data["next_step"].as_str().unwrap().is_empty());
        }

        let schema_err = Refusal::from_store_error(&StoreError::SchemaTooNew {
            found: 12,
            supported: 5,
        })
        .to_data_value();
        assert_eq!(schema_err["found_schema_version"], 12);
        assert_eq!(schema_err["supported_schema_version"], 5);
        assert!(schema_err["cause"].as_str().unwrap().contains("12"));
        assert!(schema_err["cause"].as_str().unwrap().contains("5"));
        assert!(
            schema_err["next_step"]
                .as_str()
                .unwrap()
                .contains("Upgrade Supremal")
        );

        let lock_err = Refusal::from_store_error(&StoreError::WriterLocked {
            path: PathBuf::from("/var/lib/supremal/sup.lock"),
        })
        .to_data_value();
        assert_eq!(lock_err["lock_path"], "/var/lib/supremal/sup.lock");
        assert!(
            lock_err["cause"]
                .as_str()
                .unwrap()
                .contains("/var/lib/supremal/sup.lock")
        );
    }

    #[test]
    fn maps_all_claim_refusal_variants_preserving_codes_and_decision_required() {
        let all = [
            ClaimRefusal::InvalidInput,
            ClaimRefusal::HumanRequired,
            ClaimRefusal::DelegationRequired,
            ClaimRefusal::DelegationMismatch,
            ClaimRefusal::DelegationExpired,
            ClaimRefusal::DelegationExhausted,
            ClaimRefusal::DelegationExists,
            ClaimRefusal::Held,
            ClaimRefusal::Inactive,
            ClaimRefusal::NotOwner,
            ClaimRefusal::ConcurrentRepairLimit,
            ClaimRefusal::IncidentAttemptLimit,
        ];
        assert_eq!(all.len(), 12);
        for variant in all {
            let data = Refusal::from_claim_refusal(variant).to_data_value();
            assert_eq!(data["reason_code"], variant.code());
            assert_eq!(data["decision_required"], variant.decision_required());
            assert_eq!(data["source"], "claim_policy");
            assert!(data["observed_at_ms"].as_i64().unwrap() > 0);
            assert!(!data["cause"].as_str().unwrap().is_empty());
            assert!(!data["next_step"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn redacts_secrets_from_causes() {
        let secret = concat!("ghp_", "mockRefusalSecretToken1234567890");
        let refusal = Refusal::new(
            "invalid_input",
            format!("bad token {secret}"),
            "mcp_server",
            "Retry without secrets.",
        );
        assert!(!refusal.cause.contains(secret));
        assert!(refusal.cause.contains("[REDACTED]"));
    }
}
