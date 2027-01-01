//! Versioned offline export bundles and verified restore.
//!
//! Implements Design section 14 (Export bundle) and R12.6:
//! - `manifest.json`: format version, schema version, counts, SHA-256 of every part,
//!   excluded items, and accounts/credentials that must be reconnected after restore.
//! - `records/<table>.jsonl`: authoritative SQLite tables from one consistent WAL snapshot.
//! - `git/<repo>.bundle`: standard Git bundles recoverable with Git alone.
//! - `files/<sha256>`: content-addressed files verified by SHA-256.
//! - `config/storage.json`: optional storage role configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::{Map, Value, json};

use crate::migrations::{CURRENT_SCHEMA_VERSION, read_user_version};
use crate::mirror::mirror_repository_name;
use crate::profile::Profile;
use crate::roles::{FileDigest, FileStore};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteStore, StorageConfig, StoreError, sha256_hex,
};

/// Canonical format version for Supremal export bundles.
pub const EXPORT_FORMAT_VERSION: &str = "supremal.export.v1";

struct TableSpec {
    name: &'static str,
    columns: &'static [&'static str],
    redacted_columns: &'static [&'static str],
    order_by: &'static str,
    autoincrement_col: Option<&'static str>,
}

/// Authoritative and state tables exported in foreign-key-safe order.
///
/// Rebuildable caches (`rehearsal_cache`, `repository_cache`) and local machine
/// keyring references (`profile_accounts.credential_key`) are deliberately omitted
/// and documented in `manifest.json` under `excluded` and `reconnect`.
const EXPORT_TABLES: &[TableSpec] = &[
    TableSpec {
        name: "observations",
        columns: &[
            "seq",
            "provider",
            "instance",
            "account",
            "native_id",
            "observed_at_ms",
            "occurred_at_ms",
            "payload_digest",
            "payload",
        ],
        redacted_columns: &["payload"],
        order_by: "seq",
        autoincrement_col: Some("seq"),
    },
    TableSpec {
        name: "view_meta",
        columns: &["singleton", "view_version", "last_observation_seq"],
        redacted_columns: &[],
        order_by: "singleton",
        autoincrement_col: None,
    },
    TableSpec {
        name: "actions",
        columns: &[
            "id",
            "idempotency_key",
            "action_class",
            "state",
            "actor",
            "account",
            "grant_id",
            "payload",
            "outcome",
            "created_at_ms",
            "updated_at_ms",
        ],
        redacted_columns: &["payload", "outcome"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "action_grants",
        columns: &[
            "id",
            "actor",
            "repository",
            "max_class",
            "kinds",
            "expires_at_ms",
            "rate_limit_count",
            "rate_limit_window_ms",
            "issued_by",
            "created_at_ms",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "action_log",
        columns: &[
            "seq",
            "action_id",
            "idempotency_key",
            "event_kind",
            "state",
            "initiator",
            "agent",
            "executor",
            "account",
            "grant_id",
            "detail",
            "created_at_ms",
        ],
        redacted_columns: &["detail"],
        order_by: "seq",
        autoincrement_col: Some("seq"),
    },
    TableSpec {
        name: "view_repositories",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_changes",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_revisions",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_proposals",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_candidates",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_checks",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_verdicts",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_attempts",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_incidents",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_landings",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_grants",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "view_claims",
        columns: &["id", "source_seq", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "queue_pauses",
        columns: &["repository", "deadline_ms", "reason", "host_paused_at"],
        redacted_columns: &["reason"],
        order_by: "repository",
        autoincrement_col: None,
    },
    TableSpec {
        name: "delegations",
        columns: &[
            "id",
            "agent",
            "scope",
            "repository",
            "target",
            "issued_by",
            "issued_at_ms",
            "expires_at_ms",
            "max_attempts",
            "attempts_used",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "claims",
        columns: &[
            "id",
            "scope",
            "repository",
            "target",
            "owner",
            "owner_role",
            "delegation_id",
            "expires_at_ms",
            "heartbeat_at_ms",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: Some("id"),
    },
    TableSpec {
        name: "incident_attempts",
        columns: &["repository", "target", "attempts"],
        redacted_columns: &[],
        order_by: "repository, target",
        autoincrement_col: None,
    },
    TableSpec {
        name: "claim_takeovers",
        columns: &[
            "seq",
            "claim_id",
            "previous_owner",
            "previous_role",
            "human",
            "at_ms",
        ],
        redacted_columns: &[],
        order_by: "seq",
        autoincrement_col: None,
    },
    TableSpec {
        name: "automation_state",
        columns: &[
            "singleton",
            "stopped",
            "stopped_at_ms",
            "stopped_by",
            "reason",
            "generation",
            "claim_seq",
        ],
        redacted_columns: &["reason"],
        order_by: "singleton",
        autoincrement_col: None,
    },
    TableSpec {
        name: "profile_accounts",
        columns: &["id", "provider", "instance", "active"],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "repository_bindings",
        columns: &["provider", "instance", "repository", "account"],
        redacted_columns: &[],
        order_by: "provider, instance, repository",
        autoincrement_col: None,
    },
    TableSpec {
        name: "credential_refs",
        columns: &[
            "id",
            "provider",
            "instance",
            "provider_user_id",
            "login",
            "scopes",
            "store_backend",
            "status",
            "status_message",
            "expires_at_ms",
            "created_at_ms",
            "updated_at_ms",
        ],
        redacted_columns: &["status_message"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "review_items",
        columns: &["provider", "instance", "account", "id", "payload"],
        redacted_columns: &["payload"],
        order_by: "provider, instance, account, id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "review_drafts",
        columns: &["id", "payload"],
        redacted_columns: &["payload"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "ci_results",
        columns: &[
            "seq",
            "provider",
            "instance",
            "repository",
            "tree_oid",
            "commit_oid",
            "base_oid",
            "check_name",
            "workflow_digest",
            "environment",
            "reporter",
            "reporter_trust",
            "attempt",
            "conclusion",
        ],
        redacted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
    },
    TableSpec {
        name: "check_input_declarations",
        columns: &["check_name", "declaration", "history", "reuse_enabled"],
        redacted_columns: &["declaration", "history"],
        order_by: "check_name",
        autoincrement_col: None,
    },
    TableSpec {
        name: "result_reuse_log",
        columns: &[
            "seq",
            "check_name",
            "source_result_id",
            "source_tree",
            "target_tree",
            "matched_inputs",
        ],
        redacted_columns: &["matched_inputs"],
        order_by: "seq",
        autoincrement_col: Some("seq"),
    },
    TableSpec {
        name: "api_events",
        columns: &["seq", "kind", "source_seq"],
        redacted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
    },
    TableSpec {
        name: "dispatched_runs",
        columns: &[
            "id",
            "idempotency_key",
            "repository",
            "workflow",
            "target_ref",
            "head_sha",
            "runner_label",
            "destination_id",
            "github_run_id",
            "status",
            "conclusion",
            "superseded_by",
            "duration_secs",
            "minutes_used",
            "created_at_ms",
            "updated_at_ms",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "spending_budgets",
        columns: &[
            "id",
            "period",
            "repository",
            "provider",
            "agent",
            "money",
            "minutes",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "spending_credits",
        columns: &["provider", "account", "balance", "expires_at_ms"],
        redacted_columns: &[],
        order_by: "provider, account",
        autoincrement_col: None,
    },
    TableSpec {
        name: "spending_jobs",
        columns: &[
            "id",
            "day",
            "repository",
            "provider",
            "agent",
            "account",
            "state",
            "estimate_money",
            "estimate_minutes",
            "estimate_net",
            "credit_expiry",
            "credit_billed",
            "reason",
            "reserved_money",
            "reserved_minutes",
            "actual_money",
            "actual_minutes",
            "actual_net",
        ],
        redacted_columns: &["reason"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "runners",
        columns: &["id", "status", "trust_class", "capabilities"],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "runner_jobs",
        columns: &[
            "seq",
            "id",
            "repository",
            "policy",
            "publishes",
            "protected_approved",
            "status",
            "current_fence",
            "runner_id",
            "leased_at_ms",
            "expires_at_ms",
            "result",
        ],
        redacted_columns: &["policy", "result"],
        order_by: "seq",
        autoincrement_col: None,
    },
    TableSpec {
        name: "runner_job_logs",
        columns: &["seq", "job_id", "fence", "stream", "text"],
        redacted_columns: &["text"],
        order_by: "seq",
        autoincrement_col: None,
    },
    TableSpec {
        name: "runner_report_deliveries",
        columns: &[
            "stream_id",
            "attempt",
            "payload_id",
            "tries",
            "delivered",
            "last_error",
        ],
        redacted_columns: &["last_error"],
        order_by: "stream_id, attempt",
        autoincrement_col: None,
    },
    TableSpec {
        name: "rate_budgets",
        columns: &[
            "provider",
            "instance",
            "account",
            "hourly_limit",
            "window_start_ms",
            "spent",
            "last_remaining",
            "remote_limit",
            "reset_at_ms",
            "reset_at_raw",
            "updated_at_ms",
        ],
        redacted_columns: &[],
        order_by: "provider, instance, account",
        autoincrement_col: None,
    },
    TableSpec {
        name: "repo_refs",
        columns: &["repository", "name", "oid"],
        redacted_columns: &[],
        order_by: "repository, name",
        autoincrement_col: None,
    },
    TableSpec {
        name: "push_records",
        columns: &["id", "repository", "actor", "accepted", "git_pid"],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: Some("id"),
    },
    TableSpec {
        name: "push_record_refs",
        columns: &["push_id", "name", "old_oid", "new_oid"],
        redacted_columns: &[],
        order_by: "push_id, name",
        autoincrement_col: None,
    },
    TableSpec {
        name: "push_outbox",
        columns: &["push_id", "kind"],
        redacted_columns: &[],
        order_by: "push_id, kind",
        autoincrement_col: None,
    },
    TableSpec {
        name: "repository_mirrors",
        columns: &[
            "repo_id",
            "direction",
            "authority_kind",
            "remote_address",
            "local_path",
            "retention_secs",
            "state",
            "stopped_reason",
            "last_attempt_at_ms",
            "last_success_at_ms",
            "last_source_commit_at_ms",
            "refs_behind",
            "lag_reason",
            "created_at_ms",
            "updated_at_ms",
        ],
        redacted_columns: &["stopped_reason", "lag_reason"],
        order_by: "repo_id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "mirror_retained_commits",
        columns: &[
            "id",
            "repo_id",
            "ref_name",
            "old_oid",
            "change_kind",
            "retention_ref",
            "retained_at_ms",
            "expires_at_ms",
        ],
        redacted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "mirror_remote_refs",
        columns: &["repo_id", "ref_name", "last_known_oid"],
        redacted_columns: &[],
        order_by: "repo_id, ref_name",
        autoincrement_col: None,
    },
    TableSpec {
        name: "hosted_repos",
        columns: &[
            "id",
            "owner",
            "owner_canonical",
            "name",
            "canonical_name",
            "visibility",
            "state",
            "description",
            "size_bytes",
            "created_at_ms",
            "updated_at_ms",
            "deleted_at_ms",
            "purge_after_ms",
            "restore_state",
        ],
        redacted_columns: &["description"],
        order_by: "id",
        autoincrement_col: None,
    },
    TableSpec {
        name: "hosted_repo_redirects",
        columns: &[
            "owner_canonical",
            "canonical_name",
            "display_name",
            "repo_id",
            "created_at_ms",
        ],
        redacted_columns: &[],
        order_by: "owner_canonical, canonical_name",
        autoincrement_col: None,
    },
];

/// Tables explicitly excluded from export (rebuildable caches).
#[cfg(test)]
const EXCLUDED_TABLES: &[&str] = &["rehearsal_cache", "repository_cache"];

/// Columns explicitly excluded from export (machine-local secret references).
#[cfg(test)]
const EXCLUDED_COLUMNS: &[(&str, &str)] = &[("profile_accounts", "credential_key")];

/// SQLite-managed internal tables ignored by export and schema-drift checks.
#[cfg(test)]
const SQLITE_INTERNAL_TABLES: &[&str] = &["schema_migrations", "sqlite_sequence"];

/// Tables introduced in schema v18+ that may be absent from older `supremal.export.v1` bundles.
fn optional_in_legacy_v1_bundle(name: &str) -> bool {
    matches!(
        name,
        "runners"
            | "runner_jobs"
            | "runner_job_logs"
            | "runner_report_deliveries"
            | "rate_budgets"
            | "repo_refs"
            | "push_records"
            | "push_record_refs"
            | "push_outbox"
            | "repository_mirrors"
            | "mirror_retained_commits"
            | "mirror_remote_refs"
            | "hosted_repos"
            | "hosted_repo_redirects"
    )
}

/// Source paths to include in an export bundle.
#[derive(Debug, Clone)]
pub struct ExportSource {
    pub data_root: PathBuf,
    pub database: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub files_dir: Option<PathBuf>,
    pub profiles_dir: Option<PathBuf>,
}

impl ExportSource {
    /// Resolve standard layout under `data_root`: `supremal.db`, `git/`, `files/`, `profiles/`.
    pub fn from_data_root(data_root: impl AsRef<Path>) -> Self {
        let root = data_root.as_ref().to_path_buf();
        Self {
            database: root.join("supremal.db"),
            git_dir: Some(root.join("git")),
            files_dir: Some(root.join("files")),
            profiles_dir: Some(root.join("profiles")),
            data_root: root,
        }
    }

    /// Resolve layout with an explicit SQLite database path.
    pub fn with_database(data_root: impl AsRef<Path>, database: impl AsRef<Path>) -> Self {
        let root = data_root.as_ref().to_path_buf();
        let db = database.as_ref().to_path_buf();
        let is_profile_db = Profile::from_database(&db).is_some();
        Self {
            database: db,
            git_dir: Some(root.join("git")),
            files_dir: Some(root.join("files")),
            profiles_dir: (!is_profile_db).then(|| root.join("profiles")),
            data_root: root,
        }
    }

    /// Resolve a single named profile database under `data_root/profiles/profile-<name>/supremal.db`.
    pub fn for_profile(
        data_root: impl AsRef<Path>,
        profile_name: &str,
    ) -> Result<Self, StoreError> {
        let root = data_root.as_ref().to_path_buf();
        let profile = Profile::new(&root, profile_name)?;
        Ok(Self {
            database: profile.database(),
            git_dir: None,
            files_dir: None,
            profiles_dir: None,
            data_root: root,
        })
    }
}

/// Deterministic options controlling an export run.
#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    pub exported_at_ms: i64,
}

/// Per-profile inventory counts recorded in `manifest.json` and verified after restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInventory {
    pub tables: BTreeMap<String, usize>,
    pub runner_artifacts: usize,
}

impl ProfileInventory {
    pub fn to_json_value(&self) -> Value {
        let tables: Map<String, Value> = self
            .tables
            .iter()
            .map(|(name, &count)| (name.clone(), json!(count)))
            .collect();
        json!({
            "tables": tables,
            "runner_artifacts": self.runner_artifacts,
        })
    }

    fn from_json_value(profile_name: &str, value: &Value) -> Result<Self, StoreError> {
        let obj = value.as_object().ok_or_else(|| {
            damaged(
                "manifest.json",
                &format!("counts.profiles.{profile_name} must be a JSON object"),
            )
        })?;
        let tables_obj = obj
            .get("tables")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!("counts.profiles.{profile_name}.tables must be a JSON object"),
                )
            })?;
        let mut tables = BTreeMap::new();
        for (name, count) in tables_obj {
            let n = count.as_u64().ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!(
                        "counts.profiles.{profile_name}.tables values must be unsigned integers"
                    ),
                )
            })?;
            tables.insert(
                name.clone(),
                usize::try_from(n).map_err(|_| {
                    damaged(
                        "manifest.json",
                        &format!("counts.profiles.{profile_name}.tables count exceeds usize"),
                    )
                })?,
            );
        }
        let runner_artifacts = match obj.get("runner_artifacts") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        &format!(
                            "counts.profiles.{profile_name}.runner_artifacts must be an unsigned integer"
                        ),
                    )
                })?;
                usize::try_from(n).map_err(|_| {
                    damaged(
                        "manifest.json",
                        &format!("counts.profiles.{profile_name}.runner_artifacts exceeds usize"),
                    )
                })?
            }
        };
        Ok(Self {
            tables,
            runner_artifacts,
        })
    }
}

/// Inventory counts recorded in `manifest.json` and verified after restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportInventory {
    pub tables: BTreeMap<String, usize>,
    pub files: usize,
    pub git_repositories: usize,
    pub git_refs: usize,
    pub runner_artifacts: usize,
    pub profiles: BTreeMap<String, ProfileInventory>,
}

impl ExportInventory {
    pub fn to_json_value(&self) -> Value {
        let tables: Map<String, Value> = self
            .tables
            .iter()
            .map(|(name, &count)| (name.clone(), json!(count)))
            .collect();
        let profiles: Map<String, Value> = self
            .profiles
            .iter()
            .map(|(name, inv)| (name.clone(), inv.to_json_value()))
            .collect();
        json!({
            "tables": tables,
            "files": self.files,
            "git_repositories": self.git_repositories,
            "git_refs": self.git_refs,
            "runner_artifacts": self.runner_artifacts,
            "profiles": profiles,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "counts must be a JSON object"))?;
        let tables_obj = obj
            .get("tables")
            .and_then(Value::as_object)
            .ok_or_else(|| damaged("manifest.json", "counts.tables must be a JSON object"))?;
        let mut tables = BTreeMap::new();
        for (name, count) in tables_obj {
            let n = count.as_u64().ok_or_else(|| {
                damaged(
                    "manifest.json",
                    "counts.tables values must be unsigned integers",
                )
            })?;
            tables.insert(
                name.clone(),
                usize::try_from(n)
                    .map_err(|_| damaged("manifest.json", "table count exceeds usize"))?,
            );
        }
        let get_usize = |key: &str| -> Result<usize, StoreError> {
            let n = obj.get(key).and_then(Value::as_u64).ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!("counts.{key} must be an unsigned integer"),
                )
            })?;
            usize::try_from(n)
                .map_err(|_| damaged("manifest.json", &format!("counts.{key} exceeds usize")))
        };
        let runner_artifacts = match obj.get("runner_artifacts") {
            None | Some(Value::Null) => 0,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        "counts.runner_artifacts must be an unsigned integer",
                    )
                })?;
                usize::try_from(n).map_err(|_| {
                    damaged("manifest.json", "counts.runner_artifacts exceeds usize")
                })?
            }
        };
        let mut profiles = BTreeMap::new();
        match obj.get("profiles") {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (name, val) in map {
                    validate_profile_name(name)?;
                    profiles.insert(name.clone(), ProfileInventory::from_json_value(name, val)?);
                }
            }
            Some(_) => {
                return Err(damaged(
                    "manifest.json",
                    "counts.profiles must be a JSON object",
                ));
            }
        }
        Ok(Self {
            tables,
            files: get_usize("files")?,
            git_repositories: get_usize("git_repositories")?,
            git_refs: get_usize("git_refs")?,
            runner_artifacts,
            profiles,
        })
    }
}

/// One integrity-checked file inside the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePart {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl BundlePart {
    pub fn to_json_value(&self) -> Value {
        json!({
            "path": self.path,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "each entry in parts must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| damaged("manifest.json", &format!("parts[].{key} must be a string")))
        };
        let size_bytes = obj
            .get("size_bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                damaged(
                    "manifest.json",
                    "parts[].size_bytes must be an unsigned integer",
                )
            })?;
        Ok(Self {
            path: get_str("path")?,
            kind: get_str("kind")?,
            size_bytes,
            sha256: get_str("sha256")?,
        })
    }
}

/// One Git repository represented in the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRepositoryEntry {
    pub name: String,
    pub bundle: Option<String>,
    pub empty: bool,
    pub head: Option<String>,
    pub ref_count: usize,
    pub refs: Vec<(String, String)>,
}

impl GitRepositoryEntry {
    pub fn to_json_value(&self) -> Value {
        let refs: Vec<Value> = self
            .refs
            .iter()
            .map(|(name, oid)| json!({ "name": name, "oid": oid }))
            .collect();
        json!({
            "name": self.name,
            "bundle": self.bundle,
            "empty": self.empty,
            "head": self.head,
            "ref_count": self.ref_count,
            "refs": refs,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "git_repositories[] must be an object"))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| damaged("manifest.json", "git_repositories[].name must be a string"))?
            .to_owned();
        let bundle = match obj.get("bundle") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                return Err(damaged(
                    "manifest.json",
                    "git_repositories[].bundle must be a string or null",
                ));
            }
        };
        let empty = obj.get("empty").and_then(Value::as_bool).ok_or_else(|| {
            damaged(
                "manifest.json",
                "git_repositories[].empty must be a boolean",
            )
        })?;
        let head = match obj.get("head") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                return Err(damaged(
                    "manifest.json",
                    "git_repositories[].head must be a string or null",
                ));
            }
        };
        let ref_count = usize::try_from(obj.get("ref_count").and_then(Value::as_u64).ok_or_else(
            || {
                damaged(
                    "manifest.json",
                    "git_repositories[].ref_count must be an integer",
                )
            },
        )?)
        .map_err(|_| {
            damaged(
                "manifest.json",
                "git_repositories[].ref_count exceeds usize",
            )
        })?;
        let refs_arr = obj
            .get("refs")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "git_repositories[].refs must be an array"))?;
        let mut refs = Vec::with_capacity(refs_arr.len());
        for item in refs_arr {
            let rname = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("manifest.json", "git ref name must be a string"))?;
            let oid = item
                .get("oid")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("manifest.json", "git ref oid must be a string"))?;
            refs.push((rname.to_owned(), oid.to_owned()));
        }
        Ok(Self {
            name,
            bundle,
            empty,
            head,
            ref_count,
            refs,
        })
    }
}

/// An item intentionally omitted from the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedItem {
    pub item: String,
    pub category: String,
    pub reason: String,
}

impl ExcludedItem {
    pub fn to_json_value(&self) -> Value {
        json!({
            "item": self.item,
            "category": self.category,
            "reason": self.reason,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "excluded[] must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        &format!("excluded[].{key} must be a string"),
                    )
                })
        };
        Ok(Self {
            item: get_str("item")?,
            category: get_str("category")?,
            reason: get_str("reason")?,
        })
    }
}

/// An account or credential that must be reconnected after restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectItem {
    pub provider: String,
    pub instance: String,
    pub account_id: String,
    pub login: Option<String>,
    pub scopes: Option<String>,
    pub source: String,
    pub reason: String,
}

impl ReconnectItem {
    pub fn to_json_value(&self) -> Value {
        json!({
            "provider": self.provider,
            "instance": self.instance,
            "account_id": self.account_id,
            "login": self.login,
            "scopes": self.scopes,
            "source": self.source,
            "reason": self.reason,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "reconnect[] must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        &format!("reconnect[].{key} must be a string"),
                    )
                })
        };
        let get_opt_str = |key: &str| -> Result<Option<String>, StoreError> {
            match obj.get(key) {
                Some(Value::Null) | None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                _ => Err(damaged(
                    "manifest.json",
                    &format!("reconnect[].{key} must be a string or null"),
                )),
            }
        };
        Ok(Self {
            provider: get_str("provider")?,
            instance: get_str("instance")?,
            account_id: get_str("account_id")?,
            login: get_opt_str("login")?,
            scopes: get_opt_str("scopes")?,
            source: get_str("source")?,
            reason: get_str("reason")?,
        })
    }
}

/// Top-level `manifest.json` structure of a Supremal export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportManifest {
    pub format_version: String,
    pub exported_at_ms: i64,
    pub schema_version: u32,
    pub counts: ExportInventory,
    pub parts: Vec<BundlePart>,
    pub git_repositories: Vec<GitRepositoryEntry>,
    pub excluded: Vec<ExcludedItem>,
    pub reconnect: Vec<ReconnectItem>,
}

impl ExportManifest {
    pub fn to_json_value(&self) -> Value {
        json!({
            "format_version": self.format_version,
            "exported_at_ms": self.exported_at_ms,
            "schema_version": self.schema_version,
            "counts": self.counts.to_json_value(),
            "parts": self.parts.iter().map(BundlePart::to_json_value).collect::<Vec<_>>(),
            "git_repositories": self.git_repositories.iter().map(GitRepositoryEntry::to_json_value).collect::<Vec<_>>(),
            "excluded": self.excluded.iter().map(ExcludedItem::to_json_value).collect::<Vec<_>>(),
            "reconnect": self.reconnect.iter().map(ReconnectItem::to_json_value).collect::<Vec<_>>(),
        })
    }

    pub fn from_json_str(raw: &str) -> Result<Self, StoreError> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|err| damaged("manifest.json", &format!("invalid JSON: {err}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "manifest must be a JSON object"))?;
        let format_version = obj
            .get("format_version")
            .and_then(Value::as_str)
            .ok_or_else(|| damaged("manifest.json", "missing format_version"))?
            .to_owned();
        if format_version != EXPORT_FORMAT_VERSION {
            return Err(damaged(
                "manifest.json",
                &format!(
                    "unsupported export format version '{format_version}' (expected '{EXPORT_FORMAT_VERSION}')"
                ),
            ));
        }
        let exported_at_ms = obj
            .get("exported_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| damaged("manifest.json", "missing or invalid exported_at_ms"))?;
        let schema_version = u32::try_from(
            obj.get("schema_version")
                .and_then(Value::as_u64)
                .ok_or_else(|| damaged("manifest.json", "missing or invalid schema_version"))?,
        )
        .map_err(|_| damaged("manifest.json", "schema_version out of range"))?;
        if schema_version > CURRENT_SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found: schema_version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        let counts = ExportInventory::from_json_value(
            obj.get("counts")
                .ok_or_else(|| damaged("manifest.json", "missing counts"))?,
        )?;
        let parts = obj
            .get("parts")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing parts array"))?
            .iter()
            .map(BundlePart::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let git_repositories = obj
            .get("git_repositories")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing git_repositories array"))?
            .iter()
            .map(GitRepositoryEntry::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let excluded = obj
            .get("excluded")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing excluded array"))?
            .iter()
            .map(ExcludedItem::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let reconnect = obj
            .get("reconnect")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing reconnect array"))?
            .iter()
            .map(ReconnectItem::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            format_version,
            exported_at_ms,
            schema_version,
            counts,
            parts,
            git_repositories,
            excluded,
            reconnect,
        })
    }
}

/// Summary returned after restoring a bundle into a target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub format_version: String,
    pub schema_version: u32,
    pub target_dir: PathBuf,
    pub database_path: PathBuf,
    pub inventory: ExportInventory,
    pub inventory_matched: bool,
    pub reconnect: Vec<ReconnectItem>,
    pub excluded: Vec<ExcludedItem>,
}

impl RestoreReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "format_version": self.format_version,
            "schema_version": self.schema_version,
            "target_dir": self.target_dir.display().to_string(),
            "database_path": self.database_path.display().to_string(),
            "inventory": self.inventory.to_json_value(),
            "inventory_matched": self.inventory_matched,
            "reconnect": self.reconnect.iter().map(ReconnectItem::to_json_value).collect::<Vec<_>>(),
            "excluded": self.excluded.iter().map(ExcludedItem::to_json_value).collect::<Vec<_>>(),
        })
    }
}

/// Export all authoritative records, content-addressed files, and bare Git repositories
/// into a self-contained, versioned directory bundle at `output_dir`.
///
/// Acquires a single consistent SQLite WAL read snapshot without blocking concurrent writers.
/// Never exports secrets or OS credentials; lists accounts that must be reconnected in `manifest.json`.
pub fn export_bundle(
    source: &ExportSource,
    output_dir: impl AsRef<Path>,
    options: ExportOptions,
) -> Result<ExportManifest, StoreError> {
    let output_dir = output_dir.as_ref();
    if output_dir.try_exists()? && fs::read_dir(output_dir)?.next().transpose()?.is_some() {
        return Err(StoreError::InvalidInput(format!(
            "export target directory is not empty: {}",
            output_dir.display()
        )));
    }
    if !source.database.try_exists()? {
        return Err(StoreError::InvalidInput(format!(
            "source database does not exist: {}",
            source.database.display()
        )));
    }

    create_private_dir_all(output_dir)?;
    create_private_dir_all(&output_dir.join("records"))?;
    create_private_dir_all(&output_dir.join("files"))?;
    create_private_dir_all(&output_dir.join("git"))?;

    let mut parts = Vec::new();
    let mut table_counts = BTreeMap::new();
    let mut reconnect = Vec::new();

    // 1. Open SQLite read-only and pin a single consistent WAL snapshot transaction.
    let conn = Connection::open_with_flags(&source.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let schema_version = read_user_version(&conn)?;
    if schema_version > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: schema_version,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let tx = conn.unchecked_transaction()?;
    // Execute a read immediately so SQLite pins the WAL read snapshot before any table reads.
    let _: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;

    for spec in EXPORT_TABLES {
        let rel_path = format!("records/{}.jsonl", spec.name);
        let dest = output_dir.join(&rel_path);
        let count = if table_exists(&tx, spec.name)? {
            export_table_jsonl(&tx, spec, &dest)?
        } else {
            write_synced(&dest, b"")?;
            0
        };
        table_counts.insert(spec.name.to_owned(), count);
        parts.push(part_for_file(output_dir, &rel_path, "records")?);
    }

    let git_repos = export_git_repos(source.git_dir.as_deref(), &tx)?;
    collect_reconnect_items(&tx, &mut reconnect, None)?;
    tx.finish()?;
    drop(conn);

    // 1b. Export finished runner artifact blobs for the primary database (excluding workspaces/ and caches/).
    let runner_artifacts =
        export_runner_artifacts(&source.database, output_dir, "runner_artifacts", &mut parts)?;

    // 2. Export content-addressed files (immutable, write-once).
    let mut file_count = 0usize;
    if let Some(files_dir) = &source.files_dir
        && files_dir.try_exists()?
    {
        let mut digests = Vec::new();
        for entry in fs::read_dir(files_dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with('.') {
                continue;
            }
            let digest: FileDigest = name_str.parse().map_err(|_| {
                StoreError::InvalidInput(format!(
                    "unexpected non-digest file in file store: {name_str}"
                ))
            })?;
            digests.push(digest);
        }
        digests.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let file_store = FilesystemFileStore::open(files_dir)?;
        for digest in digests {
            let bytes = file_store.get(&digest)?;
            let rel_path = format!("files/{}", digest.as_str());
            write_synced(&output_dir.join(&rel_path), &bytes)?;
            parts.push(BundlePart {
                path: rel_path,
                kind: "file".into(),
                size_bytes: bytes.len() as u64,
                sha256: digest.as_str().to_owned(),
            });
            file_count += 1;
        }
    }

    // 3. Export bare Git repositories as standard `git bundle` files.
    let mut git_repositories = Vec::new();
    let mut total_git_refs = 0usize;
    {
        for (repo_name, repo_path) in git_repos {
            let refs = list_bare_repo_refs(&repo_path)?;
            let sym_head = read_symbolic_head(&repo_path)?;
            if refs.is_empty() {
                git_repositories.push(GitRepositoryEntry {
                    name: repo_name,
                    bundle: None,
                    empty: true,
                    head: sym_head,
                    ref_count: 0,
                    refs: Vec::new(),
                });
                continue;
            }
            let bundle_rel = format!("git/{repo_name}.bundle");
            let bundle_abs = output_dir.join(&bundle_rel);
            if let Some(parent) = bundle_abs.parent() {
                create_private_dir_all(parent)?;
            }
            checked_git(
                git_cmd()
                    .current_dir(&repo_path)
                    .arg("--git-dir=.")
                    .args(["bundle", "create"])
                    .arg(std::path::absolute(&bundle_abs)?)
                    .arg("--all")
                    .output()?,
            )?;
            restrict_file_permissions(&bundle_abs)?;
            let bundle_refs = list_bundle_heads(&bundle_abs)?;
            let head = sym_head
                .filter(|h| bundle_refs.iter().any(|(r, _)| r == h))
                .or_else(|| {
                    bundle_refs
                        .iter()
                        .find(|(r, _)| r == "refs/heads/main")
                        .or_else(|| {
                            bundle_refs
                                .iter()
                                .find(|(r, _)| r.starts_with("refs/heads/"))
                        })
                        .map(|(r, _)| r.clone())
                });
            total_git_refs += bundle_refs.len();
            parts.push(part_for_file(output_dir, &bundle_rel, "git_bundle")?);
            git_repositories.push(GitRepositoryEntry {
                name: repo_name,
                bundle: Some(bundle_rel),
                empty: false,
                head,
                ref_count: bundle_refs.len(),
                refs: bundle_refs,
            });
        }
    }

    // 4. Optional storage.json configuration.
    let storage_json_path = source.data_root.join("storage.json");
    if storage_json_path.try_exists()? {
        let raw = fs::read_to_string(&storage_json_path)?;
        StorageConfig::from_json_str(&raw)?;
        create_private_dir_all(&output_dir.join("config"))?;
        let rel_path = "config/storage.json".to_owned();
        write_synced(&output_dir.join(&rel_path), raw.as_bytes())?;
        parts.push(part_for_file(output_dir, &rel_path, "config")?);
    }

    // 5. Discover and export per-profile databases and their finished runner artifacts.
    let mut profiles_inventory = BTreeMap::new();
    for (profile_name, profile_db) in
        discover_profiles(&source.data_root, source.profiles_dir.as_deref())?
    {
        let profile_records_dir = output_dir
            .join("profiles")
            .join(&profile_name)
            .join("records");
        create_private_dir_all(&output_dir.join("profiles"))?;
        create_private_dir_all(&output_dir.join("profiles").join(&profile_name))?;
        create_private_dir_all(&profile_records_dir)?;

        let pconn = Connection::open_with_flags(&profile_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        pconn.busy_timeout(std::time::Duration::from_secs(5))?;
        let profile_schema = read_user_version(&pconn)?;
        if profile_schema > CURRENT_SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found: profile_schema,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        let ptx = pconn.unchecked_transaction()?;
        let _: i64 = ptx.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;

        let mut profile_tables = BTreeMap::new();
        for spec in EXPORT_TABLES {
            let rel_path = format!("profiles/{profile_name}/records/{}.jsonl", spec.name);
            let dest = output_dir.join(&rel_path);
            let count = if table_exists(&ptx, spec.name)? {
                export_table_jsonl(&ptx, spec, &dest)?
            } else {
                write_synced(&dest, b"")?;
                0
            };
            profile_tables.insert(spec.name.to_owned(), count);
            parts.push(part_for_file(output_dir, &rel_path, "records")?);
        }

        collect_reconnect_items(&ptx, &mut reconnect, Some(&profile_name))?;
        ptx.finish()?;
        drop(pconn);

        let profile_artifacts = export_runner_artifacts(
            &profile_db,
            output_dir,
            &format!("profiles/{profile_name}/runner_artifacts"),
            &mut parts,
        )?;
        profiles_inventory.insert(
            profile_name,
            ProfileInventory {
                tables: profile_tables,
                runner_artifacts: profile_artifacts,
            },
        );
    }

    parts.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = ExportManifest {
        format_version: EXPORT_FORMAT_VERSION.to_owned(),
        exported_at_ms: options.exported_at_ms,
        schema_version,
        counts: ExportInventory {
            tables: table_counts,
            files: file_count,
            git_repositories: git_repositories.len(),
            git_refs: total_git_refs,
            runner_artifacts,
            profiles: profiles_inventory,
        },
        parts,
        git_repositories,
        excluded: default_excluded_items(),
        reconnect,
    };

    // Write manifest.json last so an interrupted export never appears complete.
    let manifest_bytes = serde_json::to_vec_pretty(&manifest.to_json_value())
        .map_err(|err| StoreError::InvalidInput(format!("failed to serialize manifest: {err}")))?;
    write_synced(&output_dir.join("manifest.json"), &manifest_bytes)?;

    Ok(manifest)
}

/// Verify every part of an export bundle without modifying any target store.
///
/// Refuses missing, truncated, tampered, or syntactically corrupt parts and
/// names the exact damaged part in the returned error.
pub fn verify_bundle(bundle_dir: impl AsRef<Path>) -> Result<ExportManifest, StoreError> {
    let bundle_dir = bundle_dir.as_ref();
    let manifest_path = bundle_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|err| damaged("manifest.json", &format!("could not read manifest: {err}")))?;
    let manifest = ExportManifest::from_json_str(&raw)?;

    let mut seen_paths = BTreeSet::new();
    let mut file_parts = 0usize;
    let mut runner_artifact_parts = 0usize;
    let mut record_parts = BTreeMap::new();
    let mut profile_record_parts: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut profile_runner_artifact_parts: BTreeMap<String, usize> = BTreeMap::new();
    let mut bundle_heads: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    for part in &manifest.parts {
        validate_relative_bundle_path(&part.path)?;
        if !seen_paths.insert(part.path.clone()) {
            return Err(damaged(&part.path, "duplicate part entry in manifest"));
        }
        let abs = bundle_dir.join(&part.path);
        if !abs.try_exists()? {
            return Err(damaged(&part.path, "missing part"));
        }
        let bytes = fs::read(&abs)
            .map_err(|err| damaged(&part.path, &format!("unreadable part: {err}")))?;
        if bytes.len() as u64 != part.size_bytes {
            return Err(damaged(
                &part.path,
                &format!(
                    "size mismatch (expected {} bytes, found {} bytes)",
                    part.size_bytes,
                    bytes.len()
                ),
            ));
        }
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != part.sha256 {
            return Err(damaged(
                &part.path,
                &format!(
                    "SHA-256 mismatch (expected {}, found {actual_sha})",
                    part.sha256
                ),
            ));
        }
        match part.kind.as_str() {
            "file" => {
                let expected_name = part
                    .path
                    .strip_prefix("files/")
                    .ok_or_else(|| damaged(&part.path, "file part must live under files/"))?;
                if expected_name != actual_sha {
                    return Err(damaged(
                        &part.path,
                        "file digest name does not match content SHA-256",
                    ));
                }
                file_parts += 1;
            }
            "records" => {
                if let Some(table_name) = part
                    .path
                    .strip_prefix("records/")
                    .and_then(|s| s.strip_suffix(".jsonl"))
                    && !table_name.contains('/')
                {
                    let spec = find_table_spec(table_name)
                        .ok_or_else(|| damaged(&part.path, "unknown record table"))?;
                    let count = validate_jsonl_file(&abs, &part.path, spec)?;
                    record_parts.insert(table_name.to_owned(), count);
                } else if let Some((profile_name, table_name)) =
                    parse_profile_record_path(&part.path)?
                {
                    let spec = find_table_spec(table_name)
                        .ok_or_else(|| damaged(&part.path, "unknown record table"))?;
                    let count = validate_jsonl_file(&abs, &part.path, spec)?;
                    profile_record_parts
                        .entry(profile_name.to_owned())
                        .or_default()
                        .insert(table_name.to_owned(), count);
                } else {
                    return Err(damaged(
                        &part.path,
                        "record part must match records/<table>.jsonl or profiles/<name>/records/<table>.jsonl",
                    ));
                }
            }
            "runner_artifact" => {
                if let Some(sub) = part.path.strip_prefix("runner_artifacts/") {
                    validate_artifact_subpath(&part.path, sub)?;
                    runner_artifact_parts += 1;
                } else if let Some((profile_name, sub)) = parse_profile_artifact_path(&part.path)? {
                    validate_artifact_subpath(&part.path, sub)?;
                    *profile_runner_artifact_parts
                        .entry(profile_name.to_owned())
                        .or_insert(0) += 1;
                } else {
                    return Err(damaged(
                        &part.path,
                        "runner_artifact part must live under runner_artifacts/ or profiles/<name>/runner_artifacts/",
                    ));
                }
            }
            "git_bundle" => {
                let heads = list_bundle_heads(&abs)
                    .map_err(|err| damaged(&part.path, &format!("invalid git bundle: {err}")))?;
                if heads.is_empty() {
                    return Err(damaged(&part.path, "git bundle contains no refs"));
                }
                bundle_heads.insert(part.path.clone(), heads);
            }
            "config" => {
                if part.path == "config/storage.json" {
                    let text = std::str::from_utf8(&bytes)
                        .map_err(|_| damaged(&part.path, "config is not valid UTF-8"))?;
                    StorageConfig::from_json_str(text)
                        .map_err(|err| damaged(&part.path, &err.to_string()))?;
                }
            }
            other => {
                return Err(damaged(
                    &part.path,
                    &format!("unrecognized part kind '{other}'"),
                ));
            }
        }
    }

    // Verify all required record tables are present and counts match manifest.counts.
    for spec in EXPORT_TABLES {
        let rel = format!("records/{}.jsonl", spec.name);
        if optional_in_legacy_v1_bundle(spec.name)
            && !record_parts.contains_key(spec.name)
            && !manifest.counts.tables.contains_key(spec.name)
        {
            continue;
        }
        let Some(&actual_count) = record_parts.get(spec.name) else {
            return Err(damaged(&rel, "required record table missing from manifest"));
        };
        let expected_count = manifest
            .counts
            .tables
            .get(spec.name)
            .copied()
            .ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!("counts.tables missing entry for {}", spec.name),
                )
            })?;
        if actual_count != expected_count {
            return Err(damaged(
                &rel,
                &format!(
                    "row count mismatch (manifest expects {expected_count}, file has {actual_count})"
                ),
            ));
        }
    }

    if runner_artifact_parts != manifest.counts.runner_artifacts {
        return Err(damaged(
            "manifest.json",
            &format!(
                "runner_artifacts count mismatch (manifest expects {}, parts has {runner_artifact_parts})",
                manifest.counts.runner_artifacts
            ),
        ));
    }

    for profile_name in profile_record_parts
        .keys()
        .chain(profile_runner_artifact_parts.keys())
    {
        if !manifest.counts.profiles.contains_key(profile_name) {
            return Err(damaged(
                "manifest.json",
                &format!("counts.profiles missing entry for profile '{profile_name}'"),
            ));
        }
    }

    for (profile_name, expected_profile) in &manifest.counts.profiles {
        validate_profile_name(profile_name)?;
        let actual_tables = profile_record_parts.get(profile_name);
        for spec in EXPORT_TABLES {
            let rel = format!("profiles/{profile_name}/records/{}.jsonl", spec.name);
            let actual = actual_tables.and_then(|m| m.get(spec.name).copied());
            if optional_in_legacy_v1_bundle(spec.name)
                && actual.is_none()
                && !expected_profile.tables.contains_key(spec.name)
            {
                continue;
            }
            let Some(actual_count) = actual else {
                return Err(damaged(
                    &rel,
                    "required profile record table missing from manifest",
                ));
            };
            let expected_count =
                expected_profile
                    .tables
                    .get(spec.name)
                    .copied()
                    .ok_or_else(|| {
                        damaged(
                            "manifest.json",
                            &format!(
                                "counts.profiles.{profile_name}.tables missing entry for {}",
                                spec.name
                            ),
                        )
                    })?;
            if actual_count != expected_count {
                return Err(damaged(
                    &rel,
                    &format!(
                        "row count mismatch (manifest expects {expected_count}, file has {actual_count})"
                    ),
                ));
            }
        }
        let actual_artifacts = profile_runner_artifact_parts
            .get(profile_name)
            .copied()
            .unwrap_or(0);
        if actual_artifacts != expected_profile.runner_artifacts {
            return Err(damaged(
                "manifest.json",
                &format!(
                    "counts.profiles.{profile_name}.runner_artifacts mismatch (manifest expects {}, parts has {actual_artifacts})",
                    expected_profile.runner_artifacts
                ),
            ));
        }
    }

    if file_parts != manifest.counts.files {
        return Err(damaged(
            "manifest.json",
            &format!(
                "file count mismatch (manifest expects {}, parts has {file_parts})",
                manifest.counts.files
            ),
        ));
    }

    if manifest.git_repositories.len() != manifest.counts.git_repositories {
        return Err(damaged(
            "manifest.json",
            "git_repositories count does not match manifest.counts.git_repositories",
        ));
    }

    let mut counted_refs = 0usize;
    for repo in &manifest.git_repositories {
        validate_repo_name(&repo.name)?;
        if repo.empty {
            if repo.bundle.is_some() || repo.ref_count != 0 || !repo.refs.is_empty() {
                return Err(damaged(
                    "manifest.json",
                    &format!(
                        "empty git repository '{}' must have no bundle or refs",
                        repo.name
                    ),
                ));
            }
        } else {
            let bundle_rel = repo.bundle.as_deref().ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!(
                        "non-empty git repository '{}' is missing its bundle path",
                        repo.name
                    ),
                )
            })?;
            let Some(actual_heads) = bundle_heads.get(bundle_rel) else {
                return Err(damaged(
                    bundle_rel,
                    "git bundle is missing from manifest.parts",
                ));
            };
            if repo.refs.len() != repo.ref_count {
                return Err(damaged(
                    bundle_rel,
                    "git repository ref_count does not match refs list",
                ));
            }
            if actual_heads != &repo.refs {
                return Err(damaged(
                    bundle_rel,
                    "git bundle refs do not match manifest git_repositories[].refs",
                ));
            }
            counted_refs += repo.ref_count;
        }
    }

    if counted_refs != manifest.counts.git_refs {
        return Err(damaged(
            "manifest.json",
            &format!(
                "git_refs count mismatch (manifest expects {}, repos total {counted_refs})",
                manifest.counts.git_refs
            ),
        ));
    }

    Ok(manifest)
}

/// Restore a verified export bundle offline into a clean `target_dir`.
///
/// Refuses damaged/incomplete bundles (naming the damaged part) and refuses to
/// overwrite an existing non-empty target directory. Never replays actions,
/// never revives revoked grants, and never reopens closed incidents.
pub fn restore_bundle(
    bundle_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<RestoreReport, StoreError> {
    let bundle_dir = bundle_dir.as_ref();
    let target_dir = target_dir.as_ref();

    // 1. Refuse damaged or incomplete bundles BEFORE touching target_dir.
    let manifest = verify_bundle(bundle_dir)?;

    if target_dir.try_exists()? && fs::read_dir(target_dir)?.next().transpose()?.is_some() {
        return Err(StoreError::InvalidInput(format!(
            "restore target directory is not empty: {}",
            target_dir.display()
        )));
    }
    fs::create_dir_all(target_dir)?;

    // 2. Restore SQLite records into a fresh store in one atomic transaction.
    let db_path = target_dir.join("supremal.db");
    restore_database_records(bundle_dir, "records", &db_path, &manifest.counts.tables)?;

    // 2b. Restore finished runner artifact blobs for the primary database.
    restore_runner_artifacts(bundle_dir, &manifest.parts, "runner_artifacts/", &db_path)?;

    // 3. Restore content-addressed files.
    let mut restored_files = 0usize;
    let file_parts: Vec<&BundlePart> = manifest
        .parts
        .iter()
        .filter(|part| part.kind == "file")
        .collect();
    if !file_parts.is_empty() {
        let file_store = FilesystemFileStore::open(target_dir.join("files"))?;
        for part in file_parts {
            let bytes = fs::read(bundle_dir.join(&part.path))?;
            let digest = file_store.put_once(&bytes)?;
            if digest.as_str() != part.sha256 {
                return Err(damaged(&part.path, "restored file digest mismatch"));
            }
            restored_files += 1;
        }
    }

    // 4. Restore bare Git repositories from Git bundles.
    let mut restored_git_refs = 0usize;
    for repo in &manifest.git_repositories {
        let repo_target = if repo.name == "default" {
            target_dir.join("git")
        } else {
            target_dir.join("git").join(&repo.name)
        };
        if let Some(parent) = repo_target.parent() {
            fs::create_dir_all(parent)?;
        }
        let _bare = BareGitDataStore::open(&repo_target)?;
        if let Some(bundle_rel) = &repo.bundle {
            let bundle_abs = bundle_dir.join(bundle_rel);
            // Verify packfile and prerequisites inside the target bare repo.
            checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["bundle", "verify"])
                    .arg(&bundle_abs)
                    .output()?,
            )
            .map_err(|err| damaged(bundle_rel, &format!("git bundle verify failed: {err}")))?;
            // Fetch all refs from the bundle into the bare repository.
            checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["fetch", "--no-tags"])
                    .arg(&bundle_abs)
                    .arg("refs/*:refs/*")
                    .output()?,
            )
            .map_err(|err| damaged(bundle_rel, &format!("git fetch from bundle failed: {err}")))?;

            let restored_refs = list_bare_repo_refs(&repo_target)?;
            if restored_refs != repo.refs {
                return Err(damaged(
                    bundle_rel,
                    "restored git refs do not match manifest inventory",
                ));
            }
            restored_git_refs += restored_refs.len();
        }
        if let Some(head_ref) = &repo.head
            && head_ref.starts_with("refs/")
        {
            let _ = checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["symbolic-ref", "HEAD", head_ref])
                    .output()?,
            );
        }
    }

    restore_mirror_paths(&db_path, target_dir, &manifest.git_repositories)?;

    // 5. Restore optional storage.json configuration.
    if manifest
        .parts
        .iter()
        .any(|p| p.kind == "config" && p.path == "config/storage.json")
    {
        let raw = fs::read(bundle_dir.join("config/storage.json"))?;
        write_synced(&target_dir.join("storage.json"), &raw)?;
    }

    // 5b. Restore per-profile databases and their finished runner artifacts with private permissions.
    if !manifest.counts.profiles.is_empty() {
        create_private_dir_all(&target_dir.join("profiles"))?;
    }
    for (profile_name, profile_inv) in &manifest.counts.profiles {
        let profile = Profile::new(target_dir, profile_name)?;
        #[cfg(unix)]
        profile.secure_directory()?;
        #[cfg(not(unix))]
        if let Some(parent) = profile.database().parent() {
            create_private_dir_all(parent)?;
        }
        let profile_db = profile.database();
        restore_database_records(
            bundle_dir,
            &format!("profiles/{profile_name}/records"),
            &profile_db,
            &profile_inv.tables,
        )?;
        #[cfg(unix)]
        profile.secure_database_files()?;
        restore_runner_artifacts(
            bundle_dir,
            &manifest.parts,
            &format!("profiles/{profile_name}/runner_artifacts/"),
            &profile_db,
        )?;
    }

    // 6. Compute and verify the post-restore inventory against the manifest.
    let inventory = compute_restored_inventory(
        target_dir,
        &db_path,
        restored_files,
        manifest.git_repositories.len(),
        restored_git_refs,
    )?;
    let mut expected_counts = manifest.counts.clone();
    for spec in EXPORT_TABLES
        .iter()
        .filter(|spec| optional_in_legacy_v1_bundle(spec.name))
    {
        expected_counts
            .tables
            .entry(spec.name.to_owned())
            .or_insert(0);
    }
    // Pre-v7 databases did not have `automation_state`, whereas the restored schema
    // seeds the default singleton row (`stopped = 0`).
    if manifest.schema_version < 7
        && expected_counts.tables.get("automation_state").copied() == Some(0)
    {
        expected_counts
            .tables
            .insert("automation_state".to_owned(), 1);
    }
    for profile_inv in expected_counts.profiles.values_mut() {
        for spec in EXPORT_TABLES
            .iter()
            .filter(|spec| optional_in_legacy_v1_bundle(spec.name))
        {
            profile_inv.tables.entry(spec.name.to_owned()).or_insert(0);
        }
        if profile_inv.tables.get("automation_state").copied() == Some(0) {
            profile_inv.tables.insert("automation_state".to_owned(), 1);
        }
    }
    let inventory_matched = inventory == expected_counts;
    if !inventory_matched {
        return Err(StoreError::Backend {
            backend: "restore".into(),
            message: "restored inventory does not match export manifest".into(),
        });
    }

    Ok(RestoreReport {
        format_version: manifest.format_version,
        schema_version: manifest.schema_version,
        target_dir: target_dir.to_path_buf(),
        database_path: db_path,
        inventory,
        inventory_matched,
        reconnect: manifest.reconnect,
        excluded: manifest.excluded,
    })
}

/// Compute the live inventory of a data directory (tables, files, git repos, git refs, runner artifacts, profiles).
pub fn compute_inventory(source: &ExportSource) -> Result<ExportInventory, StoreError> {
    let conn = Connection::open_with_flags(&source.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tables = count_tables(&conn)?;
    let runner_artifacts = count_runner_artifacts(&source.database)?;

    let mut files = 0usize;
    if let Some(files_dir) = &source.files_dir
        && files_dir.try_exists()?
    {
        for entry in fs::read_dir(files_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| !n.starts_with('.'))
            {
                files += 1;
            }
        }
    }

    let mut git_repositories = 0usize;
    let mut git_refs = 0usize;
    for (_, path) in export_git_repos(source.git_dir.as_deref(), &conn)? {
        git_repositories += 1;
        git_refs += list_bare_repo_refs(&path)?.len();
    }

    let mut profiles = BTreeMap::new();
    for (profile_name, profile_db) in
        discover_profiles(&source.data_root, source.profiles_dir.as_deref())?
    {
        let pconn = Connection::open_with_flags(&profile_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        profiles.insert(
            profile_name,
            ProfileInventory {
                tables: count_tables(&pconn)?,
                runner_artifacts: count_runner_artifacts(&profile_db)?,
            },
        );
    }

    Ok(ExportInventory {
        tables,
        files,
        git_repositories,
        git_refs,
        runner_artifacts,
        profiles,
    })
}

fn compute_restored_inventory(
    target_dir: &Path,
    db_path: &Path,
    files: usize,
    git_repositories: usize,
    git_refs: usize,
) -> Result<ExportInventory, StoreError> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tables = count_tables(&conn)?;
    let runner_artifacts = count_runner_artifacts(db_path)?;

    let profiles_dir = target_dir.join("profiles");
    let mut profiles = BTreeMap::new();
    for (profile_name, profile_db) in discover_profiles(target_dir, Some(&profiles_dir))? {
        let pconn = Connection::open_with_flags(&profile_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        profiles.insert(
            profile_name,
            ProfileInventory {
                tables: count_tables(&pconn)?,
                runner_artifacts: count_runner_artifacts(&profile_db)?,
            },
        );
    }

    Ok(ExportInventory {
        tables,
        files,
        git_repositories,
        git_refs,
        runner_artifacts,
        profiles,
    })
}

fn count_tables(conn: &Connection) -> Result<BTreeMap<String, usize>, StoreError> {
    let mut tables = BTreeMap::new();
    for spec in EXPORT_TABLES {
        let count = if table_exists(conn, spec.name)? {
            let n: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |r| {
                    r.get(0)
                })?;
            usize::try_from(n).unwrap_or(0)
        } else {
            0
        };
        tables.insert(spec.name.to_owned(), count);
    }
    Ok(tables)
}

fn default_excluded_items() -> Vec<ExcludedItem> {
    vec![
        ExcludedItem {
            item: "secrets".into(),
            category: "credentials".into(),
            reason: "OS credential store tokens and isolated CLI configs (gh/) are never exported; reconnect listed accounts after restore.".into(),
        },
        ExcludedItem {
            item: "profile_accounts.credential_key".into(),
            category: "credentials".into(),
            reason: "Local OS keyring reference is machine-specific and cleared on restore.".into(),
        },
        ExcludedItem {
            item: "rehearsal_cache".into(),
            category: "cache".into(),
            reason: "Disposable merge-rehearsal cache; recomputed on demand.".into(),
        },
        ExcludedItem {
            item: "repository_cache".into(),
            category: "cache".into(),
            reason: "Disposable remote repository cache; refreshed on sync.".into(),
        },
        ExcludedItem {
            item: "runner_workspaces".into(),
            category: "runtime".into(),
            reason: "Transient runner workspaces (*.runner-blobs/workspaces/) contain in-flight scratch state and are never exported.".into(),
        },
        ExcludedItem {
            item: "runner_caches".into(),
            category: "cache".into(),
            reason: "Disposable runner caches (*.runner-blobs/caches/) are rebuildable and never exported.".into(),
        },
        ExcludedItem {
            item: "relationships".into(),
            category: "index".into(),
            reason: "Rebuildable relationship index; recomputed from authoritative records.".into(),
        },
        ExcludedItem {
            item: "search".into(),
            category: "index".into(),
            reason: "Rebuildable full-text search index; recomputed from authoritative records.".into(),
        },
        ExcludedItem {
            item: "runtime_files".into(),
            category: "runtime".into(),
            reason: "Lock files (*.writer.lock, *.dispatch.lock), WAL/SHM sidecars, and pre-migration backups (*.bak-v*) are excluded.".into(),
        },
    ]
}

fn collect_reconnect_items(
    conn: &Connection,
    out: &mut Vec<ReconnectItem>,
    profile_name: Option<&str>,
) -> Result<(), StoreError> {
    let mut seen = BTreeSet::new();
    let source_prefix = profile_name
        .map(|name| format!("profile:{name}:"))
        .unwrap_or_default();

    if table_exists(conn, "credential_refs")? {
        let mut stmt = conn.prepare(
            "SELECT provider, instance, provider_user_id, login, scopes, status
               FROM credential_refs
              ORDER BY provider, instance, provider_user_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (provider, instance, user_id, login, scopes, status) = row?;
            if status == "revoked" {
                continue;
            }
            let key = (provider.clone(), instance.clone(), user_id.clone());
            seen.insert(key);
            out.push(ReconnectItem {
                provider,
                instance,
                account_id: user_id,
                login: Some(login),
                scopes: Some(scopes),
                source: format!("{source_prefix}credential_refs"),
                reason: "Sign in again to restore OS credential store token.".into(),
            });
        }
    }

    if table_exists(conn, "profile_accounts")? {
        let mut stmt = conn.prepare(
            "SELECT id, provider, instance, active
               FROM profile_accounts
              WHERE active = 1
              ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (id, provider, instance) = row?;
            let key = (provider.clone(), instance.clone(), id.clone());
            if seen.insert(key) {
                out.push(ReconnectItem {
                    provider,
                    instance,
                    account_id: id,
                    login: None,
                    scopes: None,
                    source: format!("{source_prefix}profile_accounts"),
                    reason: "Reconnect profile account credentials after restore.".into(),
                });
            }
        }
    }

    Ok(())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?;
    Ok(exists)
}

fn export_table_jsonl(
    conn: &Connection,
    spec: &TableSpec,
    dest: &Path,
) -> Result<usize, StoreError> {
    let cols = spec.columns.join(", ");
    let sql = format!(
        "SELECT {cols} FROM {} ORDER BY {}",
        spec.name, spec.order_by
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut file = create_private_file(dest)?;
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        let mut obj = Map::with_capacity(spec.columns.len());
        for (idx, col) in spec.columns.iter().enumerate() {
            let val = if spec.name == "repository_mirrors" && *col == "local_path" {
                json!(mirror_repository_name(&row.get::<_, String>(0)?))
            } else {
                let raw = sql_ref_to_json(row.get_ref(idx)?)?;
                if spec.redacted_columns.contains(col) {
                    match raw {
                        Value::String(text) => Value::String(redact_exported_text(&text)),
                        other => other,
                    }
                } else {
                    raw
                }
            };
            obj.insert((*col).to_owned(), val);
        }
        serde_json::to_writer(&mut file, &Value::Object(obj))
            .map_err(|err| StoreError::InvalidInput(format!("JSONL encode error: {err}")))?;
        file.write_all(b"\n")?;
        count += 1;
    }
    file.sync_all()?;
    Ok(count)
}

fn validate_jsonl_file(abs: &Path, rel: &str, spec: &TableSpec) -> Result<usize, StoreError> {
    let file = File::open(abs).map_err(|err| damaged(rel, &err.to_string()))?;
    let reader = BufReader::new(file);
    let mut count = 0usize;
    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|err| damaged(rel, &format!("line {}: {err}", idx + 1)))?;
        if line.is_empty() {
            return Err(damaged(
                rel,
                &format!("line {}: unexpected blank line", idx + 1),
            ));
        }
        let value: Value = serde_json::from_str(&line)
            .map_err(|err| damaged(rel, &format!("line {}: invalid JSON: {err}", idx + 1)))?;
        let obj = value
            .as_object()
            .ok_or_else(|| damaged(rel, &format!("line {}: expected JSON object", idx + 1)))?;
        for col in spec.columns {
            if !obj.contains_key(*col) {
                return Err(damaged(
                    rel,
                    &format!("line {}: missing column '{col}'", idx + 1),
                ));
            }
        }
        count += 1;
    }
    Ok(count)
}

fn import_table_jsonl(
    conn: &Connection,
    abs: &Path,
    rel: &str,
    spec: &TableSpec,
) -> Result<usize, StoreError> {
    let cols = spec.columns.join(", ");
    let placeholders = (1..=spec.columns.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("INSERT INTO {} ({cols}) VALUES ({placeholders})", spec.name);
    let mut stmt = conn.prepare(&sql)?;

    let file = File::open(abs).map_err(|err| damaged(rel, &err.to_string()))?;
    let reader = BufReader::new(file);
    let mut count = 0usize;

    for (idx, line) in reader.lines().enumerate() {
        let line = line.map_err(|err| damaged(rel, &format!("line {}: {err}", idx + 1)))?;
        let value: Value = serde_json::from_str(&line)
            .map_err(|err| damaged(rel, &format!("line {}: invalid JSON: {err}", idx + 1)))?;
        let mut obj = match value {
            Value::Object(map) => map,
            _ => {
                return Err(damaged(
                    rel,
                    &format!("line {}: expected JSON object", idx + 1),
                ));
            }
        };

        // Never mark a restored credential_ref as active because OS secrets are not exported.
        if spec.name == "credential_refs"
            && obj.get("status").and_then(Value::as_str) == Some("active")
        {
            obj.insert("status".into(), Value::String("missing".into()));
            obj.insert(
                "status_message".into(),
                Value::String("reconnect after restore (credentials are not exported)".into()),
            );
        }

        // Never re-lease queued or leased runner jobs after offline restore.
        if spec.name == "runner_jobs"
            && matches!(
                obj.get("status").and_then(Value::as_str),
                Some("queued" | "leased")
            )
        {
            obj.insert("status".into(), Value::String("uncertain".into()));
            obj.insert("runner_id".into(), Value::Null);
            obj.insert("leased_at_ms".into(), Value::Null);
            obj.insert("expires_at_ms".into(), Value::Null);
        }

        // Never replay undelivered runner host reports after offline restore.
        if spec.name == "runner_report_deliveries"
            && matches!(
                obj.get("delivered"),
                Some(Value::Number(n)) if n.as_i64() == Some(0)
            )
            || (spec.name == "runner_report_deliveries"
                && obj.get("delivered").and_then(Value::as_bool) == Some(false))
        {
            obj.insert("delivered".into(), json!(1));
            let note = match obj.get("last_error").and_then(Value::as_str) {
                Some(prev) if !prev.is_empty() => {
                    format!("suppressed on restore (non-replay); previous error: {prev}")
                }
                _ => "suppressed on restore (non-replay)".to_owned(),
            };
            obj.insert("last_error".into(), Value::String(note));
        }

        let mut params = Vec::with_capacity(spec.columns.len());
        for col in spec.columns {
            let v = obj.get(*col).ok_or_else(|| {
                damaged(rel, &format!("line {}: missing column '{col}'", idx + 1))
            })?;
            params.push(json_to_sql_value(v, rel, idx + 1)?);
        }
        stmt.execute(rusqlite::params_from_iter(params))
            .map_err(|err| damaged(rel, &format!("line {}: insert failed: {err}", idx + 1)))?;
        count += 1;
    }

    Ok(count)
}

fn redact_exported_text(text: &str) -> String {
    if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
        if redact_json_value(&mut parsed) {
            return serde_json::to_string(&parsed)
                .unwrap_or_else(|_| forge_core::packet::redact_secrets(text));
        }
        return text.to_owned();
    }
    forge_core::packet::redact_secrets(text)
}

fn redact_json_value(value: &mut Value) -> bool {
    match value {
        Value::String(s) => {
            let scrubbed = forge_core::packet::redact_secrets(s);
            if scrubbed != *s {
                *s = scrubbed;
                true
            } else {
                false
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json_value(item);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for item in map.values_mut() {
                changed |= redact_json_value(item);
            }
            changed
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn sql_ref_to_json(value: ValueRef<'_>) -> Result<Value, StoreError> {
    Ok(match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| StoreError::InvalidInput("database contains non-UTF-8 text".into()))?;
            Value::String(s.to_owned())
        }
        ValueRef::Blob(bytes) => json!({ "$blob_hex": hex_encode(bytes) }),
    })
}

fn json_to_sql_value(value: &Value, rel: &str, line: usize) -> Result<SqlValue, StoreError> {
    match value {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(b) => Ok(SqlValue::Integer(i64::from(*b))),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(SqlValue::Integer(i))
            } else if let Some(f) = n.as_f64() {
                Ok(SqlValue::Real(f))
            } else {
                Err(damaged(
                    rel,
                    &format!("line {line}: unsupported numeric value"),
                ))
            }
        }
        Value::String(s) => Ok(SqlValue::Text(s.clone())),
        Value::Object(map) if map.len() == 1 && map.contains_key("$blob_hex") => {
            let hex = map["$blob_hex"]
                .as_str()
                .ok_or_else(|| damaged(rel, &format!("line {line}: invalid $blob_hex")))?;
            let bytes = hex_decode(hex)
                .ok_or_else(|| damaged(rel, &format!("line {line}: invalid hex in $blob_hex")))?;
            Ok(SqlValue::Blob(bytes))
        }
        _ => Err(damaged(
            rel,
            &format!("line {line}: unsupported JSON value in record column"),
        )),
    }
}

fn find_table_spec(name: &str) -> Option<&'static TableSpec> {
    EXPORT_TABLES.iter().find(|spec| spec.name == name)
}

fn part_for_file(root: &Path, rel_path: &str, kind: &str) -> Result<BundlePart, StoreError> {
    let bytes = fs::read(root.join(rel_path))?;
    Ok(BundlePart {
        path: rel_path.to_owned(),
        kind: kind.to_owned(),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
    })
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn create_private_dir_all(path: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<File, StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        Ok(File::create(path)?)
    }
}

fn restrict_file_permissions(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn damaged(part: &str, detail: &str) -> StoreError {
    StoreError::InvalidInput(format!("damaged or incomplete bundle ({part}): {detail}"))
}

fn validate_relative_bundle_path(rel: &str) -> Result<(), StoreError> {
    if rel.is_empty() || rel.contains('\\') || rel.starts_with('/') {
        return Err(damaged(rel, "invalid relative part path"));
    }
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(damaged(rel, "part path must not escape bundle directory")),
        }
    }
    Ok(())
}

fn validate_repo_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty() || name.contains('\\') || name.starts_with('/') {
        return Err(damaged(
            "manifest.json",
            &format!("invalid git repository name '{name}'"),
        ));
    }
    for component in Path::new(name).components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(damaged(
                    "manifest.json",
                    &format!("git repository name '{name}' must not escape git/"),
                ));
            }
        }
    }
    Ok(())
}

fn read_symbolic_head(repo: &Path) -> Result<Option<String>, StoreError> {
    let output = git_cmd()
        .current_dir(repo)
        .arg("--git-dir=.")
        .args(["symbolic-ref", "-q", "HEAD"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| StoreError::Backend {
            backend: "bare-git".into(),
            message: "Git symbolic-ref returned invalid UTF-8".into(),
        })?
        .trim();
    if text.starts_with("refs/") {
        Ok(Some(text.to_owned()))
    } else {
        Ok(None)
    }
}

fn export_git_repos(
    git_dir: Option<&Path>,
    conn: &Connection,
) -> Result<Vec<(String, PathBuf)>, StoreError> {
    let mut repos = match git_dir {
        Some(dir) if dir.try_exists()? => discover_bare_git_repos(dir)?,
        _ => Vec::new(),
    };
    if table_exists(conn, "repository_mirrors")? {
        let mut query =
            conn.prepare("SELECT repo_id, local_path FROM repository_mirrors ORDER BY repo_id")?;
        for row in query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (repo_id, path) = row?;
            let path = PathBuf::from(path).canonicalize()?;
            if !is_bare_repo_dir(&path)? {
                return Err(StoreError::InvalidInput(format!(
                    "mirror repository is not bare: {repo_id}"
                )));
            }
            repos.retain(|(_, existing)| existing.canonicalize().ok().as_ref() != Some(&path));
            repos.push((mirror_repository_name(&repo_id), path));
        }
    }
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    if repos.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(StoreError::InvalidInput(
            "duplicate repository name in export".into(),
        ));
    }
    Ok(repos)
}

fn restore_mirror_paths(
    db: &Path,
    target: &Path,
    repositories: &[GitRepositoryEntry],
) -> Result<(), StoreError> {
    let mut store = SqliteStore::open(db)?;
    let mirrors = store.list_mirrors()?;
    let tx = store.conn.transaction()?;
    for mirror in mirrors {
        let name = mirror_repository_name(&mirror.repo_id);
        if mirror.local_path != name || !repositories.iter().any(|repo| repo.name == name) {
            return Err(damaged(
                "records/repository_mirrors.jsonl",
                "missing or invalid mirror repository",
            ));
        }
        let path = target.join("git").join(name).canonicalize()?;
        let local_path = path
            .to_str()
            .ok_or_else(|| StoreError::InvalidInput("mirror path must be UTF-8".into()))?;
        if let forge_core::mirror::MirrorConfig::Incoming { source } = &mirror.config {
            forge_git::mirror::protect_incoming(&path, source).map_err(|error| {
                StoreError::Backend {
                    backend: "bare-git".into(),
                    message: error.to_string(),
                }
            })?;
        }
        tx.execute(
            "UPDATE repository_mirrors SET local_path = ?2 WHERE repo_id = ?1",
            (&mirror.repo_id, local_path),
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn discover_bare_git_repos(git_dir: &Path) -> Result<Vec<(String, PathBuf)>, StoreError> {
    if is_bare_repo_dir(git_dir)? {
        return Ok(vec![("default".to_owned(), git_dir.to_path_buf())]);
    }
    let mut repos = Vec::new();
    collect_bare_repos(git_dir, git_dir, &mut repos)?;
    repos.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(repos)
}

fn collect_bare_repos(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StoreError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if is_bare_repo_dir(&path)? {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| StoreError::InvalidInput("invalid git repository path".into()))?;
            let name = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((name, path));
        } else {
            collect_bare_repos(root, &path, out)?;
        }
    }
    Ok(())
}

fn is_bare_repo_dir(path: &Path) -> Result<bool, StoreError> {
    Ok(path.join("HEAD").try_exists()? && path.join("objects").is_dir())
}

fn list_bare_repo_refs(repo: &Path) -> Result<Vec<(String, String)>, StoreError> {
    let output = checked_git(
        git_cmd()
            .current_dir(repo)
            .arg("--git-dir=.")
            .args(["for-each-ref", "--format=%(refname) %(objectname)", "refs/"])
            .output()?,
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| StoreError::Backend {
        backend: "bare-git".into(),
        message: "Git returned invalid UTF-8".into(),
    })?;
    let mut refs = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (name, oid) = line.split_once(' ').ok_or_else(|| StoreError::Backend {
            backend: "bare-git".into(),
            message: "invalid Git ref listing".into(),
        })?;
        refs.push((name.to_owned(), oid.to_owned()));
    }
    refs.sort();
    Ok(refs)
}

fn list_bundle_heads(bundle: &Path) -> Result<Vec<(String, String)>, StoreError> {
    let output = checked_git(
        git_cmd()
            .args(["bundle", "list-heads"])
            .arg(bundle)
            .output()?,
    )?;
    let text = std::str::from_utf8(&output).map_err(|_| StoreError::Backend {
        backend: "bare-git".into(),
        message: "Git bundle list-heads returned invalid UTF-8".into(),
    })?;
    let mut refs = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (oid, name) = line.split_once(' ').ok_or_else(|| StoreError::Backend {
            backend: "bare-git".into(),
            message: "invalid git bundle list-heads output".into(),
        })?;
        if name.starts_with("refs/") {
            refs.push((name.to_owned(), oid.to_owned()));
        }
    }
    refs.sort();
    Ok(refs)
}

fn git_cmd() -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(key);
        }
    }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["-c", "core.fsync=all", "-c", "core.fsyncMethod=fsync", "-c"])
        .arg(format!("core.hooksPath={null}"));
    cmd
}

fn checked_git(output: Output) -> Result<Vec<u8>, StoreError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(StoreError::Backend {
            backend: "bare-git".into(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

fn runner_blob_root_for(db_path: &Path) -> PathBuf {
    let mut path = db_path.as_os_str().to_owned();
    path.push(".runner-blobs");
    path.into()
}

fn collect_artifact_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), StoreError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_artifact_files(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| StoreError::InvalidInput("invalid runner artifact path".into()))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            validate_artifact_subpath(&rel_str, &rel_str)?;
            out.push((rel_str, path));
        }
    }
    Ok(())
}

fn export_runner_artifacts(
    db_path: &Path,
    output_dir: &Path,
    bundle_prefix: &str,
    parts: &mut Vec<BundlePart>,
) -> Result<usize, StoreError> {
    let artifacts_root = runner_blob_root_for(db_path).join("artifacts");
    if !artifacts_root.try_exists()? || !fs::symlink_metadata(&artifacts_root)?.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    collect_artifact_files(&artifacts_root, &artifacts_root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let prefix_dir = output_dir.join(bundle_prefix);
    if !files.is_empty() {
        create_private_dir_under(output_dir, Path::new(bundle_prefix))?;
    }
    let mut count = 0usize;
    for (rel_sub, src_path) in files {
        let bytes = fs::read(&src_path)?;
        let rel_bundle = format!("{bundle_prefix}/{rel_sub}");
        let dest_abs = output_dir.join(&rel_bundle);
        if let Some(rel_parent) = Path::new(&rel_sub).parent()
            && !rel_parent.as_os_str().is_empty()
        {
            create_private_dir_under(&prefix_dir, rel_parent)?;
        }
        write_synced(&dest_abs, &bytes)?;
        parts.push(BundlePart {
            path: rel_bundle,
            kind: "runner_artifact".into(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
        });
        count += 1;
    }
    Ok(count)
}

fn restore_runner_artifacts(
    bundle_dir: &Path,
    parts: &[BundlePart],
    bundle_prefix: &str,
    restored_db_path: &Path,
) -> Result<usize, StoreError> {
    let matching: Vec<(&BundlePart, &str)> = parts
        .iter()
        .filter(|part| part.kind == "runner_artifact")
        .filter_map(|part| part.path.strip_prefix(bundle_prefix).map(|sub| (part, sub)))
        .collect();
    if matching.is_empty() {
        return Ok(0);
    }
    let blob_root = runner_blob_root_for(restored_db_path);
    create_private_dir_all(&blob_root)?;
    let artifacts_root = blob_root.join("artifacts");
    create_private_dir_all(&artifacts_root)?;

    let mut count = 0usize;
    for (part, sub) in matching {
        validate_artifact_subpath(&part.path, sub)?;
        let bytes = fs::read(bundle_dir.join(&part.path))?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != part.sha256 {
            return Err(damaged(
                &part.path,
                "restored runner artifact digest mismatch",
            ));
        }
        let dest = artifacts_root.join(sub);
        if let Some(rel_parent) = Path::new(sub).parent()
            && !rel_parent.as_os_str().is_empty()
        {
            create_private_dir_under(&artifacts_root, rel_parent)?;
        }
        write_synced(&dest, &bytes)?;
        count += 1;
    }
    Ok(count)
}

fn count_runner_artifacts(db_path: &Path) -> Result<usize, StoreError> {
    let artifacts_root = runner_blob_root_for(db_path).join("artifacts");
    if !artifacts_root.try_exists()? || !fs::symlink_metadata(&artifacts_root)?.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    collect_artifact_files(&artifacts_root, &artifacts_root, &mut files)?;
    Ok(files.len())
}

fn discover_profiles(
    data_root: &Path,
    profiles_dir: Option<&Path>,
) -> Result<Vec<(String, PathBuf)>, StoreError> {
    let Some(dir) = profiles_dir else {
        return Ok(Vec::new());
    };
    if !dir.try_exists()? || !fs::symlink_metadata(dir)?.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let dir_name = entry.file_name();
        let Some(dir_str) = dir_name.to_str() else {
            continue;
        };
        let Some(profile_name) = dir_str.strip_prefix("profile-") else {
            continue;
        };
        let profile = Profile::new(data_root, profile_name)?;
        let db_path = profile.database();
        if db_path.try_exists()? && fs::symlink_metadata(&db_path)?.is_file() {
            found.push((profile_name.to_owned(), db_path));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

fn validate_profile_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(damaged(
            "manifest.json",
            &format!("invalid profile name '{name}'"),
        ));
    }
    Ok(())
}

fn parse_profile_record_path(rel: &str) -> Result<Option<(&str, &str)>, StoreError> {
    let Some(rest) = rel.strip_prefix("profiles/") else {
        return Ok(None);
    };
    let Some((profile_name, tail)) = rest.split_once("/records/") else {
        return Ok(None);
    };
    validate_profile_name(profile_name)?;
    let Some(table_name) = tail.strip_suffix(".jsonl") else {
        return Ok(None);
    };
    if table_name.is_empty() || table_name.contains('/') {
        return Ok(None);
    }
    Ok(Some((profile_name, table_name)))
}

fn parse_profile_artifact_path(rel: &str) -> Result<Option<(&str, &str)>, StoreError> {
    let Some(rest) = rel.strip_prefix("profiles/") else {
        return Ok(None);
    };
    let Some((profile_name, sub)) = rest.split_once("/runner_artifacts/") else {
        return Ok(None);
    };
    validate_profile_name(profile_name)?;
    Ok(Some((profile_name, sub)))
}

fn validate_artifact_subpath(part_path: &str, sub: &str) -> Result<(), StoreError> {
    if sub.is_empty() || sub.contains('\\') || sub.starts_with('/') || sub.contains("//") {
        return Err(damaged(part_path, "invalid runner artifact relative path"));
    }
    let mut has_component = false;
    for component in Path::new(sub).components() {
        match component {
            Component::Normal(seg) if !seg.is_empty() => {
                has_component = true;
            }
            _ => {
                return Err(damaged(
                    part_path,
                    "runner artifact path must not escape artifacts directory",
                ));
            }
        }
    }
    if !has_component {
        return Err(damaged(part_path, "empty runner artifact relative path"));
    }
    Ok(())
}

fn create_private_dir_under(base: &Path, rel: &Path) -> Result<(), StoreError> {
    let mut current = base.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                create_private_dir_all(&current)?;
            }
            _ => {
                return Err(StoreError::InvalidInput(
                    "invalid relative directory component".into(),
                ));
            }
        }
    }
    Ok(())
}

fn restore_database_records(
    bundle_dir: &Path,
    records_prefix: &str,
    db_path: &Path,
    counts_tables: &BTreeMap<String, usize>,
) -> Result<(), StoreError> {
    let store = SqliteStore::open(db_path)?;
    drop(store);

    let mut conn = Connection::open(db_path)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    // Clear the default seeded automation_state row if the bundle has one.
    let automation_rel = format!("{records_prefix}/automation_state.jsonl");
    let automation_path = bundle_dir.join(&automation_rel);
    if fs::metadata(&automation_path)?.len() > 0 {
        tx.execute("DELETE FROM automation_state", [])?;
    }

    for spec in EXPORT_TABLES {
        if spec.name == "api_events" {
            continue;
        }
        if optional_in_legacy_v1_bundle(spec.name) && !counts_tables.contains_key(spec.name) {
            continue;
        }
        let rel = format!("{records_prefix}/{}.jsonl", spec.name);
        import_table_jsonl(&tx, &bundle_dir.join(&rel), &rel, spec)?;
    }

    // Replace trigger-generated api_events with the exact exported api_events rows.
    tx.execute("DELETE FROM api_events", [])?;
    if let Some(api_spec) = find_table_spec("api_events") {
        let rel = format!("{records_prefix}/api_events.jsonl");
        import_table_jsonl(&tx, &bundle_dir.join(&rel), &rel, api_spec)?;
    }

    // Advance sqlite_sequence for all AUTOINCREMENT tables.
    for spec in EXPORT_TABLES {
        if let Some(col) = spec.autoincrement_col {
            let max_id: Option<i64> = tx.query_row(
                &format!("SELECT MAX({col}) FROM {}", spec.name),
                [],
                |row| row.get(0),
            )?;
            if let Some(max_id) = max_id {
                let updated = tx.execute(
                    "UPDATE sqlite_sequence SET seq = MAX(seq, ?1) WHERE name = ?2",
                    rusqlite::params![max_id, spec.name],
                )?;
                if updated == 0 {
                    tx.execute(
                        "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                        rusqlite::params![spec.name, max_id],
                    )?;
                }
            }
        }
    }

    tx.commit()?;
    drop(conn);
    Ok(())
}

/// Inspect `sqlite_master` and `PRAGMA table_info` on a migrated database to verify
/// every table and column is classified in `EXPORT_TABLES`, `EXCLUDED_TABLES`,
/// `EXCLUDED_COLUMNS`, or `SQLITE_INTERNAL_TABLES`.
#[cfg(test)]
fn check_schema_export_coverage(conn: &Connection) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("query sqlite_master");
    let db_tables: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("map sqlite_master")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect sqlite_master");
    drop(stmt);

    let db_table_set: BTreeSet<&str> = db_tables.iter().map(String::as_str).collect();
    for spec in EXPORT_TABLES {
        if !db_table_set.contains(spec.name) {
            errors.push(format!(
                "EXPORT_TABLES declares missing table '{}'",
                spec.name
            ));
        }
    }

    for table in &db_tables {
        if SQLITE_INTERNAL_TABLES.contains(&table.as_str())
            || EXCLUDED_TABLES.contains(&table.as_str())
        {
            continue;
        }
        let Some(spec) = find_table_spec(table) else {
            errors.push(format!(
                "unclassified table '{table}': add to EXPORT_TABLES or EXCLUDED_TABLES"
            ));
            continue;
        };
        let mut info_stmt = conn
            .prepare(&format!("PRAGMA table_info(\"{table}\")"))
            .expect("query PRAGMA table_info");
        let db_cols: Vec<String> = info_stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("map PRAGMA table_info")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect PRAGMA table_info");
        let db_col_set: BTreeSet<&str> = db_cols.iter().map(String::as_str).collect();
        for col in &db_cols {
            if !spec.columns.contains(&col.as_str())
                && !EXCLUDED_COLUMNS.contains(&(table.as_str(), col.as_str()))
            {
                errors.push(format!(
                    "unclassified column '{table}.{col}': add to EXPORT_TABLES or EXCLUDED_COLUMNS"
                ));
            }
        }
        for &declared_col in spec.columns {
            if !db_col_set.contains(declared_col) {
                errors.push(format!(
                    "EXPORT_TABLES declares missing column '{table}.{declared_col}'"
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_drift_guard_covers_all_migrated_tables_and_columns() {
        let db = crate::tests::temp_db("schema-drift-guard");
        let store = SqliteStore::open(&db).unwrap();
        let result = check_schema_export_coverage(&store.conn);
        assert!(
            result.is_ok(),
            "schema drift detected:\n{}",
            result.unwrap_err().join("\n")
        );
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn schema_drift_guard_fails_on_unclassified_table_or_column() {
        let db = crate::tests::temp_db("schema-drift-detect");
        let store = SqliteStore::open(&db).unwrap();

        // 1. Adding an unclassified table must fail the drift guard.
        store
            .conn
            .execute_batch("CREATE TABLE future_unclassified (id INTEGER PRIMARY KEY);")
            .unwrap();
        let errs = check_schema_export_coverage(&store.conn).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("future_unclassified")),
            "expected error naming future_unclassified, got: {errs:?}"
        );
        store
            .conn
            .execute_batch("DROP TABLE future_unclassified;")
            .unwrap();
        assert!(check_schema_export_coverage(&store.conn).is_ok());

        // 2. Adding an unclassified column must fail the drift guard.
        store
            .conn
            .execute_batch("ALTER TABLE runners ADD COLUMN future_col TEXT;")
            .unwrap();
        let errs = check_schema_export_coverage(&store.conn).unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("runners.future_col")),
            "expected error naming runners.future_col, got: {errs:?}"
        );

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn legacy_v1_bundle_without_runner_tables_artifacts_or_profiles_verifies_and_restores() {
        let root = crate::tests::temp_db("legacy-v1-compat");
        let src = root.join("src");
        let bundle = root.join("bundle");
        let dst = root.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&dst).unwrap();

        drop(SqliteStore::open(src.join("supremal.db")).unwrap());
        let source = ExportSource::from_data_root(&src);
        let manifest = export_bundle(
            &source,
            &bundle,
            ExportOptions {
                exported_at_ms: 1_700_000_000_000,
            },
        )
        .unwrap();

        // Simulate a legacy v17 supremal.export.v1 bundle by removing v18+ tables,
        // runner_artifacts, and profiles from manifest.json and deleting their jsonl files.
        let mut legacy_json = manifest.to_json_value();
        legacy_json["schema_version"] = json!(17);
        let counts = legacy_json["counts"].as_object_mut().unwrap();
        counts.remove("runner_artifacts");
        counts.remove("profiles");
        let tables = counts["tables"].as_object_mut().unwrap();
        for spec in EXPORT_TABLES
            .iter()
            .filter(|s| optional_in_legacy_v1_bundle(s.name))
        {
            tables.remove(spec.name);
            let _ = fs::remove_file(bundle.join(format!("records/{}.jsonl", spec.name)));
        }
        let parts = legacy_json["parts"].as_array_mut().unwrap();
        parts.retain(|p| {
            let path = p["path"].as_str().unwrap_or("");
            !EXPORT_TABLES
                .iter()
                .filter(|s| optional_in_legacy_v1_bundle(s.name))
                .any(|s| path == format!("records/{}.jsonl", s.name))
        });
        fs::write(
            bundle.join("manifest.json"),
            serde_json::to_vec_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let verified = verify_bundle(&bundle).unwrap();
        assert_eq!(verified.schema_version, 17);
        assert_eq!(verified.counts.runner_artifacts, 0);
        assert!(verified.counts.profiles.is_empty());

        let report = restore_bundle(&bundle, &dst).unwrap();
        assert!(report.inventory_matched);

        crate::tests::cleanup(&root);
    }

    #[test]
    fn path_validation_rejects_profile_and_artifact_traversal() {
        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("work/sub").is_err());
        assert!(validate_profile_name("UPPER").is_err());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("work-1").is_ok());

        assert!(validate_artifact_subpath("runner_artifacts/../evil", "../evil").is_err());
        assert!(validate_artifact_subpath("runner_artifacts/a/../../b", "a/../../b").is_err());
        assert!(validate_artifact_subpath("runner_artifacts/", "").is_err());
        assert!(validate_artifact_subpath("runner_artifacts/a\\b", "a\\b").is_err());
        assert!(
            validate_artifact_subpath("runner_artifacts/job/attempt/blob", "job/attempt/blob")
                .is_ok()
        );
    }

    #[test]
    fn redacted_columns_exist_in_table_specs() {
        for spec in EXPORT_TABLES {
            for col in spec.redacted_columns {
                assert!(
                    spec.columns.contains(col),
                    "table {} lists unknown redacted column {col}",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn redact_exported_text_preserves_valid_json_for_truncated_pem() {
        let pem = format!("-----{} RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA", "BEGIN");
        let payload = json!({
            "note": format!("leaked key: {pem}"),
            "nested": ["ok", pem],
            "count": 2
        })
        .to_string();

        let redacted = redact_exported_text(&payload);
        let parsed: Value =
            serde_json::from_str(&redacted).expect("redacted JSON payload must remain parseable");
        assert_eq!(parsed["note"], "leaked key: [REDACTED]");
        assert_eq!(parsed["nested"][0], "ok");
        assert_eq!(parsed["nested"][1], "[REDACTED]");
        assert_eq!(parsed["count"], 2);
    }

    #[test]
    fn export_table_jsonl_redacts_runner_job_logs_text_fixture() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE runner_job_logs (
                seq INTEGER PRIMARY KEY,
                job_id TEXT NOT NULL,
                fence INTEGER NOT NULL,
                stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
                text TEXT NOT NULL
            );",
        )
        .unwrap();

        let gh_tok = format!("{}{}", "ghp_", "RunnerLogFixtureToken0123456789abcd");
        let gl_tok = format!("{}{}", "glpat-", "RunnerLogGitLab0123456789");
        let bearer_tok = format!("{} {}", "Bearer", "runner.fixture.token.987654");

        conn.execute(
            "INSERT INTO runner_job_logs (seq, job_id, fence, stream, text) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![1, "job-1", 1, "stdout", format!("clone failed with {gh_tok} and {bearer_tok}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runner_job_logs (seq, job_id, fence, stream, text) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                2,
                "job-1",
                1,
                "stderr",
                json!({ "line": format!("token={gl_tok}") }).to_string(),
            ],
        )
        .unwrap();

        let spec = TableSpec {
            name: "runner_job_logs",
            columns: &["seq", "job_id", "fence", "stream", "text"],
            redacted_columns: &["text"],
            order_by: "seq",
            autoincrement_col: Some("seq"),
        };

        let dest = std::env::temp_dir().join(format!(
            "sup-runner-job-logs-redaction-{}.jsonl",
            std::process::id()
        ));
        let count = export_table_jsonl(&conn, &spec, &dest).unwrap();
        assert_eq!(count, 2);

        let contents = fs::read_to_string(&dest).unwrap();
        let _ = fs::remove_file(&dest);

        assert!(!contents.contains(&gh_tok));
        assert!(!contents.contains(&gl_tok));
        assert!(!contents.contains(&bearer_tok));

        let lines: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["job_id"], "job-1");
        assert_eq!(
            lines[0]["text"],
            "clone failed with [REDACTED] and [REDACTED]"
        );
        let parsed_json_line: Value =
            serde_json::from_str(lines[1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed_json_line["line"], "token=[REDACTED]");
    }
}
