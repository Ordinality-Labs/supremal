//! Authoritative SQLite table registry and schema completeness guards for export/restore.

use rusqlite::Connection;

use crate::StoreError;
use crate::migrations::{
    CI_EVIDENCE_SCHEMA_VERSION, DISPATCH_RUNS_SCHEMA_VERSION, HOSTED_REPOS_SCHEMA_VERSION,
    MIRROR_SCHEMA_VERSION, PUSH_SCHEMA_VERSION, RATE_BUDGET_SCHEMA_VERSION,
    RESULT_APPLICABILITY_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION, RUNNER_REPORT_SCHEMA_VERSION,
    RUNNER_SCHEMA_VERSION,
};

pub(super) struct TableSpec {
    pub(super) name: &'static str,
    pub(super) columns: &'static [&'static str],
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) omitted_columns: &'static [&'static str],
    pub(super) order_by: &'static str,
    pub(super) autoincrement_col: Option<&'static str>,
    pub(super) introduced_in: u32,
}

/// SQLite tables intentionally excluded from export bundles.
///
/// Every non-internal table in `sqlite_schema` must appear in either
/// [`EXPORT_TABLES`] or [`EXCLUDED_TABLES`].
pub(super) const EXCLUDED_TABLES: &[&str] =
    &["schema_migrations", "rehearsal_cache", "repository_cache"];

/// Authoritative and state tables exported in foreign-key-safe order.
///
/// Rebuildable caches (`rehearsal_cache`, `repository_cache`), internal migration
/// metadata (`schema_migrations`), and local machine keyring references
/// (`profile_accounts.credential_key`) are deliberately omitted and documented
/// in `manifest.json` under `excluded` and `reconnect`.
pub(super) const EXPORT_TABLES: &[TableSpec] = &[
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
        introduced_in: 1,
    },
    TableSpec {
        name: "view_meta",
        columns: &["singleton", "view_version", "last_observation_seq"],
        omitted_columns: &[],
        order_by: "singleton",
        autoincrement_col: None,
        introduced_in: 1,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 4,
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
        introduced_in: 4,
    },
    TableSpec {
        name: "view_repositories",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_changes",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_revisions",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_proposals",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_candidates",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_checks",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_verdicts",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_attempts",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_incidents",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_landings",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_grants",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "view_claims",
        columns: &["id", "source_seq", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 1,
    },
    TableSpec {
        name: "queue_pauses",
        columns: &["repository", "deadline_ms", "reason", "host_paused_at"],
        omitted_columns: &[],
        order_by: "repository",
        autoincrement_col: None,
        introduced_in: 5,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 6,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: Some("id"),
        introduced_in: 6,
    },
    TableSpec {
        name: "incident_attempts",
        columns: &["repository", "target", "attempts"],
        omitted_columns: &[],
        order_by: "repository, target",
        autoincrement_col: None,
        introduced_in: 6,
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: None,
        introduced_in: 6,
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
        omitted_columns: &[],
        order_by: "singleton",
        autoincrement_col: None,
        introduced_in: 7,
    },
    TableSpec {
        name: "profile_accounts",
        columns: &["id", "provider", "instance", "active"],
        omitted_columns: &["credential_key"],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 9,
    },
    TableSpec {
        name: "repository_bindings",
        columns: &["provider", "instance", "repository", "account"],
        omitted_columns: &[],
        order_by: "provider, instance, repository",
        autoincrement_col: None,
        introduced_in: 9,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 12,
    },
    TableSpec {
        name: "review_items",
        columns: &["provider", "instance", "account", "id", "payload"],
        omitted_columns: &[],
        order_by: "provider, instance, account, id",
        autoincrement_col: None,
        introduced_in: REVIEW_SCHEMA_VERSION,
    },
    TableSpec {
        name: "review_drafts",
        columns: &["id", "payload"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: REVIEW_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
        introduced_in: CI_EVIDENCE_SCHEMA_VERSION,
    },
    TableSpec {
        name: "check_input_declarations",
        columns: &["check_name", "declaration", "history", "reuse_enabled"],
        omitted_columns: &[],
        order_by: "check_name",
        autoincrement_col: None,
        introduced_in: RESULT_APPLICABILITY_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
        introduced_in: RESULT_APPLICABILITY_SCHEMA_VERSION,
    },
    TableSpec {
        name: "api_events",
        columns: &["seq", "kind", "source_seq"],
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: Some("seq"),
        introduced_in: 8,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: DISPATCH_RUNS_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 17,
    },
    TableSpec {
        name: "spending_credits",
        columns: &["provider", "account", "balance", "expires_at_ms"],
        omitted_columns: &[],
        order_by: "provider, account",
        autoincrement_col: None,
        introduced_in: 17,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: 17,
    },
    TableSpec {
        name: "runners",
        columns: &["id", "status", "trust_class", "capabilities"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: RUNNER_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: None,
        introduced_in: RUNNER_SCHEMA_VERSION,
    },
    TableSpec {
        name: "runner_job_logs",
        columns: &["seq", "job_id", "fence", "stream", "text"],
        omitted_columns: &[],
        order_by: "seq",
        autoincrement_col: None,
        introduced_in: RUNNER_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "stream_id, attempt",
        autoincrement_col: None,
        introduced_in: RUNNER_REPORT_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "provider, instance, account",
        autoincrement_col: None,
        introduced_in: RATE_BUDGET_SCHEMA_VERSION,
    },
    TableSpec {
        name: "repo_refs",
        columns: &["repository", "name", "oid"],
        omitted_columns: &[],
        order_by: "repository, name",
        autoincrement_col: None,
        introduced_in: PUSH_SCHEMA_VERSION,
    },
    TableSpec {
        name: "push_records",
        columns: &["id", "repository", "actor", "accepted", "git_pid"],
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: Some("id"),
        introduced_in: PUSH_SCHEMA_VERSION,
    },
    TableSpec {
        name: "push_record_refs",
        columns: &["push_id", "name", "old_oid", "new_oid"],
        omitted_columns: &[],
        order_by: "push_id, name",
        autoincrement_col: None,
        introduced_in: PUSH_SCHEMA_VERSION,
    },
    TableSpec {
        name: "push_outbox",
        columns: &["push_id", "kind"],
        omitted_columns: &[],
        order_by: "push_id, kind",
        autoincrement_col: None,
        introduced_in: PUSH_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "repo_id",
        autoincrement_col: None,
        introduced_in: MIRROR_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: MIRROR_SCHEMA_VERSION,
    },
    TableSpec {
        name: "mirror_remote_refs",
        columns: &["repo_id", "ref_name", "last_known_oid"],
        omitted_columns: &[],
        order_by: "repo_id, ref_name",
        autoincrement_col: None,
        introduced_in: MIRROR_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "id",
        autoincrement_col: None,
        introduced_in: HOSTED_REPOS_SCHEMA_VERSION,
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
        omitted_columns: &[],
        order_by: "owner_canonical, canonical_name",
        autoincrement_col: None,
        introduced_in: HOSTED_REPOS_SCHEMA_VERSION,
    },
];

pub(super) fn find_table_spec(name: &str) -> Option<&'static TableSpec> {
    EXPORT_TABLES.iter().find(|spec| spec.name == name)
}

pub(super) fn is_excluded_table(name: &str) -> bool {
    EXCLUDED_TABLES.contains(&name)
}

/// Verify that every non-internal SQLite table in `sqlite_schema` is mapped in
/// either [`EXPORT_TABLES`] or [`EXCLUDED_TABLES`].
pub(super) fn validate_schema_completeness(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_schema
          WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
          ORDER BY name",
    )?;
    let tables = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;

    let unmapped: Vec<String> = tables
        .into_iter()
        .filter(|name| find_table_spec(name).is_none() && !is_excluded_table(name))
        .collect();

    if !unmapped.is_empty() {
        return Err(StoreError::Backend {
            backend: "export".into(),
            message: format!(
                "unmapped SQLite table(s) not registered in EXPORT_TABLES or EXCLUDED_TABLES: {}",
                unmapped.join(", ")
            ),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::SqliteStore;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn all_live_schema_tables_are_registered_or_excluded() {
        let db = temp_db("export-registry-completeness");
        let store = SqliteStore::open(&db).unwrap();

        validate_schema_completeness(&store.conn).unwrap();

        let mut seen = BTreeSet::new();
        for spec in EXPORT_TABLES {
            assert!(
                seen.insert(spec.name),
                "duplicate table in EXPORT_TABLES: {}",
                spec.name
            );
            assert!(
                !is_excluded_table(spec.name),
                "table {} appears in both EXPORT_TABLES and EXCLUDED_TABLES",
                spec.name
            );
        }

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn unmapped_table_fails_schema_completeness_guard() {
        let db = temp_db("export-registry-unmapped");
        let store = SqliteStore::open(&db).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE synthetic_unmapped_table (id INTEGER PRIMARY KEY);")
            .unwrap();

        let err = validate_schema_completeness(&store.conn)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("synthetic_unmapped_table"),
            "expected error to name unmapped table, got: {err}"
        );

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn registered_table_columns_match_live_sqlite_schema() {
        let db = temp_db("export-registry-columns");
        let store = SqliteStore::open(&db).unwrap();

        for spec in EXPORT_TABLES {
            let mut stmt = store
                .conn
                .prepare(&format!("PRAGMA table_info({})", spec.name))
                .unwrap();
            let live_columns: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                !live_columns.is_empty(),
                "table {} does not exist in live schema",
                spec.name
            );

            let live_set: BTreeSet<&str> = live_columns.iter().map(String::as_str).collect();
            let exported_set: BTreeSet<&str> = spec.columns.iter().copied().collect();
            let omitted_set: BTreeSet<&str> = spec.omitted_columns.iter().copied().collect();

            assert_eq!(
                exported_set.len(),
                spec.columns.len(),
                "duplicate column in EXPORT_TABLES for {}",
                spec.name
            );
            assert!(
                exported_set.is_disjoint(&omitted_set),
                "table {} lists a column in both columns and omitted_columns",
                spec.name
            );
            let combined: BTreeSet<&str> = exported_set.union(&omitted_set).copied().collect();
            assert_eq!(
                combined, live_set,
                "column mismatch for table {}: registered={combined:?}, live={live_set:?}",
                spec.name
            );
        }

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn foreign_key_parents_precede_children_in_export_order() {
        let db = temp_db("export-registry-fk-order");
        let store = SqliteStore::open(&db).unwrap();

        let order: BTreeMap<&str, usize> = EXPORT_TABLES
            .iter()
            .enumerate()
            .map(|(idx, spec)| (spec.name, idx))
            .collect();

        for spec in EXPORT_TABLES {
            let child_idx = order[spec.name];
            let mut stmt = store
                .conn
                .prepare(&format!("PRAGMA foreign_key_list({})", spec.name))
                .unwrap();
            let parents: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(2))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            for parent in parents {
                let parent_idx = *order.get(parent.as_str()).unwrap_or_else(|| {
                    panic!(
                        "foreign key parent '{}' of '{}' is missing from EXPORT_TABLES",
                        parent, spec.name
                    )
                });
                assert!(
                    parent_idx < child_idx,
                    "foreign key parent '{}' (idx {parent_idx}) must precede child '{}' (idx {child_idx})",
                    parent,
                    spec.name
                );
            }
        }

        drop(store);
        cleanup(&db);
    }
}
