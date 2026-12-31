//! Shared read-side query facade over SQLite derived views and `forge-core`
//! next-step decisions.
//!
//! All reads open SQLite via [`SqliteStore::open_readonly`] so CLI commands and
//! MCP handlers never acquire the writer lock or require `ord-forge serve`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepDecision, decide_next_step};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StoreError};
use serde_json::Value;

/// Default maximum evidence age (5 minutes) before a decision is treated as stale.
pub const DEFAULT_MAX_AGE_MS: u64 = 300_000;

/// Options controlling freshness evaluation during read-only queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryOptions {
    /// Optional reference timestamp in milliseconds since the Unix epoch.
    ///
    /// When `None`, evidence age is computed relative to the store's latest
    /// observation timestamp (or taken from an explicit `evidence_age_ms` field
    /// on the change view record) so queries remain deterministic.
    pub now_ms: Option<i64>,
    /// Maximum allowed evidence age in milliseconds before data is considered
    /// stale. Set to `0` to disable age-based staleness checks.
    pub max_age_ms: u64,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            now_ms: None,
            max_age_ms: DEFAULT_MAX_AGE_MS,
        }
    }
}

/// Evaluated next-step decision for a single change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeDecision {
    pub change_id: String,
    pub title: Option<String>,
    pub branch: Option<String>,
    pub decision: NextStepDecision,
}

/// Result of a `next` query across all open changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextQueryResult {
    pub items: Vec<ChangeDecision>,
    pub total: usize,
    pub shown: usize,
    pub partial: bool,
}

/// Result of a `why` query for a single change identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhyQueryResult {
    pub change_id: String,
    pub title: Option<String>,
    pub branch: Option<String>,
    pub decision: NextStepDecision,
}

/// Error returned when a store exists on disk but cannot be read safely.
#[derive(Debug)]
pub enum QueryError {
    Store(StoreError),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(err) => write!(f, "query store error: {err}"),
        }
    }
}

impl std::error::Error for QueryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(err) => Some(err),
        }
    }
}

impl From<StoreError> for QueryError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

/// Canonical lowercase string label for [`NextStep`].
pub const fn next_step_str(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

/// Canonical lowercase string label for [`Actor`].
pub const fn actor_str(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

/// Build the canonical `unknown` / `data_missing_or_stale` decision via
/// `forge_core::next_step::decide_next_step`.
pub const fn unknown_missing_or_stale(evidence_age_ms: u64) -> NextStepDecision {
    decide_next_step(&ChangeState {
        data_missing_or_stale: true,
        own_check_failed_while_trunk_passes: false,
        conflicts_with_trunk: false,
        incident_open: false,
        repairs_open_incident: false,
        needs_decision: false,
        conflicts_with_change_ahead: false,
        queued: false,
        evidence_age_ms,
    })
}

/// Query next-step decisions for all open changes in `store_path`.
///
/// Opens the SQLite store read-only, projects derived views into
/// [`ChangeState`], evaluates each open change through [`decide_next_step`],
/// orders items deterministically by `(rule_order, change_id)`, and applies
/// optional `limit` slicing.
pub fn query_next(
    store_path: &Path,
    limit: Option<usize>,
    opts: &QueryOptions,
) -> Result<NextQueryResult, QueryError> {
    let Some(evaluated) = load_evaluated_store(store_path, opts)? else {
        return Ok(NextQueryResult {
            items: Vec::new(),
            total: 0,
            shown: 0,
            partial: false,
        });
    };

    let mut open_items: Vec<ChangeDecision> = evaluated
        .changes
        .into_iter()
        .filter(|entry| entry.is_open)
        .map(|entry| entry.decision)
        .collect();

    open_items.sort_by(|a, b| {
        a.decision
            .rule_order
            .cmp(&b.decision.rule_order)
            .then_with(|| a.change_id.cmp(&b.change_id))
    });

    let total = open_items.len();
    let partial = limit.is_some_and(|n| total > n);
    let shown = limit.map_or(total, |n| n.min(total));
    open_items.truncate(shown);

    Ok(NextQueryResult {
        items: open_items,
        total,
        shown,
        partial,
    })
}

/// Query the next-step decision for a single `change_id` in `store_path`.
///
/// Returns `unknown` with `data_missing_or_stale` when the store is absent,
/// views are missing or stale, or the change is not present in the derived view.
pub fn query_why(
    store_path: &Path,
    change_id: &str,
    opts: &QueryOptions,
) -> Result<WhyQueryResult, QueryError> {
    let Some(evaluated) = load_evaluated_store(store_path, opts)? else {
        return Ok(WhyQueryResult {
            change_id: change_id.to_owned(),
            title: None,
            branch: None,
            decision: unknown_missing_or_stale(0),
        });
    };

    if let Some(found) = evaluated
        .changes
        .into_iter()
        .find(|entry| entry.decision.change_id == change_id)
    {
        return Ok(WhyQueryResult {
            change_id: found.decision.change_id,
            title: found.decision.title,
            branch: found.decision.branch,
            decision: found.decision.decision,
        });
    }

    Ok(WhyQueryResult {
        change_id: change_id.to_owned(),
        title: None,
        branch: None,
        decision: unknown_missing_or_stale(evaluated.default_age_ms),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrunkVerdictStatus {
    Pass,
    Fail,
    NotEvaluated,
}

struct EvaluatedChange {
    is_open: bool,
    decision: ChangeDecision,
}

struct EvaluatedStore {
    changes: Vec<EvaluatedChange>,
    default_age_ms: u64,
}

fn load_evaluated_store(
    store_path: &Path,
    opts: &QueryOptions,
) -> Result<Option<EvaluatedStore>, QueryError> {
    if !store_path.exists() {
        return Ok(None);
    }

    let store = SqliteStore::open_readonly(store_path)?;
    let view_meta = store.view_meta()?;
    let latest_obs = store.latest_observation_meta()?;

    let default_age_ms = match (opts.now_ms, latest_obs) {
        (Some(now), Some((_, latest_ms))) => now.saturating_sub(latest_ms).max(0) as u64,
        _ => 0,
    };

    let views_lagging = match (view_meta.as_ref(), latest_obs) {
        (None, _) => true,
        (Some(meta), Some((latest_seq, _))) => latest_seq > meta.last_observation_seq,
        (Some(_), None) => false,
    };

    let global_age_exceeded = opts.max_age_ms > 0 && default_age_ms > opts.max_age_ms;
    let views_missing_or_stale = views_lagging || global_age_exceeded;

    let change_records = store.list_view_records(RecordKind::Change)?;
    let check_records = store.list_view_records(RecordKind::Check)?;
    let verdict_records = store.list_view_records(RecordKind::Verdict)?;
    let incident_records = store.list_view_records(RecordKind::Incident)?;

    let trunk_verdicts = parse_trunk_verdicts(&verdict_records);
    let (open_incident_present, repairing_changes) = parse_incidents(&incident_records);
    let failed_checks_by_change = parse_failed_checks(&check_records);

    let reference_ms = opts.now_ms.or_else(|| latest_obs.map(|(_, ms)| ms));

    let mut evaluated = Vec::with_capacity(change_records.len());
    for record in &change_records {
        evaluated.push(project_change(
            record,
            views_missing_or_stale,
            open_incident_present,
            &repairing_changes,
            &failed_checks_by_change,
            &trunk_verdicts,
            reference_ms,
            opts.max_age_ms,
            default_age_ms,
        ));
    }

    Ok(Some(EvaluatedStore {
        changes: evaluated,
        default_age_ms,
    }))
}

#[allow(clippy::too_many_arguments)]
fn project_change(
    record: &DerivedRecord,
    views_missing_or_stale: bool,
    open_incident_present: bool,
    repairing_changes: &HashSet<String>,
    failed_checks_by_change: &HashMap<String, Vec<String>>,
    trunk_verdicts: &HashMap<String, TrunkVerdictStatus>,
    reference_ms: Option<i64>,
    max_age_ms: u64,
    default_age_ms: u64,
) -> EvaluatedChange {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
        return EvaluatedChange {
            is_open: true,
            decision: ChangeDecision {
                change_id: record.id.clone(),
                title: None,
                branch: None,
                decision: unknown_missing_or_stale(default_age_ms),
            },
        };
    };

    let state_str = get_str(&obj, "state").unwrap_or("open");
    let is_open = state_str.eq_ignore_ascii_case("open");
    let title = get_str(&obj, "title").map(str::to_owned);
    let branch = get_str(&obj, "branch").map(str::to_owned);

    let mut failed_checks: Vec<&str> = Vec::new();
    if let Some(checks) = failed_checks_by_change.get(&record.id) {
        failed_checks.extend(checks.iter().map(String::as_str));
    }
    if let Some(Value::Array(arr)) = obj.get("failed_checks") {
        for item in arr {
            if let Some(name) = item.as_str() {
                failed_checks.push(name);
            }
        }
    }

    let mut own_check_failed = get_bool(&obj, "own_check_failed_while_trunk_passes");
    let mut missing_trunk_verdict = false;
    for check_name in failed_checks {
        match trunk_verdicts.get(check_name) {
            Some(TrunkVerdictStatus::Pass) => own_check_failed = true,
            Some(TrunkVerdictStatus::Fail) => {}
            Some(TrunkVerdictStatus::NotEvaluated) | None => missing_trunk_verdict = true,
        }
    }

    let evidence_age_ms = if let Some(explicit_age) = get_u64(&obj, "evidence_age_ms") {
        explicit_age
    } else if let Some(observed_at_ms) = get_i64(&obj, "observed_at_ms") {
        let ref_ms = reference_ms.unwrap_or(observed_at_ms);
        ref_ms.saturating_sub(observed_at_ms).max(0) as u64
    } else {
        default_age_ms
    };

    let age_exceeded = max_age_ms > 0 && evidence_age_ms > max_age_ms;
    let payload_stale = get_bool(&obj, "data_missing_or_stale") || get_bool(&obj, "stale");
    let data_missing_or_stale =
        views_missing_or_stale || payload_stale || missing_trunk_verdict || age_exceeded;

    let incident_open = open_incident_present || get_bool(&obj, "incident_open");
    let repairs_open_incident =
        get_bool(&obj, "repairs_open_incident") || repairing_changes.contains(&record.id);

    let state = ChangeState {
        data_missing_or_stale,
        own_check_failed_while_trunk_passes: own_check_failed,
        conflicts_with_trunk: get_bool(&obj, "conflicts_with_trunk"),
        incident_open,
        repairs_open_incident,
        needs_decision: get_bool(&obj, "needs_decision"),
        conflicts_with_change_ahead: get_bool(&obj, "conflicts_with_change_ahead"),
        queued: get_bool(&obj, "queued"),
        evidence_age_ms,
    };

    EvaluatedChange {
        is_open,
        decision: ChangeDecision {
            change_id: record.id.clone(),
            title,
            branch,
            decision: decide_next_step(&state),
        },
    }
}

fn parse_trunk_verdicts(records: &[DerivedRecord]) -> HashMap<String, TrunkVerdictStatus> {
    let mut map = HashMap::new();
    for record in records {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let scope = get_str(&obj, "scope")
            .or_else(|| get_str(&obj, "target"))
            .unwrap_or("trunk");
        if !scope.eq_ignore_ascii_case("trunk") {
            continue;
        }
        let check_name = get_str(&obj, "check")
            .or_else(|| get_str(&obj, "name"))
            .unwrap_or_else(|| record.id.strip_prefix("trunk:").unwrap_or(&record.id));
        let status_raw = get_str(&obj, "verdict")
            .or_else(|| get_str(&obj, "outcome"))
            .or_else(|| get_str(&obj, "status"))
            .unwrap_or("not_evaluated");
        let status = parse_verdict_status(status_raw);
        map.insert(check_name.to_owned(), status);
    }
    map
}

fn parse_verdict_status(raw: &str) -> TrunkVerdictStatus {
    match raw.to_ascii_lowercase().as_str() {
        "pass" | "passed" | "success" => TrunkVerdictStatus::Pass,
        "fail" | "failed" | "failure" => TrunkVerdictStatus::Fail,
        _ => TrunkVerdictStatus::NotEvaluated,
    }
}

fn parse_incidents(records: &[DerivedRecord]) -> (bool, HashSet<String>) {
    let mut open_present = false;
    let mut repairing = HashSet::new();
    for record in records {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let state = get_str(&obj, "state")
            .or_else(|| get_str(&obj, "status"))
            .unwrap_or("open");
        if state.eq_ignore_ascii_case("open") {
            open_present = true;
            if let Some(repair_id) =
                get_str(&obj, "repairing_change").or_else(|| get_str(&obj, "repair_change_id"))
            {
                repairing.insert(repair_id.to_owned());
            }
        }
    }
    (open_present, repairing)
}

fn parse_failed_checks(records: &[DerivedRecord]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for record in records {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let Some(change_id) = get_str(&obj, "change_id").or_else(|| get_str(&obj, "change")) else {
            continue;
        };
        let Some(check_name) = get_str(&obj, "name").or_else(|| get_str(&obj, "check")) else {
            continue;
        };
        let status = get_str(&obj, "conclusion")
            .or_else(|| get_str(&obj, "outcome"))
            .or_else(|| get_str(&obj, "status"))
            .unwrap_or("");
        if matches!(
            status.to_ascii_lowercase().as_str(),
            "fail" | "failed" | "failure"
        ) {
            map.entry(change_id.to_owned())
                .or_default()
                .push(check_name.to_owned());
        }
    }
    map
}

fn get_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn get_bool(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn get_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<u64> {
    obj.get(key).and_then(Value::as_u64)
}

fn get_i64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<i64> {
    obj.get(key).and_then(Value::as_i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_store::{ObservationInput, sha256_hex};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_db(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supremal-query-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("supremal.db")
    }

    fn cleanup(db: &Path) {
        if let Some(parent) = db.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn obs(native_id: &str, payload: &str, at_ms: i64) -> ObservationInput {
        ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: "acct-1".to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: at_ms,
            occurred_at_ms: at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.to_owned(),
        }
    }

    #[test]
    fn missing_store_returns_empty_next_and_unknown_why() {
        let db = temp_db("missing");
        let next = query_next(&db, None, &QueryOptions::default()).unwrap();
        assert!(next.items.is_empty());
        assert_eq!(next.total, 0);
        assert_eq!(next.shown, 0);
        assert!(!next.partial);

        let why = query_why(&db, "pr-1", &QueryOptions::default()).unwrap();
        assert_eq!(why.decision.step, NextStep::Unknown);
        assert_eq!(why.decision.reason_code, "data_missing_or_stale");
        assert_eq!(why.decision.actor, Actor::None);
        assert!(!why.decision.do_not_push);
        cleanup(&db);
    }

    #[test]
    fn reads_concurrently_while_writer_holds_lock() {
        let db = temp_db("concurrent");
        let mut writer = SqliteStore::open(&db).unwrap();
        writer
            .append_observation(&obs(
                "change:pr-10",
                r#"{"kind":"change","id":"pr-10","state":"open","queued":true,"observed_at_ms":1000}"#,
                1_000,
            ))
            .unwrap();
        writer
            .rebuild_views(1, |o| {
                vec![DerivedRecord {
                    kind: RecordKind::Change,
                    id: "pr-10".to_owned(),
                    source_seq: o.seq,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();

        // Keep `writer` alive (holding the exclusive writer lock) while querying read-only.
        let next = query_next(&db, None, &QueryOptions::default()).unwrap();
        assert_eq!(next.total, 1);
        assert_eq!(next.shown, 1);
        assert!(!next.partial);
        assert_eq!(next.items[0].change_id, "pr-10");
        assert_eq!(next.items[0].decision.step, NextStep::Wait);
        assert_eq!(next.items[0].decision.reason_code, "queued_or_running");
        assert!(next.items[0].decision.do_not_push);

        drop(writer);
        cleanup(&db);
    }

    #[test]
    fn projects_checks_verdicts_and_incidents_into_decisions() {
        let db = temp_db("projection");
        let mut writer = SqliteStore::open(&db).unwrap();
        let records = vec![
            (
                "change:pr-1",
                RecordKind::Change,
                "pr-1",
                r#"{"state":"open","queued":true,"observed_at_ms":5000}"#,
            ),
            (
                "change:pr-2",
                RecordKind::Change,
                "pr-2",
                r#"{"state":"open","queued":true,"observed_at_ms":5000}"#,
            ),
            (
                "change:pr-3",
                RecordKind::Change,
                "pr-3",
                r#"{"state":"open","queued":true,"observed_at_ms":5000}"#,
            ),
            (
                "check:pr-1:unit",
                RecordKind::Check,
                "pr-1:unit",
                r#"{"change_id":"pr-1","name":"unit","conclusion":"failure"}"#,
            ),
            (
                "verdict:trunk:unit",
                RecordKind::Verdict,
                "trunk:unit",
                r#"{"check":"unit","scope":"trunk","verdict":"pass"}"#,
            ),
            (
                "incident:inc-1",
                RecordKind::Incident,
                "inc-1",
                r#"{"state":"open","repairing_change":"pr-2"}"#,
            ),
        ];

        for (native_id, _, _, payload) in &records {
            writer
                .append_observation(&obs(native_id, payload, 5_000))
                .unwrap();
        }
        writer
            .rebuild_views(1, |o| {
                let (_, kind, id, _) = records
                    .iter()
                    .find(|(nid, _, _, _)| *nid == o.native_id)
                    .unwrap();
                vec![DerivedRecord {
                    kind: *kind,
                    id: (*id).to_owned(),
                    source_seq: o.seq,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();
        drop(writer);

        let res = query_next(&db, None, &QueryOptions::default()).unwrap();
        assert_eq!(res.total, 3);
        // Deterministic ordering by rule_order:
        // pr-1 (rule 2: own_check_failed), pr-2 (rule 4: repairs_open_incident), pr-3 (rule 5: open_incident)
        assert_eq!(res.items[0].change_id, "pr-1");
        assert_eq!(res.items[0].decision.step, NextStep::Repair);
        assert_eq!(res.items[0].decision.reason_code, "own_check_failed");
        assert_eq!(res.items[0].decision.actor, Actor::Agent);
        assert!(!res.items[0].decision.do_not_push);

        assert_eq!(res.items[1].change_id, "pr-2");
        assert_eq!(res.items[1].decision.step, NextStep::Decide);
        assert_eq!(res.items[1].decision.reason_code, "repairs_open_incident");
        assert_eq!(res.items[1].decision.actor, Actor::Maintainer);
        assert!(res.items[1].decision.do_not_push);

        assert_eq!(res.items[2].change_id, "pr-3");
        assert_eq!(res.items[2].decision.step, NextStep::Wait);
        assert_eq!(res.items[2].decision.reason_code, "open_incident");
        assert_eq!(res.items[2].decision.actor, Actor::None);
        assert!(res.items[2].decision.do_not_push);

        cleanup(&db);
    }

    #[test]
    fn stale_views_or_missing_trunk_verdict_return_unknown() {
        let db = temp_db("stale");
        let mut writer = SqliteStore::open(&db).unwrap();
        writer
            .append_observation(&obs(
                "change:pr-1",
                r#"{"state":"open","queued":true,"observed_at_ms":1000}"#,
                1_000,
            ))
            .unwrap();
        writer
            .rebuild_views(1, |o| {
                vec![DerivedRecord {
                    kind: RecordKind::Change,
                    id: "pr-1".to_owned(),
                    source_seq: o.seq,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();

        // Append a newer observation without rebuilding views -> views lag behind.
        writer
            .append_observation(&obs("change:pr-2", r#"{"state":"open"}"#, 2_000))
            .unwrap();
        drop(writer);

        let why = query_why(&db, "pr-1", &QueryOptions::default()).unwrap();
        assert_eq!(why.decision.step, NextStep::Unknown);
        assert_eq!(why.decision.reason_code, "data_missing_or_stale");

        cleanup(&db);
    }
}
