//! Supremal storage records (independent of SQLite internals).

pub use forge_core::proposal::ProposalOrigin;
use serde_json::{Map, Value, json};

/// Current derived view projection version.
///
/// Bumped to `2` when `view_proposals` began persisting normalized
/// [`ProposalOrigin`] metadata so pre-existing v1 views rebuild cleanly.
pub const CURRENT_VIEW_VERSION: u32 = 2;

/// Serialize a [`ProposalOrigin`] into its normalized JSON representation.
pub fn proposal_origin_to_json(origin: &ProposalOrigin) -> Value {
    match origin {
        ProposalOrigin::SameRepository => json!({
            "kind": origin.kind(),
            "untrusted": false,
        }),
        ProposalOrigin::Fork { head_repository } => json!({
            "kind": origin.kind(),
            "head_repository": head_repository,
            "untrusted": true,
        }),
        ProposalOrigin::Unknown => json!({
            "kind": origin.kind(),
            "untrusted": true,
        }),
    }
}

/// Deserialize a [`ProposalOrigin`] from normalized JSON, failing closed to
/// [`ProposalOrigin::Unknown`] when missing or unrecognized.
pub fn proposal_origin_from_json(value: &Value) -> ProposalOrigin {
    match value.get("kind").and_then(Value::as_str) {
        Some("same_repository") => ProposalOrigin::SameRepository,
        Some("fork") => ProposalOrigin::Fork {
            head_repository: value
                .get("head_repository")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        },
        _ => ProposalOrigin::Unknown,
    }
}

/// Project an observation log entry into a derived `view_proposals` record
/// that retains normalized [`ProposalOrigin`] metadata without data loss.
///
/// Reads origin metadata from `summary.origin` (exported `ConnectorRecord`
/// payloads) or top-level `origin`, defaulting fail-closed to
/// [`ProposalOrigin::Unknown`] when omitted or malformed.
pub fn project_proposal_observation(obs: &Observation) -> DerivedRecord {
    let parsed = serde_json::from_str::<Value>(&obs.payload).ok();
    let origin = parsed
        .as_ref()
        .and_then(|value| {
            value
                .get("summary")
                .and_then(|summary| summary.get("origin"))
                .or_else(|| value.get("origin"))
        })
        .map(proposal_origin_from_json)
        .unwrap_or(ProposalOrigin::Unknown);
    let origin_json = proposal_origin_to_json(&origin);

    let projected = match parsed {
        Some(Value::Object(mut map)) => {
            if let Some(Value::Object(summary)) = map.get_mut("summary") {
                summary.insert("origin".to_owned(), origin_json.clone());
            }
            map.insert("origin".to_owned(), origin_json);
            Value::Object(map)
        }
        Some(other) => {
            let mut map = Map::new();
            map.insert("origin".to_owned(), origin_json);
            map.insert("raw".to_owned(), other);
            Value::Object(map)
        }
        None => json!({
            "origin": origin_json,
            "raw": obs.payload,
        }),
    };

    DerivedRecord {
        kind: RecordKind::Proposal,
        id: obs.native_id.clone(),
        source_seq: obs.seq,
        payload: projected.to_string(),
    }
}

/// Read the normalized [`ProposalOrigin`] from a derived `view_proposals`
/// record, failing closed to [`ProposalOrigin::Unknown`] when missing or invalid.
pub fn proposal_view_origin(record: &DerivedRecord) -> ProposalOrigin {
    if record.kind != RecordKind::Proposal {
        return ProposalOrigin::Unknown;
    }
    let Ok(value) = serde_json::from_str::<Value>(&record.payload) else {
        return ProposalOrigin::Unknown;
    };
    value
        .get("origin")
        .or_else(|| {
            value
                .get("summary")
                .and_then(|summary| summary.get("origin"))
        })
        .map(proposal_origin_from_json)
        .unwrap_or(ProposalOrigin::Unknown)
}

/// Every derived record kind from section 3 of the Design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    Repository,
    Change,
    Revision,
    Proposal,
    Candidate,
    Check,
    Verdict,
    Attempt,
    Incident,
    Landing,
    Grant,
    Claim,
}

impl RecordKind {
    pub const ALL: [Self; 12] = [
        Self::Repository,
        Self::Change,
        Self::Revision,
        Self::Proposal,
        Self::Candidate,
        Self::Check,
        Self::Verdict,
        Self::Attempt,
        Self::Incident,
        Self::Landing,
        Self::Grant,
        Self::Claim,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Change => "change",
            Self::Revision => "revision",
            Self::Proposal => "proposal",
            Self::Candidate => "candidate",
            Self::Check => "check",
            Self::Verdict => "verdict",
            Self::Attempt => "attempt",
            Self::Incident => "incident",
            Self::Landing => "landing",
            Self::Grant => "grant",
            Self::Claim => "claim",
        }
    }

    /// Parse a canonical record kind name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "repository" => Some(Self::Repository),
            "change" => Some(Self::Change),
            "revision" => Some(Self::Revision),
            "proposal" => Some(Self::Proposal),
            "candidate" => Some(Self::Candidate),
            "check" => Some(Self::Check),
            "verdict" => Some(Self::Verdict),
            "attempt" => Some(Self::Attempt),
            "incident" => Some(Self::Incident),
            "landing" => Some(Self::Landing),
            "grant" => Some(Self::Grant),
            "claim" => Some(Self::Claim),
            _ => None,
        }
    }

    /// SQLite table storing this derived view record.
    pub(crate) const fn table_name(self) -> &'static str {
        match self {
            Self::Repository => "view_repositories",
            Self::Change => "view_changes",
            Self::Revision => "view_revisions",
            Self::Proposal => "view_proposals",
            Self::Candidate => "view_candidates",
            Self::Check => "view_checks",
            Self::Verdict => "view_verdicts",
            Self::Attempt => "view_attempts",
            Self::Incident => "view_incidents",
            Self::Landing => "view_landings",
            Self::Grant => "view_grants",
            Self::Claim => "view_claims",
        }
    }
}

/// Input to append to the observation log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationInput {
    pub provider: String,
    pub instance: String,
    pub account: String,
    pub native_id: String,
    pub observed_at_ms: i64,
    pub occurred_at_ms: i64,
    pub payload_digest: String,
    pub payload: String,
}

/// Stored observation log entry with its monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub seq: i64,
    pub provider: String,
    pub instance: String,
    pub account: String,
    pub native_id: String,
    pub observed_at_ms: i64,
    pub occurred_at_ms: i64,
    pub payload_digest: String,
    pub payload: String,
}

/// A derived record emitted by a versioned view projector function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedRecord {
    pub kind: RecordKind,
    pub id: String,
    pub source_seq: i64,
    pub payload: String,
}

/// Metadata describing the currently built derived views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewMeta {
    pub view_version: u32,
    pub last_observation_seq: i64,
}

/// A new action record stored separately from the observation log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAction {
    pub id: String,
    pub idempotency_key: String,
    pub action_class: String,
    pub state: String,
    pub actor: String,
    pub account: String,
    pub grant_id: Option<String>,
    pub payload: String,
    pub outcome: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// A persisted action record. Actions are never replayed to rebuild views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRecord {
    pub id: String,
    pub idempotency_key: String,
    pub action_class: String,
    pub state: String,
    pub actor: String,
    pub account: String,
    pub grant_id: Option<String>,
    pub payload: String,
    pub outcome: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Persisted per-account API rate-budget state.
///
/// Keyed only by `(provider, instance, account)` permanent identity; never
/// stores tokens or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateBudgetRecord {
    pub provider: String,
    pub instance: String,
    pub account: String,
    pub hourly_limit: u32,
    pub window_start_ms: i64,
    pub spent: u32,
    pub last_remaining: Option<u32>,
    pub remote_limit: Option<u32>,
    pub reset_at_ms: Option<i64>,
    pub reset_at_raw: Option<String>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    pub id: String,
    pub actor: String,
    pub repository: String,
    pub max_class: String,
    pub kinds: String,
    pub expires_at_ms: i64,
    pub rate_limit_count: u32,
    pub rate_limit_window_ms: i64,
    pub issued_by: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewActionLogEntry {
    pub action_id: String,
    pub idempotency_key: String,
    pub event_kind: String,
    pub state: String,
    pub initiator: String,
    pub agent: Option<String>,
    pub executor: String,
    pub account: String,
    pub grant_id: Option<String>,
    pub detail: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionLogEntry {
    pub seq: i64,
    pub entry: NewActionLogEntry,
}

/// Compute a lowercase hex SHA-256 digest of `bytes` without external crates.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = crate::sha256::Sha256::new();
    hash.update(bytes);
    hash.finish()
}
