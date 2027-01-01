//! Supremal storage records (independent of SQLite internals).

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

/// Canonical account identity keyed by `(provider, instance, user_id)` (Design §11).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountKey {
    pub provider: String,
    pub instance: String,
    pub user_id: String,
}

impl AccountKey {
    pub fn new(
        provider: impl Into<String>,
        instance: impl Into<String>,
        user_id: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into(),
            instance: instance.into(),
            user_id: user_id.into(),
        }
    }

    /// Format as canonical `provider:instance:user_id`.
    pub fn canonical_id(&self) -> String {
        format!("{}:{}:{}", self.provider, self.instance, self.user_id)
    }

    /// Parse canonical `provider:instance:user_id`.
    pub fn parse_canonical(value: &str) -> Option<Self> {
        let mut parts = value.splitn(3, ':');
        let provider = parts.next()?.trim();
        let instance = parts.next()?.trim();
        let user_id = parts.next()?.trim();
        if provider.is_empty() || instance.is_empty() || user_id.is_empty() {
            return None;
        }
        Some(Self {
            provider: provider.to_owned(),
            instance: instance.to_owned(),
            user_id: user_id.to_owned(),
        })
    }
}

/// Lifecycle state of a linked account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountState {
    Active,
    Disconnected,
}

impl AccountState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disconnected => "disconnected",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "disconnected" => Some(Self::Disconnected),
            _ => None,
        }
    }
}

/// Authentication mode for a linked account (Design §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMode {
    /// Reuses an external provider CLI login (e.g. `gh` with isolated `GH_CONFIG_DIR`).
    ReusedCli,
    /// Direct sign-in backed by an OS credential store reference.
    Direct,
}

impl AuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReusedCli => "reused_cli",
            Self::Direct => "direct",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "reused_cli" => Some(Self::ReusedCli),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

/// Input to register or update an account in the `accounts` table.
///
/// `credential_ref` is an OS credential store reference or isolated CLI config
/// path—never a raw token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    pub key: AccountKey,
    pub profile_id: String,
    pub auth_mode: AuthMode,
    pub credential_ref: Option<String>,
}

/// Persisted account lifecycle record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    pub key: AccountKey,
    pub profile_id: String,
    pub auth_mode: AuthMode,
    pub credential_ref: Option<String>,
    pub state: AccountState,
    pub private_cache_hidden: bool,
    pub disconnected_at_ms: Option<i64>,
}

/// Input to record an active grant for an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrant {
    pub id: String,
    pub account: AccountKey,
    pub actor: String,
    pub action_class: String,
    pub repository: String,
    pub created_at_ms: i64,
}

/// Persisted grant record tied to an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGrant {
    pub id: String,
    pub account: AccountKey,
    pub actor: String,
    pub action_class: String,
    pub repository: String,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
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
