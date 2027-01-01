//! Supremal storage records (independent of SQLite internals).

/// Every host-derived record kind from section 3 of the Design.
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
}

impl RecordKind {
    pub const ALL: [Self; 10] = [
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

/// Input to create an authoritative grant record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrant {
    pub id: String,
    pub actor: String,
    pub repository: String,
    pub action_class: String,
    pub allowed_action_kinds: Vec<String>,
    pub expires_at_ms: i64,
    pub rate_limit: u32,
    pub created_at_ms: i64,
}

/// An authoritative grant record. Revoked rows are retained for audit traceability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityGrantRecord {
    pub id: String,
    pub actor: String,
    pub repository: String,
    pub action_class: String,
    pub allowed_action_kinds: Vec<String>,
    pub expires_at_ms: i64,
    pub rate_limit: u32,
    pub created_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
    pub revoked_reason: Option<String>,
}

/// Input to acquire an authoritative work claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewClaim {
    pub id: String,
    pub owner: String,
    pub scope: String,
    pub target_kind: String,
    pub target_id: String,
    pub exclusive: bool,
    pub expires_at_ms: i64,
    pub heartbeat_at_ms: i64,
}

/// An authoritative work claim with compare-and-set version tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRecord {
    pub id: String,
    pub owner: String,
    pub scope: String,
    pub target_kind: String,
    pub target_id: String,
    pub exclusive: bool,
    pub expires_at_ms: i64,
    pub heartbeat_at_ms: i64,
    pub released_at_ms: Option<i64>,
    pub version: i64,
}

/// Authoritative singleton emergency-stop state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyStopState {
    pub halted: bool,
    pub triggered_by: Option<String>,
    pub triggered_at_ms: Option<i64>,
    pub reason: Option<String>,
}

/// Result of atomically triggering an emergency stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyStopOutcome {
    pub state: EmergencyStopState,
    pub revoked_grants: usize,
    pub released_claims: usize,
}

/// Serialize a list of strings as a JSON string array without external crates.
pub(crate) fn encode_string_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        for ch in item.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    use std::fmt::Write;
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

/// Deserialize a JSON string array produced by [`encode_string_list`].
pub(crate) fn decode_string_list(raw: &str) -> Result<Vec<String>, String> {
    let mut chars = raw.trim().chars().peekable();
    if chars.next() != Some('[') {
        return Err("expected '[' at start of string list".to_owned());
    }
    let mut items = Vec::new();
    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
            chars.next();
        }
        match chars.peek() {
            Some(']') => {
                chars.next();
                break;
            }
            Some('"') => {
                chars.next();
                let mut value = String::new();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('"') => value.push('"'),
                            Some('\\') => value.push('\\'),
                            Some('/') => value.push('/'),
                            Some('b') => value.push('\u{0008}'),
                            Some('f') => value.push('\u{000c}'),
                            Some('n') => value.push('\n'),
                            Some('r') => value.push('\r'),
                            Some('t') => value.push('\t'),
                            Some('u') => {
                                let mut hex = String::with_capacity(4);
                                for _ in 0..4 {
                                    match chars.next() {
                                        Some(h) => hex.push(h),
                                        None => {
                                            return Err("truncated unicode escape".to_owned());
                                        }
                                    }
                                }
                                let code = u32::from_str_radix(&hex, 16)
                                    .map_err(|_| format!("invalid unicode escape \\u{hex}"))?;
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar {code:#x}"))?;
                                value.push(ch);
                            }
                            Some(other) => {
                                return Err(format!("invalid escape sequence \\{other}"));
                            }
                            None => return Err("unterminated escape sequence".to_owned()),
                        },
                        Some(ch) => value.push(ch),
                        None => return Err("unterminated string in list".to_owned()),
                    }
                }
                items.push(value);
                while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
                    chars.next();
                }
                match chars.peek() {
                    Some(',') => {
                        chars.next();
                    }
                    Some(']') => {
                        chars.next();
                        break;
                    }
                    other => {
                        return Err(format!("expected ',' or ']' in string list, got {other:?}"));
                    }
                }
            }
            other => {
                return Err(format!("expected string or ']' in list, got {other:?}"));
            }
        }
    }
    while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
        chars.next();
    }
    if chars.peek().is_some() {
        return Err("trailing characters after string list".to_owned());
    }
    Ok(items)
}

/// Compute a lowercase hex SHA-256 digest of `bytes` without external crates.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = crate::sha256::Sha256::new();
    hash.update(bytes);
    hash.finish()
}
