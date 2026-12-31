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

/// Action authorization class from Section 9 of the Design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionClass {
    /// Read, compute, rehearse (allowed without a grant).
    A0,
    /// Label, comment, pause/resume queue, change priority, rerun failed job (requires grant).
    A1,
    /// Push a refresh or repair to a branch, open or edit a PR (requires grant and preview).
    A2,
    /// Merge, publish, spend, change policy, delete, switch authority (requires person's approval).
    A3,
}

impl ActionClass {
    pub const ALL: [Self; 4] = [Self::A0, Self::A1, Self::A2, Self::A3];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A0 => "A0",
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::A3 => "A3",
        }
    }

    /// Parse a canonical action class (`"A0"`..`"A3"`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "A0" => Some(Self::A0),
            "A1" => Some(Self::A1),
            "A2" => Some(Self::A2),
            "A3" => Some(Self::A3),
            _ => None,
        }
    }

    /// Whether this action class requires a non-empty `grant_id`.
    pub const fn requires_grant(self) -> bool {
        !matches!(self, Self::A0)
    }
}

impl std::fmt::Display for ActionClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Action lifecycle state from Section 9 of the Design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionState {
    Drafted,
    Previewed,
    Approved,
    Sending,
    Confirmed,
    Unconfirmed,
    ReadBack,
    Superseded,
    Refused,
}

impl ActionState {
    pub const ALL: [Self; 9] = [
        Self::Drafted,
        Self::Previewed,
        Self::Approved,
        Self::Sending,
        Self::Confirmed,
        Self::Unconfirmed,
        Self::ReadBack,
        Self::Superseded,
        Self::Refused,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Drafted => "drafted",
            Self::Previewed => "previewed",
            Self::Approved => "approved",
            Self::Sending => "sending",
            Self::Confirmed => "confirmed",
            Self::Unconfirmed => "unconfirmed",
            Self::ReadBack => "read_back",
            Self::Superseded => "superseded",
            Self::Refused => "refused",
        }
    }

    /// Parse a canonical action state name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "drafted" => Some(Self::Drafted),
            "previewed" => Some(Self::Previewed),
            "approved" => Some(Self::Approved),
            "sending" => Some(Self::Sending),
            "confirmed" => Some(Self::Confirmed),
            "unconfirmed" => Some(Self::Unconfirmed),
            "read_back" => Some(Self::ReadBack),
            "superseded" => Some(Self::Superseded),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }

    /// Whether this state is terminal (no further transitions are allowed).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Confirmed | Self::Superseded | Self::Refused)
    }
}

impl std::fmt::Display for ActionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Separated actor roles recorded on every action intent and event (R5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorAttribution {
    pub initiator: String,
    pub agent: Option<String>,
    pub executor: Option<String>,
    pub author: Option<String>,
    pub reviewer: Option<String>,
}

/// Structured refusal details required by Rule 8 and R4.8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalDetails {
    pub reason: String,
    pub source: String,
    pub age_ms: i64,
}

/// Input for recording a new immutable action intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewActionIntent {
    pub id: String,
    pub idempotency_key: String,
    pub action_class: ActionClass,
    pub actors: ActorAttribution,
    pub account: String,
    pub grant_id: Option<String>,
    pub payload: String,
    pub created_at_ms: i64,
}

/// Persisted immutable action intent. Actions are never replayed to rebuild views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionIntent {
    pub id: String,
    pub idempotency_key: String,
    pub action_class: ActionClass,
    pub actors: ActorAttribution,
    pub account: String,
    pub grant_id: Option<String>,
    pub payload: String,
    pub created_at_ms: i64,
}

/// Input for appending a lifecycle event to an existing action intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewActionEvent {
    pub action_id: String,
    pub state: ActionState,
    pub actors: ActorAttribution,
    pub account: String,
    pub grant_id: Option<String>,
    pub preview_digest: Option<String>,
    pub read_back_confirmation: Option<String>,
    pub outcome: Option<String>,
    pub refusal: Option<RefusalDetails>,
    pub occurred_at_ms: i64,
}

/// Input for recording a refusal event, either for an existing intent or as a
/// standalone pre-intent refusal (`action_id: None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRefusal {
    pub action_id: Option<String>,
    pub action_class: Option<ActionClass>,
    pub actors: ActorAttribution,
    pub account: String,
    pub grant_id: Option<String>,
    pub refusal: RefusalDetails,
    pub occurred_at_ms: i64,
}

/// Persisted append-only action event with monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEvent {
    pub seq: i64,
    pub action_id: Option<String>,
    pub action_class: Option<ActionClass>,
    pub state: ActionState,
    pub actors: ActorAttribution,
    pub account: String,
    pub grant_id: Option<String>,
    pub preview_digest: Option<String>,
    pub read_back_confirmation: Option<String>,
    pub outcome: Option<String>,
    pub refusal: Option<RefusalDetails>,
    pub occurred_at_ms: i64,
}

/// Current action state reconstructed from an immutable intent and its ordered events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionSummary {
    pub intent: ActionIntent,
    pub current_state: ActionState,
    pub latest_seq: i64,
    pub latest_preview_digest: Option<String>,
    pub latest_read_back_confirmation: Option<String>,
    pub latest_outcome: Option<String>,
    pub latest_refusal: Option<RefusalDetails>,
    pub event_count: usize,
}

/// Return whether `digest` is a valid 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (bytes.len() as u64) * 8;
    let mut padded = bytes.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0_u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}
