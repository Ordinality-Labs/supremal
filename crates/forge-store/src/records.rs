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
