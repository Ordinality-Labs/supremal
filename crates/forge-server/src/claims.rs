use std::fmt::Display;
use std::path::Path;

use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Claim, Delegation, Scope, Work};
use forge_core::packet::redact_secrets;
use forge_store::claim::{ClaimError, ClaimStore, DelegationRecord};
use serde_json::{Map, Value, json};

pub const TOOLS: &[(&str, &str)] = &[
    ("claim", "Reserve delegated work"),
    ("heartbeat", "Renew an active claim owned by you"),
    ("release", "Release a claim owned by you"),
    ("claims", "List active claims"),
    (
        "takeover",
        "Replace the owner of an active claim (human only)",
    ),
];

pub fn arguments(command: &str) -> &[(&str, &str)] {
    match command {
        "claim" => &[
            ("scope", "string"),
            ("repository", "string"),
            ("target", "string"),
            ("delegation_id", "string"),
            ("ttl_ms", "integer"),
        ],
        "delegate" => &[
            ("scope", "string"),
            ("repository", "string"),
            ("target", "string"),
            ("delegation_id", "string"),
            ("agent", "string"),
            ("ttl_ms", "integer"),
            ("max_attempts", "integer"),
        ],
        "heartbeat" | "takeover" => &[("claim_id", "integer"), ("ttl_ms", "integer")],
        "release" => &[("claim_id", "integer")],
        _ => &[],
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for real claim expiry"
)]
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(i64::MAX)
        })
}

#[derive(Debug)]
pub enum RequestError {
    Usage,
    UsageDetail {
        message: String,
        hint: Option<String>,
    },
    Claim(ClaimError),
    Store,
    StoreDetail {
        path: Option<String>,
        cause: String,
        hint: Option<String>,
    },
}

impl From<ClaimError> for RequestError {
    fn from(error: ClaimError) -> Self {
        Self::Claim(error)
    }
}

impl RequestError {
    pub fn usage_detail(message: impl Into<String>, hint: Option<&str>) -> Self {
        Self::UsageDetail {
            message: message.into(),
            hint: hint.map(str::to_owned),
        }
    }

    pub fn store_detail(path: Option<&Path>, cause: impl Display, hint: Option<&str>) -> Self {
        Self::StoreDetail {
            path: path.map(|p| p.display().to_string()),
            cause: cause.to_string(),
            hint: hint.map(str::to_owned),
        }
    }

    pub fn data(&self) -> Value {
        match self {
            Self::Usage => json!({"reason_code":"invalid_arguments"}),
            Self::UsageDetail { message, hint } => {
                let mut map = Map::new();
                map.insert("reason_code".into(), json!("invalid_arguments"));
                map.insert("message".into(), json!(redact_secrets(message)));
                if let Some(hint) = hint {
                    map.insert("hint".into(), json!(redact_secrets(hint)));
                }
                Value::Object(map)
            }
            Self::Claim(ClaimError::Refused(reason)) => json!({
                "reason_code":reason.code(),
                "decision_required":reason.decision_required()
            }),
            Self::Claim(ClaimError::Store(_)) | Self::Store => {
                json!({"reason_code":"store_error"})
            }
            Self::StoreDetail { path, cause, hint } => {
                let mut map = Map::new();
                map.insert("reason_code".into(), json!("store_error"));
                if let Some(path) = path {
                    map.insert("path".into(), json!(redact_secrets(path)));
                }
                map.insert("cause".into(), json!(redact_secrets(cause)));
                if let Some(hint) = hint {
                    map.insert("hint".into(), json!(redact_secrets(hint)));
                }
                Value::Object(map)
            }
        }
    }
}

pub fn dispatch(
    store: &mut ClaimStore,
    actor: Actor<'_>,
    command: &str,
    args: &Value,
    clock: impl FnOnce() -> i64,
) -> Result<Value, RequestError> {
    let args = args.as_object().ok_or(RequestError::Usage)?;
    let schema = arguments(command);
    if args.len() != schema.len()
        || schema.iter().any(|(key, ty)| match *ty {
            "integer" => !args
                .get(*key)
                .is_some_and(|v| v.as_i64().is_some_and(|n| n > 0)),
            _ => !args
                .get(*key)
                .is_some_and(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())),
        })
    {
        return Err(RequestError::Usage);
    }
    let text = |key| {
        args.get(key)
            .and_then(Value::as_str)
            .ok_or(RequestError::Usage)
    };
    let integer = |key| {
        args.get(key)
            .and_then(Value::as_i64)
            .ok_or(RequestError::Usage)
    };
    let work = || -> Result<Work, RequestError> {
        Ok(Work {
            scope: Scope::parse(text("scope")?).ok_or(RequestError::Usage)?,
            repository: text("repository")?.into(),
            target: text("target")?.into(),
        })
    };
    match command {
        "claim" => Ok(claim_json(store.claim(
            actor,
            &work()?,
            text("delegation_id")?,
            integer("ttl_ms")?,
            clock,
        )?)),
        "delegate" => {
            let ttl = integer("ttl_ms")?;
            let now = clock();
            let delegation = Delegation {
                id: text("delegation_id")?.into(),
                agent: text("agent")?.into(),
                work: work()?,
                expires_at_ms: now.checked_add(ttl).ok_or(RequestError::Usage)?,
                max_attempts: integer("max_attempts")?
                    .try_into()
                    .map_err(|_| RequestError::Usage)?,
            };
            Ok(delegation_json(store.issue_delegation(
                actor,
                &delegation,
                || now,
            )?))
        }
        "heartbeat" => Ok(claim_json(store.heartbeat(
            actor,
            integer("claim_id")?,
            integer("ttl_ms")?,
            clock,
        )?)),
        "release" => {
            let id = integer("claim_id")?;
            store.release(actor, id, clock)?;
            Ok(json!({"claim_id":id,"released":true}))
        }
        "claims" => {
            let claims = store
                .list_claims(clock())
                .map_err(|_| RequestError::Store)?;
            Ok(json!({"claims":claims.into_iter().map(claim_json).collect::<Vec<_>>()}))
        }
        "takeover" => Ok(claim_json(store.takeover(
            actor,
            integer("claim_id")?,
            integer("ttl_ms")?,
            clock,
        )?)),
        _ => Err(RequestError::Usage),
    }
}

pub(crate) fn claim_json(claim: Claim) -> Value {
    json!({
        "claim_id":claim.id,
        "scope":claim.work.scope.as_str(),
        "repository":claim.work.repository,
        "target":claim.work.target,
        "owner":claim.owner,
        "owner_role":if claim.owner_role == ActorRole::Human { "human" } else { "agent" },
        "delegation_id":claim.delegation_id,
        "expires_at_ms":claim.expires_at_ms,
        "heartbeat_at_ms":claim.heartbeat_at_ms,
    })
}

fn delegation_json(record: DelegationRecord) -> Value {
    let delegation = record.delegation;
    json!({
        "delegation_id":delegation.id,
        "agent":delegation.agent,
        "scope":delegation.work.scope.as_str(),
        "repository":delegation.work.repository,
        "target":delegation.work.target,
        "issued_by":record.issued_by,
        "issued_at_ms":record.issued_at_ms,
        "expires_at_ms":delegation.expires_at_ms,
        "max_attempts":delegation.max_attempts,
        "attempts_used":record.attempts_used
    })
}
