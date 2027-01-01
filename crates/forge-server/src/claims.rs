use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Claim, Delegation, Scope, Work};
use forge_store::claim::{ClaimError, ClaimStore, DelegationRecord};
use serde_json::{Value, json};

use crate::refusal::Refusal;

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
    Claim(ClaimError),
    Store,
}

impl From<ClaimError> for RequestError {
    fn from(error: ClaimError) -> Self {
        Self::Claim(error)
    }
}

impl RequestError {
    pub fn to_refusal(&self) -> Refusal {
        match self {
            Self::Usage => Refusal::new(
                "invalid_arguments",
                "Claim command arguments are missing, unexpected, or invalid.",
                "claim_validator",
                "Check the required argument names and types via tools/list or --help and retry.",
            ),
            Self::Claim(ClaimError::Refused(reason)) => Refusal::from_claim_refusal(*reason),
            Self::Claim(ClaimError::Store(error)) => Refusal::from_store_error(error),
            Self::Store => Refusal::new(
                "store_error",
                "Local claim store operation failed.",
                "forge_store",
                "Run sup doctor to inspect the local store.",
            ),
        }
    }

    pub fn data(&self) -> Value {
        self.to_refusal().to_data_value()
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
            let claims = store.list_claims(clock()).map_err(ClaimError::Store)?;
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
