use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Claim, Delegation, Scope, Work};
use forge_store::claim::{ClaimError, DelegationRecord};
use forge_store::roles::ClaimLedgerStore;
use serde_json::{Value, json};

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
    pub fn data(&self) -> Value {
        match self {
            Self::Usage => json!({"reason_code":"invalid_arguments"}),
            Self::Claim(ClaimError::Refused(reason)) => json!({
                "reason_code":reason.code(),
                "decision_required":reason.decision_required()
            }),
            Self::Claim(ClaimError::Store(_)) | Self::Store => json!({"reason_code":"store_error"}),
        }
    }
}

pub fn dispatch(
    store: &mut (impl ClaimLedgerStore + ?Sized),
    actor: Actor<'_>,
    command: &str,
    args: &Value,
    mut clock: impl FnMut() -> i64,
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
        "claim" => Ok(claim_json(store.claim_work(
            actor,
            &work()?,
            text("delegation_id")?,
            integer("ttl_ms")?,
            &mut clock,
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
            let mut fixed_clock = || now;
            Ok(delegation_json(store.issue_delegation(
                actor,
                &delegation,
                &mut fixed_clock,
            )?))
        }
        "heartbeat" => Ok(claim_json(store.heartbeat_claim(
            actor,
            integer("claim_id")?,
            integer("ttl_ms")?,
            &mut clock,
        )?)),
        "release" => {
            let id = integer("claim_id")?;
            store.release_claim(actor, id, &mut clock)?;
            Ok(json!({"claim_id":id,"released":true}))
        }
        "claims" => {
            let claims = store
                .list_claims(clock())
                .map_err(|_| RequestError::Store)?;
            Ok(json!({"claims":claims.into_iter().map(claim_json).collect::<Vec<_>>()}))
        }
        "takeover" => Ok(claim_json(store.takeover_claim(
            actor,
            integer("claim_id")?,
            integer("ttl_ms")?,
            &mut clock,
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

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::action::ActorRole;
    use forge_core::claim::{Claim, Delegation, Work};
    use forge_store::StoreError;
    use forge_store::claim::{ClaimError, DelegationRecord};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn clone_delegation(record: &DelegationRecord) -> DelegationRecord {
        DelegationRecord {
            delegation: record.delegation.clone(),
            issued_by: record.issued_by.clone(),
            issued_at_ms: record.issued_at_ms,
            attempts_used: record.attempts_used,
        }
    }

    #[derive(Default, Clone)]
    struct InMemoryClaimStore {
        delegations: Arc<Mutex<HashMap<String, DelegationRecord>>>,
        claims: Arc<Mutex<Vec<Claim>>>,
    }

    impl ClaimLedgerStore for InMemoryClaimStore {
        fn issue_delegation(
            &mut self,
            issuer: Actor<'_>,
            delegation: &Delegation,
            clock: &mut dyn FnMut() -> i64,
        ) -> Result<DelegationRecord, ClaimError> {
            if issuer.role != ActorRole::Human {
                return Err(ClaimError::Store(StoreError::InvalidInput(
                    "human issuer required".into(),
                )));
            }
            let record = DelegationRecord {
                delegation: delegation.clone(),
                issued_by: issuer.name.to_owned(),
                issued_at_ms: clock(),
                attempts_used: 0,
            };
            self.delegations
                .lock()
                .unwrap()
                .insert(delegation.id.clone(), clone_delegation(&record));
            Ok(record)
        }

        fn delegation(&self, id: &str) -> Result<Option<DelegationRecord>, StoreError> {
            Ok(self
                .delegations
                .lock()
                .unwrap()
                .get(id)
                .map(clone_delegation))
        }

        fn claim_work(
            &mut self,
            actor: Actor<'_>,
            work: &Work,
            delegation_id: &str,
            ttl_ms: i64,
            clock: &mut dyn FnMut() -> i64,
        ) -> Result<Claim, ClaimError> {
            let now = clock();
            let mut delegations = self.delegations.lock().unwrap();
            let Some(delegation) = delegations.get_mut(delegation_id) else {
                return Err(ClaimError::Store(StoreError::InvalidInput(
                    "missing delegation".into(),
                )));
            };
            if delegation.delegation.agent != actor.name || &delegation.delegation.work != work {
                return Err(ClaimError::Store(StoreError::InvalidInput(
                    "delegation mismatch".into(),
                )));
            }
            delegation.attempts_used += 1;
            let mut claims = self.claims.lock().unwrap();
            let id = (claims.len() as i64) + 1;
            let record = Claim {
                id,
                work: work.clone(),
                owner: actor.name.to_owned(),
                owner_role: actor.role,
                delegation_id: Some(delegation_id.to_owned()),
                heartbeat_at_ms: now,
                expires_at_ms: now + ttl_ms,
            };
            claims.push(record.clone());
            Ok(record)
        }

        fn heartbeat_claim(
            &mut self,
            actor: Actor<'_>,
            id: i64,
            ttl_ms: i64,
            clock: &mut dyn FnMut() -> i64,
        ) -> Result<Claim, ClaimError> {
            let now = clock();
            let mut claims = self.claims.lock().unwrap();
            let claim = claims
                .iter_mut()
                .find(|claim| claim.id == id)
                .ok_or_else(|| ClaimError::Store(StoreError::InvalidInput("not found".into())))?;
            if claim.owner != actor.name {
                return Err(ClaimError::Store(StoreError::InvalidInput(
                    "not claim owner".into(),
                )));
            }
            claim.heartbeat_at_ms = now;
            claim.expires_at_ms = now + ttl_ms;
            Ok(claim.clone())
        }

        fn release_claim(
            &mut self,
            actor: Actor<'_>,
            id: i64,
            _clock: &mut dyn FnMut() -> i64,
        ) -> Result<(), ClaimError> {
            let mut claims = self.claims.lock().unwrap();
            let index = claims
                .iter()
                .position(|claim| claim.id == id)
                .ok_or_else(|| ClaimError::Store(StoreError::InvalidInput("not found".into())))?;
            if claims[index].owner != actor.name && actor.role != ActorRole::Human {
                return Err(ClaimError::Store(StoreError::InvalidInput(
                    "not claim owner".into(),
                )));
            }
            claims.remove(index);
            Ok(())
        }

        fn takeover_claim(
            &mut self,
            _human: Actor<'_>,
            _id: i64,
            _ttl_ms: i64,
            _clock: &mut dyn FnMut() -> i64,
        ) -> Result<Claim, ClaimError> {
            Err(ClaimError::Store(StoreError::InvalidInput(
                "not used in mock test".into(),
            )))
        }

        fn list_claims(&self, now_ms: i64) -> Result<Vec<Claim>, StoreError> {
            Ok(self
                .claims
                .lock()
                .unwrap()
                .iter()
                .filter(|claim| claim.expires_at_ms > now_ms)
                .cloned()
                .collect())
        }
    }

    #[test]
    fn claims_dispatch_and_mcp_session_run_against_in_memory_mock_without_sqlite() {
        let mut store = InMemoryClaimStore::default();
        let human = Actor {
            name: "alice",
            role: ActorRole::Human,
        };
        let agent = Actor {
            name: "bot-1",
            role: ActorRole::Agent,
        };

        let delegated = dispatch(
            &mut store,
            human,
            "delegate",
            &json!({
                "delegation_id": "del-1",
                "agent": "bot-1",
                "scope": "change",
                "repository": "org/repo",
                "target": "pr/7",
                "ttl_ms": 9_000_000,
                "max_attempts": 2
            }),
            || 1_000,
        )
        .unwrap();
        assert_eq!(delegated["delegation_id"], "del-1");

        let claimed = dispatch(
            &mut store,
            agent,
            "claim",
            &json!({
                "scope": "change",
                "repository": "org/repo",
                "target": "pr/7",
                "delegation_id": "del-1",
                "ttl_ms": 30_000
            }),
            || 2_000,
        )
        .unwrap();
        let claim_id = claimed["claim_id"].as_i64().unwrap();
        assert_eq!(claimed["owner"], "bot-1");

        let renewed = dispatch(
            &mut store,
            agent,
            "heartbeat",
            &json!({"claim_id": claim_id, "ttl_ms": 60_000}),
            || 5_000,
        )
        .unwrap();
        assert_eq!(renewed["expires_at_ms"], 65_000);

        let listed = dispatch(&mut store, human, "claims", &json!({}), || 6_000).unwrap();
        assert_eq!(listed["claims"].as_array().unwrap().len(), 1);

        let mut session = crate::mcp::ClaimSession::new(Box::new(store.clone()), agent);
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"forge_release\",\"arguments\":{{\"claim_id\":{claim_id}}}}}}}\n"
        );
        let mut output = Vec::new();
        session.serve_stdio(input.as_bytes(), &mut output).unwrap();
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["isError"], json!(false));
        assert!(store.list_claims(6_000).unwrap().is_empty());
    }
}
