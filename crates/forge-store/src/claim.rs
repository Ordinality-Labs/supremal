use std::path::{Path, PathBuf};

use forge_core::action::ActorRole;
use forge_core::claim::{
    Actor, Claim, DEFAULT_MAX_ATTEMPTS_PER_INCIDENT, Delegation, Refusal, Scope, Work,
    authorize_agent, check_claim_limits, effective_incident_attempt_limit, lease_expiry,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::{SqliteStore, StoreError, automation::is_stopped};

pub struct ClaimStore(Connection, PathBuf);

#[derive(Debug)]
pub enum ClaimError {
    Refused(Refusal),
    Store(StoreError),
}

impl From<Refusal> for ClaimError {
    fn from(value: Refusal) -> Self {
        Self::Refused(value)
    }
}

impl From<rusqlite::Error> for ClaimError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Store(value.into())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DelegationRecord {
    pub delegation: Delegation,
    pub issued_by: String,
    pub issued_at_ms: i64,
    pub attempts_used: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentDecision {
    pub seq: i64,
    pub repository: String,
    pub target: String,
    pub human: String,
    pub extra_attempts: u32,
    pub reason: String,
    pub at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentDecisionSummary {
    pub repository: String,
    pub target: String,
    pub attempts: u32,
    pub max_attempts: u32,
    pub decisions: Vec<IncidentDecision>,
}

impl SqliteStore {
    /// Claims use short SQLite write transactions, not the long-lived observation
    /// writer lock. Only schema creation and upgrades require that lock.
    pub fn open_claims(path: impl AsRef<Path>) -> Result<ClaimStore, StoreError> {
        Self::descriptor().validate()?;
        let path = path.as_ref();
        Ok(ClaimStore(Self::open_transactional(path)?, path.to_owned()))
    }
}

impl ClaimStore {
    fn write(&mut self) -> Result<Transaction<'_>, ClaimError> {
        let path = &self.1;
        let check = |conn: &Connection| {
            if is_stopped(conn, path).map_err(ClaimError::Store)? {
                Err(ClaimError::Store(StoreError::AutomationStopped))
            } else {
                Ok(())
            }
        };
        check(&self.0)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check(&tx)?;
        Ok(tx)
    }

    pub fn issue_delegation(
        &mut self,
        issuer: Actor<'_>,
        delegation: &Delegation,
        clock: impl FnOnce() -> i64,
    ) -> Result<DelegationRecord, ClaimError> {
        let tx = self.write()?;
        let now_ms = clock();
        delegation.validate_issue(issuer, now_ms)?;
        let mut delegation = delegation.clone();
        delegation.work.repository = delegation.work.normalized_repository();
        delegation.work.target = delegation.work.normalized_target();
        if tx.execute(
            "INSERT INTO delegations
             (id, agent, scope, repository, target, issued_by, issued_at_ms, expires_at_ms, max_attempts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(id) DO NOTHING",
            params![delegation.id, delegation.agent, delegation.work.scope.as_str(),
                    delegation.work.repository, delegation.work.target, issuer.name, now_ms,
                    delegation.expires_at_ms, delegation.max_attempts],
        )? == 0 {
            return Err(Refusal::DelegationExists.into());
        }
        tx.commit()?;
        Ok(DelegationRecord {
            delegation,
            issued_by: issuer.name.to_owned(),
            issued_at_ms: now_ms,
            attempts_used: 0,
        })
    }

    pub fn delegation(&self, id: &str) -> Result<Option<DelegationRecord>, StoreError> {
        Ok(read_delegation(&self.0, id)?)
    }

    pub fn claim(
        &mut self,
        actor: Actor<'_>,
        work: &Work,
        delegation_id: &str,
        ttl_ms: i64,
        clock: impl FnOnce() -> i64,
    ) -> Result<Claim, ClaimError> {
        let tx = self.write()?;
        let now = clock();
        let expiry = lease_expiry(now, ttl_ms)?;
        actor.validate()?;
        if !work.valid() {
            return Err(Refusal::InvalidInput.into());
        }
        let mut work = work.clone();
        work.repository = work.normalized_repository();
        work.target = work.normalized_target();
        let record = read_delegation(&tx, delegation_id)?;
        let record = record.as_ref().map(|r| (&r.delegation, r.attempts_used));
        let expires_at_ms = expiry.min(authorize_agent(actor, &work, record, now)?);
        let held = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM claims WHERE scope = ?1 AND repository = ?2
             AND lower(trim(target, char(9, 10, 11, 12, 13, 32))) = ?3 AND expires_at_ms > ?4
             AND (scope = 'incident' OR (owner = ?5 AND owner_role = 'agent')))",
            params![
                work.scope.as_str(),
                work.repository,
                work.target,
                now,
                actor.name
            ],
            |row| row.get(0),
        )?;
        let (active_repairs, attempts, max_attempts) = if work.scope == Scope::Incident {
            let active = tx.query_row(
                "SELECT count(*) FROM claims WHERE scope = 'incident' AND expires_at_ms > ?1",
                [now],
                |row| row.get(0),
            )?;
            let attempts: i64 = tx.query_row(
                "SELECT COALESCE(SUM(attempts), 0) FROM incident_attempts
                 WHERE repository = ?1 AND lower(trim(target, char(9, 10, 11, 12, 13, 32))) = ?2",
                params![work.repository, work.target],
                |row| row.get(0),
            )?;
            let extra_attempts: i64 = tx.query_row(
                "SELECT COALESCE(SUM(extra_attempts), 0) FROM incident_decisions
                 WHERE repository = ?1 AND lower(trim(target, char(9, 10, 11, 12, 13, 32))) = ?2",
                params![work.repository, work.target],
                |row| row.get(0),
            )?;
            let extra_attempts = u32::try_from(extra_attempts.max(0)).unwrap_or(u32::MAX);
            (
                active,
                u32::try_from(attempts.max(0)).unwrap_or(u32::MAX),
                effective_incident_attempt_limit(extra_attempts),
            )
        } else {
            (0, 0, DEFAULT_MAX_ATTEMPTS_PER_INCIDENT)
        };
        check_claim_limits(work.scope, held, active_repairs, attempts, max_attempts)?;
        tx.execute(
            "INSERT INTO claims (scope, repository, target, owner, owner_role, delegation_id,
             expires_at_ms, heartbeat_at_ms) VALUES (?1, ?2, ?3, ?4, 'agent', ?5, ?6, ?7)",
            params![
                work.scope.as_str(),
                work.repository,
                work.target,
                actor.name,
                delegation_id,
                expires_at_ms,
                now
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE delegations SET attempts_used = attempts_used + 1 WHERE id = ?1",
            [delegation_id],
        )?;
        if work.scope == Scope::Incident {
            tx.execute(
                "INSERT INTO incident_attempts (repository, target, attempts) VALUES (?1, ?2, 1)
                 ON CONFLICT(repository, target) DO UPDATE SET attempts = attempts + 1",
                params![work.repository, work.target],
            )?;
        }
        tx.commit()?;
        Ok(Claim {
            id,
            work,
            owner: actor.name.to_owned(),
            owner_role: actor.role,
            delegation_id: Some(delegation_id.to_owned()),
            expires_at_ms,
            heartbeat_at_ms: now,
        })
    }

    pub fn heartbeat(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: impl FnOnce() -> i64,
    ) -> Result<Claim, ClaimError> {
        let tx = self.write()?;
        let now = clock();
        let mut claim = active_claim(&tx, id, now)?;
        claim.require_owner(actor)?;
        let expiry = lease_expiry(now, ttl_ms)?;
        let requested_expiry = if let Some(delegation_id) = &claim.delegation_id {
            let record = read_delegation(&tx, delegation_id)?.ok_or(Refusal::DelegationRequired)?;
            expiry.min(record.delegation.expires_at_ms)
        } else {
            expiry
        };
        claim.expires_at_ms = claim.expires_at_ms.max(requested_expiry);
        claim.heartbeat_at_ms = now;
        tx.execute(
            "UPDATE claims SET expires_at_ms = ?1, heartbeat_at_ms = ?2 WHERE id = ?3",
            params![claim.expires_at_ms, now, id],
        )?;
        tx.commit()?;
        Ok(claim)
    }

    pub fn release(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        clock: impl FnOnce() -> i64,
    ) -> Result<(), ClaimError> {
        let tx = self.write()?;
        let now = clock();
        active_claim(&tx, id, now)?.require_owner(actor)?;
        tx.execute(
            "UPDATE claims SET expires_at_ms = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn takeover(
        &mut self,
        human: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: impl FnOnce() -> i64,
    ) -> Result<Claim, ClaimError> {
        human.require_human()?;
        let tx = self.write()?;
        let now = clock();
        let mut claim = active_claim(&tx, id, now)?;
        claim.expires_at_ms = lease_expiry(now, ttl_ms)?;
        tx.execute(
            "INSERT INTO claim_takeovers (claim_id, previous_owner, previous_role, human, at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id,
                claim.owner,
                role_name(claim.owner_role),
                human.name,
                now
            ],
        )?;
        tx.execute(
            "UPDATE claims SET owner = ?1, owner_role = 'human', delegation_id = NULL,
             expires_at_ms = ?2, heartbeat_at_ms = ?3 WHERE id = ?4",
            params![human.name, claim.expires_at_ms, now, id],
        )?;
        tx.commit()?;
        claim.owner = human.name.to_owned();
        claim.owner_role = human.role;
        claim.delegation_id = None;
        claim.heartbeat_at_ms = now;
        Ok(claim)
    }

    pub fn record_incident_decision(
        &mut self,
        human: Actor<'_>,
        repository: &str,
        target: &str,
        extra_attempts: u32,
        reason: &str,
        clock: impl FnOnce() -> i64,
    ) -> Result<IncidentDecision, ClaimError> {
        human.require_human()?;
        let work = Work {
            scope: Scope::Incident,
            repository: repository.to_owned(),
            target: target.to_owned(),
        };
        let reason = reason.trim();
        if !work.valid() || extra_attempts == 0 || reason.is_empty() {
            return Err(Refusal::InvalidInput.into());
        }
        let repository = work.normalized_repository();
        let target = work.normalized_target();
        let tx = self.write()?;
        let now = clock();
        tx.execute(
            "INSERT INTO incident_decisions
             (repository, target, human, extra_attempts, reason, at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![repository, target, human.name, extra_attempts, reason, now],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(IncidentDecision {
            seq,
            repository,
            target,
            human: human.name.to_owned(),
            extra_attempts,
            reason: reason.to_owned(),
            at_ms: now,
        })
    }

    pub fn list_incident_decisions(
        &self,
        repository: &str,
        target: &str,
    ) -> Result<IncidentDecisionSummary, StoreError> {
        let work = Work {
            scope: Scope::Incident,
            repository: repository.to_owned(),
            target: target.to_owned(),
        };
        let repository = work.normalized_repository();
        let target = work.normalized_target();
        let attempts: i64 = self.0.query_row(
            "SELECT COALESCE(SUM(attempts), 0) FROM incident_attempts
             WHERE repository = ?1 AND lower(trim(target, char(9, 10, 11, 12, 13, 32))) = ?2",
            params![repository, target],
            |row| row.get(0),
        )?;
        let attempts = u32::try_from(attempts.max(0)).unwrap_or(u32::MAX);
        let mut stmt = self.0.prepare(
            "SELECT seq, repository, target, human, extra_attempts, reason, at_ms
             FROM incident_decisions
             WHERE repository = ?1 AND lower(trim(target, char(9, 10, 11, 12, 13, 32))) = ?2
             ORDER BY seq ASC",
        )?;
        let decisions: Vec<IncidentDecision> = stmt
            .query_map(params![repository, target], |row| {
                Ok(IncidentDecision {
                    seq: row.get(0)?,
                    repository: row.get(1)?,
                    target: row.get(2)?,
                    human: row.get(3)?,
                    extra_attempts: row.get(4)?,
                    reason: row.get(5)?,
                    at_ms: row.get(6)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        let extra_attempts = decisions
            .iter()
            .fold(0u32, |acc, d| acc.saturating_add(d.extra_attempts));
        Ok(IncidentDecisionSummary {
            repository,
            target,
            attempts,
            max_attempts: effective_incident_attempt_limit(extra_attempts),
            decisions,
        })
    }

    pub fn list_claims(&self, now_ms: i64) -> Result<Vec<Claim>, StoreError> {
        if is_stopped(&self.0, &self.1)? {
            return Ok(Vec::new());
        }
        let mut stmt = self.0.prepare(&format!(
            "{CLAIM_SELECT} WHERE expires_at_ms > ?1 ORDER BY id"
        ))?;
        Ok(stmt
            .query_map([now_ms], read_claim)?
            .collect::<Result<_, _>>()?)
    }
}

const CLAIM_SELECT: &str = "SELECT id, scope, repository, target, owner, owner_role, delegation_id,
     expires_at_ms, heartbeat_at_ms FROM claims";

fn active_claim(conn: &Connection, id: i64, now: i64) -> Result<Claim, ClaimError> {
    conn.query_row(
        &format!("{CLAIM_SELECT} WHERE id = ?1 AND expires_at_ms > ?2"),
        params![id, now],
        read_claim,
    )
    .optional()?
    .ok_or(Refusal::Inactive.into())
}

fn read_claim(row: &Row<'_>) -> rusqlite::Result<Claim> {
    let owner_role = match row.get_ref(5)?.as_str()? {
        "human" => ActorRole::Human,
        "agent" => ActorRole::Agent,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(Claim {
        id: row.get(0)?,
        work: read_work(row, 1)?,
        owner: row.get(4)?,
        owner_role,
        delegation_id: row.get(6)?,
        expires_at_ms: row.get(7)?,
        heartbeat_at_ms: row.get(8)?,
    })
}

fn read_work(row: &Row<'_>, offset: usize) -> rusqlite::Result<Work> {
    Ok(Work {
        scope: Scope::parse(row.get_ref(offset)?.as_str()?).ok_or(rusqlite::Error::InvalidQuery)?,
        repository: row.get(offset + 1)?,
        target: row.get(offset + 2)?,
    })
}

fn read_delegation(conn: &Connection, id: &str) -> rusqlite::Result<Option<DelegationRecord>> {
    conn.query_row(
        "SELECT id, agent, scope, repository, target, issued_by, issued_at_ms, expires_at_ms,
         max_attempts, attempts_used FROM delegations WHERE id = ?1",
        [id],
        |row| {
            Ok(DelegationRecord {
                delegation: Delegation {
                    id: row.get(0)?,
                    agent: row.get(1)?,
                    work: read_work(row, 2)?,
                    expires_at_ms: row.get(7)?,
                    max_attempts: row.get(8)?,
                },
                issued_by: row.get(5)?,
                issued_at_ms: row.get(6)?,
                attempts_used: row.get(9)?,
            })
        },
    )
    .optional()
}

fn role_name(role: ActorRole) -> &'static str {
    match role {
        ActorRole::Human => "human",
        ActorRole::Agent => "agent",
        ActorRole::RepositoryText => "repository_text",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    const HUMAN: Actor<'_> = Actor {
        name: "oncall",
        role: ActorRole::Human,
    };

    fn agent(name: &str) -> Actor<'_> {
        Actor {
            name,
            role: ActorRole::Agent,
        }
    }

    fn work(scope: Scope, target: &str) -> Work {
        Work {
            scope,
            repository: "org/repo".into(),
            target: target.into(),
        }
    }

    fn delegation(actor: Actor<'_>, work: &Work, max_attempts: u32) -> Delegation {
        Delegation {
            id: format!("{}-{}", actor.name, work.target),
            agent: actor.name.into(),
            work: work.clone(),
            expires_at_ms: 100,
            max_attempts,
        }
    }

    fn issue(store: &mut ClaimStore, actor: Actor<'_>, work: &Work, max_attempts: u32) -> String {
        let delegation = delegation(actor, work, max_attempts);
        store.issue_delegation(HUMAN, &delegation, || 0).unwrap();
        delegation.id
    }

    struct TestDb(std::path::PathBuf);

    impl TestDb {
        fn new(label: &str) -> Self {
            Self(crate::tests::temp_db(label))
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            crate::tests::cleanup(&self.0);
        }
    }

    #[test]
    fn ten_connections_get_one_incident_claim_and_nine_clean_refusals() {
        let temp = TestDb::new("claim-race");
        let path = temp.0.clone();
        let mut store = SqliteStore::open_claims(&path).unwrap();
        let work = work(Scope::Incident, "1");
        let barrier = Arc::new(Barrier::new(10));
        let threads: Vec<_> = (0..10)
            .map(|i| {
                let name = format!("agent-{i}");
                let id = issue(&mut store, agent(&name), &work, 2);
                let (path, work, barrier) = (path.clone(), work.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let connection = SqliteStore::open_claims(path);
                    barrier.wait();
                    connection
                        .unwrap()
                        .claim(agent(&name), &work, &id, 10, || 1)
                })
            })
            .collect();
        let mut won = 0;
        for thread in threads {
            match thread.join().unwrap() {
                Ok(_) => won += 1,
                Err(ClaimError::Refused(Refusal::Held)) => {}
                result => panic!("unexpected result: {result:?}"),
            }
        }
        assert_eq!(won, 1);
        assert_eq!(store.list_claims(1).unwrap().len(), 1);
    }

    #[test]
    fn heartbeat_updates_timestamp_without_shortening_the_lease() {
        let temp = TestDb::new("claim-heartbeat");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let owner = agent("a");
        let work = work(Scope::Incident, "1");
        let id = issue(&mut store, owner, &work, 1);
        let claim = store.claim(owner, &work, &id, 30, || 1).unwrap();
        let renewed = store.heartbeat(owner, claim.id, 1, || 10).unwrap();
        assert_eq!(renewed.expires_at_ms, claim.expires_at_ms);
        assert_eq!(renewed.heartbeat_at_ms, 10);
        assert_eq!(store.list_claims(20).unwrap(), [renewed]);
    }

    #[test]
    fn expiry_frees_claim_and_third_attempt_requires_a_decision() {
        let temp = TestDb::new("claim-expiry");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let work = work(Scope::Incident, "1");
        let a = agent("a");
        let b = agent("b");
        let da = issue(&mut store, a, &work, 3);
        let db = issue(&mut store, b, &work, 3);
        let old = store.claim(a, &work, &da, 10, || 0).unwrap();
        assert!(store.list_claims(10).unwrap().is_empty());
        let current = store.claim(b, &work, &db, 10, || 10).unwrap();
        assert_ne!(old.id, current.id);
        assert!(matches!(
            store.heartbeat(a, old.id, 10, || 11),
            Err(ClaimError::Refused(Refusal::Inactive))
        ));
        store.release(b, current.id, || 11).unwrap();
        match store.claim(a, &work, &da, 10, || 12) {
            Err(ClaimError::Refused(reason)) => {
                assert_eq!(reason, Refusal::IncidentAttemptLimit);
                assert!(reason.decision_required());
            }
            result => panic!("unexpected result: {result:?}"),
        }
    }

    #[test]
    fn stop_hides_claims_during_cleanup_and_revokes_them_before_resume() {
        let temp = TestDb::new("stop-claims");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let actor = agent("bot");
        let work = work(Scope::Incident, "1");
        let id = issue(&mut store, actor, &work, 2);
        let claim = store.claim(actor, &work, &id, 50, || 1).unwrap();
        store.takeover(HUMAN, claim.id, 50, || 2).unwrap();
        let mut blocker = Connection::open(&temp.0).unwrap();
        let tx = blocker
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(
            SqliteStore::stop_at_path(&temp.0, 3, "oncall", "test")
                .unwrap()
                .is_err()
        );
        assert!(store.list_claims(3).unwrap().is_empty());
        assert!(matches!(
            store.claim(actor, &work, &id, 50, || 3),
            Err(ClaimError::Store(StoreError::AutomationStopped))
        ));
        drop(tx);
        SqliteStore::resume_at_path(&temp.0, ActorRole::Human).unwrap();
        assert!(store.list_claims(4).unwrap().is_empty());
        assert!(matches!(
            store.heartbeat(HUMAN, claim.id, 50, || 4),
            Err(ClaimError::Refused(Refusal::Inactive))
        ));
        assert_eq!(store.delegation(&id).unwrap().unwrap().attempts_used, 1);
        assert_eq!(
            store
                .0
                .query_row("SELECT count(*) FROM claim_takeovers", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_ne!(
            store.claim(actor, &work, &id, 50, || 4).unwrap().id,
            claim.id
        );
    }

    #[test]
    fn repository_spellings_share_an_incident_lock_and_attempt_budget() {
        let temp = TestDb::new("claim-repository-case");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let upper = Work {
            repository: " Ordinality-Labs/supremal ".into(),
            ..work(Scope::Incident, "1")
        };
        let lower = Work {
            repository: "ordinality-labs/supremal".into(),
            ..upper.clone()
        };
        let a = agent("a");
        let b = agent("b");
        let da = issue(&mut store, a, &upper, 3);
        let db = issue(&mut store, b, &lower, 3);
        assert_eq!(
            store.delegation(&da).unwrap().unwrap().delegation.work,
            lower
        );
        let first = store.claim(a, &lower, &da, 10, || 1).unwrap();
        assert!(matches!(
            store.claim(b, &upper, &db, 10, || 2),
            Err(ClaimError::Refused(Refusal::Held))
        ));
        store.release(a, first.id, || 3).unwrap();
        let second = store.claim(b, &upper, &db, 10, || 4).unwrap();
        assert_eq!(second.work, lower);
        store.release(b, second.id, || 5).unwrap();
        assert!(matches!(
            store.claim(a, &upper, &da, 10, || 6),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));
    }

    #[test]
    fn legacy_target_spelling_still_holds_the_normalized_incident_lock() {
        let temp = TestDb::new("legacy-claim-target");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let target = work(Scope::Incident, "inc-42");
        let a = agent("a");
        let b = agent("b");
        let da = issue(&mut store, a, &target, 3);
        let db = issue(&mut store, b, &target, 3);
        let first = store.claim(a, &target, &da, 10, || 1).unwrap();
        // Simulate the spelling persisted by the pre-normalization version.
        store
            .0
            .execute(
                "UPDATE claims SET target = ' INC-42 ' WHERE id = ?1",
                [first.id],
            )
            .unwrap();
        assert!(matches!(
            store.claim(b, &target, &db, 10, || 2),
            Err(ClaimError::Refused(Refusal::Held))
        ));
    }

    #[test]
    fn upgrade_preserves_legacy_incident_lock_and_colliding_attempt_budgets() {
        let temp = TestDb::new("legacy-claim-upgrade");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let target = work(Scope::Incident, "inc-42");
        let a = agent("a");
        let b = agent("b");
        let da = issue(&mut store, a, &target, 3);
        let db = issue(&mut store, b, &target, 3);
        let first = store.claim(a, &target, &da, 10, || 1).unwrap();
        // Simulate a v23 database with unnormalized delegation/claim targets and colliding incident_attempts rows.
        store
            .0
            .execute_batch(&format!(
                "UPDATE delegations SET target = ' INC-42 ' WHERE id = '{da}';
                 UPDATE claims SET target = ' INC-42 ' WHERE id = {};
                 DELETE FROM incident_attempts;
                 INSERT INTO incident_attempts (repository, target, attempts) VALUES
                    ('org/repo', 'INC-42', 1),
                    ('org/repo', ' inc-42 ', 1);
                 DELETE FROM schema_migrations WHERE version > {};
                 PRAGMA user_version = {};",
                first.id,
                crate::migrations::HOSTED_REPOS_SCHEMA_VERSION,
                crate::migrations::HOSTED_REPOS_SCHEMA_VERSION
            ))
            .unwrap();
        drop(store);

        // Reopen to trigger the v24 upgrade migration.
        let mut upgraded = SqliteStore::open_claims(&temp.0).unwrap();
        let active = upgraded.list_claims(2).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].work, target);
        assert!(matches!(
            upgraded.claim(b, &target, &db, 10, || 2),
            Err(ClaimError::Refused(Refusal::Held))
        ));
        upgraded.release(a, first.id, || 3).unwrap();
        assert!(matches!(
            upgraded.claim(b, &target, &db, 10, || 4),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));
    }

    #[test]
    fn target_spellings_share_an_incident_lock_and_attempt_budget() {
        let temp = TestDb::new("claim-target-case");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let upper = work(Scope::Incident, " INC-42 ");
        let lower = work(Scope::Incident, "inc-42");
        let a = agent("a");
        let b = agent("b");
        let da = issue(&mut store, a, &upper, 3);
        let db = issue(&mut store, b, &lower, 3);
        assert_eq!(
            store.delegation(&da).unwrap().unwrap().delegation.work,
            lower
        );
        let first = store.claim(a, &lower, &da, 10, || 1).unwrap();
        assert_eq!(first.work, lower);
        assert!(matches!(
            store.claim(b, &upper, &db, 10, || 2),
            Err(ClaimError::Refused(Refusal::Held))
        ));
        store.release(a, first.id, || 3).unwrap();
        let second = store.claim(b, &upper, &db, 10, || 4).unwrap();
        assert_eq!(second.work, lower);
        store.release(b, second.id, || 5).unwrap();
        assert!(matches!(
            store.claim(a, &upper, &da, 10, || 6),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));
    }

    #[test]
    fn delegation_refusals_precede_lock_and_limit_refusals() {
        let temp = TestDb::new("claim-auth-first");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let target = work(Scope::Incident, "inc-99");
        let owner = agent("a");
        let intruder = agent("intruder");
        let da = issue(&mut store, owner, &target, 3);
        let mut expired = delegation(intruder, &target, 2);
        expired.id = "expired-intruder".into();
        expired.expires_at_ms = 5;
        store.issue_delegation(HUMAN, &expired, || 0).unwrap();
        let mut exhausted = delegation(intruder, &target, 1);
        exhausted.id = "exhausted-intruder".into();
        store.issue_delegation(HUMAN, &exhausted, || 0).unwrap();

        // First claim held by owner: unauthorized callers must not observe Refusal::Held.
        let first = store.claim(owner, &target, &da, 10, || 1).unwrap();
        assert!(matches!(
            store.claim(intruder, &target, "missing", 10, || 2),
            Err(ClaimError::Refused(Refusal::DelegationRequired))
        ));
        assert!(matches!(
            store.claim(intruder, &target, &da, 10, || 2),
            Err(ClaimError::Refused(Refusal::DelegationMismatch))
        ));
        assert!(matches!(
            store.claim(intruder, &target, &expired.id, 10, || 5),
            Err(ClaimError::Refused(Refusal::DelegationExpired))
        ));
        store.release(owner, first.id, || 6).unwrap();

        // Exhaust intruder's delegation and the incident's two-attempt budget.
        let second = store
            .claim(intruder, &target, &exhausted.id, 10, || 7)
            .unwrap();
        store.release(intruder, second.id, || 8).unwrap();
        assert!(matches!(
            store.claim(intruder, &target, "missing", 10, || 9),
            Err(ClaimError::Refused(Refusal::DelegationRequired))
        ));
        assert!(matches!(
            store.claim(intruder, &target, &exhausted.id, 10, || 9),
            Err(ClaimError::Refused(Refusal::DelegationExhausted))
        ));

        // Fill concurrent repair limit (3 active incidents): unauthorized caller gets DelegationRequired.
        for n in 1..=3 {
            let incident = work(Scope::Incident, &format!("concurrent-{n}"));
            let id = issue(&mut store, owner, &incident, 1);
            store.claim(owner, &incident, &id, 50, || 10).unwrap();
        }
        let fourth = work(Scope::Incident, "concurrent-4");
        assert!(matches!(
            store.claim(intruder, &fourth, "missing", 10, || 11),
            Err(ClaimError::Refused(Refusal::DelegationRequired))
        ));
    }

    #[test]
    fn delegation_is_human_scoped_expiring_and_budgeted() {
        let temp = TestDb::new("claim-delegation");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let work = work(Scope::Change, "1");
        let a = agent("a");
        let b = agent("b");
        let delegation = delegation(a, &work, 1);
        assert!(matches!(
            store.issue_delegation(a, &delegation, || 0),
            Err(ClaimError::Refused(Refusal::HumanRequired))
        ));
        assert!(store.delegation(&delegation.id).unwrap().is_none());
        let id = issue(&mut store, a, &work, 1);
        assert!(matches!(
            store.claim(b, &work, &id, 10, || 1),
            Err(ClaimError::Refused(Refusal::DelegationMismatch))
        ));
        let db = issue(&mut store, b, &work, 1);
        assert!(matches!(
            store.claim(b, &work, &db, 10, || 100),
            Err(ClaimError::Refused(Refusal::DelegationExpired))
        ));
        let first = store.claim(a, &work, &id, 300, || 1).unwrap();
        assert_eq!(first.expires_at_ms, 100);
        let second = store.claim(b, &work, &db, 300, || 1).unwrap();
        assert_eq!(
            store.list_claims(1).unwrap(),
            [first.clone(), second.clone()]
        );
        assert_eq!(
            store
                .heartbeat(a, first.id, 300, || 3)
                .unwrap()
                .expires_at_ms,
            100
        );
        assert!(matches!(
            store.takeover(b, first.id, 20, || 3),
            Err(ClaimError::Refused(Refusal::HumanRequired))
        ));
        let takeover = store.takeover(HUMAN, first.id, 20, || 3).unwrap();
        assert_eq!(takeover.owner, HUMAN.name);
        assert!(matches!(
            store.release(a, first.id, || 4),
            Err(ClaimError::Refused(Refusal::NotOwner))
        ));
        let audit: (String, String) = store
            .0
            .query_row(
                "SELECT previous_owner, human FROM claim_takeovers WHERE claim_id = ?1",
                [first.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(audit, ("a".into(), "oncall".into()));
        store.release(HUMAN, takeover.id, || 4).unwrap();
        assert!(matches!(
            store.claim(a, &work, &id, 10, || 4),
            Err(ClaimError::Refused(Refusal::DelegationExhausted))
        ));
        let record = store.delegation(&id).unwrap().unwrap();
        assert_eq!(record.attempts_used, 1);
        assert_eq!(record.issued_by, "oncall");
    }

    #[test]
    fn concurrent_repair_limit_does_not_charge_refusals() {
        let temp = TestDb::new("claim-limit");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let owner = agent("a");
        let mut held = Vec::new();
        for n in 1..=3 {
            let work = work(Scope::Incident, &n.to_string());
            let id = issue(&mut store, owner, &work, 1);
            held.push(store.claim(owner, &work, &id, 10, || 0).unwrap());
        }
        let fourth = work(Scope::Incident, "4");
        let id = issue(&mut store, owner, &fourth, 1);
        assert!(matches!(
            store.claim(owner, &fourth, &id, 10, || 0),
            Err(ClaimError::Refused(Refusal::ConcurrentRepairLimit))
        ));
        store.release(owner, held[0].id, || 1).unwrap();
        assert!(store.claim(owner, &fourth, &id, 10, || 1).is_ok());
    }

    #[test]
    fn incident_decision_grants_extra_attempts_while_keeping_attempts_monotonic() {
        let temp = TestDb::new("incident-decision-allow");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let work = work(Scope::Incident, "inc-1");
        let bot = agent("bot");
        let d = issue(&mut store, bot, &work, 10);

        let first = store.claim(bot, &work, &d, 10, || 1).unwrap();
        store.release(bot, first.id, || 2).unwrap();
        let second = store.claim(bot, &work, &d, 10, || 3).unwrap();
        store.release(bot, second.id, || 4).unwrap();

        assert!(matches!(
            store.claim(bot, &work, &d, 10, || 5),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));

        let decision = store
            .record_incident_decision(
                HUMAN,
                " Org/Repo ",
                " INC-1 ",
                1,
                " fixed flaky test ",
                || 6,
            )
            .unwrap();
        assert_eq!(decision.repository, "org/repo");
        assert_eq!(decision.target, "inc-1");
        assert_eq!(decision.human, "oncall");
        assert_eq!(decision.extra_attempts, 1);
        assert_eq!(decision.reason, "fixed flaky test");
        assert_eq!(decision.at_ms, 6);

        let third = store.claim(bot, &work, &d, 10, || 7).unwrap();
        store.release(bot, third.id, || 8).unwrap();

        assert!(matches!(
            store.claim(bot, &work, &d, 10, || 9),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));

        // Grant another 2 attempts cumulatively (total limit 2 + 1 + 2 = 5).
        let second_decision = store
            .record_incident_decision(HUMAN, "ORG/REPO", "Inc-1", 2, "retry after hotfix", || 10)
            .unwrap();
        assert!(second_decision.seq > decision.seq);

        let summary = store
            .list_incident_decisions("Org/Repo", " INC-1 ")
            .unwrap();
        assert_eq!(summary.repository, "org/repo");
        assert_eq!(summary.target, "inc-1");
        assert_eq!(summary.attempts, 3);
        assert_eq!(summary.max_attempts, 5);
        assert_eq!(summary.decisions, vec![decision, second_decision]);

        let fourth = store.claim(bot, &work, &d, 10, || 11).unwrap();
        store.release(bot, fourth.id, || 12).unwrap();
        let fifth = store.claim(bot, &work, &d, 10, || 13).unwrap();
        store.release(bot, fifth.id, || 14).unwrap();
        assert!(matches!(
            store.claim(bot, &work, &d, 10, || 15),
            Err(ClaimError::Refused(Refusal::IncidentAttemptLimit))
        ));
        assert_eq!(
            store
                .list_incident_decisions("org/repo", "inc-1")
                .unwrap()
                .attempts,
            5
        );
    }

    #[test]
    fn incident_decision_refuses_agents_invalid_input_and_stopped_automation() {
        let temp = TestDb::new("incident-decision-guards");
        let mut store = SqliteStore::open_claims(&temp.0).unwrap();
        let bot = agent("bot");

        assert!(matches!(
            store.record_incident_decision(bot, "org/repo", "inc-1", 1, "self-approve", || 1),
            Err(ClaimError::Refused(Refusal::HumanRequired))
        ));
        assert!(matches!(
            store.record_incident_decision(HUMAN, "org/repo", "inc-1", 0, "zero", || 1),
            Err(ClaimError::Refused(Refusal::InvalidInput))
        ));
        assert!(matches!(
            store.record_incident_decision(HUMAN, "org/repo", "inc-1", 1, "   ", || 1),
            Err(ClaimError::Refused(Refusal::InvalidInput))
        ));
        assert!(matches!(
            store.record_incident_decision(HUMAN, "  ", "inc-1", 1, "reason", || 1),
            Err(ClaimError::Refused(Refusal::InvalidInput))
        ));
        assert!(matches!(
            store.record_incident_decision(HUMAN, "org/repo", "  ", 1, "reason", || 1),
            Err(ClaimError::Refused(Refusal::InvalidInput))
        ));

        SqliteStore::stop_at_path(&temp.0, 2, "oncall", "maintenance")
            .unwrap()
            .unwrap();
        assert!(matches!(
            store.record_incident_decision(HUMAN, "org/repo", "inc-1", 1, "while stopped", || 3),
            Err(ClaimError::Store(StoreError::AutomationStopped))
        ));

        let summary = store.list_incident_decisions("org/repo", "inc-1").unwrap();
        assert_eq!(summary.attempts, 0);
        assert_eq!(summary.max_attempts, DEFAULT_MAX_ATTEMPTS_PER_INCIDENT);
        assert!(summary.decisions.is_empty());
    }
}
