use std::collections::HashMap;
use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Condvar, Mutex};

use forge_connect::GhCliTransport;
use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionState};
use forge_store::profile::Profile;
use forge_store::{ActionRecord, SqliteStore};
use serde_json::{Value, json};

use super::http::{Fault, Request, Result};
use super::{State, claims, views};

/// The session cannot choose its action actor or provider account per request.
pub struct ActionIdentity {
    pub actor: String,
    pub account: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum LockKey {
    Idempotency(String),
    Target { repository: String, subject: String },
}

struct LockEntry {
    locked: bool,
    waiters: usize,
}

#[derive(Default)]
pub(super) struct KeyedLocks {
    state: Mutex<HashMap<LockKey, LockEntry>>,
    notify: Condvar,
}

impl KeyedLocks {
    fn acquire_one(&self, key: LockKey) -> std::result::Result<KeyedLockGuard<'_>, ()> {
        let mut map = self.state.lock().map_err(|_| ())?;
        {
            let entry = map.entry(key.clone()).or_insert(LockEntry {
                locked: false,
                waiters: 0,
            });
            entry.waiters += 1;
        }
        loop {
            if let Some(entry) = map.get_mut(&key)
                && !entry.locked
            {
                entry.locked = true;
                return Ok(KeyedLockGuard { locks: self, key });
            }
            map = self.notify.wait(map).map_err(|_| ())?;
        }
    }

    /// Always acquire the idempotency lock before the target lock so concurrent
    /// requests share a strict global lock order and cannot deadlock.
    fn acquire(
        &self,
        idempotency_key: &str,
        repository: &str,
        subject: &str,
    ) -> std::result::Result<ActionLockGuard<'_>, ()> {
        let idempotency = self.acquire_one(LockKey::Idempotency(idempotency_key.to_owned()))?;
        let target = self.acquire_one(LockKey::Target {
            repository: repository.to_owned(),
            subject: subject.to_owned(),
        })?;
        Ok(ActionLockGuard {
            _target: target,
            _idempotency: idempotency,
        })
    }

    #[cfg(test)]
    pub(super) fn active_entries(&self) -> usize {
        self.state.lock().map_or(0, |map| map.len())
    }
}

struct KeyedLockGuard<'a> {
    locks: &'a KeyedLocks,
    key: LockKey,
}

impl Drop for KeyedLockGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.locks.state.lock()
            && let Some(entry) = map.get_mut(&self.key)
        {
            entry.locked = false;
            entry.waiters -= 1;
            if entry.waiters == 0 {
                map.remove(&self.key);
            }
        }
        self.locks.notify.notify_all();
    }
}

/// Drops `_target` before `_idempotency` (reverse of acquisition order).
struct ActionLockGuard<'a> {
    _target: KeyedLockGuard<'a>,
    _idempotency: KeyedLockGuard<'a>,
}

pub(super) struct Actions {
    identity: ActionIdentity,
    transport: Box<dyn ActionTransport + Send + Sync>,
    locks: KeyedLocks,
}

impl Actions {
    pub fn actor(&self) -> &str {
        &self.identity.actor
    }

    #[cfg(test)]
    pub(super) fn active_lock_entries(&self) -> usize {
        self.locks.active_entries()
    }

    pub fn github(mut identity: ActionIdentity, db: &Path) -> io::Result<Self> {
        let profile = Profile::from_database(db).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a profile database",
            )
        })?;
        let account = AccountId::parse(&identity.account).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a permanent GitHub account ID",
            )
        })?;
        identity.account = account.to_string();
        let transport = GhCliTransport::new(profile, account)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        Ok(Self::new(
            identity,
            Box::new(GhCliActionTransport::new(transport)),
        ))
    }

    pub fn new(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
    ) -> Self {
        Self {
            identity,
            transport,
            locks: KeyedLocks::default(),
        }
    }
}

struct Input {
    repository: String,
    subject: String,
    expected_revision: String,
    label: String,
    grant_id: Option<String>,
}

impl Input {
    fn parse(value: Value) -> Result<Self> {
        let invalid = || Fault::bad_request("invalid action fields");
        let Value::Object(mut fields) = value else {
            return Err(invalid());
        };
        let grant_id = match fields.remove("grant_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(grant)) => Some(grant),
            _ => return Err(invalid()),
        };
        let mut required = |name| match fields.remove(name) {
            Some(Value::String(value)) => Ok(value),
            _ => Err(invalid()),
        };
        if required("kind")? != "add_label" {
            return Err(invalid());
        }
        let input = Self {
            repository: required("repository")?,
            subject: required("subject")?,
            expected_revision: required("expected_revision")?,
            label: required("label")?,
            grant_id,
        };
        if !fields.is_empty() {
            return Err(invalid());
        }
        Ok(input)
    }
}

pub(super) fn submit(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let key = request
        .header("idempotency-key")
        .filter(|key| {
            !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| Fault::bad_request("valid Idempotency-Key required"))?;
    let input = Input::parse(request.body(stream, buffered)?)?;
    let actions = state.actions.as_ref().ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
        )
    })?;
    let request = prepare(input, &actions.identity, key)?;
    let _lock = actions
        .locks
        .acquire(
            key,
            &request.preview.target.repository,
            &request.preview.target.subject,
        )
        .map_err(|_| unavailable())?;
    let previous = SqliteStore::open_readonly(&state.db)
        .and_then(|store| store.get_action_by_idempotency_key(key))
        .map_err(Fault::store)?;
    if let Some(previous) = previous {
        if !request.matches_record(&previous) {
            return Err(Fault::new(
                409,
                "idempotency_conflict",
                "key belongs to a different action intent",
            ));
        }
        if matches!(
            ActionState::parse(&previous.state),
            Some(ActionState::Confirmed | ActionState::Refused | ActionState::Superseded)
        ) {
            return result(&previous);
        }
    }
    let record = ActionPipeline::execute_with_writer(
        &state.db,
        |_| state.open_writer(),
        actions.transport.as_ref(),
        &request,
        |_| {
            Ok(ActionConditions {
                now_ms: claims::now_ms(),
                permission_allowed: true,
                policy_allowed: true,
            })
        },
    )
    .map_err(|_| unavailable())?;
    result(&record)
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (kind, number) = input.subject.split_once('/').ok_or_else(invalid)?;
    let number = super::http::sequence(number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0
        || input.repository.split('/').count() != 2
        || !input.repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        || input.label.trim().is_empty()
        || input.expected_revision.trim().is_empty()
        || input
            .grant_id
            .as_ref()
            .is_some_and(|grant| grant.trim().is_empty())
    {
        return Err(invalid());
    }
    let subject = match kind {
        "issue" => GitHubSubject::Issue(number),
        "pull" => GitHubSubject::PullRequest(number),
        _ => return Err(invalid()),
    };
    if input.subject != format!("{kind}/{number}") {
        return Err(invalid());
    }
    let preview = AddLabelAction {
        repository: input.repository,
        subject,
        label: input.label,
    }
    .preview(&identity.account, &input.expected_revision, key);
    Ok(ActionRequest {
        id: format!("api-{}", forge_store::sha256_hex(key.as_bytes())),
        preview,
        grant_id: input.grant_id,
        approval: None,
        actors: ActionActors {
            initiator: identity.actor.clone(),
            agent: None,
            executor: "sup serve".to_owned(),
            account: identity.account.clone(),
        },
    })
}

fn unavailable() -> Fault {
    Fault::new(503, "action_unavailable", "action could not be confirmed")
}

fn result(record: &ActionRecord) -> Result<(u16, Value)> {
    match ActionState::parse(&record.state) {
        Some(ActionState::Confirmed) => {
            Ok((200, views::envelope("actions", true, action_json(record))))
        }
        Some(ActionState::Refused | ActionState::Superseded) => Err(Fault::new(
            403,
            "action_refused",
            "action denied by authorization or live checks",
        )),
        Some(ActionState::NotSent) => Err(Fault::new(
            503,
            "action_attempts_exhausted",
            "action was not applied and no send attempts remain",
        )
        .non_retryable()),
        _ => Err(unavailable()),
    }
}

pub(super) fn action_json(record: &ActionRecord) -> Value {
    json!({
        "id": record.id,
        "class": record.action_class,
        "state": record.state,
        "actor": views::redact_secrets(&record.actor),
        "account": views::redact_secrets(&record.account),
        "grant_id": record.grant_id.as_deref().map(views::redact_secrets),
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}
