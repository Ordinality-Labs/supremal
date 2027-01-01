use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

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

use super::{State, claims, views};
use crate::http::{Fault, Request, Result};

/// The session cannot choose its action actor or provider account per request.
pub struct ActionIdentity {
    pub actor: String,
    pub account: String,
}

pub(super) struct Actions {
    identity: ActionIdentity,
    transport: Box<dyn ActionTransport + Send + Sync>,
    serial: Mutex<()>,
}

impl Actions {
    pub fn actor(&self) -> &str {
        &self.identity.actor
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
            serial: Mutex::new(()),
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
    let _lock = actions.serial.lock().map_err(|_| unavailable())?;
    let mut store = SqliteStore::open(&state.db).map_err(Fault::store)?;
    if let Some(previous) = store
        .get_action_by_idempotency_key(key)
        .map_err(Fault::store)?
    {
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
    let record = ActionPipeline::new(&mut store, actions.transport.as_ref())
        .execute(&request, |_| {
            Ok(ActionConditions {
                now_ms: claims::now_ms(),
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .map_err(|_| unavailable())?;
    result(&record)
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (kind, number) = input.subject.split_once('/').ok_or_else(invalid)?;
    let number = crate::http::sequence(number)?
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

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> ActionIdentity {
        ActionIdentity {
            actor: "operator".into(),
            account: "github:github.com:42".into(),
        }
    }

    #[test]
    fn input_parse_accepts_valid_payload_and_rejects_invalid_shapes() {
        let parsed = Input::parse(json!({
            "kind": "add_label",
            "repository": "acme/repo",
            "subject": "pull/7",
            "expected_revision": "rev-1",
            "label": "ready",
            "grant_id": "grant-1"
        }))
        .unwrap();
        assert_eq!(parsed.repository, "acme/repo");
        assert_eq!(parsed.subject, "pull/7");
        assert_eq!(parsed.grant_id.as_deref(), Some("grant-1"));

        let without_grant = Input::parse(json!({
            "kind": "add_label",
            "repository": "acme/repo",
            "subject": "issue/3",
            "expected_revision": "rev-1",
            "label": "bug",
            "grant_id": null
        }))
        .unwrap();
        assert_eq!(without_grant.grant_id, None);

        for invalid in [
            json!("not-an-object"),
            json!({"kind": "other", "repository": "a/b", "subject": "issue/1", "expected_revision": "r", "label": "x"}),
            json!({"kind": "add_label", "repository": "a/b", "subject": "issue/1", "expected_revision": "r", "label": "x", "extra": 1}),
            json!({"kind": "add_label", "repository": "a/b", "subject": "issue/1", "expected_revision": "r", "label": "x", "grant_id": 123}),
            json!({"kind": "add_label", "repository": "a/b", "subject": "issue/1", "expected_revision": "r"}),
        ] {
            assert_eq!(Input::parse(invalid).err().unwrap().status, 400);
        }
    }

    #[test]
    fn prepare_validates_repository_subject_and_fields() {
        let ok = prepare(
            Input {
                repository: "acme/repo-1.0".into(),
                subject: "issue/12".into(),
                expected_revision: "sha1".into(),
                label: "triage".into(),
                grant_id: Some("g-1".into()),
            },
            &identity(),
            "idem-key-1",
        )
        .unwrap();
        assert!(ok.id.starts_with("api-"));
        assert_eq!(ok.actors.initiator, "operator");
        assert_eq!(ok.actors.executor, "sup serve");
        assert_eq!(ok.grant_id.as_deref(), Some("g-1"));

        let pull_ok = prepare(
            Input {
                repository: "acme/repo".into(),
                subject: "pull/9".into(),
                expected_revision: "sha2".into(),
                label: "merge".into(),
                grant_id: None,
            },
            &identity(),
            "idem-key-2",
        );
        assert!(pull_ok.is_ok());

        for bad in [
            Input {
                repository: "acme/repo".into(),
                subject: "issue/0".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo".into(),
                subject: "issue/01".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo".into(),
                subject: "commit/1".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "../evil".into(),
                subject: "issue/1".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo/extra".into(),
                subject: "issue/1".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo".into(),
                subject: "issue/1".into(),
                expected_revision: "   ".into(),
                label: "l".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo".into(),
                subject: "issue/1".into(),
                expected_revision: "sha1".into(),
                label: "   ".into(),
                grant_id: None,
            },
            Input {
                repository: "acme/repo".into(),
                subject: "issue/1".into(),
                expected_revision: "sha1".into(),
                label: "l".into(),
                grant_id: Some("   ".into()),
            },
        ] {
            assert_eq!(prepare(bad, &identity(), "k").err().unwrap().status, 400);
        }
    }

    #[test]
    fn result_maps_action_states_and_action_json_redacts_secrets() {
        let secret = concat!("ghp_", "mockActionSecretToken0123456789");
        let make_record = |state: &str| ActionRecord {
            id: "act-1".into(),
            action_class: "A1".into(),
            state: state.into(),
            actor: format!("op-{secret}"),
            account: format!("acct-{secret}"),
            grant_id: Some(format!("grant-{secret}")),
            idempotency_key: "key".into(),
            payload: "{}".into(),
            outcome: None,
            created_at_ms: 100,
            updated_at_ms: 200,
        };

        let (status, body) = result(&make_record("confirmed")).unwrap();
        assert_eq!(status, 200);
        let rendered = body.to_string();
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("[REDACTED]"));

        for state in ["refused", "superseded"] {
            assert_eq!(result(&make_record(state)).unwrap_err().status, 403);
        }

        let not_sent = result(&make_record("not_sent")).unwrap_err();
        assert_eq!(not_sent.status, 503);
        assert_eq!(not_sent.json()["error"]["retryable"], false);

        let pending = result(&make_record("pending")).unwrap_err();
        assert_eq!(pending.status, 503);
        assert_eq!(pending.json()["error"]["retryable"], true);
    }
}
