use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, GhCliActionTransport,
};
use forge_connect::{
    CapabilityDenial, CapabilityKind, CapabilityReport, ConnectorCapabilityEntry,
    ConnectorCapabilitySupport, ConnectorFactoryOptions, ConnectorScope, FactoryError,
    GhCliTransport, build_connector_registry_with_options, is_supported_provider,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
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

enum ActionBackend {
    Profile {
        profile: Profile,
        account: AccountId,
        github_transport: Option<GhCliActionTransport>,
    },
    #[cfg(test)]
    Custom {
        transport: Box<dyn ActionTransport + Send + Sync>,
        capabilities: Option<CapabilityReport>,
    },
}

pub(super) struct Actions {
    identity: ActionIdentity,
    backend: ActionBackend,
    serial: Mutex<()>,
}

impl Actions {
    pub fn actor(&self) -> &str {
        &self.identity.actor
    }

    pub fn for_profile(mut identity: ActionIdentity, db: &Path) -> io::Result<Self> {
        let profile = Profile::from_database(db).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a profile database",
            )
        })?;
        let account = AccountId::parse(&identity.account).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a permanent provider account ID",
            )
        })?;
        if !is_supported_provider(account.provider()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported connector provider for actions",
            ));
        }
        identity.account = account.to_string();
        let github_transport = if account.provider() == "github" {
            let transport = GhCliTransport::new(profile.clone(), account.clone())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            Some(GhCliActionTransport::new(transport))
        } else {
            None
        };
        Ok(Self {
            identity,
            backend: ActionBackend::Profile {
                profile,
                account,
                github_transport,
            },
            serial: Mutex::new(()),
        })
    }

    #[cfg(test)]
    pub fn new(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
    ) -> Self {
        Self {
            identity,
            backend: ActionBackend::Custom {
                transport,
                capabilities: None,
            },
            serial: Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub fn with_capabilities(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
        capabilities: CapabilityReport,
    ) -> Self {
        Self {
            identity,
            backend: ActionBackend::Custom {
                transport,
                capabilities: Some(capabilities),
            },
            serial: Mutex::new(()),
        }
    }

    pub fn capability_report(
        &self,
        db: &Path,
        repository: Option<&str>,
    ) -> Result<Option<CapabilityReport>> {
        match &self.backend {
            #[cfg(test)]
            ActionBackend::Custom { capabilities, .. } => Ok(capabilities.clone()),
            ActionBackend::Profile { .. } => {
                let mut store = SqliteStore::open(db).map_err(Fault::store)?;
                self.capability_report_with_store(&mut store, repository)
            }
        }
    }

    pub fn capability_report_with_store(
        &self,
        store: &mut SqliteStore,
        repository: Option<&str>,
    ) -> Result<Option<CapabilityReport>> {
        match &self.backend {
            #[cfg(test)]
            ActionBackend::Custom { capabilities, .. } => Ok(capabilities.clone()),
            ActionBackend::Profile {
                profile, account, ..
            } => {
                let scope = ConnectorScope {
                    host: account.instance().to_owned(),
                    account: Some(account.to_string()),
                    repository: repository.map(str::to_owned),
                };
                match build_connector_registry_with_options(
                    profile,
                    store,
                    account,
                    ConnectorFactoryOptions {
                        enable_github_actions: true,
                    },
                ) {
                    Ok(mut registry) => registry
                        .capabilities(account.provider(), &scope)
                        .map(Some)
                        .map_err(|_| unavailable()),
                    Err(FactoryError::CredentialMissing { .. }) => {
                        Ok(Some(missing_credential_report(account.provider(), scope)))
                    }
                    Err(_) => Err(unavailable()),
                }
            }
        }
    }
}

fn missing_credential_report(provider: &str, scope: ConnectorScope) -> CapabilityReport {
    let reason = format!("no stored credential found for {provider} account");
    let entries = [
        CapabilityKind::ReadChanges,
        CapabilityKind::Act(ActionKind::AddLabel),
    ]
    .into_iter()
    .map(|capability| ConnectorCapabilityEntry {
        capability,
        support: ConnectorCapabilitySupport::Unsupported,
        reason: reason.clone(),
        missing_permissions: vec!["stored_credential".to_owned()],
    })
    .collect();
    CapabilityReport { scope, entries }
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
    if let Some(report) = actions
        .capability_report_with_store(&mut store, Some(&request.preview.target.repository))?
        && let Err(denial) = report.preflight_action(&request.preview)
    {
        return Err(Fault::capability_denied(&denial));
    }
    let transport: &dyn ActionTransport = match &actions.backend {
        ActionBackend::Profile {
            github_transport: Some(transport),
            ..
        } => transport,
        ActionBackend::Profile {
            account,
            github_transport: None,
            ..
        } => {
            return Err(Fault::capability_denied(&CapabilityDenial {
                capability: CapabilityKind::Act(request.preview.action_kind),
                reason: format!(
                    "write actions are not implemented for provider {}",
                    account.provider()
                ),
                missing_permissions: Vec::new(),
            }));
        }
        #[cfg(test)]
        ActionBackend::Custom { transport, .. } => transport.as_ref(),
    };
    let record = ActionPipeline::new(&mut store, transport)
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
    let number: u64 = super::http::sequence(number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0
        || input.repository.split('/').count() < 2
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
    if !matches!(kind, "issue" | "pull") {
        return Err(invalid());
    }
    if input.subject != format!("{kind}/{number}") {
        return Err(invalid());
    }
    let preview = ActionPreview {
        target: ActionTarget {
            repository: input.repository,
            subject: input.subject,
        },
        account: identity.account.clone(),
        expected_revision: input.expected_revision,
        effect: input.label,
        cost: "no monetary cost".to_owned(),
        idempotency_key: key.to_owned(),
        action_class: ActionKind::AddLabel.class(),
        action_kind: ActionKind::AddLabel,
    };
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
