//! Provider-neutral records, capability preflight and connector dispatch.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};

use forge_core::action::{ActionKind, ActionPreview};
use serde_json::{Value, json};

use crate::FetchOutcome;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorScope {
    pub host: String,
    /// Account binding selected by the caller; not a credential.
    pub account: Option<String>,
    /// Provider repository locator, such as `owner/name`.
    pub repository: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorIdentity {
    pub provider_id: String,
    pub name: Option<String>,
    pub raw_provider: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRef {
    pub provider_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorRecord {
    pub provider_id: String,
    pub kind: String,
    pub number: Option<u64>,
    pub title: Option<String>,
    pub state: Option<String>,
    pub url: Option<String>,
    pub updated_at: Option<String>,
    pub repository: Option<String>,
    pub renamed_from: Option<String>,
    pub transferred_from: Option<String>,
    pub raw_provider: Value,
}

impl ConnectorRecord {
    pub fn to_export_json(&self) -> Value {
        json!({
            "summary": {
                "provider_id": self.provider_id,
                "kind": self.kind,
                "number": self.number,
                "title": self.title,
                "state": self.state,
                "url": self.url,
                "updated_at": self.updated_at,
                "repository": self.repository,
                "renamed_from": self.renamed_from,
                "transferred_from": self.transferred_from,
            },
            "raw_provider": self.raw_provider,
        })
    }

    fn is_valid(&self) -> bool {
        valid_identifier(&self.provider_id)
            && valid_identifier(&self.kind)
            && self.raw_provider.is_object()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ListChangedRequest {
    /// Opaque cursor from the previous page of the same connector and scope.
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedPage {
    pub records: Vec<ConnectorRecord>,
    /// True only if this page completes the enumeration without known gaps.
    pub complete: bool,
    pub next_cursor: Option<String>,
}

pub type ConnectorAction = ActionPreview;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityKind {
    Checks,
    Reviews,
    InlineComments,
    DiffAndEdit,
    MergeQueue,
    ReadChanges,
    Act(ActionKind),
}

impl CapabilityKind {
    pub const CORE: [Self; 6] = [
        Self::ReadChanges,
        Self::Checks,
        Self::Reviews,
        Self::InlineComments,
        Self::DiffAndEdit,
        Self::MergeQueue,
    ];
}

pub fn extend_unsupported_actions(entries: &mut Vec<CapabilityEntry>, reason: impl Into<String>) {
    let reason = reason.into();
    for kind in ActionKind::ALL_CONTROLLED {
        let capability = CapabilityKind::Act(kind);
        if !entries.iter().any(|entry| entry.capability == capability) {
            entries.push(CapabilityEntry {
                capability,
                support: CapabilitySupport::Unsupported,
                reason: reason.clone(),
                missing_permissions: Vec::new(),
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySupport {
    Native,
    Delegated,
    LinkOnly,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub capability: CapabilityKind,
    pub support: CapabilitySupport,
    pub reason: String,
    pub missing_permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    pub scope: ConnectorScope,
    pub entries: Vec<CapabilityEntry>,
}

impl CapabilityReport {
    pub fn preflight_action(&self, action: &ConnectorAction) -> Result<(), CapabilityDenial> {
        let capability = CapabilityKind::Act(action.action_kind);
        let deny = |reason: &str, missing_permissions| CapabilityDenial {
            capability,
            reason: reason.to_owned(),
            missing_permissions,
        };
        if self.scope.account.as_deref() != Some(action.account.as_str())
            || self.scope.repository.as_deref() != Some(action.target.repository.as_str())
        {
            return Err(deny(
                "action is outside the capability report scope",
                vec![],
            ));
        }
        let mut matches = self
            .entries
            .iter()
            .filter(|entry| entry.capability == capability);
        let Some(entry) = matches.next() else {
            return Err(deny("action capability was not reported", vec![]));
        };
        if matches.next().is_some() {
            return Err(deny("conflicting action capability entries", vec![]));
        }
        if !entry.missing_permissions.is_empty()
            || matches!(
                entry.support,
                CapabilitySupport::LinkOnly | CapabilitySupport::Unsupported
            )
        {
            return Err(deny(&entry.reason, entry.missing_permissions.clone()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDenial {
    pub capability: CapabilityKind,
    pub reason: String,
    pub missing_permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionResult {
    Confirmed {
        provider_confirmation: String,
    },
    Denied(CapabilityDenial),
    /// The caller must read back the effect before considering a retry.
    Unconfirmed {
        reason: String,
    },
}

/// Implementations are constructed with the transport for the selected account.
/// Capability preflight is separate from authorization; it must not bypass the
/// durable action pipeline, its grants, revisions, or automation-stop fence.
pub trait Connector {
    fn id(&self) -> &str;
    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity>;
    /// Enumerate current changes, newest first where supported. Snapshot-only
    /// providers don't accept a cursor; an empty list still returns a page.
    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage>;
    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord>;
    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport;
    /// Preflight before starting any provider action.
    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorError {
    Unknown(String),
    Disabled(String),
    Duplicate(String),
    Panicked { operation: &'static str },
    InvalidOutput { operation: &'static str },
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(id) => write!(f, "unknown connector: {id}"),
            Self::Disabled(id) => write!(f, "connector is disabled: {id}"),
            Self::Duplicate(id) => write!(f, "connector already registered: {id}"),
            Self::Panicked { operation } => write!(f, "connector panicked in {operation}"),
            Self::InvalidOutput { operation } => {
                write!(f, "connector returned invalid output from {operation}")
            }
        }
    }
}

impl std::error::Error for ConnectorError {}

#[derive(Default)]
pub struct ConnectorRegistry {
    connectors: BTreeMap<String, (bool, Box<dyn Connector>)>,
}

impl ConnectorRegistry {
    pub fn register(&mut self, connector: impl Connector + 'static) -> Result<(), ConnectorError> {
        let id = isolate(
            "id",
            || connector.id().to_owned(),
            |id| valid_identifier(id),
        )?;
        if self.connectors.contains_key(&id) {
            return Err(ConnectorError::Duplicate(id));
        }
        self.connectors.insert(id, (true, Box::new(connector)));
        Ok(())
    }

    pub fn disable(&mut self, id: &str) -> Result<(), ConnectorError> {
        self.set_enabled(id, false)
    }

    pub fn enable(&mut self, id: &str) -> Result<(), ConnectorError> {
        self.set_enabled(id, true)
    }

    fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), ConnectorError> {
        let entry = self
            .connectors
            .get_mut(id)
            .ok_or_else(|| ConnectorError::Unknown(id.to_owned()))?;
        entry.0 = enabled;
        Ok(())
    }

    pub fn is_enabled(&self, id: &str) -> bool {
        self.connectors.get(id).is_some_and(|entry| entry.0)
    }

    pub fn identify(
        &mut self,
        id: &str,
        scope: &ConnectorScope,
        now_ms: i64,
    ) -> Result<FetchOutcome<ConnectorIdentity>, ConnectorError> {
        self.call(
            id,
            "identify",
            |c| c.identify(scope, now_ms),
            |outcome| {
                valid_outcome(outcome, |identity| {
                    valid_identifier(&identity.provider_id) && identity.raw_provider.is_object()
                })
            },
        )
    }

    pub fn list_changed(
        &mut self,
        id: &str,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> Result<FetchOutcome<ChangedPage>, ConnectorError> {
        self.call(
            id,
            "list_changed",
            |c| c.list_changed(scope, request, now_ms),
            |outcome| {
                !matches!(
                    outcome,
                    FetchOutcome::Empty { .. }
                        | FetchOutcome::Partial {
                            value: ChangedPage { complete: true, .. },
                            ..
                        }
                ) && valid_outcome(outcome, |page| {
                    let mut ids = BTreeSet::new();
                    page.records.iter().all(|record| {
                        record.is_valid() && ids.insert((&record.kind, &record.provider_id))
                    }) && page.next_cursor.as_ref().is_none_or(|cursor| {
                        !page.complete
                            && valid_identifier(cursor)
                            && Some(cursor) != request.cursor.as_ref()
                    })
                })
            },
        )
    }

    pub fn read_one(
        &mut self,
        id: &str,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> Result<FetchOutcome<ConnectorRecord>, ConnectorError> {
        self.call(
            id,
            "read_one",
            |c| c.read_one(scope, target, now_ms),
            |outcome| {
                valid_outcome(outcome, |record| {
                    record.is_valid() && record.provider_id == target.provider_id
                })
            },
        )
    }

    pub fn capabilities(
        &mut self,
        id: &str,
        scope: &ConnectorScope,
    ) -> Result<CapabilityReport, ConnectorError> {
        self.call(
            id,
            "capabilities",
            |c| c.capabilities(scope),
            |report| {
                report.scope == *scope
                    && report.entries.iter().enumerate().all(|(index, entry)| {
                        !entry.reason.trim().is_empty()
                            && entry
                                .missing_permissions
                                .iter()
                                .all(|value| valid_identifier(value))
                            && report.entries[..index]
                                .iter()
                                .all(|prior| prior.capability != entry.capability)
                    })
                    && CapabilityKind::CORE.iter().all(|required| {
                        report
                            .entries
                            .iter()
                            .any(|entry| entry.capability == *required)
                    })
                    && ActionKind::ALL_CONTROLLED.iter().all(|action| {
                        report
                            .entries
                            .iter()
                            .any(|entry| entry.capability == CapabilityKind::Act(*action))
                    })
            },
        )
    }

    /// A panic or invalid response from `act` leaves the effect unconfirmed.
    /// Don't retry without first checking what happened on the host.
    pub fn act(
        &mut self,
        id: &str,
        scope: &ConnectorScope,
        action: &ConnectorAction,
    ) -> Result<ActionResult, ConnectorError> {
        if let Err(denial) = self.capabilities(id, scope)?.preflight_action(action) {
            return Ok(ActionResult::Denied(denial));
        }
        self.call(
            id,
            "act",
            |c| c.act(scope, action),
            |result| match result {
                ActionResult::Confirmed {
                    provider_confirmation,
                } => !provider_confirmation.trim().is_empty(),
                ActionResult::Denied(denial) => {
                    denial.capability == CapabilityKind::Act(action.action_kind)
                        && !denial.reason.trim().is_empty()
                        && denial
                            .missing_permissions
                            .iter()
                            .all(|value| valid_identifier(value))
                }
                ActionResult::Unconfirmed { reason } => !reason.trim().is_empty(),
            },
        )
    }

    fn call<T>(
        &mut self,
        id: &str,
        operation: &'static str,
        invoke: impl FnOnce(&mut dyn Connector) -> T,
        validate: impl FnOnce(&T) -> bool,
    ) -> Result<T, ConnectorError> {
        let (enabled, connector) = self
            .connectors
            .get_mut(id)
            .ok_or_else(|| ConnectorError::Unknown(id.to_owned()))?;
        if !*enabled {
            return Err(ConnectorError::Disabled(id.to_owned()));
        }
        isolate(operation, || invoke(connector.as_mut()), validate)
    }
}

fn isolate<T>(
    operation: &'static str,
    invoke: impl FnOnce() -> T,
    validate: impl FnOnce(&T) -> bool,
) -> Result<T, ConnectorError> {
    match catch_unwind(AssertUnwindSafe(|| {
        let value = invoke();
        validate(&value)
            .then_some(value)
            .ok_or(ConnectorError::InvalidOutput { operation })
    })) {
        Ok(result) => result,
        // The payload is provider-controlled and its destructor can panic too.
        Err(payload) => {
            std::mem::forget(payload);
            Err(ConnectorError::Panicked { operation })
        }
    }
}

fn valid_outcome<T>(outcome: &FetchOutcome<T>, validate: impl FnOnce(&T) -> bool) -> bool {
    match outcome {
        FetchOutcome::Complete { value, .. } => validate(value),
        FetchOutcome::Partial { value, reason, .. } => !reason.trim().is_empty() && validate(value),
        FetchOutcome::Stale {
            value,
            reason,
            age_ms,
        } => *age_ms >= 0 && !reason.trim().is_empty() && validate(value),
        FetchOutcome::Denied { message, .. } | FetchOutcome::RateLimited { message, .. } => {
            !message.trim().is_empty()
        }
        FetchOutcome::Deleted {
            target, message, ..
        } => valid_identifier(target) && !message.trim().is_empty(),
        FetchOutcome::Empty { .. } => true,
    }
}

pub(crate) fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

pub(crate) fn repository_parts(scope: &ConnectorScope) -> Option<(&str, &str)> {
    let (owner, repository) = scope.repository.as_deref()?.split_once('/')?;
    let valid = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    (valid(owner) && valid(repository)).then_some((owner, repository))
}

pub(crate) fn denied_read<T>(message: impl Into<String>, now_ms: i64) -> FetchOutcome<T> {
    FetchOutcome::Denied {
        message: message.into(),
        fetched_at_ms: now_ms,
    }
}

pub(crate) fn unsupported_action(
    report: &CapabilityReport,
    action: &ConnectorAction,
) -> ActionResult {
    ActionResult::Denied(report.preflight_action(action).err().unwrap_or_else(|| {
        CapabilityDenial {
            capability: CapabilityKind::Act(action.action_kind),
            reason: "this connector has no action dispatch transport".to_owned(),
            missing_permissions: vec![],
        }
    }))
}
