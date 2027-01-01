//! Azure DevOps Services connector. Observations never modify host policy.

mod evidence;
mod http;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use forge_core::action::ActionKind;
use serde_json::Value;

use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, denied_read, extend_unsupported_actions, unsupported_action,
    valid_identifier,
};
use crate::{FetchOutcome, TransportError};

pub use evidence::{
    AzureInlineLocation, AzureIteration, AzurePolicyEvaluation, AzurePullRequestEvidence,
    AzureReviewerVote, AzureThread,
};
pub use http::{
    AzCliTokenProvider, AzureCredential, AzureHttpResponse, AzureHttpTransport, AzureTokenProvider,
    CurlAzureTransport,
};

const HOST: &str = "dev.azure.com";
const PAGE_SIZE: usize = 100;
const QUEUE_REASON: &str = "Azure DevOps has no native merge queue; Supremal can still rehearse and judge the trunk locally";

pub struct AzureDevOpsConnector<T = CurlAzureTransport> {
    transport: T,
    identity: Cache<ConnectorScope, ConnectorIdentity>,
    projects: Cache<PageKey, ChangedPage>,
    changes: Cache<PageKey, ChangedPage>,
    pull: Cache<PullKey, ConnectorRecord>,
    evidence: Cache<PullKey, AzurePullRequestEvidence>,
}

type PageKey = (ConnectorScope, ListChangedRequest);
type PullKey = (ConnectorScope, u64);

impl Default for AzureDevOpsConnector {
    fn default() -> Self {
        Self::new(CurlAzureTransport::default())
    }
}

impl<T: AzureHttpTransport> AzureDevOpsConnector<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            identity: Cache(None),
            projects: Cache(None),
            changes: Cache(None),
            pull: Cache(None),
            evidence: Cache(None),
        }
    }

    pub fn list_projects(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        let Some(locator) = Locator::parse(scope) else {
            return invalid_scope(now_ms);
        };
        let mut url = format!(
            "{}/_apis/projects?api-version=7.1&$top={PAGE_SIZE}",
            locator.org_url()
        );
        if let Some(cursor) = &request.cursor {
            if !valid_identifier(cursor) {
                return denied_read("invalid Azure DevOps project cursor", now_ms);
            }
            let _ = write!(url, "&continuationToken={}", encode(cursor));
        }
        let result = read(&mut self.transport, &url)
            .and_then(|(value, next)| record_page(&value, next, request, project_record));
        page_outcome(
            &mut self.projects,
            (scope.clone(), request.clone()),
            result,
            now_ms,
        )
    }
}

impl<T: AzureHttpTransport> Connector for AzureDevOpsConnector<T> {
    fn id(&self) -> &str {
        "azure-devops"
    }

    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity> {
        let Some(locator) = Locator::parse(scope) else {
            return invalid_scope(now_ms);
        };
        let url = format!(
            "{}/_apis/connectionData?api-version=7.1-preview.1",
            locator.org_url()
        );
        let result = read(&mut self.transport, &url).and_then(|(value, _)| {
            let user = &value["authenticatedUser"];
            Ok(ConnectorIdentity {
                provider_id: identifier(user, "id").ok_or(ReadError::Invalid)?,
                name: field(user, "providerDisplayName")
                    .or_else(|| field(user, "customDisplayName")),
                raw_provider: user.clone(),
            })
        });
        self.identity.finish(scope.clone(), result, None, now_ms)
    }

    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        if scope.repository.is_none() {
            return self.list_projects(scope, request, now_ms);
        }
        let Some(repo_url) = Locator::parse(scope).and_then(|locator| locator.repo_url()) else {
            return invalid_scope(now_ms);
        };
        let offset = match request.cursor.as_deref() {
            None => 0,
            Some(cursor) => match cursor.parse::<usize>() {
                Ok(offset) if offset > 0 && offset.to_string() == cursor => offset,
                _ => return denied_read("invalid Azure DevOps pull request cursor", now_ms),
            },
        };
        let url = format!(
            "{repo_url}/pullrequests?api-version=7.1&searchCriteria.status=all&$top={PAGE_SIZE}&$skip={offset}"
        );
        let result = read(&mut self.transport, &url).and_then(|(value, _)| {
            let count = rows(&value)?.len();
            let next = if count >= PAGE_SIZE {
                Some(
                    offset
                        .checked_add(count)
                        .ok_or(ReadError::Invalid)?
                        .to_string(),
                )
            } else {
                None
            };
            record_page(&value, next, request, |row| pull_record(row, scope))
        });
        page_outcome(
            &mut self.changes,
            (scope.clone(), request.clone()),
            result,
            now_ms,
        )
    }

    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        let Some(repo_url) = Locator::parse(scope).and_then(|locator| locator.repo_url()) else {
            return invalid_scope(now_ms);
        };
        let Ok(number) = target.provider_id.parse::<u64>() else {
            return denied_read("invalid Azure DevOps pull request ID", now_ms);
        };
        if number == 0 || number.to_string() != target.provider_id {
            return denied_read("invalid Azure DevOps pull request ID", now_ms);
        }
        let result = read_pull(&mut self.transport, &repo_url, scope, number);
        self.pull.finish(
            (scope.clone(), number),
            result,
            Some(&target.provider_id),
            now_ms,
        )
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        let mut entries = Vec::new();
        let entry = |capability, support, reason: String, missing_permissions| CapabilityEntry {
            capability,
            support,
            reason,
            missing_permissions,
        };
        match Locator::parse(scope) {
            None => {
                let reason =
                    "expected an Azure DevOps Services scope with repository org/project/repo";
                for capability in [
                    CapabilityKind::ReadChanges,
                    CapabilityKind::Checks,
                    CapabilityKind::Reviews,
                    CapabilityKind::InlineComments,
                    CapabilityKind::DiffAndEdit,
                ] {
                    entries.push(entry(
                        capability,
                        CapabilitySupport::Unsupported,
                        reason.to_owned(),
                        vec![],
                    ));
                }
            }
            Some(locator) => {
                if let Some(repo_url) = locator.repo_url() {
                    let url = format!("{repo_url}?api-version=7.1");
                    let probe = read(&mut self.transport, &url).and_then(|(value, _)| {
                        value.is_object().then_some(()).ok_or(ReadError::Invalid)
                    });
                    match probe {
                        Ok(()) => {
                            for (capability, reason) in [
                                (
                                    CapabilityKind::ReadChanges,
                                    "Azure DevOps projects and pull requests",
                                ),
                                (
                                    CapabilityKind::Checks,
                                    "Azure DevOps statuses, policy evaluations and builds",
                                ),
                                (
                                    CapabilityKind::Reviews,
                                    "Azure DevOps reviewer votes and threads",
                                ),
                                (
                                    CapabilityKind::InlineComments,
                                    "Azure DevOps pull request thread positions",
                                ),
                            ] {
                                entries.push(entry(
                                    capability,
                                    CapabilitySupport::Native,
                                    reason.to_owned(),
                                    vec![],
                                ));
                            }
                        }
                        Err(err) => {
                            let message = err.message();
                            let missing = err.missing_permissions();
                            for capability in [
                                CapabilityKind::ReadChanges,
                                CapabilityKind::Checks,
                                CapabilityKind::Reviews,
                                CapabilityKind::InlineComments,
                            ] {
                                entries.push(entry(
                                    capability,
                                    CapabilitySupport::Unsupported,
                                    message.clone(),
                                    missing.clone(),
                                ));
                            }
                        }
                    }
                } else {
                    let url = format!(
                        "{}/_apis/connectionData?api-version=7.1-preview.1",
                        locator.org_url()
                    );
                    let probe = read(&mut self.transport, &url).and_then(|(value, _)| {
                        value.is_object().then_some(()).ok_or(ReadError::Invalid)
                    });
                    match probe {
                        Ok(()) => {
                            entries.push(entry(
                                CapabilityKind::ReadChanges,
                                CapabilitySupport::Native,
                                "Azure DevOps projects".to_owned(),
                                vec![],
                            ));
                        }
                        Err(err) => {
                            entries.push(entry(
                                CapabilityKind::ReadChanges,
                                CapabilitySupport::Unsupported,
                                err.message(),
                                err.missing_permissions(),
                            ));
                        }
                    }
                    for (capability, feature_name) in [
                        (CapabilityKind::Checks, "checks"),
                        (CapabilityKind::Reviews, "reviews"),
                        (CapabilityKind::InlineComments, "inline comments"),
                    ] {
                        entries.push(entry(
                            capability,
                            CapabilitySupport::Unsupported,
                            format!(
                                "an Azure DevOps org/project/repo scope is required to read {feature_name}"
                            ),
                            vec![],
                        ));
                    }
                }
                entries.push(entry(
                    CapabilityKind::DiffAndEdit,
                    CapabilitySupport::Unsupported,
                    "the Azure DevOps connector does not fetch diffs or edit pull requests"
                        .to_owned(),
                    vec![],
                ));
            }
        }
        entries.push(entry(
            CapabilityKind::MergeQueue,
            CapabilitySupport::Unsupported,
            QUEUE_REASON.to_owned(),
            vec![],
        ));
        entries.extend(action_entries());
        CapabilityReport {
            scope: scope.clone(),
            entries,
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(
            &CapabilityReport {
                scope: scope.clone(),
                entries: action_entries(),
            },
            action,
        )
    }
}

fn action_entries() -> Vec<CapabilityEntry> {
    let mut entries: Vec<CapabilityEntry> = [
        ActionKind::PauseQueue,
        ActionKind::ResumeQueue,
        ActionKind::ChangePriority,
    ]
    .into_iter()
    .map(|kind| CapabilityEntry {
        capability: CapabilityKind::Act(kind),
        support: CapabilitySupport::Unsupported,
        reason: QUEUE_REASON.to_owned(),
        missing_permissions: vec![],
    })
    .collect();
    extend_unsupported_actions(
        &mut entries,
        "the Azure DevOps connector does not dispatch writes",
    );
    entries
}

struct Locator<'a> {
    org: &'a str,
    project: Option<&'a str>,
    repo: Option<&'a str>,
}

impl<'a> Locator<'a> {
    fn parse(scope: &'a ConnectorScope) -> Option<Self> {
        let host = scope.host.strip_prefix("https://").unwrap_or(&scope.host);
        let host = host.strip_suffix('/').unwrap_or(host);
        let host_org = if host.eq_ignore_ascii_case(HOST) {
            None
        } else if let Some((host, org)) = host.split_once('/') {
            if !host.eq_ignore_ascii_case(HOST) || !valid_org(org) {
                return None;
            }
            Some(org)
        } else {
            let (org, domain) = host.split_once('.')?;
            if !domain.eq_ignore_ascii_case("visualstudio.com") || !valid_org(org) {
                return None;
            }
            Some(org)
        };
        let (org, project, repo) = match scope.repository.as_deref() {
            Some(locator) => {
                let mut parts = locator.split('/');
                let (Some(org), Some(project), Some(repo), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return None;
                };
                if !valid_org(org)
                    || host_org.is_some_and(|bound| !bound.eq_ignore_ascii_case(org))
                    || !valid_component(project)
                    || !valid_component(repo)
                {
                    return None;
                }
                (org, Some(project), Some(repo))
            }
            None => (host_org?, None, None),
        };
        Some(Self { org, project, repo })
    }

    fn org_url(&self) -> String {
        format!("https://{HOST}/{}", encode(self.org))
    }

    fn project_url(&self) -> Option<String> {
        Some(format!("{}/{}", self.org_url(), encode(self.project?)))
    }

    fn repo_url(&self) -> Option<String> {
        Some(format!(
            "{}/_apis/git/repositories/{}",
            self.project_url()?,
            encode(self.repo?)
        ))
    }
}

fn valid_org(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_component(value: &str) -> bool {
    valid_identifier(value) && !matches!(value, "." | "..") && !value.contains(['\\', '/'])
}

fn invalid_scope<V>(now_ms: i64) -> FetchOutcome<V> {
    denied_read(
        "expected an Azure DevOps Services scope with repository org/project/repo",
        now_ms,
    )
}

fn encode(value: &str) -> String {
    let mut encoded = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(b));
        } else {
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded
}

fn field(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

fn identifier(value: &Value, key: &str) -> Option<String> {
    field(value, key)
        .filter(|id| valid_identifier(id))
        .or_else(|| value[key].as_u64().map(|id| id.to_string()))
}

fn project_record(raw: &Value) -> Option<ConnectorRecord> {
    Some(ConnectorRecord {
        provider_id: identifier(raw, "id")?,
        kind: "project".to_owned(),
        number: None,
        title: field(raw, "name"),
        state: field(raw, "state"),
        url: field(raw, "url"),
        updated_at: field(raw, "lastUpdateTime"),
        repository: None,
        renamed_from: None,
        transferred_from: None,
        raw_provider: raw.clone(),
    })
}

fn pull_record(raw: &Value, scope: &ConnectorScope) -> Option<ConnectorRecord> {
    let number = raw["pullRequestId"].as_u64().filter(|id| *id > 0)?;
    Some(ConnectorRecord {
        provider_id: number.to_string(),
        kind: "pull_request".to_owned(),
        number: Some(number),
        title: field(raw, "title"),
        state: field(raw, "status"),
        url: field(&raw["_links"]["web"], "href").or_else(|| field(raw, "url")),
        updated_at: field(raw, "lastUpdatedDate").or_else(|| field(raw, "closedDate")),
        repository: scope.repository.clone(),
        renamed_from: None,
        transferred_from: None,
        raw_provider: raw.clone(),
    })
}

fn read_pull<T: AzureHttpTransport>(
    transport: &mut T,
    repo_url: &str,
    scope: &ConnectorScope,
    number: u64,
) -> Result<ConnectorRecord, ReadError> {
    let url = format!("{repo_url}/pullrequests/{number}?api-version=7.1");
    let (value, _) = read(transport, &url)?;
    pull_record(&value, scope)
        .filter(|record| record.number == Some(number))
        .ok_or(ReadError::Invalid)
}

fn rows(value: &Value) -> Result<&[Value], ReadError> {
    value["value"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(ReadError::Invalid)
}

fn record_page(
    value: &Value,
    mut next: Option<String>,
    request: &ListChangedRequest,
    parse: impl Fn(&Value) -> Option<ConnectorRecord>,
) -> Result<(ChangedPage, bool), ReadError> {
    let rows = rows(value)?;
    let mut seen = BTreeSet::new();
    let records: Vec<_> = rows
        .iter()
        .filter_map(parse)
        .filter(|record| seen.insert(record.provider_id.clone()))
        .collect();
    let bad_cursor = next
        .as_ref()
        .is_some_and(|cursor| !valid_identifier(cursor) || Some(cursor) == request.cursor.as_ref());
    if bad_cursor {
        next = None;
    }
    let wrong_count = value["count"]
        .as_u64()
        .is_some_and(|count| count != rows.len() as u64);
    let partial = bad_cursor || wrong_count || records.len() != rows.len();
    Ok((
        ChangedPage {
            records,
            complete: !partial && next.is_none(),
            next_cursor: next,
        },
        partial,
    ))
}

fn page_outcome(
    cache: &mut Cache<PageKey, ChangedPage>,
    key: PageKey,
    result: Result<(ChangedPage, bool), ReadError>,
    now_ms: i64,
) -> FetchOutcome<ChangedPage> {
    match result {
        Ok((value, true)) => FetchOutcome::Partial {
            value,
            reason: "Azure DevOps returned malformed records or inconsistent pagination".to_owned(),
            fetched_at_ms: now_ms,
        },
        other => cache.finish(key, other.map(|(page, _)| page), None, now_ms),
    }
}

enum ReadError {
    Empty,
    MissingPull,
    Offline,
    Failed,
    Invalid,
    Http(u16),
    RateLimit(Option<u64>),
}

impl ReadError {
    fn message(&self) -> String {
        match self {
            Self::Empty => "Azure DevOps returned no content".to_owned(),
            Self::MissingPull => {
                "Azure DevOps reports that the pull request no longer exists".to_owned()
            }
            Self::Offline => "Azure DevOps could not be reached".to_owned(),
            Self::Failed => {
                "Azure DevOps request failed; check curl, credentials, and az login".to_owned()
            }
            Self::Invalid => "Azure DevOps returned an invalid response".to_owned(),
            Self::Http(status) => format!("Azure DevOps API returned HTTP {status}"),
            Self::RateLimit(Some(seconds)) => {
                format!("Azure DevOps rate limited the request; retry after {seconds}s")
            }
            Self::RateLimit(None) => "Azure DevOps rate limited the request".to_owned(),
        }
    }

    fn missing_permissions(&self) -> Vec<String> {
        match self {
            Self::Http(401 | 403) => vec!["vso.code".to_owned()],
            _ => Vec::new(),
        }
    }
}

fn read(
    transport: &mut impl AzureHttpTransport,
    url: &str,
) -> Result<(Value, Option<String>), ReadError> {
    let response = transport.get(url).map_err(|err| match err {
        TransportError::Offline(_) => ReadError::Offline,
        TransportError::Failed(_) => ReadError::Failed,
    })?;
    match response.status {
        200 => {
            let value = serde_json::from_str(&response.body).map_err(|_| ReadError::Invalid)?;
            Ok((value, response.continuation))
        }
        204 => Err(ReadError::Empty),
        410 => Err(ReadError::MissingPull),
        404 if serde_json::from_str::<Value>(&response.body)
            .ok()
            .is_some_and(|value| value["typeKey"] == "GitPullRequestNotFoundException") =>
        {
            Err(ReadError::MissingPull)
        }
        429 => Err(ReadError::RateLimit(response.retry_after_seconds)),
        status => Err(ReadError::Http(status)),
    }
}

struct Cache<K, V>(Option<(K, V, i64)>);

impl<K: Eq, V: Clone> Cache<K, V> {
    fn get(&self, key: &K) -> Option<(&V, i64)> {
        self.0
            .as_ref()
            .filter(|(stored, _, _)| stored == key)
            .map(|(_, value, fetched)| (value, *fetched))
    }

    fn finish(
        &mut self,
        key: K,
        result: Result<V, ReadError>,
        target: Option<&str>,
        now_ms: i64,
    ) -> FetchOutcome<V> {
        let err = match result {
            Ok(value) => {
                self.0 = Some((key, value.clone(), now_ms));
                return FetchOutcome::Complete {
                    value,
                    fetched_at_ms: now_ms,
                };
            }
            Err(err) => err,
        };
        let message = err.message();
        match err {
            ReadError::Empty if target.is_some() => FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            },
            ReadError::MissingPull if target.is_some() => {
                if self.get(&key).is_some() {
                    self.0 = None;
                }
                FetchOutcome::Deleted {
                    target: target.unwrap_or_default().to_owned(),
                    message,
                    fetched_at_ms: now_ms,
                }
            }
            ReadError::RateLimit(_) => FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: None,
                message,
                fetched_at_ms: now_ms,
            },
            ReadError::Offline => match self.get(&key) {
                Some((value, fetched)) => FetchOutcome::Stale {
                    value: value.clone(),
                    age_ms: now_ms.saturating_sub(fetched).max(0),
                    reason: message,
                },
                None => denied_read(message, now_ms),
            },
            _ => denied_read(message, now_ms),
        }
    }
}
