use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{
    AzureDevOpsConnector, AzureHttpTransport, Locator, PAGE_SIZE, ReadError, encode, field,
    identifier, invalid_scope, read, read_pull, rows,
};
use crate::contract::{ConnectorRecord, ConnectorScope, denied_read};
use crate::{FetchOutcome, RevisionRecord, merge_revisions};

const MAX_PAGES: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzurePullRequestEvidence {
    pub pull_request: ConnectorRecord,
    pub iterations: Vec<AzureIteration>,
    pub revisions: Vec<RevisionRecord>,
    pub threads: Vec<AzureThread>,
    pub votes: Vec<AzureReviewerVote>,
    pub policies: Vec<AzurePolicyEvaluation>,
    pub builds: Vec<ConnectorRecord>,
    pub statuses: Vec<ConnectorRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureIteration {
    pub id: u64,
    pub source_commit: String,
    pub created_at: Option<String>,
    pub raw_provider: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureInlineLocation {
    pub path: String,
    pub left_start_line: Option<u64>,
    pub left_end_line: Option<u64>,
    pub right_start_line: Option<u64>,
    pub right_end_line: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureThread {
    pub id: u64,
    pub status: Option<String>,
    pub inline: Option<AzureInlineLocation>,
    pub raw_provider: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureReviewerVote {
    pub reviewer_id: String,
    pub vote: i64,
    pub summary: String,
    pub raw_provider: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzurePolicyEvaluation {
    pub id: String,
    pub status: Option<String>,
    pub origin: &'static str,
    pub raw_provider: Value,
}

impl<T: AzureHttpTransport> AzureDevOpsConnector<T> {
    /// Fetch the PR and its separate Azure DevOps evidence collections. A failed
    /// secondary endpoint leaves the available evidence visible as partial.
    pub fn read_pull_request_evidence(
        &mut self,
        scope: &ConnectorScope,
        number: u64,
        now_ms: i64,
    ) -> FetchOutcome<AzurePullRequestEvidence> {
        let Some(locator) = Locator::parse(scope) else {
            return invalid_scope(now_ms);
        };
        let (Some(repo_url), Some(project_url)) = (locator.repo_url(), locator.project_url())
        else {
            return invalid_scope(now_ms);
        };
        if number == 0 {
            return denied_read("invalid Azure DevOps pull request ID", now_ms);
        }
        let key = (scope.clone(), number);
        let target = number.to_string();
        let pull_request = match read_pull(&mut self.transport, &repo_url, scope, number) {
            Ok(record) => record,
            Err(err) => {
                if matches!(err, ReadError::MissingPull) {
                    self.iterations.remove(&key);
                }
                return self.evidence.finish(key, Err(err), Some(&target), now_ms);
            }
        };
        let base = format!("{repo_url}/pullrequests/{number}");
        let mut missing = Vec::new();
        let mut collections = Collections {
            transport: &mut self.transport,
            missing: &mut missing,
        };
        let current = collections.get(
            "iterations",
            &format!("{base}/iterations?api-version=7.1"),
            iteration,
        );
        let threads = collections.get(
            "threads",
            &format!("{base}/threads?api-version=7.1"),
            thread,
        );
        let votes = collections.get(
            "reviewer votes",
            &format!("{base}/reviewers?api-version=7.1"),
            vote,
        );
        let statuses = collections.get(
            "PR statuses",
            &format!("{base}/statuses?api-version=7.1"),
            |raw| {
                signal(
                    raw,
                    scope,
                    "pull_request_status",
                    field(raw, "state"),
                    field(&raw["context"], "name"),
                )
            },
        );

        let repository = &pull_request.raw_provider["repository"];
        let policies = if let Some(project_id) = identifier(&repository["project"], "id") {
            let artifact = encode(&format!(
                "vstfs:///CodeReview/CodeReviewId/{project_id}/{number}"
            ));
            collections.get_pages("host policies", &format!(
                "{project_url}/_apis/policy/evaluations?api-version=7.1-preview.1&artifactId={artifact}"
            ), policy, true)
        } else {
            collections
                .missing
                .push("host policies: missing project ID".to_owned());
            Vec::new()
        };
        let builds = if let Some(repo_id) = identifier(repository, "id") {
            let branch = encode(&format!("refs/pull/{number}/merge"));
            collections.get("builds", &format!(
                "{project_url}/_apis/build/builds?api-version=7.1&repositoryType=TfsGit&repositoryId={}&branchName={branch}",
                encode(&repo_id)
            ), |raw| signal(
                raw, scope, "build", field(raw, "status"), field(raw, "buildNumber")
            ))
        } else {
            collections
                .missing
                .push("builds: missing repository ID".to_owned());
            Vec::new()
        };
        let old = self
            .iterations
            .get(&key)
            .map(|(iterations, _)| iterations.as_slice())
            .or_else(|| {
                self.evidence
                    .get(&key)
                    .map(|(evidence, _)| evidence.iterations.as_slice())
            })
            .unwrap_or_default();
        let iterations: Vec<_> = old
            .iter()
            .cloned()
            .chain(current)
            .map(|iteration| (iteration.id, iteration))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect();
        let mut revisions = Vec::new();
        for iteration in &iterations {
            merge_revisions(
                &mut revisions,
                RevisionRecord {
                    oid: iteration.source_commit.clone(),
                    committed_at: None,
                    replaced_by: None,
                    checks: vec![],
                    checks_complete: false,
                },
            );
        }
        self.iterations
            .insert(key.clone(), iterations.clone(), now_ms);
        let value = AzurePullRequestEvidence {
            pull_request,
            iterations,
            revisions,
            threads,
            votes,
            policies,
            builds,
            statuses,
        };
        if missing.is_empty() {
            self.evidence.finish(key, Ok(value), Some(&target), now_ms)
        } else {
            FetchOutcome::Partial {
                value,
                reason: missing.join("; "),
                fetched_at_ms: now_ms,
            }
        }
    }
}

struct Collections<'a, T> {
    transport: &'a mut T,
    missing: &'a mut Vec<String>,
}

impl<T: AzureHttpTransport> Collections<'_, T> {
    fn get<V>(
        &mut self,
        name: &str,
        base: &str,
        parse: impl Fn(&Value) -> Option<(String, V)>,
    ) -> Vec<V> {
        self.get_pages(name, base, parse, false)
    }

    fn get_pages<V>(
        &mut self,
        name: &str,
        base: &str,
        parse: impl Fn(&Value) -> Option<(String, V)>,
        offset_pagination: bool,
    ) -> Vec<V> {
        let mut cursors = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut values = Vec::new();
        let mut offset = 0;
        let mut url = if offset_pagination {
            format!("{base}&$top={PAGE_SIZE}&$skip=0")
        } else {
            base.to_owned()
        };
        for _ in 0..MAX_PAGES {
            let (value, next) = match read(self.transport, &url) {
                Ok(response) => response,
                Err(error) => {
                    self.missing.push(format!("{name}: {}", error.message()));
                    return values;
                }
            };
            let Ok(items) = rows(&value) else {
                self.missing.push(format!("{name}: invalid list"));
                return values;
            };
            let mut malformed = value["count"]
                .as_u64()
                .is_some_and(|n| n != items.len() as u64);
            for raw in items {
                if let Some((id, parsed)) = parse(raw)
                    && ids.insert(id.clone())
                {
                    values.push(parsed);
                } else {
                    malformed = true;
                }
            }
            if malformed {
                self.missing.push(format!(
                    "{name}: malformed or duplicate records, or inconsistent count"
                ));
            }
            if offset_pagination {
                if items.len() < PAGE_SIZE {
                    return values;
                }
                offset += items.len();
                url = format!("{base}&$top={PAGE_SIZE}&$skip={offset}");
                continue;
            }
            let Some(cursor) = next else {
                return values;
            };
            if !crate::contract::valid_identifier(&cursor) || !cursors.insert(cursor.clone()) {
                self.missing
                    .push(format!("{name}: invalid continuation token"));
                return values;
            }
            url = format!("{base}&continuationToken={}", encode(&cursor));
        }
        self.missing
            .push(format!("{name}: pagination safety limit reached"));
        values
    }
}

fn iteration(raw: &Value) -> Option<(String, AzureIteration)> {
    let id = raw["id"].as_u64()?;
    let source_commit = identifier(&raw["sourceRefCommit"], "commitId")?;
    Some((
        id.to_string(),
        AzureIteration {
            id,
            source_commit,
            created_at: field(raw, "createdDate"),
            raw_provider: raw.clone(),
        },
    ))
}

fn thread(raw: &Value) -> Option<(String, AzureThread)> {
    let id = raw["id"].as_u64()?;
    let context = &raw["threadContext"];
    let inline = field(context, "filePath").map(|path| AzureInlineLocation {
        path,
        left_start_line: context["leftFileStart"]["line"].as_u64(),
        left_end_line: context["leftFileEnd"]["line"].as_u64(),
        right_start_line: context["rightFileStart"]["line"].as_u64(),
        right_end_line: context["rightFileEnd"]["line"].as_u64(),
    });
    Some((
        id.to_string(),
        AzureThread {
            id,
            status: field(raw, "status"),
            inline,
            raw_provider: raw.clone(),
        },
    ))
}

fn vote(raw: &Value) -> Option<(String, AzureReviewerVote)> {
    let reviewer_id = identifier(raw, "id")?;
    let vote = raw["vote"].as_i64()?;
    let summary = match vote {
        10 => "approved".to_owned(),
        5 => "approved_with_suggestions".to_owned(),
        0 => "no_vote".to_owned(),
        -5 => "waiting_for_author".to_owned(),
        -10 => "rejected".to_owned(),
        other => other.to_string(),
    };
    Some((
        reviewer_id.clone(),
        AzureReviewerVote {
            reviewer_id,
            vote,
            summary,
            raw_provider: raw.clone(),
        },
    ))
}

fn policy(raw: &Value) -> Option<(String, AzurePolicyEvaluation)> {
    let id = identifier(raw, "evaluationId")?;
    Some((
        id.clone(),
        AzurePolicyEvaluation {
            id,
            status: field(raw, "status"),
            origin: "host",
            raw_provider: raw.clone(),
        },
    ))
}

fn signal(
    raw: &Value,
    scope: &ConnectorScope,
    kind: &str,
    state: Option<String>,
    title: Option<String>,
) -> Option<(String, ConnectorRecord)> {
    let provider_id = identifier(raw, "id")?;
    Some((
        provider_id.clone(),
        ConnectorRecord {
            provider_id,
            kind: kind.to_owned(),
            number: raw["id"].as_u64(),
            title,
            state,
            url: field(&raw["_links"]["web"], "href")
                .or_else(|| field(raw, "targetUrl"))
                .or_else(|| field(raw, "url")),
            updated_at: field(raw, "updatedDate").or_else(|| field(raw, "lastChangedDate")),
            repository: scope.repository.clone(),
            renamed_from: None,
            transferred_from: None,
            raw_provider: raw.clone(),
        },
    ))
}
