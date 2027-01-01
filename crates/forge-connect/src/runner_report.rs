//! Authenticated publishing of revision-bound runner results.

use std::fmt;

use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::{SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex};
use serde_json::{Value, json};

use crate::{ForgejoHttpResponse, TransportError, forgejo::http};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    GitHub,
    GitLab,
    Forgejo,
}

pub struct Destination {
    host: Host,
    origin: String,
    repository: String,
    source_ref: Option<String>,
}

/// A short-lived JWT supplied by the operator's GitHub App signer, not a PAT.
pub enum Authorization<'a> {
    GitHubApp { installation_id: u64, jwt: &'a str },
    GitLabToken(&'a str),
    ForgejoToken(&'a str),
}

pub trait Transport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;
}

pub struct CurlTransport;

impl Transport for CurlTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        authorization: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        http::request(method, url, body, Some(authorization))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    AlreadyDelivered,
    Superseded,
}

#[derive(Debug)]
pub enum ReportError {
    InvalidPayload(&'static str),
    Store(StoreError),
    Delivery(TransportError),
    DeliveryAndStore(TransportError, StoreError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(error) => f.write_str(error),
            Self::Store(error) => write!(f, "{error}"),
            Self::Delivery(error) => write!(f, "{error}"),
            Self::DeliveryAndStore(delivery, store) => {
                write!(f, "{delivery}; could not record failed delivery: {store}")
            }
        }
    }
}

impl std::error::Error for ReportError {}

impl Destination {
    pub fn new(host: Host, origin: &str, repository: &str) -> Result<Self, TransportError> {
        let origin = origin.trim_end_matches('/');
        let authority = origin.strip_prefix("https://").unwrap_or_default();
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            || !authority.as_bytes()[0].is_ascii_alphanumeric()
            || (host == Host::GitHub && !origin.eq_ignore_ascii_case("https://api.github.com"))
        {
            return Err(failed("invalid HTTPS reporting origin"));
        }
        let path = repository.split('/');
        let segments = path.clone().count();
        if (host != Host::GitLab && segments != 2)
            || !path.clone().all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            || (host == Host::GitLab
                && segments == 1
                && !repository.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(failed("invalid reporting repository"));
        }
        Ok(Self {
            host,
            origin: origin.to_ascii_lowercase(),
            repository: if host == Host::GitHub {
                repository.to_ascii_lowercase()
            } else {
                repository.into()
            },
            source_ref: None,
        })
    }

    pub fn with_source_ref(mut self, source_ref: &str) -> Result<Self, TransportError> {
        if self.host != Host::GitLab
            || source_ref.is_empty()
            || source_ref
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(failed("invalid GitLab reporting source ref"));
        }
        self.source_ref = Some(source_ref.into());
        Ok(self)
    }

    pub fn stream_id(&self, report: &RunnerReport<'_>) -> String {
        let tested = report.result().tested;
        let host = match self.host {
            Host::GitHub => "github",
            Host::GitLab => "gitlab",
            Host::Forgejo => "forgejo",
        };
        fingerprint(&[
            host,
            &self.origin,
            &self.repository,
            tested.commit,
            tested.tree,
            report.name(),
        ])
    }
}

pub fn publish(
    store: &mut SqliteStore,
    transport: &mut impl Transport,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
) -> Result<Outcome, ReportError> {
    let result = report.result();
    if destination.host == Host::GitLab && result.log_url.len() > 255 {
        return Err(ReportError::InvalidPayload(
            "GitLab runner log URL exceeds the 255-character target_url limit",
        ));
    }
    let stream = destination.stream_id(report);
    let payload = fingerprint(&[
        &stream,
        &result.attempt.to_string(),
        result.conclusion.as_str(),
        result.log_url,
    ]);
    match store
        .start_runner_delivery(&stream, result.attempt, &payload)
        .map_err(ReportError::Store)?
    {
        StartDelivery::AlreadyDelivered => return Ok(Outcome::AlreadyDelivered),
        StartDelivery::Superseded => return Ok(Outcome::Superseded),
        StartDelivery::Send => {}
    }
    let delivery = send(transport, destination, authorization, report, &stream);
    let recorded = store.finish_runner_delivery(
        &stream,
        result.attempt,
        delivery.as_ref().err().map(ToString::to_string).as_deref(),
    );
    match (delivery, recorded) {
        (Ok(()), Ok(())) => Ok(Outcome::Delivered),
        (Ok(()), Err(error)) => Err(ReportError::Store(error)),
        (Err(error), Ok(())) => Err(ReportError::Delivery(error)),
        (Err(delivery), Err(store)) => Err(ReportError::DeliveryAndStore(delivery, store)),
    }
}

fn send(
    transport: &mut impl Transport,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
) -> Result<(), TransportError> {
    let result = report.result();
    let summary = format!(
        "tree={} trust={} attempt={}",
        result.tested.tree,
        report.trust_label(),
        result.attempt
    );
    match (dest.host, auth) {
        (
            Host::GitHub,
            Authorization::GitHubApp {
                installation_id,
                jwt,
            },
        ) if installation_id > 0 && valid_token(jwt) => {
            let bearer = format!("Bearer {jwt}");
            let app = request(
                transport,
                "GET",
                &format!("{}/app", dest.origin),
                &bearer,
                None,
            )?;
            let app_id = app["id"]
                .as_u64()
                .filter(|id| *id != 0)
                .ok_or_else(|| failed("GitHub App identity has no ID"))?;
            let repo = dest
                .repository
                .split_once('/')
                .expect("validated repository")
                .1;
            let minted = request(
                transport,
                "POST",
                &format!(
                    "{}/app/installations/{installation_id}/access_tokens",
                    dest.origin
                ),
                &bearer,
                Some(&json!({"repositories": [repo], "permissions": {"checks": "write"}})),
            )?;
            let token = minted["token"]
                .as_str()
                .filter(|value| valid_token(value))
                .ok_or_else(|| failed("GitHub App did not return an installation token"))?;
            let auth = format!("Bearer {token}");
            let base = format!("{}/repos/{}", dest.origin, dest.repository);
            for page in 1.. {
                let response = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                        result.tested.commit,
                        report.name().replace('/', "%2F")
                    ),
                    &auth,
                    None,
                )?;
                let runs = array(&response["check_runs"])?;
                if let Some(run) = runs.iter().find(|run| {
                    run["external_id"].as_str() == Some(stream)
                        && run["app"]["id"].as_u64() == Some(app_id)
                }) {
                    let id = run["id"]
                        .as_u64()
                        .filter(|id| *id != 0)
                        .ok_or_else(|| failed("matched GitHub check run has no ID"))?;
                    let fields = json!({
                        "name": report.name(), "status": "completed", "conclusion": result.conclusion.as_str(),
                        "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
                    });
                    if run["status"] == fields["status"]
                        && run["conclusion"] == fields["conclusion"]
                        && run["details_url"] == fields["details_url"]
                        && run["output"]["summary"] == fields["output"]["summary"]
                    {
                        return Ok(());
                    }
                    request(
                        transport,
                        "PATCH",
                        &format!("{base}/check-runs/{id}"),
                        &auth,
                        Some(&fields),
                    )?;
                    return Ok(());
                }
                if runs.len() < 100 {
                    break;
                }
            }
            let fields = json!({
                "name": report.name(), "head_sha": result.tested.commit, "external_id": stream,
                "status": "completed", "conclusion": result.conclusion.as_str(),
                "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
            });
            request(
                transport,
                "POST",
                &format!("{base}/check-runs"),
                &auth,
                Some(&fields),
            )?;
        }
        (Host::GitLab, Authorization::GitLabToken(token)) if valid_token(token) => {
            let auth = format!("Bearer {token}");
            let sha = result.tested.commit;
            let repo = dest.repository.replace('/', "%2F");
            let base = format!("{}/api/v4/projects/{repo}", dest.origin);
            let mut wanted = json!({
                "name": report.name(),
                "state": match result.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failed",
                    Conclusion::Cancelled => "canceled",
                },
                "description": summary,
                "target_url": result.log_url,
            });
            let mut list = format!(
                "{base}/repository/commits/{sha}/statuses?name={}&order_by=id&sort=desc",
                report.name().replace('/', "%2F")
            );
            if let Some(source_ref) = &dest.source_ref {
                wanted["ref"] = json!(source_ref);
                list.push_str("&ref=");
                list.push_str(&crate::gitlab::segment(source_ref));
            }
            let statuses = request(transport, "GET", &list, &auth, None)?;
            if let Some(status) = array(&statuses)?.iter().find(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
            }) && status["status"] == wanted["state"]
                && same_details(status, &wanted)
            {
                return Ok(());
            }
            request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
            )?;
        }
        (Host::Forgejo, Authorization::ForgejoToken(token)) if valid_token(token) => {
            let auth = format!("token {token}");
            let sha = result.tested.commit;
            let base = format!("{}/api/v1/repos/{}", dest.origin, dest.repository);
            let wanted = json!({
                "context": report.name(),
                "state": match result.conclusion {
                    Conclusion::Success => "success",
                    Conclusion::Failure => "failure",
                    Conclusion::Cancelled => "error",
                },
                "description": summary,
                "target_url": result.log_url,
            });
            for page in 1.. {
                let statuses = request(
                    transport,
                    "GET",
                    &format!(
                        "{base}/commits/{sha}/statuses?sort=highestindex&limit=50&page={page}"
                    ),
                    &auth,
                    None,
                )?;
                let statuses = array(&statuses)?;
                if let Some(status) = statuses
                    .iter()
                    .find(|status| status["context"] == wanted["context"])
                {
                    if status["status"] == wanted["state"] && same_details(status, &wanted) {
                        return Ok(());
                    }
                    break;
                }
                if statuses.len() < 50 {
                    break;
                }
            }
            request(
                transport,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
            )?;
        }
        _ => {
            return Err(failed(
                "missing or invalid credentials for runner result host",
            ));
        }
    }
    Ok(())
}

fn same_details(status: &Value, wanted: &Value) -> bool {
    status["description"] == wanted["description"] && status["target_url"] == wanted["target_url"]
}

fn request(
    transport: &mut impl Transport,
    method: &str,
    url: &str,
    auth: &str,
    body: Option<&Value>,
) -> Result<Value, TransportError> {
    let response = transport.request(method, url, auth, body)?;
    if !(200..300).contains(&response.status) {
        return Err(failed(&format!(
            "{method} runner reporting API returned HTTP {}",
            response.status
        )));
    }
    serde_json::from_str(&response.body)
        .map_err(|_| failed("invalid runner reporting API response"))
}

fn array(value: &Value) -> Result<&[Value], TransportError> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| failed("runner reporting API response did not contain a list"))
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn fingerprint(fields: &[&str]) -> String {
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    sha256_hex(&bytes)
}

fn failed(reason: &str) -> TransportError {
    TransportError::Failed(reason.into())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use forge_core::routing::TrustClass;
    use forge_core::runner_report::{Revision, RunnerResult};

    use super::*;

    const COMMIT: &str = "1111111111111111111111111111111111111111";
    const TREE: &str = "2222222222222222222222222222222222222222";
    const LOG_URL: &str = "https://logs.example/runs/1";

    struct TempStore(PathBuf);

    impl TempStore {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "sup-runner-report-crash-{label}-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn open(&self) -> SqliteStore {
            SqliteStore::open(self.0.join("store.db")).unwrap()
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_report() -> RunnerReport<'static> {
        let rev = Revision {
            commit: COMMIT,
            tree: TREE,
        };
        RunnerReport::new(
            RunnerResult {
                tested: rev,
                check: "build",
                attempt: 1,
                conclusion: Conclusion::Success,
                log_url: LOG_URL,
            },
            rev,
            TrustClass::Trusted,
        )
        .unwrap()
    }

    struct StatefulHost {
        host: Host,
        posted: Option<Value>,
        post_count: usize,
        patch_count: usize,
    }

    impl StatefulHost {
        fn new(host: Host) -> Self {
            Self {
                host,
                posted: None,
                post_count: 0,
                patch_count: 0,
            }
        }
    }

    impl Transport for StatefulHost {
        fn request(
            &mut self,
            method: &str,
            url: &str,
            _authorization: &str,
            body: Option<&Value>,
        ) -> Result<ForgejoHttpResponse, TransportError> {
            let ok = |value: Value| {
                Ok(ForgejoHttpResponse {
                    status: 200,
                    body: value.to_string(),
                    total_count: None,
                })
            };
            match self.host {
                Host::GitHub => {
                    if method == "GET" && url.ends_with("/app") {
                        return ok(json!({"id": 77}));
                    }
                    if method == "POST" && url.ends_with("/access_tokens") {
                        return ok(json!({"token": "fixture_install_token"}));
                    }
                    if method == "GET" && url.contains("/check-runs?") {
                        let runs = match &self.posted {
                            Some(run) => vec![run.clone()],
                            None => vec![],
                        };
                        return ok(json!({"check_runs": runs}));
                    }
                    if method == "POST" && url.ends_with("/check-runs") {
                        self.post_count += 1;
                        let mut run = body.unwrap().clone();
                        run["id"] = json!(901);
                        run["app"] = json!({"id": 77});
                        self.posted = Some(run);
                        return ok(json!({"id": 901}));
                    }
                    if method == "PATCH" {
                        self.patch_count += 1;
                        return ok(json!({"id": 901}));
                    }
                }
                Host::GitLab => {
                    if method == "GET" && url.contains("/repository/commits/") {
                        let statuses = match &self.posted {
                            Some(status) => vec![status.clone()],
                            None => vec![],
                        };
                        return ok(Value::Array(statuses));
                    }
                    if method == "POST" && url.contains("/statuses/") {
                        self.post_count += 1;
                        let mut status = body.unwrap().clone();
                        status["status"] = status["state"].clone();
                        self.posted = Some(status);
                        return ok(json!({"id": 1}));
                    }
                }
                Host::Forgejo => {
                    if method == "GET" && url.contains("/commits/") {
                        let statuses = match &self.posted {
                            Some(status) => vec![status.clone()],
                            None => vec![],
                        };
                        return ok(Value::Array(statuses));
                    }
                    if method == "POST" && url.contains("/statuses/") {
                        self.post_count += 1;
                        let mut status = body.unwrap().clone();
                        status["status"] = status["state"].clone();
                        self.posted = Some(status);
                        return ok(json!({"id": 1}));
                    }
                }
            }
            Err(failed(&format!("unexpected {method} {url}")))
        }
    }

    #[test]
    fn crash_after_send_recovers_idempotently_across_all_hosts_without_duplicate_writes() {
        let report = sample_report();
        let cases = [
            (
                "github",
                Host::GitHub,
                "https://api.github.com",
                "org/repo",
                Authorization::GitHubApp {
                    installation_id: 9,
                    jwt: "fixture.jwt.value",
                },
            ),
            (
                "gitlab",
                Host::GitLab,
                "https://gitlab.example",
                "group/repo",
                Authorization::GitLabToken("fixture_gitlab_token"),
            ),
            (
                "forgejo",
                Host::Forgejo,
                "https://forgejo.example",
                "org/repo",
                Authorization::ForgejoToken("fixture_forgejo_token"),
            ),
        ];

        for (label, host_kind, origin, repo, auth) in cases {
            let temp = TempStore::new(label);
            let dest = Destination::new(host_kind, origin, repo).unwrap();
            let stream = dest.stream_id(&report);
            let result = report.result();
            let payload = fingerprint(&[
                &stream,
                &result.attempt.to_string(),
                result.conclusion.as_str(),
                result.log_url,
            ]);
            let mut transport = StatefulHost::new(host_kind);

            // Simulate process crash right after remote POST succeeds and before finish_runner_delivery.
            {
                let mut store = temp.open();
                assert_eq!(
                    store
                        .start_runner_delivery(&stream, result.attempt, &payload)
                        .unwrap(),
                    StartDelivery::Send
                );
                let auth_copy = match auth {
                    Authorization::GitHubApp {
                        installation_id,
                        jwt,
                    } => Authorization::GitHubApp {
                        installation_id,
                        jwt,
                    },
                    Authorization::GitLabToken(t) => Authorization::GitLabToken(t),
                    Authorization::ForgejoToken(t) => Authorization::ForgejoToken(t),
                };
                send(&mut transport, &dest, auth_copy, &report, &stream).unwrap();
                assert_eq!(
                    transport.post_count, 1,
                    "{label}: initial send should POST once"
                );
                // Crash here: store is dropped without calling finish_runner_delivery.
            }

            // On restart, delivery is still pending locally, but remote host already has the result.
            let mut reopened = temp.open();
            let pending = reopened.latest_runner_delivery(&stream).unwrap().unwrap();
            assert!(
                !pending.delivered,
                "{label}: expected pending delivery after crash"
            );
            assert_eq!(pending.tries, 1);

            let outcome = publish(&mut reopened, &mut transport, &dest, auth, &report).unwrap();
            assert_eq!(outcome, Outcome::Delivered, "{label}");
            assert_eq!(
                transport.post_count, 1,
                "{label}: retry after crash-after-send must not issue a duplicate POST"
            );
            assert_eq!(
                transport.patch_count, 0,
                "{label}: retry after crash-after-send must not issue an unnecessary PATCH"
            );
            let completed = reopened.latest_runner_delivery(&stream).unwrap().unwrap();
            assert!(completed.delivered);
            assert_eq!(completed.tries, 2);

            // Subsequent publish is a local no-op.
            let second_auth = match host_kind {
                Host::GitHub => Authorization::GitHubApp {
                    installation_id: 9,
                    jwt: "fixture.jwt.value",
                },
                Host::GitLab => Authorization::GitLabToken("fixture_gitlab_token"),
                Host::Forgejo => Authorization::ForgejoToken("fixture_forgejo_token"),
            };
            assert_eq!(
                publish(&mut reopened, &mut transport, &dest, second_auth, &report).unwrap(),
                Outcome::AlreadyDelivered
            );
            assert_eq!(transport.post_count, 1);
            assert!(reopened.integrity_check().unwrap());
        }
    }
}
