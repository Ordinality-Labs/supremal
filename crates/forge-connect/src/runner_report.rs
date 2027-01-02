//! Authenticated publishing of revision-bound runner results.

use std::collections::HashMap;
use std::fmt;

use forge_core::account::AccountId;
use forge_core::runner_report::{Conclusion, RunnerReport};
use forge_store::{SqliteStore, StoreError, runner_report::StartDelivery, sha256_hex};
use serde_json::{Value, json};

use crate::{
    ForgejoHttpResponse, RateBudget, RateLimitSnapshot, RequestPriority, TransportError,
    forgejo::http, parse_rfc3339_ms,
};

pub const MAX_PAGES: u32 = 20;
const TOKEN_REFRESH_LEAD_MS: i64 = 60_000;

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
    account: Option<AccountId>,
}

/// A short-lived JWT supplied by the operator's GitHub App signer, not a PAT.
pub enum Authorization<'a> {
    GitHubApp { installation_id: u64, jwt: &'a str },
    GitLabToken(&'a str),
    ForgejoToken(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GitHubAppSessionKey {
    origin: String,
    installation_id: u64,
    repository: String,
    jwt_sha256: String,
    account: Option<AccountId>,
}

struct SecretString(String);

impl SecretString {
    fn new(value: String) -> Self {
        Self(value)
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn zeroize(&mut self) {
        // SAFETY: Overwriting initialized UTF-8 bytes with ASCII NUL (`0u8`)
        // preserves UTF-8 validity, and `clear()` resets the length to 0.
        unsafe { zeroize_bytes(self.0.as_bytes_mut()) };
        self.0.clear();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct CachedGitHubToken {
    app_id: u64,
    token: SecretString,
    expires_at_ms: i64,
}

impl Drop for CachedGitHubToken {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// In-memory cache of GitHub App identities and installation access tokens.
///
/// Tokens are kept strictly in process memory and never persisted to `SqliteStore`.
#[derive(Default)]
pub struct GitHubAppSession {
    tokens: HashMap<GitHubAppSessionKey, CachedGitHubToken>,
}

impl fmt::Debug for GitHubAppSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppSession")
            .field("cached_tokens", &self.tokens.len())
            .finish()
    }
}

impl GitHubAppSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Evicts cached tokens for the given GitHub App installation and repository.
    pub fn invalidate_installation_repository(&mut self, installation_id: u64, repository: &str) {
        let repository = repository.to_ascii_lowercase();
        self.tokens.retain(|key, _| {
            !(key.installation_id == installation_id && key.repository == repository)
        });
    }

    /// Evicts all cached tokens bound to the given account.
    pub fn invalidate_account(&mut self, account: &AccountId) {
        self.tokens
            .retain(|key, _| key.account.as_ref() != Some(account));
    }

    /// Evicts all cached tokens in this session.
    pub fn clear(&mut self) {
        self.tokens.clear();
    }

    fn get(&mut self, key: &GitHubAppSessionKey, now_ms: i64) -> Option<(u64, SecretString)> {
        let expired = self.tokens.get(key).is_some_and(|entry| {
            now_ms >= entry.expires_at_ms.saturating_sub(TOKEN_REFRESH_LEAD_MS)
        });
        if expired {
            self.tokens.remove(key);
            return None;
        }
        let entry = self.tokens.get(key)?;
        Some((
            entry.app_id,
            SecretString::new(entry.token.as_str().to_owned()),
        ))
    }

    fn insert(
        &mut self,
        key: GitHubAppSessionKey,
        app_id: u64,
        token: SecretString,
        expires_at_ms: i64,
    ) {
        self.tokens.insert(
            key,
            CachedGitHubToken {
                app_id,
                token,
                expires_at_ms,
            },
        );
    }

    fn invalidate(&mut self, key: &GitHubAppSessionKey) {
        self.tokens.remove(key);
    }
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
            account: None,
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

    pub fn with_account(mut self, account: AccountId) -> Self {
        self.account = Some(account);
        self
    }

    pub fn account(&self) -> Option<&AccountId> {
        self.account.as_ref()
    }

    pub fn stream_id(&self, report: &RunnerReport<'_>) -> String {
        let tested = report.result().tested;
        let host = match self.host {
            Host::GitHub => "github",
            Host::GitLab => "gitlab",
            Host::Forgejo => "forgejo",
        };
        if let Some(account) = &self.account {
            let account = account.to_string();
            fingerprint(&[
                host,
                &self.origin,
                &self.repository,
                tested.commit,
                tested.tree,
                report.name(),
                &account,
            ])
        } else {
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
}

#[allow(clippy::too_many_arguments)]
pub fn publish(
    store: &mut SqliteStore,
    transport: &mut impl Transport,
    destination: &Destination,
    authorization: Authorization<'_>,
    report: &RunnerReport<'_>,
    session: &mut GitHubAppSession,
    budget: &mut RateBudget,
    now_ms: i64,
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
    let mut ctx = ReportContext {
        transport,
        budget,
        now_ms,
    };
    let delivery = send(
        &mut ctx,
        destination,
        authorization,
        report,
        &stream,
        session,
    );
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

struct ReportContext<'a, T> {
    transport: &'a mut T,
    budget: &'a mut RateBudget,
    now_ms: i64,
}

enum ApiError {
    Unauthorized(TransportError),
    Other(TransportError),
}

impl ApiError {
    fn into_transport(self) -> TransportError {
        match self {
            Self::Unauthorized(err) | Self::Other(err) => err,
        }
    }
}

fn send<T: Transport>(
    ctx: &mut ReportContext<'_, T>,
    dest: &Destination,
    auth: Authorization<'_>,
    report: &RunnerReport<'_>,
    stream: &str,
    session: &mut GitHubAppSession,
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
            let key = GitHubAppSessionKey {
                origin: dest.origin.clone(),
                installation_id,
                repository: dest.repository.clone(),
                jwt_sha256: sha256_hex(jwt.as_bytes()),
                account: dest.account.clone(),
            };
            let mut used_cache = false;
            let (app_id, token) = if let Some((id, cached_token)) = session.get(&key, ctx.now_ms) {
                used_cache = true;
                (id, cached_token)
            } else {
                mint_github_token(ctx, dest, installation_id, jwt, session, &key)
                    .map_err(ApiError::into_transport)?
            };
            match deliver_github_check(ctx, dest, report, stream, &summary, app_id, token.as_str())
            {
                Ok(()) => Ok(()),
                Err(ApiError::Unauthorized(_)) if used_cache => {
                    session.invalidate(&key);
                    let (refreshed_app_id, refreshed_token) =
                        mint_github_token(ctx, dest, installation_id, jwt, session, &key)
                            .map_err(ApiError::into_transport)?;
                    deliver_github_check(
                        ctx,
                        dest,
                        report,
                        stream,
                        &summary,
                        refreshed_app_id,
                        refreshed_token.as_str(),
                    )
                    .map_err(ApiError::into_transport)
                }
                Err(err) => Err(err.into_transport()),
            }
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
            let statuses = request(ctx, "GET", &list, &auth, None)?;
            if let Some(status) = array(&statuses)?.iter().find(|status| {
                status["name"] == wanted["name"]
                    && (dest.source_ref.is_none() || status["ref"] == wanted["ref"])
            }) && status["status"] == wanted["state"]
                && same_details(status, &wanted)
            {
                return Ok(());
            }
            request(
                ctx,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
            )?;
            Ok(())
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
            let mut exhausted = false;
            for page in 1..=MAX_PAGES {
                let statuses = request(
                    ctx,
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
                    exhausted = true;
                    break;
                }
                if statuses.len() < 50 {
                    exhausted = true;
                    break;
                }
            }
            if !exhausted {
                return Err(failed(&format!(
                    "Forgejo commit status lookup exceeded {MAX_PAGES} pages without finding a matching status"
                )));
            }
            request(
                ctx,
                "POST",
                &format!("{base}/statuses/{sha}"),
                &auth,
                Some(&wanted),
            )?;
            Ok(())
        }
        _ => Err(failed(
            "missing or invalid credentials for runner result host",
        )),
    }
}

fn mint_github_token<T: Transport>(
    ctx: &mut ReportContext<'_, T>,
    dest: &Destination,
    installation_id: u64,
    jwt: &str,
    session: &mut GitHubAppSession,
    key: &GitHubAppSessionKey,
) -> Result<(u64, SecretString), ApiError> {
    let bearer = format!("Bearer {jwt}");
    let app = request_api(ctx, "GET", &format!("{}/app", dest.origin), &bearer, None)?;
    let app_id = app["id"]
        .as_u64()
        .filter(|id| *id != 0)
        .ok_or_else(|| ApiError::Other(failed("GitHub App identity has no ID")))?;
    let repo = dest
        .repository
        .split_once('/')
        .expect("validated repository")
        .1;
    let minted = request_api(
        ctx,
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
        .ok_or_else(|| {
            ApiError::Other(failed("GitHub App did not return an installation token"))
        })?;
    let expires_at_ms = minted["expires_at"].as_str().and_then(parse_rfc3339_ms);
    if let Some(expires_at_ms) = expires_at_ms
        && ctx.now_ms < expires_at_ms.saturating_sub(TOKEN_REFRESH_LEAD_MS)
    {
        session.insert(
            key.clone(),
            app_id,
            SecretString::new(token.to_owned()),
            expires_at_ms,
        );
    } else {
        session.invalidate(key);
    }
    Ok((app_id, SecretString::new(token.to_owned())))
}

fn deliver_github_check<T: Transport>(
    ctx: &mut ReportContext<'_, T>,
    dest: &Destination,
    report: &RunnerReport<'_>,
    stream: &str,
    summary: &str,
    app_id: u64,
    token: &str,
) -> Result<(), ApiError> {
    let result = report.result();
    let auth = format!("Bearer {token}");
    let base = format!("{}/repos/{}", dest.origin, dest.repository);
    let mut exhausted = false;
    for page in 1..=MAX_PAGES {
        let response = request_api(
            ctx,
            "GET",
            &format!(
                "{base}/commits/{}/check-runs?filter=all&check_name={}&per_page=100&page={page}",
                result.tested.commit,
                report.name().replace('/', "%2F")
            ),
            &auth,
            None,
        )?;
        let runs = array(&response["check_runs"]).map_err(ApiError::Other)?;
        if let Some(run) = runs.iter().find(|run| {
            run["external_id"].as_str() == Some(stream) && run["app"]["id"].as_u64() == Some(app_id)
        }) {
            let id = run["id"]
                .as_u64()
                .filter(|id| *id != 0)
                .ok_or_else(|| ApiError::Other(failed("matched GitHub check run has no ID")))?;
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
            request_api(
                ctx,
                "PATCH",
                &format!("{base}/check-runs/{id}"),
                &auth,
                Some(&fields),
            )?;
            return Ok(());
        }
        if runs.len() < 100 {
            exhausted = true;
            break;
        }
    }
    if !exhausted {
        return Err(ApiError::Other(failed(&format!(
            "GitHub check-run lookup exceeded {MAX_PAGES} pages without finding a matching run"
        ))));
    }
    let fields = json!({
        "name": report.name(), "head_sha": result.tested.commit, "external_id": stream,
        "status": "completed", "conclusion": result.conclusion.as_str(),
        "details_url": result.log_url, "output": {"title": "Supremal runner result", "summary": summary},
    });
    request_api(
        ctx,
        "POST",
        &format!("{base}/check-runs"),
        &auth,
        Some(&fields),
    )?;
    Ok(())
}

fn same_details(status: &Value, wanted: &Value) -> bool {
    status["description"] == wanted["description"] && status["target_url"] == wanted["target_url"]
}

fn request<T: Transport>(
    ctx: &mut ReportContext<'_, T>,
    method: &str,
    url: &str,
    auth: &str,
    body: Option<&Value>,
) -> Result<Value, TransportError> {
    request_api(ctx, method, url, auth, body).map_err(ApiError::into_transport)
}

fn request_api<T: Transport>(
    ctx: &mut ReportContext<'_, T>,
    method: &str,
    url: &str,
    auth: &str,
    body: Option<&Value>,
) -> Result<Value, ApiError> {
    if !ctx
        .budget
        .can_spend_for(1, RequestPriority::Foreground, ctx.now_ms)
    {
        return Err(ApiError::Other(failed(
            "runner reporting API rate-limit budget exhausted",
        )));
    }
    let response = ctx
        .transport
        .request(method, url, auth, body)
        .map_err(ApiError::Other)?;
    let reset_at = reset_at_from_response(&response, ctx.now_ms);
    if response.status == 429 || response.rate_limit_remaining == Some(0) {
        ctx.budget
            .record_remote_exhausted(0, reset_at.as_deref(), ctx.now_ms);
        return Err(ApiError::Other(failed(&format!(
            "{method} runner reporting API rate-limited (HTTP {})",
            response.status
        ))));
    }
    if let Some(remaining) = response.rate_limit_remaining {
        let limit = ctx
            .budget
            .remote_limit()
            .unwrap_or_else(|| ctx.budget.hourly_limit().max(remaining));
        ctx.budget.record(
            &RateLimitSnapshot {
                cost: 1,
                remaining,
                limit,
                reset_at,
            },
            ctx.now_ms,
        );
    }
    if response.status == 401 {
        return Err(ApiError::Unauthorized(failed(&format!(
            "{method} runner reporting API returned HTTP 401"
        ))));
    }
    if !(200..300).contains(&response.status) {
        return Err(ApiError::Other(failed(&format!(
            "{method} runner reporting API returned HTTP {}",
            response.status
        ))));
    }
    serde_json::from_str(&response.body)
        .map_err(|_| ApiError::Other(failed("invalid runner reporting API response")))
}

fn reset_at_from_response(response: &ForgejoHttpResponse, now_ms: i64) -> Option<String> {
    let retry_epoch = response.retry_after.map(|secs| {
        now_ms
            .div_euclid(1_000)
            .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX))
    });
    let reset_epoch = match (response.rate_limit_reset, retry_epoch) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    reset_epoch.map(format_rfc3339_from_epoch_secs)
}

fn format_rfc3339_from_epoch_secs(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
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
    use super::*;

    #[test]
    fn rfc3339_epoch_round_trip() {
        for epoch_secs in [0, 1_700_000_000, 1_798_761_600, 1_893_456_000] {
            let formatted = format_rfc3339_from_epoch_secs(epoch_secs);
            assert_eq!(parse_rfc3339_ms(&formatted), Some(epoch_secs * 1_000));
        }
    }

    #[test]
    fn cached_token_zeroizes_buffer_and_redacts_debug() {
        let material = format!("fixture-install-token-{}", "zeroize-check");
        let len = material.len();
        let mut cached = CachedGitHubToken {
            app_id: 42,
            token: SecretString::new(material),
            expires_at_ms: 1_000_000,
        };
        assert_eq!(format!("{:?}", cached.token), "\"[REDACTED]\"");
        let ptr = cached.token.0.as_ptr();
        let cap = cached.token.0.capacity();
        assert!(cap >= len);
        cached.token.zeroize();
        assert!(cached.token.0.is_empty());
        // SAFETY: `cached.token.0` is still alive with the same allocation (`cap >= len`),
        // and `zeroize()` initialized all `len` bytes to `0u8` via volatile writes.
        let cleared = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(cleared.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn session_key_hashes_jwt_and_omits_raw_jwt_from_debug() {
        let raw_jwt = format!("header.{}.signature", "caller-identity-payload");
        let key = GitHubAppSessionKey {
            origin: "https://api.github.com".into(),
            installation_id: 7,
            repository: "org/repo".into(),
            jwt_sha256: sha256_hex(raw_jwt.as_bytes()),
            account: AccountId::new("github", "github.com", "99"),
        };
        let rendered = format!("{key:?}");
        assert!(!rendered.contains(&raw_jwt));
        assert!(rendered.contains(&sha256_hex(raw_jwt.as_bytes())));
    }
}
