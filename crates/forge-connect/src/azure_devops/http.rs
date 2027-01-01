use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::TransportError;
use crate::auth::SecretString;
use crate::support::parse_rate_limit_headers;

const AZURE_DEVOPS_RESOURCE: &str = "499b84ac-1321-427f-aa17-267ca6975798";
const TOKEN_REFRESH_MARGIN_SECS: i64 = 300;
const FALLBACK_TOKEN_TTL_SECS: u64 = 300;

pub trait AzureTokenProvider {
    fn token(&mut self) -> Result<AzureCredential, TransportError>;
}

#[derive(Clone)]
pub enum AzureCredential {
    Bearer(SecretString),
    Pat(SecretString),
}

impl AzureTokenProvider for AzureCredential {
    fn token(&mut self) -> Result<AzureCredential, TransportError> {
        Ok(self.clone())
    }
}

struct CachedAzToken {
    credential: AzureCredential,
    refresh_at: Instant,
}

#[derive(Default)]
pub struct AzCliTokenProvider {
    cached: Option<CachedAzToken>,
}

impl AzCliTokenProvider {
    pub fn new() -> Self {
        Self::default()
    }

    fn token_with(
        &mut self,
        now_epoch_secs: i64,
        now_instant: Instant,
        run: impl FnOnce(&[&str]) -> Option<Vec<u8>>,
    ) -> Result<AzureCredential, TransportError> {
        if let Some(cached) = &self.cached
            && now_instant < cached.refresh_at
        {
            return Ok(cached.credential.clone());
        }
        let (credential, expires_on) = az_token(run)?;
        let ttl_secs = match expires_on {
            Some(expiry) => {
                let remaining = expiry
                    .saturating_sub(now_epoch_secs)
                    .saturating_sub(TOKEN_REFRESH_MARGIN_SECS);
                u64::try_from(remaining).ok().filter(|secs| *secs > 0)
            }
            None => Some(FALLBACK_TOKEN_TTL_SECS),
        };
        if let Some(ttl_secs) = ttl_secs
            && let Some(refresh_at) = now_instant.checked_add(Duration::from_secs(ttl_secs))
        {
            self.cached = Some(CachedAzToken {
                credential: credential.clone(),
                refresh_at,
            });
        } else {
            self.cached = None;
        }
        Ok(credential)
    }
}

impl AzureTokenProvider for AzCliTokenProvider {
    #[allow(
        clippy::disallowed_methods,
        reason = "compare Azure CLI expires_on Unix timestamp against wall clock when caching tokens"
    )]
    fn token(&mut self) -> Result<AzureCredential, TransportError> {
        let executable = if cfg!(windows) { "az.cmd" } else { "az" };
        let now_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        self.token_with(now_epoch_secs, Instant::now(), |args| {
            Command::new(executable)
                .args(args)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| output.stdout)
        })
    }
}

fn az_token(
    run: impl FnOnce(&[&str]) -> Option<Vec<u8>>,
) -> Result<(AzureCredential, Option<i64>), TransportError> {
    let output = run(&[
        "account",
        "get-access-token",
        "--resource",
        AZURE_DEVOPS_RESOURCE,
        "--output",
        "json",
        "--only-show-errors",
    ])
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .ok_or_else(|| failed("Azure CLI login unavailable; install az or run az login again"))?;
    let parsed: Value = serde_json::from_str(&output)
        .map_err(|_| failed("Azure CLI did not return a valid Azure DevOps token"))?;
    let token = parsed["accessToken"]
        .as_str()
        .map(str::trim)
        .unwrap_or_default();
    if !valid_token(token) {
        return Err(failed(
            "Azure CLI did not return a valid Azure DevOps token",
        ));
    }
    let expires_on = parsed["expires_on"].as_i64().or_else(|| {
        parsed["expires_on"]
            .as_str()
            .and_then(|s| s.trim().parse::<i64>().ok())
    });
    Ok((
        AzureCredential::Bearer(SecretString::new(token.to_owned())),
        expires_on,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureHttpResponse {
    pub status: u16,
    pub body: String,
    pub continuation: Option<String>,
    pub retry_after_seconds: Option<u64>,
    pub rate_limit_reset_at: Option<String>,
    pub rate_limit_remaining: Option<u32>,
}

pub trait AzureHttpTransport {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError>;
}

pub struct CurlAzureTransport<P = AzCliTokenProvider> {
    credentials: P,
}

impl Default for CurlAzureTransport {
    fn default() -> Self {
        Self::new(AzCliTokenProvider::new())
    }
}

impl<P: AzureTokenProvider> CurlAzureTransport<P> {
    pub fn new(credentials: P) -> Self {
        Self { credentials }
    }
}

impl<P: AzureTokenProvider> AzureHttpTransport for CurlAzureTransport<P> {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError> {
        if !url.starts_with("https://dev.azure.com/") {
            return Err(failed("expected an Azure DevOps Services URL"));
        }
        let credential = self.credentials.token().map_err(|err| match err {
            TransportError::Offline(_) => {
                TransportError::Offline("Azure DevOps could not be reached".to_owned())
            }
            TransportError::Failed(_) => {
                failed("Azure DevOps credential unavailable; check az login")
            }
        })?;
        let (secret, basic) = match &credential {
            AzureCredential::Bearer(token) => (token.expose_secret(), false),
            AzureCredential::Pat(token) => (token.expose_secret(), true),
        };
        if !valid_token(secret) {
            return Err(failed("invalid Azure DevOps token"));
        }
        let mut child = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--proto",
                "=https",
                "--globoff",
                "--connect-timeout",
                "5",
                "--max-time",
                "30",
                "--max-filesize",
                "16777216",
                "--include",
                "--suppress-connect-headers",
                "--header",
                "Accept: application/json",
                "--header",
                "X-TFS-FedAuthRedirect: Suppress",
                "--config",
                "-",
                "--url",
                url,
            ])
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| failed("could not start curl"))?;
        let config = if basic {
            format!("user = \":{secret}\"\n")
        } else {
            format!("header = \"Authorization: Bearer {secret}\"\n")
        };
        let configured = child
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(config.as_bytes()).is_ok());
        let output = child
            .wait_with_output()
            .map_err(|_| failed("could not wait for curl"))?;
        if !output.status.success() {
            return Err(match output.status.code() {
                Some(5 | 6 | 7 | 28 | 52 | 55 | 56) => {
                    TransportError::Offline("Azure DevOps could not be reached".to_owned())
                }
                _ => failed("Azure DevOps HTTP request failed"),
            });
        }
        if !configured {
            return Err(failed("could not configure Azure DevOps HTTP request"));
        }
        let response = parse_response(&output.stdout)?;
        if response.body.contains(secret)
            || response
                .continuation
                .as_ref()
                .is_some_and(|c| c.contains(secret))
        {
            return Err(failed(
                "Azure DevOps response contained the request credential",
            ));
        }
        Ok(response)
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

fn parse_response(bytes: &[u8]) -> Result<AzureHttpResponse, TransportError> {
    let mut response = std::str::from_utf8(bytes).map_err(|_| failed("invalid HTTP response"))?;
    while let Some((headers, body)) = response.split_once("\r\n\r\n") {
        let mut lines = headers.lines();
        let status: u16 = lines
            .next()
            .filter(|line| line.starts_with("HTTP/"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| failed("invalid HTTP status"))?;
        if (100..200).contains(&status) {
            response = body;
            continue;
        }
        let headers: Vec<(&str, &str)> = lines.filter_map(|line| line.split_once(':')).collect();
        let mut continuation = None;
        for &(name, value) in &headers {
            if name.eq_ignore_ascii_case("x-ms-continuationtoken") {
                continuation = Some(value.trim().to_owned());
            }
        }
        let rate_limit = parse_rate_limit_headers(headers);
        return Ok(AzureHttpResponse {
            status,
            body: body.to_owned(),
            continuation,
            retry_after_seconds: rate_limit.retry_after_seconds,
            rate_limit_reset_at: rate_limit.reset_at,
            rate_limit_remaining: rate_limit.remaining,
        });
    }
    Err(failed("missing HTTP response headers"))
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_cli_login_with_the_azure_devops_audience_and_caches_until_near_expiry() {
        let mut provider = AzCliTokenProvider::new();
        let start = Instant::now();
        let mut spawns = 0usize;

        let first = provider
            .token_with(1_000, start, |args| {
                spawns += 1;
                assert_eq!(
                    args,
                    [
                        "account",
                        "get-access-token",
                        "--resource",
                        AZURE_DEVOPS_RESOURCE,
                        "--output",
                        "json",
                        "--only-show-errors",
                    ]
                );
                Some(br#"{"accessToken":"mock-token-1","expires_on":2000}"#.to_vec())
            })
            .expect("initial token");
        assert!(
            matches!(first, AzureCredential::Bearer(token) if token.expose_secret() == "mock-token-1")
        );
        assert_eq!(spawns, 1);

        // Reuse cached token well before the 300s refresh margin (2000 - 1000 - 300 = 700s TTL).
        let cached = provider
            .token_with(1_200, start + Duration::from_secs(200), |_| {
                spawns += 1;
                panic!("cached token should be reused without spawning az");
            })
            .expect("cached token");
        assert!(
            matches!(cached, AzureCredential::Bearer(token) if token.expose_secret() == "mock-token-1")
        );
        assert_eq!(spawns, 1);

        // Once near expiry (>= 700s elapsed), re-invoke az and refresh.
        let refreshed = provider
            .token_with(1_705, start + Duration::from_secs(705), |_| {
                spawns += 1;
                Some(br#"{"accessToken":"mock-token-2","expires_on":3600}"#.to_vec())
            })
            .expect("refreshed token");
        assert!(
            matches!(refreshed, AzureCredential::Bearer(token) if token.expose_secret() == "mock-token-2")
        );
        assert_eq!(spawns, 2);

        for output in [
            None,
            Some(vec![]),
            Some(b"not-json".to_vec()),
            Some(br#"{"accessToken":"invalid\noutput"}"#.to_vec()),
        ] {
            assert!(az_token(|_| output).is_err());
        }
    }

    #[test]
    fn preserves_offline_token_errors_without_leaking_secrets() {
        struct OfflineTokens;
        impl AzureTokenProvider for OfflineTokens {
            fn token(&mut self) -> Result<AzureCredential, TransportError> {
                Err(TransportError::Offline("secret-token-value".to_owned()))
            }
        }
        let mut transport = CurlAzureTransport::new(OfflineTokens);
        let err = transport
            .get("https://dev.azure.com/acme/_apis/connectionData?api-version=7.1-preview.1")
            .unwrap_err();
        assert!(matches!(err, TransportError::Offline(msg) if !msg.contains("secret-token-value")));
    }

    #[test]
    fn reads_final_headers_case_insensitively() {
        let response = parse_response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 429\r\nX-MS-ContinuationToken: a+/=\r\nretry-after: 17\r\nRateLimit-Remaining: 2\r\n\r\n{}",
        )
        .ok()
        .unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.continuation.as_deref(), Some("a+/="));
        assert_eq!(response.retry_after_seconds, Some(17));
        assert_eq!(response.rate_limit_remaining, Some(2));
        assert_eq!(response.rate_limit_reset_at, None);
        assert_eq!(response.body, "{}");
        assert!(parse_response(b"not HTTP").is_err());
    }
}
