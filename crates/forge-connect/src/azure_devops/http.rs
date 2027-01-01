use std::process::{Command, Stdio};

use crate::TransportError;
use crate::auth::SecretString;
use crate::http::{self, HttpRequest, HttpResponse};

const AZURE_DEVOPS_RESOURCE: &str = "499b84ac-1321-427f-aa17-267ca6975798";

pub trait AzureTokenProvider {
    fn token(&mut self) -> Result<AzureCredential, TransportError>;
}

pub enum AzureCredential {
    Bearer(SecretString),
    Pat(SecretString),
}

impl AzureTokenProvider for AzureCredential {
    fn token(&mut self) -> Result<AzureCredential, TransportError> {
        Ok(match self {
            Self::Bearer(value) => Self::Bearer(value.clone()),
            Self::Pat(value) => Self::Pat(value.clone()),
        })
    }
}

pub struct AzCliTokenProvider;

impl AzureTokenProvider for AzCliTokenProvider {
    fn token(&mut self) -> Result<AzureCredential, TransportError> {
        let executable = if cfg!(windows) { "az.cmd" } else { "az" };
        az_token(|args| {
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
) -> Result<AzureCredential, TransportError> {
    let output = run(&[
        "account",
        "get-access-token",
        "--resource",
        AZURE_DEVOPS_RESOURCE,
        "--query",
        "accessToken",
        "--output",
        "tsv",
        "--only-show-errors",
    ])
    .and_then(|bytes| String::from_utf8(bytes).ok())
    .ok_or_else(|| failed("Azure CLI login unavailable; install az or run az login again"))?;
    let token = output.trim();
    if !valid_token(token) {
        return Err(failed(
            "Azure CLI did not return a valid Azure DevOps token",
        ));
    }
    Ok(AzureCredential::Bearer(SecretString::new(token.to_owned())))
}

pub struct AzureHttpResponse {
    pub status: u16,
    pub body: String,
    pub continuation: Option<String>,
    pub retry_after_seconds: Option<u64>,
}

pub trait AzureHttpTransport {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError>;
}

pub struct CurlAzureTransport<P = AzCliTokenProvider> {
    credentials: P,
}

impl Default for CurlAzureTransport {
    fn default() -> Self {
        Self::new(AzCliTokenProvider)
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
        let credential = self
            .credentials
            .token()
            .map_err(|_| failed("Azure DevOps credential unavailable; check az login"))?;
        let (secret, basic) = match &credential {
            AzureCredential::Bearer(token) => (token.expose_secret(), false),
            AzureCredential::Pat(token) => (token.expose_secret(), true),
        };
        if !valid_token(secret) {
            return Err(failed("invalid Azure DevOps token"));
        }
        let mut request = HttpRequest::new("GET", url)
            .header("Accept", "application/json")
            .header("X-TFS-FedAuthRedirect", "Suppress");
        if basic {
            request = request.basic_auth_user(format!(":{secret}"));
        } else {
            request = request.secret_header("Authorization", format!("Bearer {secret}"));
        }
        let raw = http::send(&request)?;
        let response = from_http_response(raw);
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

fn from_http_response(response: HttpResponse) -> AzureHttpResponse {
    let continuation = response
        .header_values("x-ms-continuationtoken")
        .last()
        .map(str::to_owned);
    let retry_after_seconds = response
        .header_values("retry-after")
        .last()
        .and_then(|value| value.parse().ok());
    AzureHttpResponse {
        status: response.status,
        body: response.body,
        continuation,
        retry_after_seconds,
    }
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_cli_login_with_the_azure_devops_audience() {
        let credential = az_token(|args| {
            assert_eq!(
                &args[..4],
                [
                    "account",
                    "get-access-token",
                    "--resource",
                    AZURE_DEVOPS_RESOURCE
                ]
            );
            assert_eq!(
                &args[4..],
                [
                    "--query",
                    "accessToken",
                    "--output",
                    "tsv",
                    "--only-show-errors"
                ]
            );
            Some(b"mock-token\r\n".to_vec())
        })
        .ok();
        assert!(
            matches!(credential, Some(AzureCredential::Bearer(token)) if token.expose_secret() == "mock-token")
        );
        for output in [None, Some(vec![]), Some(b"invalid\noutput".to_vec())] {
            assert!(az_token(|_| output).is_err());
        }
    }

    #[test]
    fn reads_final_headers_case_insensitively() {
        let response = from_http_response(
            http::parse_response(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 429\r\nX-MS-ContinuationToken: a+/=\r\nretry-after: 17\r\n\r\n{}",
            )
            .ok()
            .unwrap(),
        );
        assert_eq!(response.status, 429);
        assert_eq!(response.continuation.as_deref(), Some("a+/="));
        assert_eq!(response.retry_after_seconds, Some(17));
        assert_eq!(response.body, "{}");
        assert!(http::parse_response(b"not HTTP").is_err());
    }
}
