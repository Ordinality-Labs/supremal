use std::process::{Command, Stdio};

use serde_json::Value;

use crate::TransportError;
use crate::auth::SecretString;
use crate::https::{self, CurlAuth, HardenedHttpRequest};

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

    fn post(&mut self, url: &str, body: &Value) -> Result<AzureHttpResponse, TransportError> {
        let _ = (url, body);
        Err(failed(
            "Azure DevOps transport does not support POST requests",
        ))
    }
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

    fn send(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<AzureHttpResponse, TransportError> {
        if !url.starts_with("https://dev.azure.com/") {
            return Err(failed("expected an Azure DevOps Services URL"));
        }
        let credential = self
            .credentials
            .token()
            .map_err(|_| failed("Azure DevOps credential unavailable; check az login"))?;
        let auth = match &credential {
            AzureCredential::Bearer(token) => {
                if !https::valid_token(token.expose_secret()) {
                    return Err(failed("invalid Azure DevOps token"));
                }
                CurlAuth::Bearer(token.expose_secret())
            }
            AzureCredential::Pat(token) => {
                if !https::valid_token(token.expose_secret()) {
                    return Err(failed("invalid Azure DevOps token"));
                }
                CurlAuth::BasicPassword(token.expose_secret())
            }
        };
        let response = https::request(HardenedHttpRequest {
            method,
            url,
            auth,
            extra_headers: &["X-TFS-FedAuthRedirect: Suppress"],
            body,
        })
        .map_err(|err| match err {
            TransportError::Offline(_) => {
                TransportError::Offline("Azure DevOps could not be reached".to_owned())
            }
            TransportError::Failed(msg) if msg.contains("request credential") => {
                failed("Azure DevOps response contained the request credential")
            }
            TransportError::Failed(_) => failed("Azure DevOps HTTP request failed"),
        })?;
        Ok(AzureHttpResponse {
            status: response.status,
            continuation: response.header("x-ms-continuationtoken").map(str::to_owned),
            retry_after_seconds: response
                .header("retry-after")
                .and_then(|value| value.parse().ok()),
            body: response.body,
        })
    }
}

impl<P: AzureTokenProvider> AzureHttpTransport for CurlAzureTransport<P> {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError> {
        self.send("GET", url, None)
    }

    fn post(&mut self, url: &str, body: &Value) -> Result<AzureHttpResponse, TransportError> {
        self.send("POST", url, Some(body))
    }
}

fn valid_token(token: &str) -> bool {
    https::valid_token(token)
}

#[cfg(test)]
fn parse_response(bytes: &[u8]) -> Result<AzureHttpResponse, TransportError> {
    let response = https::parse_response(bytes)?;
    Ok(AzureHttpResponse {
        status: response.status,
        continuation: response.header("x-ms-continuationtoken").map(str::to_owned),
        retry_after_seconds: response
            .header("retry-after")
            .and_then(|value| value.parse().ok()),
        body: response.body,
    })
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
        let response = parse_response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 429\r\nX-MS-ContinuationToken: a+/=\r\nretry-after: 17\r\n\r\n{}",
        )
        .ok()
        .unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.continuation.as_deref(), Some("a+/="));
        assert_eq!(response.retry_after_seconds, Some(17));
        assert_eq!(response.body, "{}");
        assert!(parse_response(b"not HTTP").is_err());
    }
}
