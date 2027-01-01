use std::io::Write;
use std::process::{Command, Stdio};

use crate::TransportError;
use crate::auth::SecretString;
use crate::endpoints::EndpointRecorder;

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
        EndpointRecorder::from_env().record_url(
            "https://login.microsoftonline.com/oauth2/v2.0/token",
            "azure_cli_auth",
        );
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
    endpoints: EndpointRecorder,
}

impl Default for CurlAzureTransport {
    fn default() -> Self {
        Self::new(AzCliTokenProvider)
    }
}

impl<P: AzureTokenProvider> CurlAzureTransport<P> {
    pub fn new(credentials: P) -> Self {
        Self {
            credentials,
            endpoints: EndpointRecorder::from_env(),
        }
    }

    pub fn with_endpoint_recorder(mut self, endpoints: EndpointRecorder) -> Self {
        self.endpoints = endpoints;
        self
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
        self.endpoints.record_url(url, "azure_devops_api");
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
        let mut continuation = None;
        let mut retry_after_seconds = None;
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            if name.eq_ignore_ascii_case("x-ms-continuationtoken") {
                continuation = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("Retry-After") {
                retry_after_seconds = value.trim().parse().ok();
            }
        }
        return Ok(AzureHttpResponse {
            status,
            body: body.to_owned(),
            continuation,
            retry_after_seconds,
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
