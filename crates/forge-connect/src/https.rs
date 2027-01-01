//! Shared hardened HTTPS `curl` transport helper.
//!
//! Enforces HTTPS-only requests (`--proto =https`), bounded responses
//! (`--max-filesize 16777216`), `SSLKEYLOGFILE` scrubbing, curl config
//! injection checks, and response credential-echo rejection.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::TransportError;

pub(crate) const MAX_RESPONSE_BYTES: &str = "16777216";

pub(crate) enum CurlAuth<'a> {
    /// `Authorization: Bearer <token>`
    Bearer(&'a str),
    /// HTTP Basic auth with empty username (`:<pat>`)
    BasicPassword(&'a str),
    /// Full `Authorization` header value (for example `Bearer <token>` or `token <token>`).
    AuthorizationHeader(&'a str),
}

impl<'a> CurlAuth<'a> {
    fn secret_value(&self) -> &'a str {
        match self {
            Self::Bearer(token) | Self::BasicPassword(token) => token,
            Self::AuthorizationHeader(header) => header
                .split_once(' ')
                .map(|(_, secret)| secret.trim())
                .unwrap_or(header),
        }
    }

    fn curl_config_line(&self) -> Result<String, TransportError> {
        match self {
            Self::Bearer(token) => {
                if !valid_token(token) {
                    return Err(failed("invalid bearer credential"));
                }
                Ok(format!("header = \"Authorization: Bearer {token}\"\n"))
            }
            Self::BasicPassword(pat) => {
                if !valid_token(pat) {
                    return Err(failed("invalid basic credential"));
                }
                Ok(format!("user = \":{pat}\"\n"))
            }
            Self::AuthorizationHeader(header) => {
                if header.is_empty()
                    || !header
                        .bytes()
                        .all(|b| b == b' ' || (b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')))
                    || self.secret_value().is_empty()
                {
                    return Err(failed("invalid authorization header"));
                }
                Ok(format!("header = \"Authorization: {header}\"\n"))
            }
        }
    }
}

pub(crate) struct HardenedHttpRequest<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub auth: CurlAuth<'a>,
    pub extra_headers: &'a [&'a str],
    pub body: Option<&'a Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HardenedHttpResponse {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

impl HardenedHttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub(crate) fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

pub(crate) fn request(
    req: HardenedHttpRequest<'_>,
) -> Result<HardenedHttpResponse, TransportError> {
    if !req.url.starts_with("https://") {
        return Err(failed("HTTPS is required for hardened transport requests"));
    }
    if req.method.is_empty() || !req.method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(failed("invalid HTTP method"));
    }
    let auth_line = req.auth.curl_config_line()?;
    let secret = req.auth.secret_value();
    let args = build_curl_args(req.method, req.url, req.extra_headers);

    let mut child = Command::new("curl")
        .args(&args)
        .env_remove("SSLKEYLOGFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("could not start curl"))?;

    let config_result = (|| {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| failed("missing curl stdin"))?;
        let config_error = |_| failed("could not configure hardened HTTPS request");
        stdin
            .write_all(auth_line.as_bytes())
            .map_err(config_error)?;
        if let Some(body) = req.body {
            let escaped = body.to_string().replace('\\', "\\\\").replace('"', "\\\"");
            writeln!(
                stdin,
                "header = \"Content-Type: application/json\"\ndata-binary = \"{escaped}\""
            )
            .map_err(config_error)?;
        }
        Ok(())
    })();

    let output = child
        .wait_with_output()
        .map_err(|_| failed("could not wait for curl"))?;
    if !output.status.success() {
        return Err(match output.status.code() {
            Some(code @ (5 | 6 | 7 | 28 | 52 | 55 | 56)) => {
                TransportError::Offline(format!("curl exit code {code}"))
            }
            Some(code) => failed(&format!("HTTPS request failed (curl exit code {code})")),
            None => failed("HTTPS request did not exit normally"),
        });
    }
    config_result?;
    let response = parse_response(&output.stdout)?;
    reject_credential_echo(&response, secret)?;
    Ok(response)
}

fn build_curl_args<'a>(
    method: &'a str,
    url: &'a str,
    extra_headers: &'a [&'a str],
) -> Vec<&'a str> {
    let mut args = vec![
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
        MAX_RESPONSE_BYTES,
        "--include",
        "--suppress-connect-headers",
        "--header",
        "Accept: application/json",
    ];
    for header in extra_headers {
        args.push("--header");
        args.push(header);
    }
    args.extend(["--request", method, "--config", "-", "--url", url]);
    args
}

pub(crate) fn parse_response(bytes: &[u8]) -> Result<HardenedHttpResponse, TransportError> {
    let mut response = std::str::from_utf8(bytes).map_err(|_| failed("invalid HTTP response"))?;
    while let Some((header_block, body)) = response.split_once("\r\n\r\n") {
        let mut lines = header_block.lines();
        let status: u16 = lines
            .next()
            .filter(|line| line.starts_with("HTTP/"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .filter(|code| (100..600).contains(code))
            .ok_or_else(|| failed("invalid HTTP status"))?;
        if (100..200).contains(&status) {
            response = body;
            continue;
        }
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect();
        return Ok(HardenedHttpResponse {
            status,
            body: body.to_owned(),
            headers,
        });
    }
    Err(failed("missing HTTP response headers"))
}

fn reject_credential_echo(
    response: &HardenedHttpResponse,
    secret: &str,
) -> Result<(), TransportError> {
    if !secret.is_empty()
        && (response.body.contains(secret)
            || response
                .headers
                .iter()
                .any(|(_, value)| value.contains(secret)))
    {
        return Err(failed("HTTP response contained the request credential"));
    }
    Ok(())
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plain_http_urls_and_config_injection() {
        let err = request(HardenedHttpRequest {
            method: "GET",
            url: "http://forge.example/api",
            auth: CurlAuth::Bearer("synthetic-value"),
            extra_headers: &[],
            body: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("HTTPS is required"));

        for bad in ["", "tok\nen", "tok\"en", "tok\\en"] {
            assert!(CurlAuth::Bearer(bad).curl_config_line().is_err());
            assert!(CurlAuth::BasicPassword(bad).curl_config_line().is_err());
        }
        assert!(
            CurlAuth::AuthorizationHeader("Bearer ")
                .curl_config_line()
                .is_err()
        );
    }

    #[test]
    fn builds_hardened_curl_arguments() {
        let args = build_curl_args(
            "POST",
            "https://dev.azure.com/org/proj",
            &["X-TFS-FedAuthRedirect: Suppress"],
        );
        assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
        assert!(args.windows(2).any(|w| w == ["--max-filesize", "16777216"]));
        assert!(args.contains(&"--disable"));
        assert!(args.contains(&"--globoff"));
        assert!(args.windows(2).any(|w| w == ["--request", "POST"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--header", "X-TFS-FedAuthRedirect: Suppress"])
        );
    }

    #[test]
    fn rejects_credential_echo_in_body_or_headers() {
        let tok = format!("tok-{}-echo", 42);
        let body_echo = HardenedHttpResponse {
            status: 200,
            body: format!("{{\"leaked\":\"{tok}\"}}"),
            headers: vec![],
        };
        assert!(reject_credential_echo(&body_echo, &tok).is_err());

        let header_echo = HardenedHttpResponse {
            status: 200,
            body: "{}".to_owned(),
            headers: vec![("x-debug".to_owned(), tok.clone())],
        };
        assert!(reject_credential_echo(&header_echo, &tok).is_err());

        let clean = HardenedHttpResponse {
            status: 200,
            body: "{}".to_owned(),
            headers: vec![("x-request-id".to_owned(), "req-1".to_owned())],
        };
        assert!(reject_credential_echo(&clean, &tok).is_ok());
    }
}
