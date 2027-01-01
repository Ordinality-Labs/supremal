use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::model::TransportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoHttpResponse {
    pub status: u16,
    pub body: String,
    pub total_count: Option<u64>,
}

pub trait ForgejoHttpTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ForgejoAuth {
    Token(String),
    Bearer(String),
}

pub struct CurlForgejoTransport {
    auth: Option<ForgejoAuth>,
}

impl CurlForgejoTransport {
    pub fn new(token: Option<String>) -> Result<Self, TransportError> {
        let auth = token
            .map(|token| {
                validate_token(&token)?;
                Ok(ForgejoAuth::Token(token))
            })
            .transpose()?;
        Ok(Self { auth })
    }

    pub fn oauth(token: String) -> Result<Self, TransportError> {
        validate_token(&token)?;
        Ok(Self {
            auth: Some(ForgejoAuth::Bearer(token)),
        })
    }

    fn authorization_header(&self) -> Option<String> {
        self.auth.as_ref().map(|auth| match auth {
            ForgejoAuth::Token(token) => format!("token {token}"),
            ForgejoAuth::Bearer(token) => format!("Bearer {token}"),
        })
    }
}

fn validate_token(token: &str) -> Result<(), TransportError> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
    {
        return Err(failed("invalid Forgejo/Gitea access token"));
    }
    Ok(())
}

impl ForgejoHttpTransport for CurlForgejoTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let authorization = self.authorization_header();
        request(method, url, body, authorization.as_deref())
    }
}

pub(crate) fn request(
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
) -> Result<ForgejoHttpResponse, TransportError> {
    if authorization.is_some_and(|header| {
        !header
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')))
    }) {
        return Err(failed("invalid authorization header"));
    }
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "5",
            "--max-time",
            "30",
            "--include",
            "--suppress-connect-headers",
            "-K",
            "-",
            "--header",
            "Accept: application/json",
            "--request",
        ])
        .arg(method)
        .arg("--url")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("could not start curl"))?;
    let config_result = (|| {
        let mut config = child
            .stdin
            .take()
            .ok_or_else(|| failed("missing curl stdin"))?;
        let config_error = |_| failed("could not configure curl request");
        if let Some(authorization) = authorization {
            writeln!(config, "header = \"Authorization: {authorization}\"")
                .map_err(config_error)?;
        }
        if let Some(body) = body {
            let body = body.to_string().replace('\\', "\\\\").replace('"', "\\\"");
            writeln!(
                config,
                "header = \"Content-Type: application/json\"\ndata-binary = \"{body}\""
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
            Some(code) => failed(&format!("curl exit code {code}")),
            None => failed("curl did not exit normally"),
        });
    }
    config_result?;
    parse_response(&output.stdout)
}

fn parse_response(bytes: &[u8]) -> Result<ForgejoHttpResponse, TransportError> {
    let mut response = std::str::from_utf8(bytes).map_err(|_| failed("non-UTF-8 HTTP response"))?;
    while let Some((header, body)) = response.split_once("\r\n\r\n") {
        let mut lines = header.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| {
                let mut parts = line.split_ascii_whitespace();
                parts.next()?.starts_with("HTTP/").then_some(())?;
                parts
                    .next()?
                    .parse::<u16>()
                    .ok()
                    .filter(|status| (100..600).contains(status))
            })
            .ok_or_else(|| failed("missing HTTP status"))?;
        if status < 200 {
            response = body;
            continue;
        }
        let total_count = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("x-total-count"))
            .and_then(|(_, count)| count.trim().parse().ok());
        return Ok(ForgejoHttpResponse {
            status,
            body: body.to_owned(),
            total_count,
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
    fn parses_final_headers_and_preserves_body() {
        let response = parse_response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nx-Total-Count: 12\r\n\r\n{\"body\":\"hello\"}\n",
        ).expect("final response");
        assert_eq!(response.status, 200);
        assert_eq!(response.total_count, Some(12));
        assert_eq!(response.body, "{\"body\":\"hello\"}\n");
        let empty = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").expect("empty response");
        assert_eq!(empty.status, 204);
        assert!(empty.body.is_empty());
        assert_eq!(empty.total_count, None);
    }

    #[test]
    fn reports_invalid_response_and_rejects_curl_config_injection() {
        assert!(parse_response(b"not HTTP").is_err());
        assert!(parse_response(b"garbage 200\r\n\r\n[]").is_err());
        for token in ["", "abc\nxyz", "abc\"xyz", "abc\\xyz", "abc xyz"] {
            assert!(CurlForgejoTransport::new(Some(token.to_owned())).is_err());
            assert!(CurlForgejoTransport::oauth(token.to_owned()).is_err());
        }
        let pat = CurlForgejoTransport::new(Some("pat-secret".to_owned())).unwrap();
        assert_eq!(
            pat.authorization_header().as_deref(),
            Some("token pat-secret")
        );
        let oauth = CurlForgejoTransport::oauth("oauth-secret".to_owned()).unwrap();
        assert_eq!(
            oauth.authorization_header().as_deref(),
            Some("Bearer oauth-secret")
        );
        let anon = CurlForgejoTransport::new(None).unwrap();
        assert_eq!(anon.authorization_header(), None);
    }
}
