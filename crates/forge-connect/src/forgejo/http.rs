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

pub struct CurlForgejoTransport {
    token: Option<String>,
}

impl CurlForgejoTransport {
    pub fn new(token: Option<String>) -> Result<Self, TransportError> {
        if token.as_ref().is_some_and(|token| {
            token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
        }) {
            return Err(failed("invalid Forgejo/Gitea access token"));
        }
        Ok(Self { token })
    }
}

impl ForgejoHttpTransport for CurlForgejoTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let authorization = self.token.as_ref().map(|token| format!("token {token}"));
        request(method, url, body, authorization.as_deref())
    }
}

pub(crate) fn request(
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
) -> Result<ForgejoHttpResponse, TransportError> {
    let mut command = build_curl_command(method, url, authorization)?;
    let mut child = command
        .spawn()
        .map_err(|_| failed("could not start curl"))?;
    let config_result = write_curl_config(&mut child, authorization, body);
    let output = child
        .wait_with_output()
        .map_err(|_| failed("could not wait for curl"))?;
    finish_curl_output(output.status, &output.stdout, config_result)
}

pub(crate) fn request_dispatched(
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
    dispatch: &crate::action::Dispatch<'_>,
) -> Result<ForgejoHttpResponse, TransportError> {
    let mut command = build_curl_command(method, url, authorization)?;
    let mut child =
        dispatch.start(|| command.spawn().map_err(|_| failed("could not start curl")))?;
    let config_result = write_curl_config(&mut child, authorization, body);
    let (status, stdout) = dispatch.wait_for_child(child)?;
    finish_curl_output(status, &stdout, config_result)
}

fn build_curl_command(
    method: &str,
    url: &str,
    authorization: Option<&str>,
) -> Result<Command, TransportError> {
    if authorization.is_some_and(|header| {
        !header
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')))
    }) {
        return Err(failed("invalid authorization header"));
    }
    let mut command = Command::new("curl");
    command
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
        .env_remove("SSLKEYLOGFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(command)
}

fn write_curl_config(
    child: &mut std::process::Child,
    authorization: Option<&str>,
    body: Option<&Value>,
) -> Result<(), TransportError> {
    let mut config = child
        .stdin
        .take()
        .ok_or_else(|| failed("missing curl stdin"))?;
    let config_error = |_| failed("could not configure curl request");
    if let Some(authorization) = authorization {
        writeln!(config, "header = \"Authorization: {authorization}\"").map_err(config_error)?;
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
}

fn finish_curl_output(
    status: std::process::ExitStatus,
    stdout: &[u8],
    config_result: Result<(), TransportError>,
) -> Result<ForgejoHttpResponse, TransportError> {
    if !status.success() {
        return Err(match status.code() {
            Some(code @ (5 | 6 | 7 | 28 | 52 | 55 | 56)) => {
                TransportError::Offline(format!("curl exit code {code}"))
            }
            Some(code) => failed(&format!("curl exit code {code}")),
            None => failed("curl did not exit normally"),
        });
    }
    config_result?;
    parse_response(stdout)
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
        }
    }
}
