//! Shared minimal HTTP transport and URL encoding helpers for forge-connect.

use std::fmt::Write as _;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::model::TransportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub total_count: Option<u64>,
}

pub(crate) fn request(
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
) -> Result<HttpResponse, TransportError> {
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

pub(crate) fn parse_response(bytes: &[u8]) -> Result<HttpResponse, TransportError> {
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
        return Ok(HttpResponse {
            status,
            body: body.to_owned(),
            total_count,
        });
    }
    Err(failed("missing HTTP response headers"))
}

pub(crate) fn percent_encode_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

pub(crate) fn valid_repository(repository: &str) -> bool {
    let Some((owner, name)) = repository.split_once('/') else {
        return false;
    };
    (1..=40).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}
