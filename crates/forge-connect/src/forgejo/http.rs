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
    if authorization.is_some_and(|header| {
        !header
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')))
    }) {
        return Err(failed("invalid authorization header"));
    }
    let proto = validated_proto(url, authorization.is_some())?;
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--proto",
            proto,
            "--connect-timeout",
            "5",
            "--max-time",
            "30",
            "--max-filesize",
            "16777216",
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
    let response = parse_response(&output.stdout)?;
    reject_echoed_credential(&response, authorization)?;
    Ok(response)
}

fn validated_proto(url: &str, authenticated: bool) -> Result<&'static str, TransportError> {
    if authenticated {
        if !url.starts_with("https://") {
            return Err(failed(
                "authenticated Forgejo/Gitea requests require an https:// URL",
            ));
        }
        Ok("=https")
    } else if url.starts_with("https://") || url.starts_with("http://") {
        Ok("=http,https")
    } else {
        Err(failed("expected an http:// or https:// Forgejo/Gitea URL"))
    }
}

fn credential_secret(authorization: &str) -> Option<&str> {
    let secret = authorization
        .split_once(|c: char| c.is_ascii_whitespace())
        .map_or(authorization, |(_, rest)| rest.trim());
    (!secret.is_empty()).then_some(secret)
}

fn reject_echoed_credential(
    response: &ForgejoHttpResponse,
    authorization: Option<&str>,
) -> Result<(), TransportError> {
    if let Some(secret) = authorization.and_then(credential_secret)
        && response.body.contains(secret)
    {
        return Err(failed(
            "Forgejo/Gitea response contained the request credential",
        ));
    }
    Ok(())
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

    #[test]
    fn enforces_https_for_authenticated_requests_and_rejects_echoed_tokens() {
        let cred = format!("sample-{}", "forgejo-99");
        let mut authed = CurlForgejoTransport::new(Some(cred.clone())).unwrap();
        assert!(
            authed
                .request("GET", "http://forgejo.example/api/v1/version", None)
                .is_err()
        );
        assert_eq!(
            validated_proto("https://forgejo.example/api/v1/version", true).unwrap(),
            "=https"
        );
        assert_eq!(
            validated_proto("http://forgejo.local/api/v1/version", false).unwrap(),
            "=http,https"
        );
        assert!(validated_proto("file:///etc/passwd", false).is_err());

        let echoed = ForgejoHttpResponse {
            status: 200,
            body: format!("leaked {cred} in response"),
            total_count: None,
        };
        assert!(reject_echoed_credential(&echoed, Some(&format!("token {cred}"))).is_err());
        assert!(reject_echoed_credential(&echoed, None).is_ok());
    }

    #[test]
    fn allows_unauthenticated_local_http_reads() {
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
            );
        });
        let mut transport = CurlForgejoTransport::new(None).unwrap();
        let response = transport
            .request("GET", &format!("http://{addr}/api/v1/version"), None)
            .unwrap();
        server.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "[]");
    }
}
