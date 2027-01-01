use std::io::Write;
use std::process::{Command, Stdio};

use crate::TransportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabHttpResponse {
    pub status: u16,
    pub body: String,
    // The empty header marks the final page; absence is not the same thing.
    pub next_page: Option<String>,
    pub location: Option<String>,
}

pub trait GitLabHttpTransport {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError>;
}

pub struct CurlGitLabTransport {
    token: Option<String>,
}

impl CurlGitLabTransport {
    pub fn new(token: Option<String>) -> Result<Self, TransportError> {
        if token.as_ref().is_some_and(|token| {
            token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
        }) {
            return Err(failed("invalid GitLab access token"));
        }
        Ok(Self { token })
    }
}

impl GitLabHttpTransport for CurlGitLabTransport {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError> {
        let proto = validated_proto(url, self.token.is_some())?;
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
                "--url",
            ])
            .arg(url)
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| failed("could not start curl"))?;
        let config = (|| {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| failed("missing curl stdin"))?;
            if let Some(token) = &self.token {
                writeln!(stdin, "header = \"Authorization: Bearer {token}\"")
                    .map_err(|_| failed("could not configure curl request"))?;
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
        config?;
        let response = parse_response(&output.stdout)?;
        reject_echoed_token(&response, self.token.as_deref())?;
        Ok(response)
    }
}

fn validated_proto(url: &str, authenticated: bool) -> Result<&'static str, TransportError> {
    if authenticated {
        if !url.starts_with("https://") {
            return Err(failed(
                "authenticated GitLab requests require an https:// URL",
            ));
        }
        Ok("=https")
    } else if url.starts_with("https://") || url.starts_with("http://") {
        Ok("=http,https")
    } else {
        Err(failed("expected an http:// or https:// GitLab URL"))
    }
}

fn reject_echoed_token(
    response: &GitLabHttpResponse,
    token: Option<&str>,
) -> Result<(), TransportError> {
    if let Some(token) = token
        && (response.body.contains(token)
            || response
                .next_page
                .as_deref()
                .is_some_and(|value| value.contains(token))
            || response
                .location
                .as_deref()
                .is_some_and(|value| value.contains(token)))
    {
        return Err(failed("GitLab response contained the request credential"));
    }
    Ok(())
}

fn parse_response(bytes: &[u8]) -> Result<GitLabHttpResponse, TransportError> {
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
                    .filter(|n| (100..600).contains(n))
            })
            .ok_or_else(|| failed("missing HTTP status"))?;
        if status < 200 {
            response = body;
            continue;
        }
        let mut next_page = None;
        let mut location = None;
        let mut link_page = None;
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            if name.eq_ignore_ascii_case("x-next-page") {
                next_page = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("location") {
                location = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("link") {
                link_page = link_page.or_else(|| next_link_page(value));
            }
        }
        return Ok(GitLabHttpResponse {
            status,
            body: body.to_owned(),
            next_page: next_page.or(link_page),
            location,
        });
    }
    Err(failed("missing HTTP response headers"))
}

fn next_link_page(header: &str) -> Option<String> {
    header.split(',').find_map(|link| {
        let (target, attributes) = link.trim().strip_prefix('<')?.split_once('>')?;
        if !attributes
            .split(';')
            .any(|part| matches!(part.trim(), "rel=\"next\"" | "rel=next"))
        {
            return None;
        }
        target
            .split_once('?')?
            .1
            .split('&')
            .find_map(|parameter| parameter.strip_prefix("page="))
            .map(str::to_owned)
    })
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_final_headers_without_losing_the_body() {
        let response = parse_response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nx-Next-Page: 2\r\n\r\n[{}]",
        )
        .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.next_page.as_deref(), Some("2"));
        assert_eq!(response.body, "[{}]");
        let empty = parse_response(b"HTTP/2 200\r\nX-Next-Page: \r\n\r\n[]").unwrap();
        assert_eq!(empty.next_page.as_deref(), Some(""));
        let linked = parse_response(
            b"HTTP/2 200\r\nLink: <https://host/path?page=2&per_page=100>; rel=\"next\", <https://host/path?page=3>; rel=\"last\"\r\n\r\n[{}]",
        ).unwrap();
        assert_eq!(linked.next_page.as_deref(), Some("2"));
        assert!(parse_response(b"unframed body").is_err());
        assert!(CurlGitLabTransport::new(Some("token\nurl = bad".into())).is_err());
    }

    #[test]
    fn enforces_https_for_authenticated_requests_and_rejects_echoed_tokens() {
        let mut authed = CurlGitLabTransport::new(Some(format!("sample-{}", "cred-42"))).unwrap();
        assert!(authed.get("http://gitlab.example/api/v4/projects").is_err());
        assert_eq!(
            validated_proto("https://gitlab.example/api/v4/projects", true).unwrap(),
            "=https"
        );
        assert_eq!(
            validated_proto("http://gitlab.local/api/v4/projects", false).unwrap(),
            "=http,https"
        );
        assert!(validated_proto("file:///etc/passwd", false).is_err());

        let echoed = GitLabHttpResponse {
            status: 200,
            body: format!("echoed sample-{}", "cred-42"),
            next_page: None,
            location: None,
        };
        assert!(reject_echoed_token(&echoed, Some(&format!("sample-{}", "cred-42"))).is_err());
        let echoed_header = GitLabHttpResponse {
            status: 302,
            body: "{}".to_owned(),
            next_page: None,
            location: Some(format!("https://gitlab.example/?t=sample-{}", "cred-42")),
        };
        assert!(
            reject_echoed_token(&echoed_header, Some(&format!("sample-{}", "cred-42"))).is_err()
        );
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
        let mut transport = CurlGitLabTransport::new(None).unwrap();
        let response = transport
            .get(&format!("http://{addr}/api/v4/projects"))
            .unwrap();
        server.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "[]");
    }
}
