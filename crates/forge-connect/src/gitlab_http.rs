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

    fn build_request_command(
        &self,
        program: &str,
        url: &str,
    ) -> Result<(Command, String), TransportError> {
        crate::curl_config::validate_url(url)?;
        let proto = crate::curl_config::proto_for_url(url);
        let mut command = Command::new(program);
        command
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
                "--include",
                "--suppress-connect-headers",
                "-K",
                "-",
                "--header",
                "Accept: application/json",
            ])
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut config = format!("url = {}\n", crate::curl_config::quoted(url));
        if let Some(token) = &self.token {
            config.push_str(&format!("header = \"Authorization: Bearer {token}\"\n"));
        }
        Ok((command, config))
    }

    fn get_with_program(
        &mut self,
        program: &str,
        url: &str,
    ) -> Result<GitLabHttpResponse, TransportError> {
        let (mut command, config_body) = self.build_request_command(program, url)?;
        let mut child = command
            .spawn()
            .map_err(|_| failed("could not start curl"))?;
        let config = (|| {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| failed("missing curl stdin"))?;
            stdin
                .write_all(config_body.as_bytes())
                .map_err(|_| failed("could not configure curl request"))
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
        parse_response(&output.stdout)
    }
}

impl GitLabHttpTransport for CurlGitLabTransport {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError> {
        self.get_with_program("curl", url)
    }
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
    fn defaults_to_https_passes_url_via_stdin_and_rejects_bad_urls() {
        let transport = CurlGitLabTransport::new(Some("glpat-test".into())).unwrap();
        let (cmd, config) = transport
            .build_request_command("curl", "https://gitlab.example.com/api/v4/projects")
            .unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let proto_idx = args.iter().position(|a| a == "--proto").unwrap();
        assert_eq!(args.get(proto_idx + 1).map(String::as_str), Some("=https"));
        assert!(!args.iter().any(|a| a == "--url"));
        assert!(!args.iter().any(|a| a.contains("gitlab.example.com")));
        assert!(config.contains("url = \"https://gitlab.example.com/api/v4/projects\"\n"));
        assert!(config.contains("header = \"Authorization: Bearer glpat-test\"\n"));
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "SSLKEYLOGFILE" && v.is_none())
        );

        let (non_loopback_http, _) = transport
            .build_request_command("curl", "http://gitlab.example.com/api/v4/projects")
            .unwrap();
        let http_args: Vec<String> = non_loopback_http
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let idx = http_args.iter().position(|a| a == "--proto").unwrap();
        assert_eq!(http_args.get(idx + 1).map(String::as_str), Some("=https"));

        for bad_url in [
            "https://gitlab.example.com/a\nheader = evil",
            "https://gitlab.example.com/a\rb",
            "https://gitlab.example.com/\"evil\"",
            "https://gitlab.example.com/\x00",
        ] {
            assert!(transport.build_request_command("curl", bad_url).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn spawned_curl_process_has_no_sslkeylogfile_and_receives_url_on_stdin() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let prior = std::env::var_os("SSLKEYLOGFILE");
        // SAFETY: serialized by ENV_LOCK within this test.
        unsafe { std::env::set_var("SSLKEYLOGFILE", "/tmp/leaked-gitlab-keylog") };

        let dir = std::env::temp_dir().join(format!("sup-gitlab-curl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake-curl");
        std::fs::write(
            &script,
            r#"#!/bin/sh
set -eu
if [ "${SSLKEYLOGFILE+set}" = "set" ]; then
  exit 99
fi
for arg in "$@"; do
  if [ "$arg" = "--url" ]; then
    exit 98
  fi
done
stdin_cfg=$(cat)
case "$stdin_cfg" in
  *'url = "https://gitlab.example.com/api/v4/version"'*) ;;
  *) exit 97 ;;
esac
printf 'HTTP/1.1 200 OK\r\n\r\n{"version":"17.0"}'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut transport = CurlGitLabTransport::new(Some("glpat-test".into())).unwrap();
        let res = transport.get_with_program(
            script.to_str().unwrap(),
            "https://gitlab.example.com/api/v4/version",
        );

        // SAFETY: serialized by ENV_LOCK within this test.
        unsafe {
            match prior {
                Some(v) => std::env::set_var("SSLKEYLOGFILE", v),
                None => std::env::remove_var("SSLKEYLOGFILE"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);

        let response = res.expect("fake curl should succeed with scrubbed SSLKEYLOGFILE");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, "{\"version\":\"17.0\"}");
    }
}
