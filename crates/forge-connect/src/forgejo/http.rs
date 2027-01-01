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
    request_with_program("curl", method, url, body, authorization)
}

fn build_request_command(
    program: &str,
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
) -> Result<(Command, String), TransportError> {
    crate::curl_config::validate_url(url)?;
    if authorization.is_some_and(|header| {
        !header
            .bytes()
            .all(|b| b == b' ' || (b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')))
    }) {
        return Err(failed("invalid authorization header"));
    }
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
            "--request",
        ])
        .arg(method)
        .env_remove("SSLKEYLOGFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut config = format!("url = {}\n", crate::curl_config::quoted(url));
    if let Some(authorization) = authorization {
        config.push_str(&format!("header = \"Authorization: {authorization}\"\n"));
    }
    if let Some(body) = body {
        let body = body.to_string().replace('\\', "\\\\").replace('"', "\\\"");
        config.push_str(&format!(
            "header = \"Content-Type: application/json\"\ndata-binary = \"{body}\"\n"
        ));
    }
    Ok((command, config))
}

fn request_with_program(
    program: &str,
    method: &str,
    url: &str,
    body: Option<&Value>,
    authorization: Option<&str>,
) -> Result<ForgejoHttpResponse, TransportError> {
    let (mut command, config_body) =
        build_request_command(program, method, url, body, authorization)?;
    let mut child = command
        .spawn()
        .map_err(|_| failed("could not start curl"))?;
    let config_result = (|| {
        let mut config = child
            .stdin
            .take()
            .ok_or_else(|| failed("missing curl stdin"))?;
        config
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
        }
    }

    #[test]
    fn defaults_to_https_passes_url_via_stdin_and_rejects_bad_urls() {
        let (cmd, config) = build_request_command(
            "curl",
            "GET",
            "https://forgejo.example.com/api/v1/version",
            None,
            Some("token abc"),
        )
        .unwrap();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let proto_idx = args.iter().position(|a| a == "--proto").unwrap();
        assert_eq!(args.get(proto_idx + 1).map(String::as_str), Some("=https"));
        assert!(!args.iter().any(|a| a == "--url"));
        assert!(!args.iter().any(|a| a.contains("forgejo.example.com")));
        assert!(config.contains("url = \"https://forgejo.example.com/api/v1/version\"\n"));
        assert!(config.contains("header = \"Authorization: token abc\"\n"));
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == "SSLKEYLOGFILE" && v.is_none())
        );

        let (loopback_cmd, _) = build_request_command(
            "curl",
            "GET",
            "http://127.0.0.1:3000/api/v1/version",
            None,
            None,
        )
        .unwrap();
        let loopback_args: Vec<String> = loopback_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let idx = loopback_args.iter().position(|a| a == "--proto").unwrap();
        assert_eq!(
            loopback_args.get(idx + 1).map(String::as_str),
            Some("=http,https")
        );

        for bad_url in [
            "https://forgejo.example.com/a\nheader = evil",
            "https://forgejo.example.com/a\rb",
            "https://forgejo.example.com/\"evil\"",
            "https://forgejo.example.com/\x00",
        ] {
            assert!(build_request_command("curl", "GET", bad_url, None, None).is_err());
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
        unsafe { std::env::set_var("SSLKEYLOGFILE", "/tmp/leaked-forgejo-keylog") };

        let dir =
            std::env::temp_dir().join(format!("sup-forgejo-curl-test-{}", std::process::id()));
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
  *'url = "https://forgejo.example.com/api/v1/version"'*) ;;
  *) exit 97 ;;
esac
printf 'HTTP/1.1 200 OK\r\n\r\n{"version":"10.0"}'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let res = request_with_program(
            script.to_str().unwrap(),
            "GET",
            "https://forgejo.example.com/api/v1/version",
            None,
            Some("token abc"),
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
        assert_eq!(response.body, "{\"version\":\"10.0\"}");
    }
}
