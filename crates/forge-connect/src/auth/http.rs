use std::{
    io::Write,
    process::{Command, Stdio},
};

use serde_json::Value;

use super::{AuthError, SecretString};

pub struct OAuthRequest {
    pub url: String,
    pub bearer: Option<SecretString>,
    pub form: Option<SecretString>,
}

impl OAuthRequest {
    pub(super) fn get(url: &str, bearer: Option<&SecretString>) -> Self {
        Self {
            url: url.to_owned(),
            bearer: bearer.cloned(),
            form: None,
        }
    }

    pub(super) fn post(url: &str, form: &[(&str, &str)]) -> Self {
        Self {
            url: url.to_owned(),
            bearer: None,
            form: Some(SecretString::new(encode_form(form))),
        }
    }
}

pub(super) fn encode_form(form: &[(&str, &str)]) -> String {
    let encode = |value: &str| -> String {
        value
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    form.iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

pub struct OAuthResponse {
    pub status: u16,
    pub body: SecretString,
}

impl OAuthResponse {
    pub(super) fn oauth_error(&self) -> Option<String> {
        let value: Value = serde_json::from_str(self.body.expose_secret()).ok()?;
        value.get("error")?.as_str().map(str::to_owned)
    }

    pub(super) fn success(&self) -> Result<Value, AuthError> {
        if !(200..300).contains(&self.status) {
            return Err(AuthError::RequestFailed);
        }
        let value: Value = serde_json::from_str(self.body.expose_secret())
            .map_err(|_| AuthError::InvalidResponse)?;
        if value.get("error").is_some() {
            return Err(AuthError::RequestFailed);
        }
        Ok(value)
    }
}

pub trait OAuthHttpTransport {
    fn request(&mut self, request: OAuthRequest) -> Result<OAuthResponse, AuthError>;
}

pub struct CurlOAuthTransport;

impl OAuthHttpTransport for CurlOAuthTransport {
    fn request(&mut self, request: OAuthRequest) -> Result<OAuthResponse, AuthError> {
        let quoted = |value: &str| {
            format!(
                "\"{}\"",
                value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\r', "\\r")
                    .replace('\n', "\\n")
            )
        };
        let mut config = format!("url = {}\n", quoted(&request.url));
        if let Some(token) = request.bearer {
            config.push_str(&format!(
                "header = {}\n",
                quoted(&format!("Authorization: Bearer {}", token.expose_secret()))
            ));
        }
        if let Some(form) = request.form {
            config.push_str(&format!("data = {}\n", quoted(form.expose_secret())));
        }
        crate::endpoints::EndpointRecorder::from_env().record_url(&request.url, "oauth");
        let mut child = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--proto",
                "=https",
                "--globoff",
                "--max-time",
                "20",
                "--max-filesize",
                "1048576",
                "--header",
                "Accept: application/json",
                "--user-agent",
                "supremal",
                "--write-out",
                "\n%{http_code}",
                "--config",
                "-",
            ])
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| AuthError::RequestFailed)?;
        if child
            .stdin
            .take()
            .ok_or(AuthError::RequestFailed)?
            .write_all(config.as_bytes())
            .is_err()
        {
            let _ = child.wait();
            return Err(AuthError::RequestFailed);
        }
        let output = child
            .wait_with_output()
            .map_err(|_| AuthError::RequestFailed)?;
        if !output.status.success() {
            return Err(AuthError::RequestFailed);
        }
        let mut body = String::from_utf8(output.stdout).map_err(|_| AuthError::InvalidResponse)?;
        let (data, status) = body.rsplit_once('\n').ok_or(AuthError::InvalidResponse)?;
        let status = status.parse().map_err(|_| AuthError::InvalidResponse)?;
        body.truncate(data.len());
        Ok(OAuthResponse {
            status,
            body: SecretString::new(body),
        })
    }
}
