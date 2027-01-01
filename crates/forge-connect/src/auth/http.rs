use serde_json::Value;

use super::{AuthError, SecretString};
use crate::http::{self, HttpRequest};
use crate::url::encode_form;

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
        let method = if request.form.is_some() {
            "POST"
        } else {
            "GET"
        };
        let mut http_request = HttpRequest::new(method, request.url)
            .max_time_secs(20)
            .max_filesize_bytes(1_048_576)
            .header("Accept", "application/json")
            .header("User-Agent", "supremal");
        if let Some(token) = request.bearer {
            http_request = http_request
                .secret_header("Authorization", format!("Bearer {}", token.expose_secret()));
        }
        if let Some(form) = request.form {
            http_request = http_request.form_body(form.expose_secret().to_owned());
        }
        let response = http::send(&http_request).map_err(|_| AuthError::RequestFailed)?;
        Ok(OAuthResponse {
            status: response.status,
            body: SecretString::new(response.body),
        })
    }
}
