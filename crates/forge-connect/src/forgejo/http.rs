use serde_json::Value;

use crate::http::{self, HttpRequest, HttpResponse};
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
        let mut request = HttpRequest::new(method, url)
            .allow_http(true)
            .header("Accept", "application/json");
        if let Some(token) = &self.token {
            request = request.secret_header("Authorization", format!("token {token}"));
        }
        if let Some(body) = body {
            request = request.json_body(body.to_string());
        }
        let response = http::send(&request)?;
        Ok(from_http_response(response))
    }
}

fn from_http_response(response: HttpResponse) -> ForgejoHttpResponse {
    let total_count = response
        .header("x-total-count")
        .and_then(|count| count.parse().ok());
    ForgejoHttpResponse {
        status: response.status,
        body: response.body,
        total_count,
    }
}

fn failed(message: &str) -> TransportError {
    TransportError::Failed(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_final_headers_and_preserves_body() {
        let response = from_http_response(
            http::parse_response(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nx-Total-Count: 12\r\n\r\n{\"body\":\"hello\"}\n",
            )
            .expect("final response"),
        );
        assert_eq!(response.status, 200);
        assert_eq!(response.total_count, Some(12));
        assert_eq!(response.body, "{\"body\":\"hello\"}\n");
        let empty = from_http_response(
            http::parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").expect("empty response"),
        );
        assert_eq!(empty.status, 204);
        assert!(empty.body.is_empty());
        assert_eq!(empty.total_count, None);
    }

    #[test]
    fn reports_invalid_response_and_rejects_curl_config_injection() {
        assert!(http::parse_response(b"not HTTP").is_err());
        assert!(http::parse_response(b"garbage 200\r\n\r\n[]").is_err());
        for token in ["", "abc\nxyz", "abc\"xyz", "abc\\xyz", "abc xyz"] {
            assert!(CurlForgejoTransport::new(Some(token.to_owned())).is_err());
        }
    }
}
