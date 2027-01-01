use serde_json::Value;

pub use crate::http::HttpResponse as ForgejoHttpResponse;
use crate::model::TransportError;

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
            return Err(TransportError::Failed(
                "invalid Forgejo/Gitea access token".to_owned(),
            ));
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
        crate::http::request(method, url, body, authorization.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::parse_response;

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
