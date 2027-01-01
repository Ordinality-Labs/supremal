use crate::TransportError;
use crate::http::{self, HttpRequest, HttpResponse};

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
        let mut request = HttpRequest::new("GET", url)
            .allow_http(true)
            .header("Accept", "application/json");
        if let Some(token) = &self.token {
            request = request.secret_header("Authorization", format!("Bearer {token}"));
        }
        let response = http::send(&request)?;
        Ok(from_http_response(response))
    }
}

fn from_http_response(response: HttpResponse) -> GitLabHttpResponse {
    let next_page = response
        .header_values("x-next-page")
        .last()
        .map(str::to_owned)
        .or_else(|| response.header_values("link").find_map(next_link_page));
    let location = response.header_values("location").last().map(str::to_owned);
    GitLabHttpResponse {
        status: response.status,
        body: response.body,
        next_page,
        location,
    }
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
        let response = from_http_response(
            http::parse_response(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nx-Next-Page: 2\r\n\r\n[{}]",
            )
            .unwrap(),
        );
        assert_eq!(response.status, 200);
        assert_eq!(response.next_page.as_deref(), Some("2"));
        assert_eq!(response.body, "[{}]");
        let empty = from_http_response(
            http::parse_response(b"HTTP/2 200\r\nX-Next-Page: \r\n\r\n[]").unwrap(),
        );
        assert_eq!(empty.next_page.as_deref(), Some(""));
        let linked = from_http_response(
            http::parse_response(
                b"HTTP/2 200\r\nLink: <https://host/path?page=2&per_page=100>; rel=\"next\", <https://host/path?page=3>; rel=\"last\"\r\n\r\n[{}]",
            )
            .unwrap(),
        );
        assert_eq!(linked.next_page.as_deref(), Some("2"));
        assert!(http::parse_response(b"unframed body").is_err());
        assert!(CurlGitLabTransport::new(Some("token\nurl = bad".into())).is_err());
    }
}
