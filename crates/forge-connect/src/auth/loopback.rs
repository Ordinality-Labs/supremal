use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

use super::http::encode_form;
use super::{
    AuthError, OAuthClock, OAuthConfig, OAuthHttpTransport, OAuthRequest, SignInPrompt, Tokens,
};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(bytes: &[u8]) -> String {
    let mut result = String::new();
    for block in bytes.chunks(3) {
        let a = block[0];
        let b = block.get(1).copied().unwrap_or(0);
        let c = block.get(2).copied().unwrap_or(0);
        result.push(ALPHABET[(a >> 2) as usize] as char);
        result.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        if block.len() >= 2 {
            result.push(ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char);
        }
        if block.len() == 3 {
            result.push(ALPHABET[(c & 63) as usize] as char);
        }
    }
    result
}

pub(super) fn challenge(verifier: &str) -> String {
    let hex = forge_store::sha256_hex(verifier.as_bytes());
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digest"))
        .collect();
    base64url(&bytes)
}

pub(super) fn random_id() -> Result<String, AuthError> {
    let mut bytes = [0; 32];
    super::os::random(&mut bytes)?;
    Ok(base64url(&bytes))
}

pub(super) fn flow(
    cfg: &OAuthConfig,
    http: &mut impl OAuthHttpTransport,
    clock: &impl OAuthClock,
    prompt: impl FnOnce(SignInPrompt<'_>),
) -> Result<Tokens, AuthError> {
    let version = http
        .request(OAuthRequest::get(&cfg.url("/api/v1/version"), None))?
        .success()?;
    let major = version
        .get("version")
        .and_then(serde_json::Value::as_str)
        .and_then(|version| version.split_once('.'))
        .and_then(|(major, _)| major.parse::<u32>().ok());
    if major.is_none_or(|major| major < 15) {
        return Err(AuthError::UnsupportedForgejo);
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| AuthError::Loopback)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| AuthError::Loopback)?;
    let addr = listener.local_addr().map_err(|_| AuthError::Loopback)?;
    let redirect = format!("http://{addr}/");
    let state = random_id()?;
    let verifier = random_id()?;
    let scope = cfg.scopes();
    let query = encode_form(&[
        ("response_type", "code"),
        ("client_id", &cfg.client_id),
        ("redirect_uri", &redirect),
        ("state", &state),
        ("code_challenge", &challenge(&verifier)),
        ("code_challenge_method", "S256"),
        ("scope", &scope),
    ]);
    let url = cfg.url(&format!("/login/oauth/authorize?{query}"));
    prompt(SignInPrompt::Browser {
        authorization_url: &url,
    });
    let started = Instant::now();
    let code = loop {
        if started.elapsed() >= Duration::from_secs(300) {
            return Err(AuthError::Expired);
        }
        match listener.accept() {
            Ok((mut socket, _)) => {
                let callback = callback(&mut socket, &addr.to_string(), &state);
                let (status, message) = match &callback {
                    Ok(_) => ("200 OK", "Callback received. Return to Supremal."),
                    Err(AuthError::Denied) => {
                        ("200 OK", "Authorization denied. Return to Supremal.")
                    }
                    Err(_) => ("400 Bad Request", "Invalid authorization callback."),
                };
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{message}",
                    message.len()
                );
                match callback {
                    Ok(code) => break code,
                    Err(AuthError::Denied) => return Err(AuthError::Denied),
                    Err(_) => {}
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                clock.wait(Duration::from_millis(25))
            }
            Err(_) => return Err(AuthError::Loopback),
        }
    };
    drop(listener);
    let response = http.request(OAuthRequest::post(
        &cfg.token_url(),
        &[
            ("grant_type", "authorization_code"),
            ("client_id", &cfg.client_id),
            ("code", &code),
            ("code_verifier", &verifier),
            ("redirect_uri", &redirect),
        ],
    ))?;
    Tokens::from_response(&response.success()?, &scope, clock.now_ms(), None)
}

fn callback(socket: &mut TcpStream, host: &str, state: &str) -> Result<String, AuthError> {
    let timeout = Duration::from_millis(500);
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| AuthError::Loopback)?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| AuthError::Loopback)?;
    let started = Instant::now();
    let mut buffer = Vec::new();
    loop {
        let mut chunk = [0; 1024];
        let read = socket.read(&mut chunk).map_err(|_| AuthError::Loopback)?;
        if read == 0 || started.elapsed() >= timeout || buffer.len() + read > 8192 {
            return Err(AuthError::Loopback);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let request = std::str::from_utf8(&buffer).map_err(|_| AuthError::Loopback)?;
    let (headers, _) = request.split_once("\r\n\r\n").ok_or(AuthError::Loopback)?;
    let mut lines = headers.split("\r\n");
    let request_line = lines
        .next()
        .and_then(|line| line.strip_prefix("GET /?"))
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .ok_or(AuthError::Loopback)?;
    let mut hosts = lines.filter_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("Host").then_some(value.trim())
    });
    if hosts.next() != Some(host) || hosts.next().is_some() {
        return Err(AuthError::Loopback);
    }
    let mut returned_state = None;
    let mut code = None;
    let mut error = None;
    for pair in request_line.split('&') {
        let (key, value) = pair.split_once('=').ok_or(AuthError::Loopback)?;
        let selected = match key {
            "state" => &mut returned_state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        if selected.replace(value).is_some() {
            return Err(AuthError::Loopback);
        }
    }
    if returned_state != Some(state) {
        return Err(AuthError::Loopback);
    }
    if error.is_some() && code.is_none() {
        return Err(AuthError::Denied);
    }
    code.filter(|code| {
        error.is_none()
            && !code.is_empty()
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    })
    .map(str::to_owned)
    .ok_or(AuthError::Loopback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc_7636() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
