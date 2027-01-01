use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use flate2::{Compression, write::GzEncoder};
use forge_core::git_http::GitTransferLimits;
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log,
};
use serde_json::{Value, json};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sup-git-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(root: &Path) -> Command {
    let mut git = Command::new("git");
    git.current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("NO_PROXY", "127.0.0.1")
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"]);
    git
}

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn token(id: &str, user: &str, repo: &str, secret: &str, action: &str, expiry: u64) -> Value {
    json!({"id": id, "user": user, "repo": repo, "secret": secret,
        "allowed_action": action, "expires_at_ms": expiry})
}

fn config(root: &Path, tokens: Value) -> GitHttpConfig {
    GitHttpConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: root.to_owned(),
        tls: None,
        limits: GitTransferLimits::default(),
        tokens: Arc::new(GitTokenStore::from_reader(tokens.to_string().as_bytes()).unwrap()),
        access_log: None,
    }
}

fn init(root: &Path, format: &str) {
    checked(git(root).args([
        "init",
        "--bare",
        "--initial-branch=main",
        &format!("--object-format={format}"),
        "repo.git",
    ]));
}

fn client(root: &Path, secret: &str, protocol: &str, tls: bool) -> Command {
    let mut command = git(root);
    command.args([
        "-c",
        &format!("http.extraHeader=Authorization: Bearer {secret}"),
        "-c",
        &format!("protocol.version={protocol}"),
        "-c",
        "http.postBuffer=65536",
    ]);
    if tls {
        command.args(["-c", "http.sslVerify=false"]);
    }
    command
}

fn generate_tls(root: &Path) -> TlsConfig {
    checked(Command::new("openssl").current_dir(root).args([
        "req",
        "-new",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-keyout",
        "generated.pem",
        "-out",
        "cert.pem",
    ]));
    checked(Command::new("openssl").current_dir(root).args([
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        "generated.pem",
        "-out",
        "key.pem",
    ]));
    let cert = root.join("cert.pem");
    #[cfg(windows)]
    {
        checked(Command::new("openssl").current_dir(root).args([
            "req",
            "-new",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=additional-cert",
            "-keyout",
            "additional-key.pem",
            "-out",
            "additional.pem",
        ]));
        let mut chain = fs::OpenOptions::new().append(true).open(&cert).unwrap();
        chain
            .write_all(&fs::read(root.join("additional.pem")).unwrap())
            .unwrap();
    }
    TlsConfig::from_pem(cert, root.join("key.pem")).unwrap()
}

fn round_trip(format: &str, protocol: &str, tls: bool) {
    let temp = Temp::new();
    let root = &temp.0;
    init(root, format);
    let write = format!("test-w-{}", std::process::id());
    let read = format!("test-r-{}", std::process::id());
    let mut config = config(
        root,
        json!([
            token("writer", "author", "repo", &write, "write", u64::MAX),
            token("reader", "reader", "repo.git", &read, "read", u64::MAX),
        ]),
    );
    let log = root.join("requests.jsonl");
    config.access_log = Some(jsonl_access_log(&log).unwrap());
    if tls {
        config.tls = Some(generate_tls(root));
    }
    let server = GitHttpServer::bind(config).unwrap();
    let url = format!(
        "{}://{}/repo.git",
        if tls { "https" } else { "http" },
        server.local_addr()
    );
    checked(git(root).args([
        "init",
        "--initial-branch=main",
        &format!("--object-format={format}"),
        "source",
    ]));
    let source = root.join("source");
    fs::write(
        source.join("data"),
        (0u32..32_768)
            .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    checked(git(&source).args(["add", "data"]));
    checked(git(&source).args(["commit", "-m", "seed"]));
    checked(client(&source, &write, protocol, tls).args(["push", &url, "main"]));
    checked(client(root, &read, protocol, tls).args(["clone", &url, "cloned"]));
    let cloned = root.join("cloned");
    assert_eq!(
        fs::read(cloned.join("data")).unwrap(),
        fs::read(source.join("data")).unwrap()
    );
    checked(git(&source).args(["commit", "--allow-empty", "-m", "second"]));
    checked(client(&source, &write, protocol, tls).args(["push", &url, "main"]));
    checked(client(&cloned, &read, protocol, tls).args(["fetch", "origin"]));
    let fetched = checked(git(&cloned).args(["rev-parse", "origin/main"]));
    assert_eq!(
        fetched.stdout,
        checked(git(&source).args(["rev-parse", "HEAD"])).stdout
    );
    let denied = client(&source, &read, protocol, tls)
        .args(["push", &url, "main:denied"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("403"));
    assert!(!root.join("repo.git/refs/heads/denied").exists());
    server.shutdown().unwrap();
    let log = fs::read_to_string(log).unwrap();
    for secret in [&write, &read] {
        assert!(!log.contains(secret));
    }
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        entries
            .iter()
            .any(|entry| entry["status"] == 403 && entry["user"] == "reader")
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["status"] == 200 && entry["bytes_in"].as_u64().unwrap() > 1024)
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["bytes_out"].as_u64().unwrap() > 1024)
    );
}

#[test]
fn stock_git_sha1_v0_clones_fetches_and_pushes() {
    round_trip("sha1", "0", false);
}

#[test]
fn stock_git_sha256_v2_clones_fetches_and_pushes() {
    round_trip("sha256", "2", false);
}

#[test]
fn stock_git_https_clones_fetches_and_pushes() {
    round_trip("sha1", "2", true);
}

fn connect(server: &GitHttpServer) -> TcpStream {
    let stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

fn is_peer_close(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

fn read_response_to_end(stream: &mut impl Read) -> Vec<u8> {
    let mut response = Vec::new();
    if let Err(error) = stream.read_to_end(&mut response) {
        assert!(
            is_peer_close(&error) && !response.is_empty(),
            "unexpected read error: {error}"
        );
    }
    response
}

fn exchange(server: &GitHttpServer, request: &[u8]) -> Vec<u8> {
    let mut stream = connect(server);
    if let Err(error) = stream.write_all(request) {
        assert!(is_peer_close(&error), "unexpected write error: {error}");
    }
    read_response_to_end(&mut stream)
}

fn get(server: &GitHttpServer, target: &str, auth: &str) -> String {
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\n{auth}\r\n",
        server.local_addr()
    );
    String::from_utf8(exchange(server, request.as_bytes())).unwrap()
}

#[test]
fn auth_errors_are_distinct_and_non_loopback_requires_tls() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(
        &temp.0,
        json!([
            token("good", "person", "repo", "test-good", "read", u64::MAX),
            token("expired", "person", "repo", "test-expired", "read", 0),
            token("other", "person", "other", "test-other", "read", u64::MAX),
        ]),
    );
    configuration.bind = "0.0.0.0:0".parse().unwrap();
    let Err(error) = GitHttpServer::bind(configuration) else {
        panic!("non-loopback plaintext Git listener started");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let mut configuration = config(
        &temp.0,
        json!([
            token("good", "person", "repo", "test-good", "read", u64::MAX),
            token("expired", "person", "repo", "test-expired", "read", 0),
            token("other", "person", "other", "test-other", "read", u64::MAX),
        ]),
    );
    let log = temp.0.join("auth.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();
    let target = "/repo.git/info/refs?service=git-upload-pack";
    let encoded = STANDARD.encode("person:test-good");
    for (auth, status) in [
        (String::new(), 401),
        ("Authorization: Bearer test-bad\r\n".into(), 401),
        ("Authorization: Bearer test-expired\r\n".into(), 403),
        ("Authorization: Bearer test-other\r\n".into(), 403),
        (format!("Authorization: Basic {encoded}\r\n"), 200),
    ] {
        let response = get(&server, target, &auth);
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
        assert_eq!(response.contains("WWW-Authenticate: Basic"), status == 401);
    }
    assert!(
        get(&server, "/test-bad/info/refs?service=git-upload-pack", "")
            .starts_with("HTTP/1.1 401 ")
    );
    assert!(
        get(
            &server,
            "/repo.git/../repo.git/info/refs?service=git-upload-pack",
            ""
        )
        .starts_with("HTTP/1.1 404 ")
    );
    server.shutdown().unwrap();
    let log = fs::read_to_string(log).unwrap();
    for secret in [
        "test-good",
        "test-expired",
        "test-other",
        "test-bad",
        &encoded,
    ] {
        assert!(!log.contains(secret));
    }
}

#[test]
fn repository_can_disable_receive_pack_for_write_tokens() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let repo = temp.0.join("repo.git");
    checked(git(&repo).args(["config", "http.receivepack", "false"]));
    let server = GitHttpServer::bind(config(
        &temp.0,
        json!([token(
            "writer",
            "writer",
            "repo",
            "test-policy",
            "write",
            u64::MAX
        )]),
    ))
    .unwrap();
    let auth = "Authorization: Bearer test-policy\r\n";
    let discovery = "/repo.git/info/refs?service=git-receive-pack";
    assert!(get(&server, discovery, auth).starts_with("HTTP/1.1 403 "));
    let post = format!(
        "POST /repo.git/git-receive-pack HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/x-git-receive-pack-request\r\nContent-Length: 0\r\n\r\n",
        server.local_addr()
    );
    assert!(exchange(&server, post.as_bytes()).starts_with(b"HTTP/1.1 403 "));
    assert!(
        get(&server, "/repo.git/info/refs?service=git-upload-pack", auth)
            .starts_with("HTTP/1.1 200 ")
    );
    checked(git(&repo).args(["config", "http.receivepack", "true"]));
    assert!(get(&server, discovery, auth).starts_with("HTTP/1.1 200 "));
}

#[test]
fn receive_pack_policy_is_rechecked_after_staging() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let repo = temp.0.join("repo.git");
    let server = GitHttpServer::bind(config(
        &temp.0,
        json!([token(
            "writer",
            "writer",
            "repo",
            "test-policy",
            "write",
            u64::MAX
        )]),
    ))
    .unwrap();
    let mut stream = connect(&server);
    let request = format!(
        "POST /repo.git/git-receive-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-policy\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
        server.local_addr()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut interim = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    stream.read_exact(&mut interim).unwrap();
    assert_eq!(&interim, expected);
    checked(git(&repo).args(["config", "http.receivepack", "false"]));
    stream.write_all(b"0000").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 403 "));
}

#[test]
fn deadline_releases_user_slot_without_blocking_other_git_clients() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(
        &temp.0,
        json!([
            token("held", "first", "repo", "test-held", "read", u64::MAX),
            token("clone", "second", "repo", "test-clone", "read", u64::MAX),
        ]),
    );
    configuration.limits.max_concurrent_per_user = 1;
    configuration.limits.max_transfer_duration_ms = 2000;
    let (cancelled, cancellation) = mpsc::channel();
    configuration.access_log = Some(Arc::new(move |entry| {
        if entry.user == Some("first") && (entry.status == 408 || entry.outcome == "cancelled") {
            let _ = cancelled.send(());
        }
    }));
    let server = GitHttpServer::bind(configuration).unwrap();
    let mut held = BufReader::new(connect(&server));
    let request = format!(
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-held\r\nContent-Type: application/x-git-upload-pack-request\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n",
        server.local_addr()
    );
    held.get_mut().write_all(request.as_bytes()).unwrap();
    let mut line = String::new();
    held.read_line(&mut line).unwrap();
    assert_eq!(line, "HTTP/1.1 100 Continue\r\n");
    let target = "/repo.git/info/refs?service=git-upload-pack";
    let auth = "Authorization: Bearer test-held\r\n";
    assert!(get(&server, target, auth).starts_with("HTTP/1.1 429 "));
    let url = format!("http://{}/repo.git", server.local_addr());
    checked(client(&temp.0, "test-clone", "2", false).args(["clone", &url, "empty"]));
    let mut remainder = Vec::new();
    let result = held.read_to_end(&mut remainder);
    assert!(
        result.is_ok()
            || result.is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset)
    );
    assert!(remainder == b"\r\n" || remainder.starts_with(b"\r\nHTTP/1.1 408 "));
    cancellation.recv_timeout(Duration::from_secs(1)).unwrap();
    let response = get(&server, target, auth);
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
}

#[test]
fn incomplete_headers_release_the_pre_authentication_slots() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let server = GitHttpServer::bind(config(
        &temp.0,
        json!([token(
            "reader",
            "reader",
            "repo",
            "test-admit",
            "read",
            u64::MAX
        )]),
    ))
    .unwrap();
    let stalled_head = format!(
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {}\r\n",
        server.local_addr()
    );
    let _stalled: Vec<_> = (0..16)
        .map(|_| {
            let mut conn = connect(&server);
            conn.write_all(stalled_head.as_bytes()).unwrap();
            conn
        })
        .collect();
    let mut admitted = connect(&server);
    admitted
        .set_read_timeout(Some(Duration::from_secs(7)))
        .unwrap();
    let admitted_req = format!(
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-admit\r\n\r\n",
        server.local_addr()
    );
    admitted.write_all(admitted_req.as_bytes()).unwrap();
    let mut response = String::new();
    admitted.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "));
}

#[test]
fn stock_git_accepts_fetch_negotiation_larger_than_a_pipe_buffer() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let server = GitHttpServer::bind(config(
        &temp.0,
        json!([token(
            "reader",
            "reader",
            "repo",
            "test-large",
            "read",
            u64::MAX
        )]),
    ))
    .unwrap();
    let mut body = b"0014command=ls-refs\n0001".to_vec();
    for index in 0..4096 {
        let line = format!("ref-prefix refs/heads/branch-{index}\n");
        write!(&mut body, "{:04x}{line}", line.len() + 4).unwrap();
    }
    body.extend(b"0000");
    assert!(body.len() > 128 * 1024);
    let mut request = format!("POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-large\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\n\r\n", server.local_addr(), body.len()).into_bytes();
    request.extend(body);
    let response = exchange(&server, &request);
    assert!(response.starts_with(b"HTTP/1.1 200 "));
    assert!(response.ends_with(b"0\r\n\r\n"));
}

#[test]
fn chunked_gzip_rpc_bounds_wire_and_decompressed_requests() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(
        &temp.0,
        json!([token(
            "reader",
            "reader",
            "repo",
            "test-read",
            "read",
            u64::MAX
        ),]),
    );
    configuration.limits.max_request_body_bytes = 128;
    let server = GitHttpServer::bind(configuration).unwrap();
    let prefix = format!(
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-read\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\n",
        server.local_addr()
    )
    .into_bytes();
    for (framing, body, status) in [
        (
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            &b"0\r\n\r\n"[..],
            400,
        ),
        ("Transfer-Encoding: chunked\r\n", &b"81\r\n"[..], 413),
        ("Content-Length: 129\r\n", &b""[..], 413),
        ("Transfer-Encoding: chunked\r\n", &b"z\r\n"[..], 400),
        ("Content-Length: 0\r\n", &b""[..], 200),
    ] {
        let mut request = prefix.to_vec();
        write!(&mut request, "{framing}\r\n").unwrap();
        request.extend(body);
        let response = exchange(&server, &request);
        assert!(
            response.starts_with(format!("HTTP/1.1 {status} ").as_bytes()),
            "{}",
            String::from_utf8_lossy(&response)
        );
    }
    for (payload, status) in [
        (&b"0014command=ls-refs\n00010000"[..], 200),
        (&[b'x'; 129][..], 413),
    ] {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut request = prefix.to_vec();
        write!(
            &mut request,
            "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            compressed.len()
        )
        .unwrap();
        request.extend(&compressed);
        request.extend(b"\r\n0\r\n\r\n");
        let response = exchange(&server, &request);
        assert!(
            response.starts_with(format!("HTTP/1.1 {status} ").as_bytes()),
            "{}",
            String::from_utf8_lossy(&response)
        );
    }
}

fn parse_http_response(raw: &str) -> (&str, std::collections::BTreeMap<String, String>, &str) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("missing HTTP header terminator: {raw:?}"));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let mut headers = std::collections::BTreeMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(": ")
            .unwrap_or_else(|| panic!("malformed header line: {line:?}"));
        headers.insert(name.to_ascii_lowercase(), value.to_owned());
    }
    (status_line, headers, body)
}

fn assert_plain_text_refusal<'a>(
    raw: &'a str,
    expected_status: u16,
    expected_code: &str,
) -> (std::collections::BTreeMap<String, String>, &'a str) {
    let (status_line, headers, body) = parse_http_response(raw);
    assert!(
        status_line.starts_with(&format!("HTTP/1.1 {expected_status} ")),
        "expected status {expected_status}, got {status_line:?}\nbody: {body}"
    );
    assert_eq!(
        headers.get("content-type").map(String::as_str),
        Some("text/plain; charset=utf-8"),
        "headers: {headers:?}"
    );
    assert_eq!(
        headers.get("cache-control").map(String::as_str),
        Some("no-store"),
        "headers: {headers:?}"
    );
    assert_eq!(
        headers.get("content-length").map(String::as_str),
        Some(body.len().to_string().as_str()),
        "Content-Length mismatch for body {body:?}"
    );
    assert!(!body.is_empty());
    assert!(
        body.contains(&format!("error: {expected_code}\n")),
        "expected error code {expected_code} in body:\n{body}"
    );
    assert!(body.contains("cause: "), "missing cause in body:\n{body}");
    assert!(
        body.contains("next: "),
        "missing next step in body:\n{body}"
    );
    (headers, body)
}

#[test]
fn refusal_bodies_distinguish_auth_and_receive_pack_causes_without_leaking_secrets() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let repo = temp.0.join("repo.git");
    checked(git(&repo).args(["config", "http.receivepack", "false"]));

    let expired_secret = "secret-expired-tok";
    let wrong_repo_secret = "secret-wrong-repo-tok";
    let readonly_secret = "secret-readonly-tok";
    let write_secret = "secret-write-tok";
    let bad_secret = "secret-unknown-tok";
    let basic_bad = STANDARD.encode(format!("person:{bad_secret}"));

    let mut configuration = config(
        &temp.0,
        json!([
            token("tok-expired", "person", "repo", expired_secret, "read", 1),
            token(
                "tok-other",
                "person",
                "other",
                wrong_repo_secret,
                "read",
                u64::MAX
            ),
            token(
                "tok-ro",
                "reader",
                "repo",
                readonly_secret,
                "read",
                u64::MAX
            ),
            token("tok-rw", "writer", "repo", write_secret, "write", u64::MAX),
        ]),
    );
    let log_path = temp.0.join("refusals.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log_path).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();

    // 401 pre-auth: missing, bad bearer, bad basic, and nonexistent repo must be generic & identical
    let unauth_existing = get(&server, "/repo.git/info/refs?service=git-upload-pack", "");
    let unauth_missing = get(
        &server,
        "/does-not-exist.git/info/refs?service=git-upload-pack",
        "",
    );
    let unauth_bad_basic = get(
        &server,
        "/repo.git/info/refs?service=git-upload-pack",
        &format!("Authorization: Basic {basic_bad}\r\n"),
    );
    let (h1, b1) = assert_plain_text_refusal(&unauth_existing, 401, "auth_required");
    let (_, b2) = assert_plain_text_refusal(&unauth_missing, 401, "auth_required");
    let (_, b3) = assert_plain_text_refusal(&unauth_bad_basic, 401, "auth_required");
    assert_eq!(
        h1.get("www-authenticate").map(String::as_str),
        Some("Basic realm=\"Supremal Git\"")
    );
    assert_eq!(b1, b2);
    assert_eq!(b1, b3);

    // 403 distinct auth & policy refusals
    let expired_resp = get(
        &server,
        "/repo.git/info/refs?service=git-upload-pack",
        &format!("Authorization: Bearer {expired_secret}\r\n"),
    );
    let (_, expired_body) = assert_plain_text_refusal(&expired_resp, 403, "token_expired");
    assert!(
        expired_body.contains("age: expired "),
        "missing expiry age:\n{expired_body}"
    );

    let wrong_repo_resp = get(
        &server,
        "/repo.git/info/refs?service=git-upload-pack",
        &format!("Authorization: Bearer {wrong_repo_secret}\r\n"),
    );
    let (_, wrong_repo_body) =
        assert_plain_text_refusal(&wrong_repo_resp, 403, "forbidden_repository");
    assert!(wrong_repo_body.contains("other") && wrong_repo_body.contains("repo"));

    let readonly_resp = get(
        &server,
        "/repo.git/info/refs?service=git-receive-pack",
        &format!("Authorization: Bearer {readonly_secret}\r\n"),
    );
    let (_, readonly_body) = assert_plain_text_refusal(&readonly_resp, 403, "forbidden_action");
    assert!(readonly_body.contains("read"));

    let policy_resp = get(
        &server,
        "/repo.git/info/refs?service=git-receive-pack",
        &format!("Authorization: Bearer {write_secret}\r\n"),
    );
    let (_, policy_body) = assert_plain_text_refusal(&policy_resp, 403, "receive_pack_disabled");
    assert!(policy_body.contains("http.receivepack"));

    // All four 403 bodies must be distinct and leak zero secrets
    let all_bodies = [
        b1,
        b3,
        expired_body,
        wrong_repo_body,
        readonly_body,
        policy_body,
    ];
    for (i, left) in [expired_body, wrong_repo_body, readonly_body, policy_body]
        .iter()
        .enumerate()
    {
        for (j, right) in [expired_body, wrong_repo_body, readonly_body, policy_body]
            .iter()
            .enumerate()
        {
            if i != j {
                assert_ne!(left, right);
            }
        }
    }

    server.shutdown().unwrap();
    let log = fs::read_to_string(&log_path).unwrap();
    for secret in [
        expired_secret,
        wrong_repo_secret,
        readonly_secret,
        write_secret,
        bad_secret,
        &basic_bad,
    ] {
        assert!(!log.contains(secret), "secret leaked into access log");
        for body in all_bodies {
            assert!(!body.contains(secret), "secret leaked into HTTP body");
        }
    }

    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for code in [
        "auth_required",
        "token_expired",
        "forbidden_repository",
        "forbidden_action",
        "receive_pack_disabled",
    ] {
        assert!(
            entries.iter().any(|entry| {
                entry["outcome"] == "rejected"
                    && entry["error_code"] == code
                    && entry["error_detail"]
                        .as_str()
                        .is_some_and(|detail| !detail.is_empty())
            }),
            "missing JSONL log entry for error_code={code}: {entries:?}"
        );
    }
}

#[test]
fn refusal_bodies_report_limits_framing_headers_and_staging_capacity() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(
        &temp.0,
        json!([
            token("r1", "user-one", "repo", "test-u1", "read", u64::MAX),
            token("r2", "user-two", "repo", "test-u2", "read", u64::MAX),
            token(
                "missing",
                "user-missing",
                "missing",
                "test-missing",
                "read",
                u64::MAX
            ),
        ]),
    );
    configuration.limits.max_concurrent_per_user = 1;
    configuration.limits.max_request_body_bytes = 128;
    configuration.limits.max_transfer_duration_ms = 5000;
    let log_path = temp.0.join("limits.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log_path).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();

    // 404 route not found & repository not found (no host path leakage)
    let route_404 = get(&server, "/not-a-git-route", "");
    assert_plain_text_refusal(&route_404, 404, "route_not_found");
    let repo_404 = get(
        &server,
        "/missing.git/info/refs?service=git-upload-pack",
        "Authorization: Bearer test-missing\r\n",
    );
    let (_, repo_404_body) = assert_plain_text_refusal(&repo_404, 404, "repository_not_found");
    assert!(!repo_404_body.contains(&temp.0.to_string_lossy().to_string()));

    let auth = "Authorization: Bearer test-u1\r\n";
    let host = server.local_addr();

    // 400 malformed Git-Protocol & duplicate header
    let bad_proto = String::from_utf8(exchange(
        &server,
        format!(
            "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Git-Protocol: version=99\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    assert_plain_text_refusal(&bad_proto, 400, "bad_request_git_protocol");

    let dup_hdr = String::from_utf8(exchange(
        &server,
        b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
    ))
    .unwrap();
    assert_plain_text_refusal(&dup_hdr, 400, "bad_request_duplicate_header");

    // 411 missing Content-Length / Transfer-Encoding
    let no_len = String::from_utf8(exchange(
        &server,
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    assert_plain_text_refusal(&no_len, 411, "length_required");

    // 413 body too large (Content-Length)
    let too_large = String::from_utf8(exchange(
        &server,
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\nContent-Length: 200\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    let (_, too_large_body) = assert_plain_text_refusal(&too_large, 413, "body_too_large");
    assert!(too_large_body.contains("128"));

    // 415 unsupported Content-Type and Content-Encoding
    let bad_ct = String::from_utf8(exchange(
        &server,
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/json\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    assert_plain_text_refusal(&bad_ct, 415, "unsupported_media_type");

    let bad_ce = String::from_utf8(exchange(
        &server,
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    assert_plain_text_refusal(&bad_ce, 415, "unsupported_content_encoding");

    // 417 unsupported Expect
    let bad_expect = String::from_utf8(exchange(
        &server,
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\nExpect: something-else\r\nContent-Length: 0\r\n\r\n"
        )
        .as_bytes(),
    ))
    .unwrap();
    assert_plain_text_refusal(&bad_expect, 417, "expectation_failed");

    // 431 too many headers and oversized headers
    let mut many_headers =
        format!("GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {host}\r\n");
    for idx in 0..50 {
        many_headers.push_str(&format!("X-H-{idx}: val\r\n"));
    }
    many_headers.push_str("\r\n");
    let too_many = String::from_utf8(exchange(&server, many_headers.as_bytes())).unwrap();
    assert_plain_text_refusal(&too_many, 431, "too_many_headers");

    let huge_prefix = format!(
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {host}\r\nX-Pad: "
    );
    let huge_headers = format!("{huge_prefix}{}", "a".repeat(16 * 1024 - huge_prefix.len()));
    assert_eq!(huge_headers.len(), 16 * 1024);
    let oversized = String::from_utf8(exchange(&server, huge_headers.as_bytes())).unwrap();
    assert_plain_text_refusal(&oversized, 431, "headers_too_large");

    // Hold a connection for user-one that stages 100 bytes out of 128 shared budget and waits
    let mut held = connect(&server);
    held.write_all(
        format!(
            "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Type: application/x-git-upload-pack-request\r\nExpect: 100-continue\r\nContent-Length: 101\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let expected_continue = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut interim = [0u8; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
    held.read_exact(&mut interim).unwrap();
    assert_eq!(&interim, expected_continue);
    // Send 100 of 101 bytes so server reserves 100 bytes of shared staging and blocks waiting for byte 101
    held.write_all(&[b'x'; 100]).unwrap();
    held.flush().unwrap();

    // 429 concurrency limit for user-one with Retry-After
    let limited = get(&server, "/repo.git/info/refs?service=git-upload-pack", auth);
    let (h429, b429) = assert_plain_text_refusal(&limited, 429, "concurrency_limit_exceeded");
    assert!(
        h429.contains_key("retry-after"),
        "missing Retry-After on 429"
    );
    assert!(b429.contains("1 concurrent"));

    // 503 shared staging capacity exceeded for user-two with Retry-After.
    // Wait briefly and retry in a bounded loop so slower runners finish reserving the 100 held bytes
    // before asserting the 503 refusal.
    let mut staging_req = format!(
        "POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer test-u2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: 64\r\n\r\n"
    )
    .into_bytes();
    staging_req.extend([b'y'; 64]);
    let mut staging_resp = String::new();
    for _ in 0..20 {
        std::thread::park_timeout(Duration::from_millis(25));
        staging_resp = String::from_utf8(exchange(&server, &staging_req)).unwrap();
        if staging_resp.starts_with("HTTP/1.1 503 ") {
            break;
        }
    }
    let (h503, b503) = assert_plain_text_refusal(&staging_resp, 503, "staging_capacity_exceeded");
    assert!(
        h503.contains_key("retry-after"),
        "missing Retry-After on 503"
    );
    assert!(b503.contains("128"));

    drop(held);
    server.shutdown().unwrap();
}

#[test]
fn git_subprocess_stderr_is_logged_and_hidden_from_http_500_bodies() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let repo = temp.0.join("repo.git");
    checked(git(&repo).args(["config", "http.receivepack", "not-a-bool"]));

    let mut configuration = config(
        &temp.0,
        json!([token(
            "writer",
            "writer",
            "repo",
            "test-stderr",
            "write",
            u64::MAX
        )]),
    );
    let log_path = temp.0.join("stderr.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log_path).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();

    // Trigger git config failure (invalid boolean value for http.receivepack)
    let auth = "Authorization: Bearer test-stderr\r\n";
    let config_err = get(
        &server,
        "/repo.git/info/refs?service=git-receive-pack",
        auth,
    );
    let (_, config_body) =
        assert_plain_text_refusal(&config_err, 500, "receive_pack_config_failed");
    assert!(!config_body.contains("not-a-bool"));
    assert!(!config_body.contains("fatal:"));
    assert!(!config_body.contains(&temp.0.to_string_lossy().to_string()));

    // Corrupt repo config so git upload-pack fails on stderr with no stdout
    fs::write(repo.join("config"), "[broken\n").unwrap();
    let upload_err = get(&server, "/repo.git/info/refs?service=git-upload-pack", auth);
    let (_, upload_body) = assert_plain_text_refusal(&upload_err, 500, "git_output_failed");
    assert!(!upload_body.contains("bad config"));
    assert!(!upload_body.contains("fatal:"));
    assert!(!upload_body.contains(&temp.0.to_string_lossy().to_string()));

    server.shutdown().unwrap();
    let log = fs::read_to_string(&log_path).unwrap();
    assert!(!log.contains("test-stderr"));
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        entries.iter().any(|entry| {
            entry["status"] == 500
                && entry["outcome"] == "rejected"
                && entry["error_code"] == "receive_pack_config_failed"
                && entry["error_detail"].as_str().is_some_and(|detail| {
                    detail.contains("not-a-bool") || detail.contains("boolean")
                })
        }),
        "expected git config stderr in JSONL log: {entries:?}"
    );
    assert!(
        entries.iter().any(|entry| {
            entry["status"] == 500
                && entry["outcome"] == "rejected"
                && entry["error_code"] == "git_output_failed"
                && entry["error_detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("bad config"))
        }),
        "expected git upload-pack stderr in JSONL log: {entries:?}"
    );
}

#[test]
fn tls_handshake_failure_logs_error_code_and_detail() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(&temp.0, json!([]));
    configuration.tls = Some(generate_tls(&temp.0));
    let log_path = temp.0.join("tls.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log_path).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();

    let mut conn = connect(&server);
    let _ = conn.write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n");
    let mut sink = Vec::new();
    let _ = conn.read_to_end(&mut sink);
    drop(conn);

    server.shutdown().unwrap();
    let log = fs::read_to_string(&log_path).unwrap();
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        entries.iter().any(|entry| {
            entry["outcome"] == "tls_failed"
                && entry["error_code"] == "tls_handshake_failed"
                && entry["error_detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("Git TLS handshake failed"))
        }),
        "expected tls_failed entry with error_code and error_detail: {entries:?}"
    );
}

#[test]
fn timeout_refusal_returns_408_plain_text_and_logs_cause() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let mut configuration = config(
        &temp.0,
        json!([token(
            "reader",
            "reader",
            "repo",
            "test-timeout",
            "read",
            u64::MAX
        )]),
    );
    configuration.limits.io_timeout_ms = 200;
    let log_path = temp.0.join("timeout.jsonl");
    configuration.access_log = Some(jsonl_access_log(&log_path).unwrap());
    let server = GitHttpServer::bind(configuration).unwrap();

    let mut conn = connect(&server);
    let partial = format!(
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {}\r\n",
        server.local_addr()
    );
    conn.write_all(partial.as_bytes()).unwrap();
    let response = String::from_utf8(read_response_to_end(&mut conn)).unwrap();
    assert_plain_text_refusal(&response, 408, "request_timeout");

    server.shutdown().unwrap();
    let log = fs::read_to_string(&log_path).unwrap();
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        entries.iter().any(|entry| {
            entry["status"] == 408
                && entry["outcome"] == "rejected"
                && entry["error_code"] == "request_timeout"
                && entry["error_detail"]
                    .as_str()
                    .is_some_and(|detail| !detail.is_empty())
        }),
        "expected 408 timeout entry with error_code and error_detail: {entries:?}"
    );
}

#[test]
fn loopback_security_guards_reject_cross_origin_rebinding_and_emit_defensive_headers() {
    let temp = Temp::new();
    init(&temp.0, "sha1");
    let server = GitHttpServer::bind(config(
        &temp.0,
        json!([token(
            "reader",
            "reader",
            "repo",
            "test-guard",
            "read",
            u64::MAX
        )]),
    ))
    .unwrap();
    let addr = server.local_addr();
    let port = addr.port();
    let target = "/repo.git/info/refs?service=git-upload-pack";
    let auth = "Authorization: Bearer test-guard\r\n";

    let assert_defensive_headers = |response: &str| {
        assert!(
            response.contains("Cross-Origin-Resource-Policy: same-origin\r\n"),
            "missing CORP header: {response}"
        );
        assert!(
            response.contains("X-Content-Type-Options: nosniff\r\n"),
            "missing nosniff header: {response}"
        );
    };

    // Rejected requests: must return 403 Forbidden without WWW-Authenticate,
    // even when unauthenticated or targeting an unknown route.
    let wrong_port = if port == u16::MAX { 1 } else { port + 1 };
    let rejected_requests = [
        // DNS rebinding / invalid Host (unauthenticated -> still 403, no 401/WWW-Authenticate)
        format!("GET {target} HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
        // Invalid Host with valid auth
        format!("GET {target} HTTP/1.1\r\nHost: evil.example:{port}\r\n{auth}\r\n"),
        // Missing Host header
        format!("GET {target} HTTP/1.1\r\n{auth}\r\n"),
        // Mismatched port on loopback Host
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n{auth}\r\n"),
        // Omitted port when bound to ephemeral non-80 port
        format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n"),
        // Cross-origin Origin header
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\n\r\n"),
        // Any Origin header (even loopback) is rejected
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n{auth}\r\n"),
        // Cross-site and same-site Sec-Fetch-Site
        format!(
            "GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: cross-site\r\n{auth}\r\n"
        ),
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: same-site\r\n{auth}\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: CROSS-SITE\r\n\r\n"),
        // OPTIONS preflight (even with valid Host and auth, and on non-git route)
        format!("OPTIONS {target} HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n"),
        format!("OPTIONS /not-a-git-route HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    ];

    for request in &rejected_requests {
        let response = String::from_utf8(exchange(&server, request.as_bytes())).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for request:\n{request}\ngot:\n{response}"
        );
        assert!(
            !response.contains("WWW-Authenticate"),
            "403 must not include WWW-Authenticate:\n{response}"
        );
        assert_defensive_headers(&response);
    }

    // Accepted loopback Host variants and case-insensitive Sec-Fetch-Site values
    let accepted_requests = [
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: localhost:{port}\r\n{auth}\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: LOCALHOST:{port}\r\n{auth}\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: [::1]:{port}\r\n{auth}\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: none\r\n{auth}\r\n"),
        format!(
            "GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: same-origin\r\n{auth}\r\n"
        ),
        format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: NONE\r\n{auth}\r\n"),
        format!(
            "GET {target} HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: Same-Origin\r\n{auth}\r\n"
        ),
    ];

    for request in &accepted_requests {
        let response = String::from_utf8(exchange(&server, request.as_bytes())).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 for request:\n{request}\ngot:\n{response}"
        );
        assert_defensive_headers(&response);
    }

    // Defensive headers are also present on 401 and 404 responses
    let unauthorized = get(&server, target, "");
    assert!(unauthorized.starts_with("HTTP/1.1 401 "));
    assert_defensive_headers(&unauthorized);

    let not_found = get(&server, "/not-a-git-route", auth);
    assert!(not_found.starts_with("HTTP/1.1 404 "));
    assert_defensive_headers(&not_found);
}
