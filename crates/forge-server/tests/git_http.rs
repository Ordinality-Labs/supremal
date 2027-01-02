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
        database: None,
        repo_limits: forge_core::hosted_repo::RepoLimits::default(),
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

fn exchange(server: &GitHttpServer, request: &[u8]) -> Vec<u8> {
    let mut stream = connect(server);
    stream.write_all(request).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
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

fn hosted_config(
    db: &Path,
    tokens: Value,
    repo_limits: forge_core::hosted_repo::RepoLimits,
) -> GitHttpConfig {
    GitHttpConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        repos_root: PathBuf::new(),
        database: Some(db.to_owned()),
        repo_limits,
        tls: None,
        limits: GitTransferLimits::default(),
        tokens: Arc::new(GitTokenStore::from_reader(tokens.to_string().as_bytes()).unwrap()),
        access_log: None,
    }
}

#[test]
fn hosted_owner_name_clone_push_redirects_and_size_accounting() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_core::write_policy::{AuditOutcome, WritePath};
    use forge_store::hosted_repo::NewHostedRepo;
    use forge_store::{BareGitDataStore, SqliteStore};

    let temp = Temp::new();
    let db = temp.0.join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let repo = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "alpha",
                visibility: RepoVisibility::Public,
                description: "hosted test",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    let bare_path = store.hosted_repo_path(&repo.id).unwrap();
    assert_eq!(
        BareGitDataStore::open(&bare_path)
            .unwrap()
            .ref_format()
            .unwrap(),
        "reftable"
    );
    let initial_size = repo.size_bytes;
    drop(store);

    let server = GitHttpServer::bind(hosted_config(
        &db,
        json!([
            token(
                "alice-w",
                "Alice",
                "Alice/alpha",
                "tok-alice-w",
                "write",
                u64::MAX
            ),
            token(
                "alice-beta-w",
                "Alice",
                "Alice/beta",
                "tok-alice-beta",
                "write",
                u64::MAX
            ),
            token("bob-r", "Bob", "Alice/beta", "tok-bob-r", "read", u64::MAX),
        ]),
        RepoLimits::default(),
    ))
    .unwrap();

    let source = temp.0.join("source");
    checked(git(&temp.0).args(["init", "--initial-branch=main", "source"]));
    fs::write(source.join("hello.txt"), "hello hosted supremal\n").unwrap();
    checked(git(&source).args(["add", "hello.txt"]));
    checked(git(&source).args(["commit", "-m", "initial"]));

    let alpha_url = format!("http://{}/Alice/alpha.git", server.local_addr());
    checked(client(&source, "tok-alice-w", "2", false).args(["push", &alpha_url, "main"]));

    let store = SqliteStore::open_readonly(&db).unwrap();
    let after_push = store.get_hosted_repo_by_id("Alice", &repo.id).unwrap();
    assert!(
        after_push.size_bytes > initial_size,
        "expected size_bytes to grow after push ({} > {})",
        after_push.size_bytes,
        initial_size
    );
    let audits = store.list_policy_audit_events(&repo.id.0).unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].write_path, WritePath::GitPush);
    assert_eq!(audits[0].actor, "Alice");
    assert_eq!(audits[0].ref_name, "refs/heads/main");
    assert_eq!(audits[0].outcome, AuditOutcome::Allowed);
    drop(store);

    // Rename Alice/alpha -> Alice/beta and verify clone via old redirect alias succeeds.
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .rename_hosted_repo("Alice", "Alice", "alpha", "beta", 200)
        .unwrap();
    drop(store);

    checked(client(&temp.0, "tok-bob-r", "2", false).args([
        "clone",
        "-b",
        "main",
        &alpha_url,
        "cloned-via-redirect",
    ]));
    assert_eq!(
        fs::read_to_string(temp.0.join("cloned-via-redirect/hello.txt")).unwrap(),
        "hello hosted supremal\n"
    );

    // Push a second commit to the canonical renamed URL.
    fs::write(source.join("second.txt"), "second commit\n").unwrap();
    checked(git(&source).args(["add", "second.txt"]));
    checked(git(&source).args(["commit", "-m", "second"]));
    let beta_url = format!("http://{}/Alice/beta.git", server.local_addr());
    checked(client(&source, "tok-alice-beta", "2", false).args(["push", &beta_url, "main"]));

    server.shutdown().unwrap();
}

#[test]
fn hosted_visibility_archived_and_deleted_enforcement() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_store::SqliteStore;
    use forge_store::hosted_repo::NewHostedRepo;

    let temp = Temp::new();
    let db = temp.0.join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let _private = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "secret",
                visibility: RepoVisibility::Private,
                description: "private",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    let archived = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "frozen",
                visibility: RepoVisibility::Public,
                description: "archived",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    let archived_path = store.hosted_repo_path(&archived.id).unwrap();
    store
        .archive_hosted_repo("Alice", "Alice", "frozen", 150)
        .unwrap();
    let _deleted = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "gone",
                visibility: RepoVisibility::Public,
                description: "deleted",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    store
        .delete_hosted_repo("Alice", "Alice", "gone", 160)
        .unwrap();
    drop(store);

    let server = GitHttpServer::bind(hosted_config(
        &db,
        json!([
            token(
                "bob-priv",
                "Bob",
                "Alice/secret",
                "tok-bob-priv",
                "read",
                u64::MAX
            ),
            token(
                "bob-arch",
                "Bob",
                "Alice/frozen",
                "tok-bob-arch",
                "read",
                u64::MAX
            ),
            token(
                "alice-arch",
                "Alice",
                "Alice/frozen",
                "tok-alice-arch",
                "write",
                u64::MAX
            ),
            token(
                "alice-del",
                "Alice",
                "Alice/gone",
                "tok-alice-del",
                "write",
                u64::MAX
            ),
        ]),
        RepoLimits::default(),
    ))
    .unwrap();

    // Unauthorized access to private repository returns 404 without leaking existence.
    let priv_resp = get(
        &server,
        "/Alice/secret.git/info/refs?service=git-upload-pack",
        "Authorization: Bearer tok-bob-priv\r\n",
    );
    assert!(priv_resp.starts_with("HTTP/1.1 404 "), "{priv_resp}");

    // Deleted repository returns 404.
    let del_resp = get(
        &server,
        "/Alice/gone.git/info/refs?service=git-upload-pack",
        "Authorization: Bearer tok-alice-del\r\n",
    );
    assert!(del_resp.starts_with("HTTP/1.1 404 "), "{del_resp}");

    // Archived repository allows reads (200) but refuses writes (403 read-only) before quarantine.
    let arch_read = get(
        &server,
        "/Alice/frozen.git/info/refs?service=git-upload-pack",
        "Authorization: Bearer tok-bob-arch\r\n",
    );
    assert!(arch_read.starts_with("HTTP/1.1 200 "), "{arch_read}");

    let arch_write_info = get(
        &server,
        "/Alice/frozen.git/info/refs?service=git-receive-pack",
        "Authorization: Bearer tok-alice-arch\r\n",
    );
    assert!(
        arch_write_info.starts_with("HTTP/1.1 403 "),
        "{arch_write_info}"
    );
    assert!(
        arch_write_info.contains("archived") && arch_write_info.contains("read-only"),
        "{arch_write_info}"
    );

    let post_archived = format!(
        "POST /Alice/frozen.git/git-receive-pack HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer tok-alice-arch\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 4\r\n\r\n0000",
        server.local_addr()
    );
    let arch_post_resp = String::from_utf8(exchange(&server, post_archived.as_bytes())).unwrap();
    assert!(
        arch_post_resp.starts_with("HTTP/1.1 403 "),
        "{arch_post_resp}"
    );
    assert!(
        arch_post_resp.contains("archived") && arch_post_resp.contains("read-only"),
        "{arch_post_resp}"
    );

    // Ensure no quarantine directories were created in objects/.
    let has_quarantine = fs::read_dir(archived_path.join("objects"))
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with("incoming-"));
    assert!(!has_quarantine);

    server.shutdown().unwrap();
}

#[test]
fn hosted_write_policy_enforces_rules_and_records_audits() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_core::write_policy::AuditOutcome;
    use forge_store::SqliteStore;
    use forge_store::hosted_repo::NewHostedRepo;
    use forge_store::write_policy::{StoredRefProtectionRule, StoredWritePolicy};

    let temp = Temp::new();
    let db = temp.0.join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let repo = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "guarded",
                visibility: RepoVisibility::Public,
                description: "policy test",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    drop(store);

    let server = GitHttpServer::bind(hosted_config(
        &db,
        json!([
            token(
                "alice-w",
                "Alice",
                "Alice/guarded",
                "tok-alice",
                "write",
                u64::MAX
            ),
            token(
                "bob-w",
                "Bob",
                "Alice/guarded",
                "tok-bob",
                "write",
                u64::MAX
            ),
        ]),
        RepoLimits::default(),
    ))
    .unwrap();
    let url = format!("http://{}/Alice/guarded.git", server.local_addr());

    // Seed initial main branch before enabling strict protection rules.
    let source = temp.0.join("source");
    checked(git(&temp.0).args(["init", "--initial-branch=main", "source"]));
    fs::write(source.join("readme.txt"), "seed\n").unwrap();
    checked(git(&source).args(["add", "readme.txt"]));
    checked(git(&source).args(["commit", "-m", "seed"]));
    checked(client(&source, "tok-alice", "2", false).args(["push", &url, "main"]));

    // Persist branch protection & write policy rules in SQLite.
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .set_write_policy(
            &repo.id,
            &StoredWritePolicy {
                rules: vec![
                    StoredRefProtectionRule {
                        name: "protect-main".into(),
                        pattern: "refs/heads/main".into(),
                        allow_direct_push: false,
                        allow_force_push: false,
                        allow_delete: false,
                        require_signature: false,
                        max_push_bytes: None,
                        max_blob_bytes: None,
                        scan_secrets: true,
                        priority: 1,
                    },
                    StoredRefProtectionRule {
                        name: "signed-releases".into(),
                        pattern: "refs/heads/release/*".into(),
                        allow_direct_push: true,
                        allow_force_push: false,
                        allow_delete: false,
                        require_signature: true,
                        max_push_bytes: None,
                        max_blob_bytes: None,
                        scan_secrets: true,
                        priority: 2,
                    },
                    StoredRefProtectionRule {
                        name: "no-force-dev".into(),
                        pattern: "refs/heads/dev".into(),
                        allow_direct_push: true,
                        allow_force_push: false,
                        allow_delete: false,
                        require_signature: false,
                        max_push_bytes: None,
                        max_blob_bytes: None,
                        scan_secrets: true,
                        priority: 3,
                    },
                ],
                default_max_push_bytes: None,
                default_max_blob_bytes: Some(256),
                scan_secrets_globally: true,
                allow_owner_override: true,
            },
            200,
        )
        .unwrap();
    drop(store);

    // 1. Direct push to protected main by contributor is refused with rule name and next step.
    fs::write(source.join("readme.txt"), "direct edit\n").unwrap();
    checked(git(&source).args(["add", "readme.txt"]));
    checked(git(&source).args(["commit", "-m", "direct"]));
    let direct_out = client(&source, "tok-bob", "2", false)
        .args(["push", &url, "main"])
        .output()
        .unwrap();
    assert!(!direct_out.status.success());
    let direct_err = String::from_utf8_lossy(&direct_out.stderr);
    assert!(direct_err.contains("protect-main"), "{direct_err}");
    assert!(direct_err.contains("next step:"), "{direct_err}");

    // 2. Delete of protected main is refused.
    let del_out = client(&source, "tok-bob", "2", false)
        .args(["push", &url, ":main"])
        .output()
        .unwrap();
    assert!(!del_out.status.success());
    let del_err = String::from_utf8_lossy(&del_out.stderr);
    assert!(del_err.contains("protect-main"), "{del_err}");

    // 3. Unsigned commit to signature-required release/* branch is refused.
    let unsigned_out = client(&source, "tok-bob", "2", false)
        .args(["push", &url, "HEAD:refs/heads/release/v1"])
        .output()
        .unwrap();
    assert!(!unsigned_out.status.success());
    let unsigned_err = String::from_utf8_lossy(&unsigned_out.stderr);
    assert!(
        unsigned_err.contains("required-signature"),
        "{unsigned_err}"
    );

    // 4. Oversized blob (> 256 bytes) on unprotected feature branch is refused.
    checked(git(&source).args(["checkout", "-b", "oversized", "HEAD~1"]));
    fs::write(source.join("big.txt"), "x".repeat(400)).unwrap();
    checked(git(&source).args(["add", "big.txt"]));
    checked(git(&source).args(["commit", "-m", "big blob"]));
    let big_out = client(&source, "tok-bob", "2", false)
        .args(["push", &url, "oversized"])
        .output()
        .unwrap();
    assert!(!big_out.status.success());
    let big_err = String::from_utf8_lossy(&big_out.stderr);
    assert!(big_err.contains("max-blob-bytes"), "{big_err}");

    // 5. Leaked secret in blob is refused without echoing the secret value.
    checked(git(&source).args(["checkout", "-b", "leaked", "HEAD~1"]));
    let secret_value = format!("{}{}", "ghp_", "0123456789abcdef");
    fs::write(source.join("creds.txt"), format!("token={secret_value}\n")).unwrap();
    checked(git(&source).args(["add", "creds.txt"]));
    checked(git(&source).args(["commit", "-m", "oops"]));
    let secret_out = client(&source, "tok-bob", "2", false)
        .args(["push", &url, "leaked"])
        .output()
        .unwrap();
    assert!(!secret_out.status.success());
    let secret_err = String::from_utf8_lossy(&secret_out.stderr);
    assert!(secret_err.contains("secret-github-token"), "{secret_err}");
    assert!(!secret_err.contains(&secret_value), "{secret_err}");

    // 6. Force-push to no-force-dev is refused.
    checked(git(&source).args(["checkout", "-b", "dev", "main"]));
    checked(client(&source, "tok-bob", "2", false).args(["push", &url, "dev"]));
    checked(git(&source).args(["reset", "--hard", "HEAD~1"]));
    fs::write(source.join("diverge.txt"), "diverged\n").unwrap();
    checked(git(&source).args(["add", "diverge.txt"]));
    checked(git(&source).args(["commit", "-m", "diverged"]));
    let force_out = client(&source, "tok-bob", "2", false)
        .args(["push", "--force", &url, "dev"])
        .output()
        .unwrap();
    assert!(!force_out.status.success());
    let force_err = String::from_utf8_lossy(&force_out.stderr);
    assert!(force_err.contains("no-force-dev"), "{force_err}");

    // 7. Owner override with reason succeeds and records an Overridden audit event.
    checked(git(&source).args(["checkout", "main"]));
    checked(client(&source, "tok-alice", "2", false).args([
        "push",
        "-o",
        "override-reason=emergency-trunk-fix",
        &url,
        "main",
    ]));

    let store = SqliteStore::open_readonly(&db).unwrap();
    let audits = store.list_policy_audit_events(&repo.id.0).unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.outcome == AuditOutcome::Refused && a.rule == "protect-main")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.outcome == AuditOutcome::Refused && a.rule == "required-signature")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.outcome == AuditOutcome::Refused && a.rule == "max-blob-bytes")
    );
    assert!(
        audits
            .iter()
            .any(|a| a.outcome == AuditOutcome::Refused && a.rule == "secret-github-token")
    );
    assert!(audits.iter().any(|a| {
        a.outcome == AuditOutcome::Overridden
            && a.rule == "protect-main"
            && a.detail == "emergency-trunk-fix"
    }));
    // Ensure no audit event ever contains the secret value.
    assert!(audits.iter().all(|a| !a.detail.contains(&secret_value)));
    drop(store);

    server.shutdown().unwrap();
}

#[test]
fn hosted_repo_limits_reject_push_exceeding_max_repo_bytes() {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_store::SqliteStore;
    use forge_store::hosted_repo::NewHostedRepo;

    let temp = Temp::new();
    let db = temp.0.join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let repo = store
        .create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name: "quota",
                visibility: RepoVisibility::Public,
                description: "quota test",
            },
            RepoLimits::default(),
            100,
        )
        .unwrap();
    let tight_limits = RepoLimits {
        max_repos: 10,
        max_repo_bytes: repo.size_bytes + 32,
    };
    drop(store);

    let server = GitHttpServer::bind(hosted_config(
        &db,
        json!([token(
            "alice-w",
            "Alice",
            "Alice/quota",
            "tok-alice",
            "write",
            u64::MAX
        )]),
        tight_limits,
    ))
    .unwrap();
    let url = format!("http://{}/Alice/quota.git", server.local_addr());

    let source = temp.0.join("source");
    checked(git(&temp.0).args(["init", "--initial-branch=main", "source"]));
    fs::write(source.join("data.bin"), "a".repeat(2048)).unwrap();
    checked(git(&source).args(["add", "data.bin"]));
    checked(git(&source).args(["commit", "-m", "over quota"]));

    let out = client(&source, "tok-alice", "2", false)
        .args(["push", &url, "main"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("size limit exceeded"), "{stderr}");

    server.shutdown().unwrap();
}
