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
    GitHttpConfig, GitHttpServer, GitTokenStore, PreReceiveHook, TlsConfig, jsonl_access_log,
};
use forge_server::pre_receive::{GitWritePolicyConfig, RefProtectionRuleConfig};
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
        write_policy: GitWritePolicyConfig::default(),
        pre_receive_hook: Some(PreReceiveHook::Direct(PathBuf::from(env!(
            "CARGO_BIN_EXE_sup-pre-receive"
        )))),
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

#[test]
fn pushes_with_secrets_from_every_supported_family_are_refused_without_leaks() {
    let temp = Temp::new();
    let root = &temp.0;
    init(root, "sha1");
    let write = format!("test-w-sec-{}", std::process::id());
    let mut cfg = config(
        root,
        json!([token("writer", "dev", "repo", &write, "write", u64::MAX)]),
    );
    let log = root.join("requests.jsonl");
    cfg.access_log = Some(jsonl_access_log(&log).unwrap());
    let server = GitHttpServer::bind(cfg).unwrap();
    let url = format!("http://{}/repo.git", server.local_addr());

    checked(git(root).args(["init", "--initial-branch=main", "source"]));
    let source = root.join("source");
    fs::write(source.join("README.md"), "clean baseline\n").unwrap();
    checked(git(&source).args(["add", "README.md"]));
    checked(git(&source).args(["commit", "-m", "clean seed"]));
    checked(client(&source, &write, "2", false).args(["push", &url, "main"]));
    let baseline_head = checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/main"]));

    let samples: &[(&str, &str, &str)] = &[
        (
            "aws-akia",
            concat!("AKIA", "0123456789ABCDEF"),
            "secret-aws-access-key",
        ),
        (
            "aws-asia",
            concat!("ASIA", "FEDCBA9876543210"),
            "secret-aws-access-key",
        ),
        (
            "ghp",
            concat!("ghp_", "0123456789abcdef"),
            "secret-github-token",
        ),
        (
            "github-pat",
            concat!("github_pat_", "0123456789abcdef"),
            "secret-github-token",
        ),
        (
            "glpat",
            concat!("glpat-", "mockPersonalToken01234"),
            "secret-gitlab-token",
        ),
        (
            "glrt",
            concat!("glrt-", "mockRunnerToken012345"),
            "secret-gitlab-token",
        ),
        (
            "gldt",
            concat!("gldt-", "mockDeployToken012345"),
            "secret-gitlab-token",
        ),
        (
            "glimt",
            concat!("glimt-", "mockIncomingMail01234"),
            "secret-gitlab-token",
        ),
        (
            "gloas",
            concat!("gloas-", "mockOauthSecret012345"),
            "secret-gitlab-token",
        ),
        (
            "glcbt",
            concat!("glcbt-", "mockCiBuildToken01234"),
            "secret-gitlab-token",
        ),
        (
            "glft",
            concat!("glft-", "mockFeedToken01234567"),
            "secret-gitlab-token",
        ),
        (
            "glsoat",
            concat!("glsoat-", "mockServiceToken01234"),
            "secret-gitlab-token",
        ),
        (
            "gl-legacy",
            concat!("GR1348941", "mockLegacyRunner0123"),
            "secret-gitlab-token",
        ),
        (
            "slack",
            concat!("xoxb-", "0123456789abcdef"),
            "secret-slack-token",
        ),
        (
            "google",
            concat!("AIza", "SyMockGoogleApiKey0123456789"),
            "secret-google-api-key",
        ),
        (
            "npm",
            concat!("npm_", "mockNpmRegistryToken01234567"),
            "secret-npm-token",
        ),
        (
            "pypi",
            concat!("pypi-", "AgEIcHlwaS5vcmc0123456789"),
            "secret-pypi-token",
        ),
        (
            "stripe-rk",
            concat!("rk_live_", "mockRestrictedStripeKey01234"),
            "secret-stripe-key",
        ),
        (
            "stripe-whsec",
            concat!("whsec_", "mockWebhookSigningSecret0123"),
            "secret-stripe-key",
        ),
        (
            "openai",
            concat!("sk-", "demo0123456789abcdef"),
            "secret-openai-key",
        ),
        (
            "jwt",
            concat!("eyJMockHeader", ".eyJMockPayload", ".fakeSignature"),
            "secret-jwt",
        ),
        (
            "jwe",
            concat!(
                "eyJhbGciOiJSU0EtT0FFUCJ9",
                ".encKeyPart.ivPart.cipherPart.tagPart"
            ),
            "secret-jwt",
        ),
        (
            "cred-url",
            "https://alice:s3cr3t@github.com/org/repo.git",
            "secret-credentialed-url",
        ),
        (
            "pem-dsa",
            concat!(
                "-----BEGIN ",
                "DSA PRIVATE KEY-----\nbody\n-----END DSA PRIVATE KEY-----"
            ),
            "secret-private-key",
        ),
        (
            "pem-encrypted",
            concat!(
                "-----BEGIN ",
                "ENCRYPTED PRIVATE KEY-----\nbody\n-----END ENCRYPTED PRIVATE KEY-----"
            ),
            "secret-private-key",
        ),
    ];

    for (idx, &(label, secret, expected_rule)) in samples.iter().enumerate() {
        let branch = format!("leak-{idx}-{label}");
        checked(git(&source).args(["checkout", "-B", &branch, "main"]));
        fs::write(source.join("secret.txt"), format!("token = {secret}\n")).unwrap();
        checked(git(&source).args(["add", "secret.txt"]));
        checked(git(&source).args(["commit", "-m", &format!("add {label}")]));

        let push = client(&source, &write, "2", false)
            .args(["push", &url, &format!("{branch}:{branch}")])
            .output()
            .unwrap();
        assert!(
            !push.status.success(),
            "expected push with {label} secret to be refused"
        );
        let stderr = String::from_utf8_lossy(&push.stderr);
        let stdout = String::from_utf8_lossy(&push.stdout);
        assert!(
            stderr.contains(expected_rule),
            "expected rule '{expected_rule}' in stderr for {label}, got:\n{stderr}"
        );
        assert!(
            stderr.contains("next step:"),
            "expected remediation step in stderr for {label}, got:\n{stderr}"
        );
        assert!(
            !stderr.contains(secret) && !stdout.contains(secret),
            "raw secret for {label} leaked in client output"
        );
        assert!(
            !root.join(format!("repo.git/refs/heads/{branch}")).exists(),
            "ref {branch} must not be created after refusal"
        );
    }

    let current_head = checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/main"]));
    assert_eq!(current_head.stdout, baseline_head.stdout);

    server.shutdown().unwrap();
    let log_text = fs::read_to_string(log).unwrap();
    for &(_, secret, _) in samples {
        assert!(
            !log_text.contains(secret),
            "raw secret leaked in access log"
        );
    }
}

#[test]
fn protected_ref_and_size_limits_are_refused_with_refs_unchanged() {
    let temp = Temp::new();
    let root = &temp.0;
    init(root, "sha1");
    let write = format!("test-w-pol-{}", std::process::id());
    let mut cfg = config(
        root,
        json!([token("writer", "dev", "repo", &write, "write", u64::MAX)]),
    );
    cfg.write_policy = GitWritePolicyConfig {
        rules: vec![RefProtectionRuleConfig {
            name: "protect-main".into(),
            pattern: "refs/heads/main".into(),
            allow_direct_push: false,
            allow_force_push: false,
            allow_delete: false,
            require_signature: false,
            max_push_bytes: None,
            max_blob_bytes: None,
            scan_secrets: true,
        }],
        default_max_push_bytes: Some(2_048),
        default_max_blob_bytes: Some(512),
        scan_secrets_globally: true,
        allow_owner_override: false,
    };
    let server = GitHttpServer::bind(cfg).unwrap();
    let url = format!("http://{}/repo.git", server.local_addr());

    checked(git(root).args(["init", "--initial-branch=main", "source"]));
    let source = root.join("source");
    fs::write(source.join("small.txt"), "hello world\n").unwrap();
    checked(git(&source).args(["add", "small.txt"]));
    checked(git(&source).args(["commit", "-m", "small commit"]));

    // Direct push to protected refs/heads/main is refused.
    let protected = client(&source, &write, "2", false)
        .args(["push", &url, "main:refs/heads/main"])
        .output()
        .unwrap();
    assert!(!protected.status.success());
    let stderr = String::from_utf8_lossy(&protected.stderr);
    assert!(stderr.contains("protect-main"), "{stderr}");
    assert!(!root.join("repo.git/refs/heads/main").exists());

    // Clean small push to allowed feature branch succeeds.
    checked(client(&source, &write, "2", false).args(["push", &url, "main:refs/heads/feature"]));
    let feature_head =
        checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/feature"]));

    // Blob exceeding default_max_blob_bytes (512) is refused.
    fs::write(source.join("big.bin"), vec![b'x'; 700]).unwrap();
    checked(git(&source).args(["add", "big.bin"]));
    checked(git(&source).args(["commit", "-m", "oversized blob"]));
    let big_blob = client(&source, &write, "2", false)
        .args(["push", &url, "main:refs/heads/feature"])
        .output()
        .unwrap();
    assert!(!big_blob.status.success());
    let stderr = String::from_utf8_lossy(&big_blob.stderr);
    assert!(stderr.contains("max-blob-bytes"), "{stderr}");
    assert_eq!(
        checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/feature"])).stdout,
        feature_head.stdout
    );

    // Multiple small blobs exceeding default_max_push_bytes (2048) are refused.
    checked(git(&source).args(["reset", "--hard", "HEAD~1"]));
    for idx in 0..6 {
        fs::write(
            source.join(format!("part-{idx}.txt")),
            vec![b'a' + idx; 450],
        )
        .unwrap();
    }
    checked(git(&source).args(["add", "."]));
    checked(git(&source).args(["commit", "-m", "oversized push"]));
    let big_push = client(&source, &write, "2", false)
        .args(["push", &url, "main:refs/heads/feature"])
        .output()
        .unwrap();
    assert!(!big_push.status.success());
    let stderr = String::from_utf8_lossy(&big_push.stderr);
    assert!(stderr.contains("max-push-bytes"), "{stderr}");
    assert_eq!(
        checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/feature"])).stdout,
        feature_head.stdout
    );
}

#[test]
fn repository_supplied_hooks_are_ignored_and_missing_hook_binary_fails_closed() {
    let temp = Temp::new();
    let root = &temp.0;
    init(root, "sha1");

    // Plant a repository-supplied pre-receive hook that creates a marker file if executed.
    let sentinel = root.join("repo-hook-ran");
    let repo_hook = root.join("repo.git/hooks/pre-receive");
    fs::write(
        &repo_hook,
        format!("#!/bin/sh\necho ran > \"{}\"\nexit 0\n", sentinel.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&repo_hook, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let write = format!("test-w-hook-{}", std::process::id());
    let server = GitHttpServer::bind(config(
        root,
        json!([token("writer", "dev", "repo", &write, "write", u64::MAX)]),
    ))
    .unwrap();
    let url = format!("http://{}/repo.git", server.local_addr());

    checked(git(root).args(["init", "--initial-branch=main", "source"]));
    let source = root.join("source");
    fs::write(source.join("hello.txt"), "clean\n").unwrap();
    checked(git(&source).args(["add", "hello.txt"]));
    checked(git(&source).args(["commit", "-m", "clean"]));
    checked(client(&source, &write, "2", false).args(["push", &url, "main"]));
    assert!(
        !sentinel.exists(),
        "repository-supplied pre-receive hook must never be executed"
    );
    let baseline = checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/main"]));
    server.shutdown().unwrap();

    // Missing hook binary must fail closed and leave refs unchanged.
    let mut broken_cfg = config(
        root,
        json!([token("writer", "dev", "repo", &write, "write", u64::MAX)]),
    );
    broken_cfg.pre_receive_hook = Some(PreReceiveHook::Direct(root.join("does-not-exist")));
    let broken_server = GitHttpServer::bind(broken_cfg).unwrap();
    let broken_url = format!("http://{}/repo.git", broken_server.local_addr());

    checked(git(&source).args(["commit", "--allow-empty", "-m", "blocked"]));
    let denied = client(&source, &write, "2", false)
        .args(["push", &broken_url, "main"])
        .output()
        .unwrap();
    assert!(
        !denied.status.success(),
        "missing hook binary must fail closed"
    );
    assert_eq!(
        checked(git(&root.join("repo.git")).args(["rev-parse", "refs/heads/main"])).stdout,
        baseline.stdout
    );
}
