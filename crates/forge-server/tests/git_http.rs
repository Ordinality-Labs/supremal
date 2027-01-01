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
use forge_core::account::AccountId;
use forge_core::git_http::GitTransferLimits;
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log,
};
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::{Value, json};

const PROFILE: &str = "work";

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

fn account(user_id: &str) -> AccountId {
    AccountId::new("github", "github.com", user_id).unwrap()
}

fn profile_dir(root: &Path, profile: &str) -> PathBuf {
    Profile::new(root, profile)
        .unwrap()
        .directory()
        .to_path_buf()
}

fn token(id: &str, user: &str, repo: &str, secret: &str, action: &str, expiry: u64) -> Value {
    token_for(
        id,
        PROFILE,
        &account(user).to_string(),
        repo,
        secret,
        action,
        expiry,
    )
}

fn token_for(
    id: &str,
    profile: &str,
    account_id: &str,
    repo: &str,
    secret: &str,
    action: &str,
    expiry: u64,
) -> Value {
    json!({
        "id": id,
        "profile": profile,
        "account_id": account_id,
        "repo": repo,
        "secret": secret,
        "allowed_action": action,
        "expires_at_ms": expiry
    })
}

fn config(root: &Path, tokens: Value) -> GitHttpConfig {
    let profile = Profile::new(root, PROFILE).unwrap();
    let db_path = profile.database();
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        if let Some(array) = tokens.as_array() {
            for item in array {
                if let Some(id) = item["account_id"].as_str().and_then(AccountId::parse) {
                    store.activate_account(&id).unwrap();
                }
            }
        }
    }
    GitHttpConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        profile: PROFILE.to_owned(),
        db_path,
        repos_root: root.to_owned(),
        tls: None,
        limits: GitTransferLimits::default(),
        tokens: Arc::new(GitTokenStore::from_reader(tokens.to_string().as_bytes()).unwrap()),
        access_log: None,
    }
}

fn init(root: &Path, format: &str) {
    init_in_profile(root, PROFILE, format);
}

fn init_in_profile(root: &Path, profile: &str, format: &str) {
    let dir = profile_dir(root, profile);
    fs::create_dir_all(&dir).unwrap();
    checked(git(&dir).args([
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
    assert!(
        !profile_dir(root, PROFILE)
            .join("repo.git/refs/heads/denied")
            .exists()
    );
    server.shutdown().unwrap();
    let log = fs::read_to_string(log).unwrap();
    for secret in [&write, &read] {
        assert!(!log.contains(secret));
    }
    let entries: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(entries.iter().any(|entry| {
        entry["status"] == 403
            && entry["profile"] == PROFILE
            && entry["account_id"] == account("reader").to_string()
    }));
    assert!(entries.iter().any(|entry| {
        entry["status"] == 200
            && entry["profile"] == PROFILE
            && entry["account_id"] == account("author").to_string()
            && entry["bytes_in"].as_u64().unwrap() > 1024
    }));
    assert!(
        entries
            .iter()
            .any(|entry| entry["bytes_out"].as_u64().unwrap() > 1024)
    );
    let store =
        SqliteStore::open_readonly(Profile::new(root, PROFILE).unwrap().database()).unwrap();
    let events = store.api_events_after(0, 100).unwrap();
    let write_events: Vec<_> = events
        .iter()
        .filter(|event| event.kind == "action")
        .collect();
    assert!(
        write_events.len() >= 2,
        "expected action_log entries for both authenticated pushes, got {}",
        write_events.len()
    );
    for event in write_events {
        let log_entries = store.list_action_log(&event.changed_id).unwrap();
        assert_eq!(log_entries.len(), 1);
        let entry = &log_entries[0].entry;
        assert_eq!(entry.event_kind, "git_http_write");
        assert_eq!(entry.account, account("author").to_string());
        let detail: Value = serde_json::from_str(&entry.detail).unwrap();
        assert_eq!(detail["profile"], PROFILE);
        assert_eq!(detail["account_id"], account("author").to_string());
        assert_eq!(detail["repo"], "repo");
        assert!(!entry.detail.contains(&write));
        assert!(!entry.detail.contains(&read));
    }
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
    let request = format!("GET {target} HTTP/1.1\r\nHost: test\r\n{auth}\r\n");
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
    let encoded = STANDARD.encode(format!("{}:test-good", account("person")));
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
    let repo = profile_dir(&temp.0, PROFILE).join("repo.git");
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
        "POST /repo.git/git-receive-pack HTTP/1.1\r\nHost: test\r\n{auth}Content-Type: application/x-git-receive-pack-request\r\nContent-Length: 0\r\n\r\n"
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
    let repo = profile_dir(&temp.0, PROFILE).join("repo.git");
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
    stream.write_all(b"POST /repo.git/git-receive-pack HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer test-policy\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n").unwrap();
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
    let first_account = account("first");
    configuration.access_log = Some(Arc::new(move |entry| {
        if entry.account_id == Some(&first_account)
            && (entry.status == 408 || entry.outcome == "cancelled")
        {
            let _ = cancelled.send(());
        }
    }));
    let server = GitHttpServer::bind(configuration).unwrap();
    let mut held = BufReader::new(connect(&server));
    held.get_mut().write_all(b"POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer test-held\r\nContent-Type: application/x-git-upload-pack-request\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n").unwrap();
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
    let _stalled: Vec<_> = (0..16)
        .map(|_| {
            let mut conn = connect(&server);
            conn.write_all(
                b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: test\r\n",
            )
            .unwrap();
            conn
        })
        .collect();
    let mut admitted = connect(&server);
    admitted
        .set_read_timeout(Some(Duration::from_secs(7)))
        .unwrap();
    admitted.write_all(b"GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer test-admit\r\n\r\n").unwrap();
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
    let mut request = format!("POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer test-large\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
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
    let prefix = b"POST /repo.git/git-upload-pack HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer test-read\r\nGit-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\n";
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
fn token_store_rejects_invalid_account_id_and_server_enforces_profile_accounts_and_root() {
    // Token without a valid AccountId fails closed at load time.
    let bad_tokens = json!([{
        "id": "bad",
        "profile": "work",
        "account_id": "alice",
        "repo": "repo",
        "secret": "test-bad-account",
        "allowed_action": "read",
        "expires_at_ms": u64::MAX
    }]);
    assert!(GitTokenStore::from_reader(bad_tokens.to_string().as_bytes()).is_err());

    let temp = Temp::new();
    // Create a flat repo outside the profile root and a repo in another profile.
    checked(git(&temp.0).args(["init", "--bare", "--initial-branch=main", "flat.git"]));
    init_in_profile(&temp.0, "personal", "sha1");
    init_in_profile(&temp.0, "work", "sha1");

    let active_work = AccountId::new("github", "work.example", "alice").unwrap();
    let inactive_work = AccountId::new("github", "github.com", "alice").unwrap();
    let missing_work = AccountId::new("gitlab", "gitlab.com", "alice").unwrap();

    let profile = Profile::new(&temp.0, "work").unwrap();
    let db_path = profile.database();
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        store.activate_account(&active_work).unwrap();
        store.activate_account(&inactive_work).unwrap();
        store.disconnect_account(&inactive_work).unwrap();
    }

    let tokens = json!([
        token_for(
            "active",
            "work",
            &active_work.to_string(),
            "repo",
            "sec-active",
            "read",
            u64::MAX
        ),
        token_for(
            "flat",
            "work",
            &active_work.to_string(),
            "flat",
            "sec-flat",
            "read",
            u64::MAX
        ),
        token_for(
            "wrong-profile",
            "personal",
            &active_work.to_string(),
            "repo",
            "sec-other-profile",
            "read",
            u64::MAX
        ),
        token_for(
            "inactive",
            "work",
            &inactive_work.to_string(),
            "repo",
            "sec-inactive",
            "read",
            u64::MAX
        ),
        token_for(
            "missing",
            "work",
            &missing_work.to_string(),
            "repo",
            "sec-missing",
            "read",
            u64::MAX
        ),
    ]);
    let server = GitHttpServer::bind(GitHttpConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        profile: "work".to_owned(),
        db_path,
        repos_root: temp.0.clone(),
        tls: None,
        limits: GitTransferLimits::default(),
        tokens: Arc::new(GitTokenStore::from_reader(tokens.to_string().as_bytes()).unwrap()),
        access_log: None,
    })
    .unwrap();

    let target = "/repo.git/info/refs?service=git-upload-pack";
    assert!(
        get(&server, target, "Authorization: Bearer sec-active\r\n").starts_with("HTTP/1.1 200 ")
    );
    assert!(
        get(
            &server,
            target,
            "Authorization: Bearer sec-other-profile\r\n"
        )
        .starts_with("HTTP/1.1 403 ")
    );
    assert!(
        get(&server, target, "Authorization: Bearer sec-inactive\r\n").starts_with("HTTP/1.1 403 ")
    );
    assert!(
        get(&server, target, "Authorization: Bearer sec-missing\r\n").starts_with("HTTP/1.1 403 ")
    );
    // Flat repository outside profile-work must return 404 even with a valid token.
    assert!(
        get(
            &server,
            "/flat.git/info/refs?service=git-upload-pack",
            "Authorization: Bearer sec-flat\r\n",
        )
        .starts_with("HTTP/1.1 404 ")
    );
}

#[cfg(unix)]
#[test]
fn child_git_processes_do_not_inherit_ambient_host_credentials() {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var_os("SUP_TEST_CHILD_ENV_ISOLATION").is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "child_git_processes_do_not_inherit_ambient_host_credentials",
            ])
            .env("SUP_TEST_CHILD_ENV_ISOLATION", "1")
            .env("GH_TOKEN", "leaked-gh-token")
            .env("GITHUB_TOKEN", "leaked-github-token")
            .env("SSH_AUTH_SOCK", "/tmp/leaked-ssh-agent.sock")
            .env("AZURE_CONFIG_DIR", "/tmp/leaked-azure")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let temp = Temp::new();
    let root = &temp.0;
    init(root, "sha1");
    let repo_dir = profile_dir(root, PROFILE).join("repo.git");
    let env_dump = root.join("child-env.txt");
    let hook = repo_dir.join("hooks/pre-receive");
    fs::write(
        &hook,
        format!("#!/bin/sh\nenv > '{}'\n", env_dump.display()),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

    let server = GitHttpServer::bind(config(
        root,
        json!([token(
            "writer",
            "author",
            "repo",
            "sec-env",
            "write",
            u64::MAX
        )]),
    ))
    .unwrap();
    let url = format!("http://{}/repo.git", server.local_addr());
    checked(git(root).args(["init", "--initial-branch=main", "source"]));
    let source = root.join("source");
    fs::write(source.join("file.txt"), "hello\n").unwrap();
    checked(git(&source).args(["add", "file.txt"]));
    checked(git(&source).args(["commit", "-m", "seed"]));
    checked(client(&source, "sec-env", "2", false).args(["push", &url, "main"]));
    server.shutdown().unwrap();

    let captured = fs::read_to_string(&env_dump).unwrap();
    for forbidden in [
        "GH_TOKEN=",
        "GITHUB_TOKEN=",
        "SSH_AUTH_SOCK=",
        "AZURE_CONFIG_DIR=",
        "leaked-gh-token",
        "leaked-github-token",
        "leaked-ssh-agent",
        "leaked-azure",
    ] {
        assert!(
            !captured.contains(forbidden),
            "child git process inherited forbidden env {forbidden:?}:\n{captured}"
        );
    }
    assert!(captured.contains("GIT_TERMINAL_PROMPT=0"));
    assert!(captured.contains("GIT_CONFIG_NOSYSTEM=1"));
    assert!(captured.contains("GIT_CONFIG_GLOBAL=/dev/null"));
}
