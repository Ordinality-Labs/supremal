use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use forge_connect::auth::{CurlOAuthTransport, OAuthHttpTransport, OAuthRequest};
use forge_connect::azure_devops::{
    AzCliTokenProvider, AzureCredential, AzureHttpTransport, AzureTokenProvider, CurlAzureTransport,
};
use forge_connect::fixture::record_mergify_fixture_with_key;
use forge_connect::runner_report::{self, Authorization, Destination, Host};
use forge_connect::{
    ConnectorScope, CurlForgejoTransport, CurlGitLabTransport, EndpointRecorder,
    ForgejoHttpResponse, ForgejoHttpTransport, GhCliAccountConfig, GhCliConfigTransport,
    GitLabHttpTransport, GraphQlTransport, TransportError,
};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct MockRunnerTransport;

impl runner_report::Transport for MockRunnerTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        _authorization: &str,
        _body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let body = if url.ends_with("/app") {
            json!({"id": 77}).to_string()
        } else if url.ends_with("/access_tokens") {
            json!({"token": "ghs_mock_install_token_123456"}).to_string()
        } else if method == "GET" {
            json!({"check_runs": []}).to_string()
        } else {
            json!({"id": 99}).to_string()
        };
        Ok(ForgejoHttpResponse {
            status: 200,
            body,
            total_count: None,
        })
    }
}

fn http_get_doctor(addr: &str, token: &str) -> Value {
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    serde_json::from_str(body).unwrap()
}

#[test]
fn transports_record_sanitized_endpoints_visible_in_cli_and_http_doctor() {
    let root = std::env::temp_dir().join(format!("sup-doctor-endpoints-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let empty_bin = root.join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let db = root.join("sup.db");
    let store = SqliteStore::open(&db).unwrap();
    drop(store);

    // Verify fresh local installation reports zero contacted endpoints.
    let fresh_human = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .env("SUP_DATA_DIR", &root)
        .arg("doctor")
        .output()
        .unwrap();
    assert!(fresh_human.status.success());
    let fresh_human_out = String::from_utf8(fresh_human.stdout).unwrap();
    assert!(
        fresh_human_out.contains("Doctor (telemetry: off, endpoints contacted: none)"),
        "{fresh_human_out}"
    );

    let fresh_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .env("SUP_DATA_DIR", &root)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(fresh_json.status.success());
    let fresh_doc: Value = serde_json::from_slice(&fresh_json.stdout).unwrap();
    assert_eq!(fresh_doc["data"]["telemetry"], false);
    assert_eq!(fresh_doc["data"]["endpoints_contacted"], json!([]));

    // Start `sup serve` BEFORE recording endpoints to verify concurrent transactional
    // recording never collides with WriterLock.
    let mut server = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(server.0.stdout.take().unwrap());
    let mut startup_line = String::new();
    stdout.read_line(&mut startup_line).unwrap();
    let startup: Value = serde_json::from_str(&startup_line).unwrap();
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap().to_owned();
    let token = startup["data"]["session_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Point PATH to an empty directory so `curl` and `az` fail immediately with ENOENT
    // without making any real network calls, while still auditing each destination before spawn.
    let original_path = std::env::var_os("PATH");
    let original_store = std::env::var_os("SUP_STORE_PATH");
    // SAFETY: This integration test binary contains only this single #[test] function.
    unsafe {
        std::env::set_var("PATH", &empty_bin);
        std::env::set_var("SUP_STORE_PATH", &db);
    }

    let recorder = EndpointRecorder::for_path(&db);

    // 1. github.rs (GhCliConfigTransport)
    let mut gh_cfg = GhCliConfigTransport::new(GhCliAccountConfig::new(
        "github.com",
        root.join("gh-config"),
    ))
    .with_gh_bin(empty_bin.join("missing-gh"))
    .with_endpoint_recorder(recorder.clone());
    assert!(gh_cfg.execute("query { viewer { login } }").is_err());

    // 2. auth/http.rs (CurlOAuthTransport)
    let mut oauth = CurlOAuthTransport;
    let _ = oauth.request(OAuthRequest {
        url: "https://user:secretpass@github.com/login/device/code?client_secret=ghp_secret1234567890#frag".to_owned(),
        bearer: None,
        form: None,
    });

    // 3. gitlab_http.rs (CurlGitLabTransport)
    let mut gitlab = CurlGitLabTransport::new(Some("glpat-test-token".to_owned()))
        .unwrap()
        .with_endpoint_recorder(recorder.clone());
    let _ = gitlab.get(
        "https://alice:pw@gitlab.com/api/v4/projects/owner%2Frepo/merge_requests?private_token=glpat-secret999#top",
    );

    // 4. forgejo/http.rs (CurlForgejoTransport)
    let mut forgejo = CurlForgejoTransport::new(Some("forgejo-test-token".to_owned()))
        .unwrap()
        .with_endpoint_recorder(recorder.clone());
    let _ = forgejo.request(
        "GET",
        "https://codeberg.org/api/v1/repos/owner/repo/pulls?token=supersecret",
        None,
    );

    // 5. azure_devops/http.rs (AzCliTokenProvider + CurlAzureTransport)
    let mut az_cli = AzCliTokenProvider;
    let _ = az_cli.token();
    let mut azure = CurlAzureTransport::new(AzureCredential::Pat(
        forge_connect::auth::SecretString::new("azure-pat-secret".to_owned()),
    ))
    .with_endpoint_recorder(recorder.clone());
    let _ = azure.get(
        "https://dev.azure.com/org/proj/_apis/git/repositories/repo/pullrequests?api-version=7.1&code=secret",
    );

    // 6. mergify.rs (record_live_status via record_mergify_fixture_with_key)
    let mergify_scope = ConnectorScope {
        host: "api.mergify.com".to_owned(),
        repository: Some("owner/repo".to_owned()),
        account: Some("operator".to_owned()),
    };
    let _ = record_mergify_fixture_with_key("mergify-app-key", &mergify_scope);

    // Restore PATH before spawning `sup doctor` subprocesses.
    unsafe {
        if let Some(p) = original_path {
            std::env::set_var("PATH", p);
        } else {
            std::env::remove_var("PATH");
        }
        if let Some(s) = original_store {
            std::env::set_var("SUP_STORE_PATH", s);
        } else {
            std::env::remove_var("SUP_STORE_PATH");
        }
    }

    // Verify `GET /api/v1/doctor` immediately reflects endpoints recorded concurrently
    // while `sup serve` holds WriterLock.
    let live_http = http_get_doctor(&addr, &token);
    assert!(
        live_http["data"]["endpoints_contacted"]
            .as_array()
            .unwrap()
            .len()
            >= 7
    );

    // 7. runner_report.rs (publish against active SqliteStore)
    // Stop server first so we can open `&db` with WriterLock for runner_report::publish,
    // then restart server to verify all endpoints including runner_report in both CLI & HTTP.
    drop(server);
    let mut store = SqliteStore::open(&db).unwrap();
    let dest = Destination::new(Host::GitHub, "https://api.github.com", "owner/repo").unwrap();
    let revision = Revision {
        commit: "0123456789abcdef0123456789abcdef01234567",
        tree: "fedcba9876543210fedcba9876543210fedcba98",
    };
    let result = RunnerResult {
        check: "build",
        tested: revision,
        attempt: 1,
        conclusion: Conclusion::Success,
        log_url: "https://logs.example.test/run/1",
    };
    let report = RunnerReport::new(result, revision, TrustClass::Trusted).unwrap();
    let outcome = runner_report::publish(
        &mut store,
        &mut MockRunnerTransport,
        &dest,
        Authorization::GitHubApp {
            installation_id: 123,
            jwt: "jwt-fixture-token",
        },
        &report,
    )
    .unwrap();
    assert_eq!(outcome, runner_report::Outcome::Delivered);
    drop(store);

    // Restart `sup serve` and verify CLI `--json`, HTTP `GET /api/v1/doctor`, and human `sup doctor`.
    let mut server = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(server.0.stdout.take().unwrap());
    startup_line.clear();
    stdout.read_line(&mut startup_line).unwrap();
    let startup: Value = serde_json::from_str(&startup_line).unwrap();
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let cli_json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .env("SUP_DATA_DIR", &root)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(cli_json_out.status.success());
    let cli_json_str = String::from_utf8(cli_json_out.stdout).unwrap();
    let cli_json: Value = serde_json::from_str(&cli_json_str).unwrap();
    let http_json = http_get_doctor(addr, token);

    // Strict JSON parity between CLI and HTTP.
    assert_eq!(http_json, cli_json);
    assert_eq!(cli_json["data"]["telemetry"], false);

    let endpoints = cli_json["data"]["endpoints_contacted"].as_array().unwrap();
    let summary: Vec<(&str, &str, &str)> = endpoints
        .iter()
        .map(|ep| {
            (
                ep["host"].as_str().unwrap(),
                ep["path_prefix"].as_str().unwrap(),
                ep["purpose"].as_str().unwrap(),
            )
        })
        .collect();

    for expected in [
        ("api.github.com", "/graphql", "github_graphql"),
        ("github.com", "/login/device/code", "oauth"),
        (
            "gitlab.com",
            "/api/v4/projects/owner%2Frepo/merge_requests",
            "gitlab_api",
        ),
        (
            "codeberg.org",
            "/api/v1/repos/owner/repo/pulls",
            "forgejo_api",
        ),
        (
            "login.microsoftonline.com",
            "/oauth2/v2.0/token",
            "azure_cli_auth",
        ),
        (
            "dev.azure.com",
            "/org/proj/_apis/git/repositories/repo/pullrequests",
            "azure_devops_api",
        ),
        (
            "api.mergify.com",
            "/v1/repos/owner/repo/merge-queue/status",
            "mergify_live_status",
        ),
        ("api.github.com", "/app", "runner_report"),
        (
            "api.github.com",
            "/repos/owner/repo/commits",
            "runner_report",
        ),
        (
            "api.github.com",
            "/repos/owner/repo/check-runs",
            "runner_report",
        ),
    ] {
        assert!(
            summary.contains(&expected),
            "expected {expected:?} in {summary:?}"
        );
    }

    // Verify human `sup doctor` output never says "endpoints contacted: none" and lists hosts.
    let cli_human_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .env("SUP_DATA_DIR", &root)
        .arg("doctor")
        .output()
        .unwrap();
    assert!(cli_human_out.status.success());
    let human = String::from_utf8(cli_human_out.stdout).unwrap();
    assert!(
        !human.contains("endpoints contacted: none"),
        "human doctor output still claims none:\n{human}"
    );
    assert!(human.contains("Contacted endpoints:"), "{human}");
    assert!(human.contains("https://api.github.com/graphql"), "{human}");
    assert!(
        human.contains("https://api.mergify.com/v1/repos/owner/repo/merge-queue/status"),
        "{human}"
    );

    // Verify zero secrets, tokens, query parameters, fragments, or userinfo appear in outputs.
    for forbidden in [
        "secretpass",
        "ghp_secret",
        "glpat-secret",
        "supersecret",
        "azure-pat-secret",
        "mergify-app-key",
        "jwt-fixture-token",
        "ghs_mock_install_token",
        "client_secret",
        "private_token",
        "api_key=",
        "#frag",
        "#top",
        "alice:pw",
        "0123456789abcdef0123456789abcdef01234567",
    ] {
        assert!(
            !cli_json_str.contains(forbidden),
            "forbidden secret '{forbidden}' leaked into JSON output"
        );
        assert!(
            !human.contains(forbidden),
            "forbidden secret '{forbidden}' leaked into human output"
        );
    }

    drop(server);
    let _ = std::fs::remove_dir_all(&root);
}
