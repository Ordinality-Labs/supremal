use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    io::Write,
    net::TcpStream,
};

use serde_json::json;

use super::*;

const ACCESS: &str = "mock-seeded-initial-access";
const REFRESH: &str = "mock-seeded-initial-refresh";
const ROTATED: &str = "mock-seeded-rotated-access";

#[derive(Default)]
struct Clock {
    ms: Cell<i64>,
    waits: Cell<usize>,
}

impl OAuthClock for Clock {
    fn now_ms(&self) -> i64 {
        self.ms.get()
    }
    fn wait(&self, duration: Duration) {
        self.ms.set(self.ms.get() + duration.as_millis() as i64);
        self.waits.set(self.waits.get() + 1);
    }
}

#[derive(Default)]
struct InMemoryCredentialStore(HashMap<String, SecretString>, Option<String>);

impl CredentialStore for InMemoryCredentialStore {
    fn backend(&self) -> &'static str {
        "test-memory"
    }
    fn put(&mut self, id: &str, data: &SecretString) -> Result<(), AuthError> {
        self.0.insert(id.to_owned(), data.clone());
        Ok(())
    }
    fn get(&self, id: &str) -> Result<SecretString, AuthError> {
        self.0.get(id).cloned().ok_or(AuthError::SecretMissing)
    }
    fn delete(&mut self, id: &str) -> Result<(), AuthError> {
        if self.1.as_deref() == Some(id) {
            return Err(AuthError::StoreFailure);
        }
        self.0
            .remove(id)
            .map(|_| ())
            .ok_or(AuthError::SecretMissing)
    }
}

struct UnavailableCredentialStore;

impl CredentialStore for UnavailableCredentialStore {
    fn backend(&self) -> &'static str {
        "unavailable"
    }
    fn put(&mut self, _: &str, _: &SecretString) -> Result<(), AuthError> {
        Err(AuthError::StoreUnavailable)
    }
    fn get(&self, _: &str) -> Result<SecretString, AuthError> {
        Err(AuthError::StoreUnavailable)
    }
    fn delete(&mut self, _: &str) -> Result<(), AuthError> {
        Err(AuthError::StoreUnavailable)
    }
}

#[derive(Default)]
struct Script {
    replies: VecDeque<(u16, Value)>,
    requests: Vec<OAuthRequest>,
}

impl Script {
    fn reply(&mut self, status: u16, body: Value) {
        self.replies.push_back((status, body));
    }
}

impl OAuthHttpTransport for Script {
    fn request(&mut self, request: OAuthRequest) -> Result<OAuthResponse, AuthError> {
        self.requests.push(request);
        let (status, body) = self.replies.pop_front().expect("unexpected HTTP request");
        Ok(OAuthResponse {
            status,
            body: SecretString::new(body.to_string()),
        })
    }
}

fn config(provider: Provider) -> OAuthConfig {
    let instance = match provider {
        Provider::GitHub => "https://github.com",
        Provider::GitLab => "https://gitlab.example",
        Provider::Forgejo => "https://forge.example",
    };
    OAuthConfig::new(provider, instance, "app-test").unwrap()
}

fn start(http: &mut Script, cfg: &OAuthConfig) {
    http.reply(
        200,
        json!({"verification_uri": cfg.url("/device"), "user_code": "U-246",
        "device_code": "private-device-code", "expires_in": 120, "interval": 3}),
    );
}

fn token(access: &str, refresh: Option<&str>) -> Value {
    let mut body = json!({"access_token": access, "token_type":"Bearer", "expires_in":60});
    if let Some(refresh) = refresh {
        body["refresh_token"] = json!(refresh);
    }
    body
}

fn assert_clean(text: &str) {
    for secret in [ACCESS, REFRESH, ROTATED] {
        assert!(!text.contains(secret));
    }
}

fn stored_account(
    provider: Provider,
    refresh: Option<&str>,
) -> (CredentialRef, InMemoryCredentialStore) {
    let cfg = config(provider);
    let tokens = Tokens::from_response(&token(ACCESS, refresh), &cfg.scopes(), 0, None).unwrap();
    let mut secrets = InMemoryCredentialStore::default();
    let row = CredentialRef {
        id: "test-reference".to_owned(),
        provider,
        instance: cfg.instance.clone(),
        provider_user_id: "42".to_owned(),
        login: "test-user".to_owned(),
        scopes: cfg.scopes(),
        store_backend: secrets.backend().to_owned(),
        status: CredentialStatus::Active,
        expires_at_ms: tokens.expires_at_ms,
        created_at_ms: 0,
        updated_at_ms: 0,
    };
    secrets.put(&row.id, &tokens.encode(&cfg)).unwrap();
    (row, secrets)
}

#[test]
fn github_forbidden_does_not_revoke_credentials() {
    let (mut row, mut secrets) = stored_account(Provider::GitHub, None);
    let before = row.clone();
    let mut http = Script::default();
    http.reply(403, json!({"message":"API rate limit exceeded"}));
    http.reply(
        403,
        json!({"message":"Resource not accessible by integration"}),
    );
    http.reply(200, json!({"id":42, "login":"test-user"}));
    for _ in 0..2 {
        assert!(matches!(
            ensure_valid_token(&mut row, &mut http, &mut secrets, &Clock::default()),
            Err(AuthError::RequestFailed)
        ));
        assert_eq!(row, before);
    }
    assert!(
        ensure_valid_token(&mut row, &mut http, &mut secrets, &Clock::default())
            .unwrap()
            .is_some()
    );
}

#[test]
fn early_host_unauthorized_refreshes_once_and_only_revokes_on_terminal_failure() {
    for result in [200, 401, 503] {
        let (mut row, mut secrets) = stored_account(Provider::Forgejo, Some(REFRESH));
        let mut http = Script::default();
        http.reply(401, json!({}));
        http.reply(result, token(ROTATED, None));
        if result == 200 {
            http.reply(200, json!({"id":42, "login":"test-user"}));
        }
        let checked = ensure_valid_token(&mut row, &mut http, &mut secrets, &Clock::default());
        match result {
            200 => {
                assert!(
                    checked
                        .unwrap()
                        .is_some_and(|value| value.expose_secret() == ROTATED)
                );
                assert_eq!(row.status, CredentialStatus::Active);
            }
            401 => {
                assert!(checked.unwrap().is_none());
                assert_eq!(row.status, CredentialStatus::Revoked);
            }
            _ => {
                assert!(matches!(checked, Err(AuthError::RequestFailed)));
                assert_eq!(row.status, CredentialStatus::Active);
            }
        }
        assert_eq!(http.requests[1].url, config(Provider::Forgejo).token_url());
        assert_eq!(http.requests.len(), if result == 200 { 3 } else { 2 });
    }
}

#[test]
fn forgejo_rejected_refresh_requires_sign_in_again() {
    let (mut row, mut secrets) = stored_account(Provider::Forgejo, Some(REFRESH));
    let clock = Clock::default();
    clock.ms.set(row.expires_at_ms.unwrap());
    let mut http = Script::default();
    http.reply(
        400,
        json!({"error":"unauthorized_client", "error_description":REFRESH}),
    );
    assert!(
        ensure_valid_token(&mut row, &mut http, &mut secrets, &clock)
            .unwrap()
            .is_none()
    );
    assert_eq!(row.status, CredentialStatus::Revoked);
    assert!(row.status.message().unwrap().contains("Sign in again"));
    assert_eq!(http.requests.len(), 1);
}

#[test]
fn both_device_grants_honor_pending_and_slow_down_and_reject_denials() {
    for provider in [Provider::GitHub, Provider::GitLab] {
        let cfg = config(provider);
        let mut http = Script::default();
        start(&mut http, &cfg);
        http.reply(400, json!({"error":"authorization_pending"}));
        http.reply(400, json!({"error":"slow_down"}));
        http.reply(200, token(ACCESS, Some(REFRESH)));
        let clock = Clock::default();
        let result = device_flow(&cfg, &mut http, &clock, |prompt| {
            assert!(matches!(
                prompt,
                SignInPrompt::Device {
                    user_code: "U-246",
                    ..
                }
            ));
        })
        .unwrap();
        assert!(result.access.expose_secret() == ACCESS);
        assert_eq!(
            format!("{:?} {}", result.access, result.access),
            "[REDACTED] [REDACTED]"
        );
        assert_eq!(clock.now_ms(), 14_000);
        assert_eq!(clock.waits.get(), 3);
        let device_path = if provider == Provider::GitHub {
            "/login/device/code"
        } else {
            "/oauth/authorize_device"
        };
        assert_eq!(http.requests[0].url, cfg.url(device_path));
        assert_eq!(
            http.requests[0].form.as_ref().unwrap().expose_secret(),
            format!("client_id=app-test&scope={}", cfg.scopes())
        );
        assert_eq!(http.requests[1].url, cfg.token_url());
        assert!(
            http.requests[1]
                .form
                .as_ref()
                .unwrap()
                .expose_secret()
                .contains("device_code=private-device-code")
        );

        for (code, expected) in [("access_denied", "denied"), ("expired_token", "expired")] {
            let mut http = Script::default();
            start(&mut http, &cfg);
            http.reply(400, json!({"error":code, "error_description":ACCESS}));
            let error = device_flow(&cfg, &mut http, &Clock::default(), |_| {})
                .err()
                .expect("terminal provider error")
                .to_string();
            assert!(error.contains(expected));
            assert_clean(&error);
        }
    }
}

#[test]
fn no_store_refuses_before_contacting_provider_or_opening_sqlite() {
    let mut http = Script::default();
    let result = sign_in(
        &config(Provider::GitHub),
        &mut http,
        &mut UnavailableCredentialStore,
        &Clock::default(),
        || panic!("must not open the database"),
        |_| panic!("must not prompt"),
    );
    assert!(matches!(result, Err(AuthError::StoreUnavailable)));
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("will not save a token")
    );
    assert!(http.requests.is_empty());
}

#[test]
fn loopback_ignores_bad_state_and_exchanges_matching_pkce_verifier() {
    let cfg = config(Provider::Forgejo);
    let mut http = Script::default();
    http.reply(200, json!({"version":"17.0.0+gitea-1.22.0"}));
    http.reply(200, token(ACCESS, None));
    let challenge = Cell::new(None);
    let result = loopback::flow(&cfg, &mut http, &Clock::default(), |prompt| {
        let SignInPrompt::Browser { authorization_url } = prompt else {
            panic!("not browser prompt")
        };
        let (_, query) = authorization_url.split_once('?').unwrap();
        let query: HashMap<_, _> = query
            .split('&')
            .map(|item| item.split_once('=').unwrap())
            .collect();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["scope"], "read%3Auser");
        challenge.set(Some(query["code_challenge"].to_owned()));
        let addr = query["redirect_uri"]
            .strip_prefix("http%3A%2F%2F")
            .unwrap()
            .strip_suffix("%2F")
            .unwrap()
            .replace("%3A", ":");
        assert!(addr.starts_with("127.0.0.1:"));
        for (state, code) in [("wrong-state", "bad-code"), (query["state"], "good-code")] {
            let mut socket = TcpStream::connect(&addr).unwrap();
            write!(
                socket,
                "GET /?code={code}&state={state} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
            )
            .unwrap();
        }
    })
    .unwrap();
    assert!(result.access.expose_secret() == ACCESS);
    let request: HashMap<_, _> = http.requests[1]
        .form
        .as_ref()
        .unwrap()
        .expose_secret()
        .split('&')
        .map(|item| item.split_once('=').unwrap())
        .collect();
    assert_eq!(request["code"], "good-code");
    assert_eq!(request["grant_type"], "authorization_code");
    assert_eq!(request["code_verifier"].len(), 43);
    assert_eq!(
        loopback::challenge(request["code_verifier"]),
        challenge.take().unwrap()
    );
}

#[test]
fn sqlite_contains_only_refs_through_refresh_revocation_and_logout() {
    let root = std::env::temp_dir().join(format!("sup-auth-{}", loopback::random_id().unwrap()));
    let path = root.join("forge.db");
    let cfg = config(Provider::GitLab);
    let mut http = Script::default();
    start(&mut http, &cfg);
    http.reply(200, token(ACCESS, Some(REFRESH)));
    http.reply(200, json!({"id":42, "username":"test-user"}));
    let clock = Clock::default();
    let mut secrets = InMemoryCredentialStore::default();
    let mut row = sign_in(
        &cfg,
        &mut http,
        &mut secrets,
        &clock,
        || SqliteStore::open(&path),
        |_| {},
    )
    .unwrap();
    let mut db = SqliteStore::open(&path).unwrap();
    assert_eq!(db.credential_refs().unwrap(), vec![row.clone()]);
    let suffix = row
        .id
        .strip_prefix("cred_")
        .expect("option-safe credential ID");
    assert_eq!(suffix.len(), 43);
    assert_eq!(row.provider_user_id, "42");
    assert_eq!(row.expires_at_ms, Some(63_000));
    assert_eq!(secrets.0.len(), 1);

    clock.ms.set(63_000);
    http.reply(200, token(ROTATED, None));
    http.reply(200, json!({"id":42, "username":"test-user"}));
    assert!(
        ensure_valid_token(&mut row, &mut http, &mut secrets, &clock)
            .unwrap()
            .is_some_and(|token| token.expose_secret() == ROTATED)
    );
    db.update_credential_status(&row).unwrap();
    assert_eq!(row.expires_at_ms, Some(123_000));

    let fresh = row.clone();
    http.reply(403, json!({"message":ROTATED}));
    assert!(
        ensure_valid_token(&mut row, &mut http, &mut secrets, &clock)
            .unwrap()
            .is_none()
    );
    db.update_credential_status(&row).unwrap();
    assert_eq!(row.status, CredentialStatus::Revoked);
    assert!(row.status.message().unwrap().contains("Sign in again"));
    assert_eq!(db.credential_ref(&row.id).unwrap(), Some(row.clone()));
    assert_clean(&format!("{:?}", db.credential_refs().unwrap()));

    let mut expired = fresh;
    clock.ms.set(123_000);
    http.reply(
        400,
        json!({"error":"invalid_grant", "error_description":REFRESH}),
    );
    assert!(
        ensure_valid_token(&mut expired, &mut http, &mut secrets, &clock)
            .unwrap()
            .is_none()
    );
    assert_eq!(expired.status, CredentialStatus::Revoked);
    assert!(http.replies.is_empty());

    for entry in std::fs::read_dir(&root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if name == "forge.db" || name == "forge.db-wal" || name.starts_with("forge.db.bak-") {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert_clean(&String::from_utf8_lossy(&bytes));
        }
    }
    logout(&mut db, &row, &mut secrets).unwrap();
    assert!(secrets.0.is_empty());
    assert!(db.credential_refs().unwrap().is_empty());
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unexpected_write_scope_and_secret_in_account_metadata_are_refused() {
    let mut reply = token(ACCESS, Some(REFRESH));
    reply["scope"] = json!("read_user,api");
    assert!(matches!(
        Tokens::from_response(&reply, "read_user", 0, None),
        Err(AuthError::UnapprovedScope)
    ));
    let cfg = config(Provider::GitLab);
    let mut http = Script::default();
    start(&mut http, &cfg);
    http.reply(200, token(ACCESS, Some(REFRESH)));
    http.reply(200, json!({"id":42, "username":ACCESS}));
    let mut secrets = InMemoryCredentialStore::default();
    let error = sign_in(
        &cfg,
        &mut http,
        &mut secrets,
        &Clock::default(),
        || panic!("must not write provider secrets to SQLite"),
        |_| {},
    )
    .unwrap_err();
    assert_clean(&format!("{error} {error:?}"));
    assert!(secrets.0.is_empty());
}

#[test]
fn signing_in_again_reuses_the_reference_even_when_deleting_it_would_fail() {
    let root =
        std::env::temp_dir().join(format!("sup-auth-again-{}", loopback::random_id().unwrap()));
    let path = root.join("forge.db");
    let cfg = config(Provider::GitLab);
    let mut secrets = InMemoryCredentialStore::default();
    let clock = Clock::default();
    let login = |access, secrets: &mut InMemoryCredentialStore| {
        let mut http = Script::default();
        start(&mut http, &cfg);
        http.reply(200, token(access, Some(REFRESH)));
        http.reply(200, json!({"id":42, "username":"test-user"}));
        sign_in(
            &cfg,
            &mut http,
            secrets,
            &clock,
            || SqliteStore::open(&path),
            |_| {},
        )
        .unwrap()
    };
    let first = login(ACCESS, &mut secrets);
    secrets.1 = Some(first.id.clone());
    let second = login(ROTATED, &mut secrets);
    assert_eq!(first.id, second.id);
    assert_eq!(first.created_at_ms, second.created_at_ms);
    assert!(second.updated_at_ms > first.updated_at_ms);
    assert_eq!(secrets.0.len(), 1);
    let (_, tokens) = Tokens::decode(secrets.get(&first.id).unwrap()).unwrap();
    assert!(tokens.access.expose_secret() == ROTATED);
    let db = SqliteStore::open(&path).unwrap();
    assert_eq!(db.credential_refs().unwrap(), vec![second]);
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_credential_manager_round_trips_a_generic_credential() {
    let id = format!("cred_{}", loopback::random_id().unwrap());
    let mut store = OsCredentialStore::new().unwrap();
    let data = SecretString::new("sample credential".to_owned());
    store.put(&id, &data).unwrap();
    let loaded = store.get(&id);
    store.delete(&id).unwrap();
    assert_eq!(loaded.unwrap(), data);
    assert!(matches!(store.get(&id), Err(AuthError::SecretMissing)));
}

#[test]
fn os_credential_store_delegates_round_trip_missing_and_error_mapping() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use crate::SystemSecretStore;
    use crate::credentials::{OAUTH_SERVICE, SecretBackend, unavailable};

    #[derive(Default)]
    struct MockBackend {
        entries: Mutex<BTreeMap<(String, String), String>>,
        fail_with: Mutex<Option<StoreError>>,
    }

    impl SecretBackend for MockBackend {
        fn load_secret(&self, service: &str, key: &str) -> Result<Option<String>, StoreError> {
            if let Some(err) = self.fail_with.lock().unwrap().take() {
                return Err(err);
            }
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(&(service.to_owned(), key.to_owned()))
                .cloned())
        }

        fn store_secret(
            &self,
            service: &str,
            _label: &str,
            key: &str,
            token: &str,
        ) -> Result<(), StoreError> {
            if let Some(err) = self.fail_with.lock().unwrap().take() {
                return Err(err);
            }
            self.entries
                .lock()
                .unwrap()
                .insert((service.to_owned(), key.to_owned()), token.to_owned());
            Ok(())
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<(), StoreError> {
            if let Some(err) = self.fail_with.lock().unwrap().take() {
                return Err(err);
            }
            self.entries
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), key.to_owned()));
            Ok(())
        }
    }

    let backend = Arc::new(MockBackend::default());
    let system =
        SystemSecretStore::with_backend(OAUTH_SERVICE, "Supremal OAuth", Arc::clone(&backend) as _)
            .unwrap();
    let mut store = OsCredentialStore::with_store(system);
    let credential_id = format!("cred_{}", loopback::random_id().unwrap());
    let payload = SecretString::new(format!("github\nhttps://github.com\ncid\n{ACCESS}\n\n-"));

    // Invalid credential reference IDs are rejected before calling the backend.
    assert!(matches!(
        store.get("invalid-id"),
        Err(AuthError::StoreFailure)
    ));
    assert!(matches!(
        store.put("invalid-id", &payload),
        Err(AuthError::StoreFailure)
    ));
    assert!(matches!(
        store.delete("invalid-id"),
        Err(AuthError::StoreFailure)
    ));

    // Missing entry maps None to AuthError::SecretMissing.
    assert!(matches!(
        store.get(&credential_id),
        Err(AuthError::SecretMissing)
    ));

    // Round-trip put / get / delete under the OAuth service namespace.
    store.put(&credential_id, &payload).unwrap();
    assert!(
        backend
            .entries
            .lock()
            .unwrap()
            .contains_key(&(OAUTH_SERVICE.to_owned(), credential_id.clone()))
    );
    assert_eq!(store.get(&credential_id).unwrap(), payload);
    store.delete(&credential_id).unwrap();
    assert!(matches!(
        store.get(&credential_id),
        Err(AuthError::SecretMissing)
    ));

    // Empty stored payload maps to AuthError::StoreFailure.
    backend.entries.lock().unwrap().insert(
        (OAUTH_SERVICE.to_owned(), credential_id.clone()),
        String::new(),
    );
    assert!(matches!(
        store.get(&credential_id),
        Err(AuthError::StoreFailure)
    ));

    // Backend unavailable errors map to AuthError::StoreUnavailable.
    *backend.fail_with.lock().unwrap() = Some(unavailable());
    assert!(matches!(
        store.get(&credential_id),
        Err(AuthError::StoreUnavailable)
    ));
    *backend.fail_with.lock().unwrap() = Some(unavailable());
    assert!(matches!(
        store.put(&credential_id, &payload),
        Err(AuthError::StoreUnavailable)
    ));
    *backend.fail_with.lock().unwrap() = Some(unavailable());
    assert!(matches!(
        store.delete(&credential_id),
        Err(AuthError::StoreUnavailable)
    ));

    // Invalid input (e.g. non-UTF8) maps to AuthError::StoreFailure.
    *backend.fail_with.lock().unwrap() = Some(StoreError::InvalidInput("corrupt".into()));
    assert!(matches!(
        store.get(&credential_id),
        Err(AuthError::StoreFailure)
    ));
}

#[test]
fn os_credential_store_new_preserves_platform_backend_name() {
    let store = OsCredentialStore::new().unwrap();
    #[cfg(target_os = "windows")]
    assert_eq!(store.backend(), "windows-credential-manager");
    #[cfg(target_os = "macos")]
    assert_eq!(store.backend(), "macos-keychain");
    #[cfg(target_os = "linux")]
    assert_eq!(store.backend(), "secret-service");
}

#[test]
fn os_credential_store_maps_secret_tool_verification_failure_and_missing_token_flow() {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use crate::SystemSecretStore;
    use crate::credentials::OAUTH_SERVICE;
    use crate::credentials::secret_tool::{CommandOutput, SecretToolBackend, SecretToolRunner};

    struct ScriptedRunner(Mutex<VecDeque<Result<CommandOutput, StoreError>>>);

    impl SecretToolRunner for ScriptedRunner {
        fn run(&self, _args: &[&str], _stdin: Option<&[u8]>) -> Result<CommandOutput, StoreError> {
            self.0
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted command output")
        }
    }

    let runner = Arc::new(ScriptedRunner(Mutex::new(VecDeque::from([
        // lookup returns exit 1 with empty stderr -> SecretMissing -> CredentialStatus::Missing
        Ok(CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        // clear succeeds, but search --all still finds an item -> StoreUnavailable
        Ok(CommandOutput {
            code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }),
        Ok(CommandOutput {
            code: Some(0),
            stdout: b"[/org/freedesktop/secrets/item/9]\n".to_vec(),
            stderr: Vec::new(),
        }),
    ]))));
    let system = SystemSecretStore::with_backend(
        OAUTH_SERVICE,
        "Supremal OAuth",
        Arc::new(SecretToolBackend::new(runner)),
    )
    .unwrap();
    let mut store = OsCredentialStore::with_store(system);
    let credential_id = format!("cred_{}", loopback::random_id().unwrap());
    let mut row = CredentialRef {
        id: credential_id.clone(),
        provider: Provider::GitHub,
        instance: "https://github.com".to_owned(),
        provider_user_id: "42".to_owned(),
        login: "octocat".to_owned(),
        scopes: "read:user".to_owned(),
        store_backend: store.backend().to_owned(),
        status: CredentialStatus::Active,
        expires_at_ms: None,
        created_at_ms: 1000,
        updated_at_ms: 1000,
    };
    let mut http = Script::default();
    let clock = Clock::default();

    let token = ensure_valid_token(&mut row, &mut http, &mut store, &clock).unwrap();
    assert!(token.is_none());
    assert_eq!(row.status, CredentialStatus::Missing);

    assert!(matches!(
        store.delete(&credential_id),
        Err(AuthError::StoreUnavailable)
    ));
}
