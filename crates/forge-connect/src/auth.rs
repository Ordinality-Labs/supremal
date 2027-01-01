mod http;
mod loopback;
mod os;
#[cfg(test)]
mod tests;

use std::{fmt, time::Duration};

use forge_core::auth::{
    CredentialRef, CredentialStatus, Flow, Provider, TokenHealth, evaluate_token_health,
    identity_scopes,
};
use forge_store::{SqliteStore, StoreError};
use serde_json::Value;

pub use http::{CurlOAuthTransport, OAuthHttpTransport, OAuthRequest, OAuthResponse};
pub use os::OsCredentialStore;

#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(secret: String) -> Self {
        Self(secret)
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug)]
pub enum AuthError {
    InvalidConfiguration,
    StoreUnavailable,
    StoreFailure,
    SecretMissing,
    RequestFailed,
    InvalidResponse,
    UnsupportedForgejo,
    UnapprovedScope,
    Denied,
    Expired,
    Loopback,
    Randomness,
    Database(StoreError),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("OAuth requires a public client ID and a valid HTTPS provider instance."),
            Self::StoreUnavailable => f.write_str("The operating system credential store is unavailable. Supremal will not save a token without it."),
            Self::StoreFailure => f.write_str("The operating system credential store could not complete the operation."),
            Self::SecretMissing => f.write_str("The credential is missing from the operating system credential store."),
            Self::RequestFailed => f.write_str("Could not complete the OAuth request. Check the provider configuration and connection."),
            Self::InvalidResponse => f.write_str("The provider returned an invalid OAuth or account response."),
            Self::UnsupportedForgejo => f.write_str("Direct read-only sign-in requires Forgejo 15 or later with scoped OAuth tokens."),
            Self::UnapprovedScope => f.write_str("The provider returned permissions outside those requested. No token was saved."),
            Self::Denied => f.write_str("The provider denied authorization. Sign in again with sup auth login."),
            Self::Expired => f.write_str("The sign-in attempt expired. Sign in again with sup auth login."),
            Self::Loopback => f.write_str("Could not complete the local OAuth callback."),
            Self::Randomness => f.write_str("Operating system randomness is unavailable."),
            Self::Database(err) => write!(f, "Could not update credential references: {err}"),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<StoreError> for AuthError {
    fn from(err: StoreError) -> Self {
        Self::Database(err)
    }
}

pub trait CredentialStore {
    fn backend(&self) -> &'static str;
    fn put(&mut self, id: &str, data: &SecretString) -> Result<(), AuthError>;
    fn get(&self, id: &str) -> Result<SecretString, AuthError>;
    fn delete(&mut self, id: &str) -> Result<(), AuthError>;
}

pub trait OAuthClock {
    fn now_ms(&self) -> i64;
    fn wait(&self, duration: Duration);
}

pub struct OAuthConfig {
    provider: Provider,
    instance: String,
    client_id: String,
}

impl OAuthConfig {
    pub fn new(provider: Provider, instance: &str, client_id: &str) -> Result<Self, AuthError> {
        let instance = instance.trim_end_matches('/');
        if !valid_instance(instance)
            || (provider == Provider::GitHub && instance != "https://github.com")
            || client_id.is_empty()
            || !client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return Err(AuthError::InvalidConfiguration);
        }
        Ok(Self {
            provider,
            instance: instance.to_owned(),
            client_id: client_id.to_owned(),
        })
    }

    fn token_url(&self) -> String {
        self.url(match self.provider {
            Provider::GitHub => "/login/oauth/access_token",
            Provider::GitLab => "/oauth/token",
            Provider::Forgejo => "/login/oauth/access_token",
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.instance)
    }

    fn scopes(&self) -> String {
        identity_scopes(self.provider)
            .iter()
            .map(|scope| scope.name)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn valid_instance(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && port.parse::<u16>().is_ok_and(|port| port != 0)
        && path.split('/').all(|component| {
            component != "."
                && component != ".."
                && component
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
}

pub enum SignInPrompt<'a> {
    Device {
        verification_url: &'a str,
        user_code: &'a str,
    },
    Browser {
        authorization_url: &'a str,
    },
}

struct Tokens {
    access: SecretString,
    refresh: Option<SecretString>,
    expires_at_ms: Option<i64>,
}

impl Tokens {
    fn from_response(
        response: &Value,
        allowed_scope: &str,
        now_ms: i64,
        previous_refresh: Option<SecretString>,
    ) -> Result<Self, AuthError> {
        if let Some(scope) = response.get("scope") {
            let scope = scope.as_str().ok_or(AuthError::InvalidResponse)?;
            if scope
                .split(|c: char| c.is_ascii_whitespace() || c == ',')
                .filter(|s| !s.is_empty())
                .any(|s| !allowed_scope.split_whitespace().any(|allowed| allowed == s))
            {
                return Err(AuthError::UnapprovedScope);
            }
        }
        let token_type = field(response, "token_type")?;
        if !token_type.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::InvalidResponse);
        }
        let expires_at_ms = response
            .get("expires_in")
            .map(|v| {
                let seconds = v
                    .as_i64()
                    .filter(|seconds| *seconds > 0)
                    .ok_or(AuthError::InvalidResponse)?;
                seconds
                    .checked_mul(1000)
                    .and_then(|ms| now_ms.checked_add(ms))
                    .ok_or(AuthError::InvalidResponse)
            })
            .transpose()?;
        Ok(Self {
            access: Self::read_token(response, "access_token")?
                .ok_or(AuthError::InvalidResponse)?,
            refresh: Self::read_token(response, "refresh_token")?.or(previous_refresh),
            expires_at_ms,
        })
    }

    fn read_token(value: &Value, key: &str) -> Result<Option<SecretString>, AuthError> {
        value
            .get(key)
            .map(|_| {
                let token = field(value, key)?;
                if !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
                {
                    return Err(AuthError::InvalidResponse);
                }
                Ok(SecretString::new(token.to_owned()))
            })
            .transpose()
    }

    fn encode(&self, cfg: &OAuthConfig) -> SecretString {
        let refresh = self
            .refresh
            .as_ref()
            .map(SecretString::expose_secret)
            .unwrap_or_default();
        SecretString::new(format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            cfg.provider.as_str(),
            cfg.instance,
            cfg.client_id,
            self.access.expose_secret(),
            refresh,
            self.expires_at_ms
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string())
        ))
    }

    fn decode(encoded: SecretString) -> Result<(OAuthConfig, Self), AuthError> {
        let mut parts = encoded.expose_secret().split('\n');
        let provider = parts
            .next()
            .and_then(Provider::parse)
            .ok_or(AuthError::StoreFailure)?;
        let instance = parts.next().ok_or(AuthError::StoreFailure)?;
        let client_id = parts.next().ok_or(AuthError::StoreFailure)?;
        let config =
            OAuthConfig::new(provider, instance, client_id).map_err(|_| AuthError::StoreFailure)?;
        let access = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(AuthError::StoreFailure)?;
        let refresh = parts.next().ok_or(AuthError::StoreFailure)?;
        let expiry = parts.next().ok_or(AuthError::StoreFailure)?;
        if parts.next().is_some() {
            return Err(AuthError::StoreFailure);
        }
        Ok((
            config,
            Self {
                access: SecretString::new(access.to_owned()),
                refresh: (!refresh.is_empty()).then(|| SecretString::new(refresh.to_owned())),
                expires_at_ms: if expiry == "-" {
                    None
                } else {
                    Some(expiry.parse().map_err(|_| AuthError::StoreFailure)?)
                },
            },
        ))
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, AuthError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(AuthError::InvalidResponse)
}

struct Account {
    id: String,
    login: String,
}

fn verify_account_on_host(
    cfg: &OAuthConfig,
    http: &mut impl OAuthHttpTransport,
    tokens: &Tokens,
) -> Result<Option<Account>, AuthError> {
    let url = match cfg.provider {
        Provider::GitHub => "https://api.github.com/user".to_owned(),
        Provider::GitLab => cfg.url("/api/v4/user"),
        Provider::Forgejo => cfg.url("/api/v1/user"),
    };
    let response = http.request(OAuthRequest::get(&url, Some(&tokens.access)))?;
    if response.status == 401 {
        return Err(AuthError::Denied);
    }
    if response.status == 403 && cfg.provider != Provider::GitHub {
        return Ok(None);
    }
    let value = response.success()?;
    let id = value
        .get("id")
        .and_then(Value::as_u64)
        .filter(|id| *id != 0)
        .ok_or(AuthError::InvalidResponse)?
        .to_string();
    let login = field(
        &value,
        if cfg.provider == Provider::GitLab {
            "username"
        } else {
            "login"
        },
    )?;
    if login.len() > 256
        || login.chars().any(char::is_control)
        || [tokens.refresh.as_ref(), Some(&tokens.access)]
            .into_iter()
            .flatten()
            .any(|token| {
                login.contains(token.expose_secret()) || id.contains(token.expose_secret())
            })
    {
        return Err(AuthError::InvalidResponse);
    }
    Ok(Some(Account {
        id,
        login: login.to_owned(),
    }))
}

pub fn sign_in(
    cfg: &OAuthConfig,
    http: &mut impl OAuthHttpTransport,
    secrets: &mut impl CredentialStore,
    clock: &impl OAuthClock,
    open_database: impl FnOnce() -> Result<SqliteStore, StoreError>,
    prompt: impl FnOnce(SignInPrompt<'_>),
) -> Result<CredentialRef, AuthError> {
    let db_slot: std::cell::RefCell<Option<SqliteStore>> = std::cell::RefCell::new(None);
    let mut open = Some(open_database);
    sign_in_with(
        cfg,
        http,
        secrets,
        clock,
        |provider, instance, user_id| {
            let open_fn = open.take().expect("open_database called once");
            let db = open_fn()?;
            let previous = db.credential_ref_for_account(provider, instance, user_id)?;
            *db_slot.borrow_mut() = Some(db);
            Ok(previous)
        },
        |row| {
            let mut slot = db_slot.borrow_mut();
            let db = slot.as_mut().expect("database opened before save");
            db.save_credential_ref(row)
        },
        prompt,
    )
}

pub fn sign_in_with(
    cfg: &OAuthConfig,
    http: &mut impl OAuthHttpTransport,
    secrets: &mut impl CredentialStore,
    clock: &impl OAuthClock,
    mut lookup_previous: impl FnMut(Provider, &str, &str) -> Result<Option<CredentialRef>, StoreError>,
    mut save_row: impl FnMut(&CredentialRef) -> Result<(), StoreError>,
    prompt: impl FnOnce(SignInPrompt<'_>),
) -> Result<CredentialRef, AuthError> {
    let id = loopback::random_id().map(|suffix| format!("cred_{suffix}"))?;
    let probe = SecretString::new("supremal-store-check".to_owned());
    secrets.put(&id, &probe)?;
    secrets.delete(&id)?;
    let tokens = match cfg.provider.flow() {
        Flow::Device => device_flow(cfg, http, clock, prompt)?,
        Flow::LoopbackPkce => loopback::flow(cfg, http, clock, prompt)?,
    };
    let account = verify_account_on_host(cfg, http, &tokens)?.ok_or(AuthError::Denied)?;
    let previous = lookup_previous(cfg.provider, &cfg.instance, &account.id)?;
    if previous
        .as_ref()
        .is_some_and(|row| row.store_backend != secrets.backend())
    {
        return Err(AuthError::StoreUnavailable);
    }
    let now = clock.now_ms();
    let row = CredentialRef {
        id: previous.as_ref().map_or(id, |row| row.id.clone()),
        provider: cfg.provider,
        instance: cfg.instance.clone(),
        provider_user_id: account.id,
        login: account.login,
        scopes: cfg.scopes(),
        store_backend: secrets.backend().to_owned(),
        status: CredentialStatus::Active,
        expires_at_ms: tokens.expires_at_ms,
        created_at_ms: previous.as_ref().map_or(now, |row| row.created_at_ms),
        updated_at_ms: now,
    };
    secrets.put(&row.id, &tokens.encode(cfg))?;
    if let Err(err) = save_row(&row) {
        if previous.is_none() {
            secrets.delete(&row.id)?;
        }
        return Err(err.into());
    }
    Ok(row)
}

pub fn ensure_valid_token(
    row: &mut CredentialRef,
    http: &mut impl OAuthHttpTransport,
    secrets: &mut impl CredentialStore,
    clock: &impl OAuthClock,
) -> Result<Option<SecretString>, AuthError> {
    if row.status != CredentialStatus::Active {
        return Ok(None);
    }
    if row.store_backend != secrets.backend() {
        return Err(AuthError::StoreUnavailable);
    }
    let (cfg, mut tokens) = match secrets.get(&row.id) {
        Ok(value) => Tokens::decode(value)?,
        Err(AuthError::SecretMissing) => {
            row.status = CredentialStatus::Missing;
            row.updated_at_ms = clock.now_ms();
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    if cfg.provider != row.provider || cfg.instance != row.instance || cfg.scopes() != row.scopes {
        return Err(AuthError::StoreFailure);
    }
    let now = clock.now_ms();
    let health = evaluate_token_health(
        row.status,
        tokens.expires_at_ms,
        now,
        tokens.refresh.is_some(),
    );
    let refresh = match health {
        TokenHealth::SignIn(status) => {
            row.status = status;
            false
        }
        TokenHealth::Refresh => true,
        TokenHealth::VerifyOnHost => match verify_account_on_host(&cfg, http, &tokens) {
            Ok(Some(account)) if account.id == row.provider_user_id => false,
            Err(AuthError::Denied) if tokens.refresh.is_some() => true,
            Ok(_) | Err(AuthError::Denied) => {
                row.status = CredentialStatus::Revoked;
                false
            }
            Err(error) => return Err(error),
        },
    };
    if refresh {
        let previous = tokens.refresh.take().ok_or(AuthError::StoreFailure)?;
        let response = http.request(OAuthRequest::post(
            &cfg.token_url(),
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &cfg.client_id),
                ("refresh_token", previous.expose_secret()),
            ],
        ))?;
        if matches!(
            response.oauth_error().as_deref(),
            Some("invalid_grant" | "unauthorized_client")
        ) || response.status == 401
        {
            row.status = CredentialStatus::Revoked;
        } else {
            tokens = Tokens::from_response(
                &response.success()?,
                &row.scopes,
                clock.now_ms(),
                Some(previous),
            )?;
            secrets.put(&row.id, &tokens.encode(&cfg))?;
            match verify_account_on_host(&cfg, http, &tokens) {
                Ok(Some(account)) if account.id == row.provider_user_id => {}
                Ok(_) | Err(AuthError::Denied) => row.status = CredentialStatus::Revoked,
                Err(error) => return Err(error),
            }
        }
    }
    row.expires_at_ms = tokens.expires_at_ms;
    row.updated_at_ms = clock.now_ms();
    Ok((row.status == CredentialStatus::Active).then_some(tokens.access))
}

pub fn logout(
    db: &mut SqliteStore,
    row: &CredentialRef,
    secrets: &mut impl CredentialStore,
) -> Result<(), AuthError> {
    logout_with(row, secrets, |id| db.delete_credential_ref(id))
}

pub fn logout_with(
    row: &CredentialRef,
    secrets: &mut impl CredentialStore,
    delete_row: impl FnOnce(&str) -> Result<(), StoreError>,
) -> Result<(), AuthError> {
    if row.store_backend != secrets.backend() {
        return Err(AuthError::StoreUnavailable);
    }
    match secrets.delete(&row.id) {
        Ok(()) | Err(AuthError::SecretMissing) => Ok(delete_row(&row.id)?),
        Err(err) => Err(err),
    }
}

fn device_flow(
    cfg: &OAuthConfig,
    http: &mut impl OAuthHttpTransport,
    clock: &impl OAuthClock,
    prompt: impl FnOnce(SignInPrompt<'_>),
) -> Result<Tokens, AuthError> {
    let (path, uri_field) = match cfg.provider {
        Provider::GitHub => ("/login/device/code", "verification_uri"),
        Provider::GitLab => ("/oauth/authorize_device", "verification_uri"),
        Provider::Forgejo => return Err(AuthError::InvalidConfiguration),
    };
    let scope = cfg.scopes();
    let challenge = http
        .request(OAuthRequest::post(
            &cfg.url(path),
            &[("client_id", &cfg.client_id), ("scope", &scope)],
        ))?
        .success()?;
    let verification_url = field(&challenge, uri_field)?;
    let user_code = field(&challenge, "user_code")?;
    let device_code = field(&challenge, "device_code")?;
    let check_url = verification_url
        .strip_prefix(&cfg.instance)
        .is_some_and(|path| path.starts_with('/'));
    if !check_url
        || !valid_instance(verification_url)
        || !user_code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || user_code.len() > 64
        || user_code == device_code
        || verification_url.contains(device_code)
    {
        return Err(AuthError::InvalidResponse);
    }
    let duration = challenge
        .get("expires_in")
        .and_then(Value::as_i64)
        .filter(|n| (1..=3600).contains(n))
        .ok_or(AuthError::InvalidResponse)?
        * 1000;
    let deadline = clock.now_ms().saturating_add(duration);
    let mut interval = challenge
        .get("interval")
        .map(|v| {
            v.as_i64()
                .filter(|n| (1..=3600).contains(n))
                .ok_or(AuthError::InvalidResponse)
        })
        .transpose()?
        .unwrap_or(5)
        * 1000;
    prompt(SignInPrompt::Device {
        verification_url,
        user_code,
    });
    loop {
        let available = deadline.saturating_sub(clock.now_ms());
        if available <= 0 {
            return Err(AuthError::Expired);
        }
        clock.wait(Duration::from_millis(interval.min(available) as u64));
        if clock.now_ms() >= deadline {
            return Err(AuthError::Expired);
        }
        let response = http.request(OAuthRequest::post(
            &cfg.token_url(),
            &[
                ("client_id", &cfg.client_id),
                ("device_code", device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ],
        ))?;
        match response.oauth_error().as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5000,
            Some("access_denied") => return Err(AuthError::Denied),
            Some("expired_token") => return Err(AuthError::Expired),
            _ => return Tokens::from_response(&response.success()?, &scope, clock.now_ms(), None),
        }
    }
}
