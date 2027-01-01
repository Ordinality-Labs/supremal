//! Shared CLI refusal emitter compliant with Principle 8 and `ordinality.forge.v1`.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_server::views::{envelope, redact_secrets};
use forge_store::StoreError;
use serde_json::{Map, Value, json};

use crate::{EXIT_FAILED, EXIT_UNREADABLE, EXIT_USAGE};

/// Structured CLI refusal carrying cause, source, observation time, age, and next step.
#[derive(Debug, Clone)]
pub struct CliRefusal {
    pub command: String,
    pub exit_code: u8,
    pub cause: String,
    pub source: String,
    pub observed_at_ms: i64,
    pub age_ms: u64,
    pub next_step: String,
    pub extra: Map<String, Value>,
}

impl CliRefusal {
    pub fn new(
        command: impl Into<String>,
        exit_code: u8,
        cause: impl Into<String>,
        source: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        Self {
            command: command.into(),
            exit_code,
            cause: cause.into(),
            source: source.into(),
            observed_at_ms: now_ms(),
            age_ms: 0,
            next_step: next_step.into(),
            extra: Map::new(),
        }
    }

    pub fn usage(
        command: impl Into<String>,
        cause: impl Into<String>,
        next_step: impl Into<String>,
    ) -> Self {
        let next_step = next_step.into();
        let mut refusal = Self::new(command, EXIT_USAGE, cause, "command arguments", &next_step);
        if next_step.starts_with("Usage:") {
            refusal.extra.insert("error".into(), json!(next_step));
        }
        refusal
    }

    pub fn from_store_error(
        command: impl Into<String>,
        source: impl Into<String>,
        error: &StoreError,
    ) -> Self {
        let source = source.into();
        match error {
            StoreError::SchemaTooNew { found, supported } => Self::new(
                command,
                EXIT_UNREADABLE,
                format!(
                    "database schema version {found} is newer than this program supports (version {supported})"
                ),
                source,
                format!("upgrade Supremal to a version that supports schema v{found}"),
            )
            .with_extra("reason_code", json!("schema_too_new"))
            .with_extra("found_schema_version", json!(found))
            .with_extra("supported_schema_version", json!(supported)),
            StoreError::WriterLocked { path } => Self::new(
                command,
                EXIT_UNREADABLE,
                format!("store is locked by another writer ({})", path.display()),
                source,
                "wait for the other Supremal process to finish and retry",
            ),
            StoreError::DiskFull { message } => Self::new(
                command,
                EXIT_UNREADABLE,
                format!("store cannot write because disk is full: {message}"),
                source,
                "free disk space or raise the configured page limit, then retry",
            ),
            StoreError::AutomationStopped => Self::new(
                command,
                EXIT_FAILED,
                "automation is stopped or its authorization was revoked",
                source,
                "run sup resume in an interactive terminal before retrying automation",
            ),
            StoreError::InvalidInput(message) => Self::new(
                command,
                EXIT_FAILED,
                format!("invalid store input: {message}"),
                source,
                "check the command arguments or input payload and retry",
            ),
            other => Self::new(
                command,
                EXIT_UNREADABLE,
                other.to_string(),
                source,
                "check that the Supremal store path exists and is readable, or run sup doctor",
            ),
        }
    }

    pub fn with_extra(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }

    pub fn with_extras(mut self, extras: Map<String, Value>) -> Self {
        for (key, value) in extras {
            self.extra.insert(key, value);
        }
        self
    }

    pub fn with_exit_code(mut self, exit_code: u8) -> Self {
        self.exit_code = exit_code;
        self
    }

    pub fn to_json_envelope(&self) -> Value {
        let command = redact_secrets(&self.command);
        let cause = redact_secrets(&self.cause);
        let source = redact_secrets(&self.source);
        let next_step = redact_secrets(&self.next_step);

        let mut data = Map::new();
        for (key, value) in &self.extra {
            data.insert(key.clone(), redact_json_value(value.clone()));
        }
        data.entry("error".to_owned())
            .or_insert_with(|| Value::String(cause.clone()));
        data.insert("cause".to_owned(), Value::String(cause));
        data.insert("source".to_owned(), Value::String(source));
        data.insert(
            "observed_at_ms".to_owned(),
            Value::from(self.observed_at_ms),
        );
        data.insert("age_ms".to_owned(), Value::from(self.age_ms));
        data.insert("next_step".to_owned(), Value::String(next_step));

        envelope(&command, false, Value::Object(data))
    }

    pub fn to_human_text(&self) -> String {
        let command = redact_secrets(&self.command);
        let cause = redact_secrets(&self.cause);
        let source = redact_secrets(&self.source);
        let next_step = redact_secrets(&self.next_step);
        let age = format_age_ms(self.age_ms);
        let prefix = if command.is_empty() || command == "sup" {
            "sup".to_owned()
        } else {
            format!("sup {command}")
        };
        format!("{prefix}: {cause}\n  source: {source} (age: {age})\n  next: {next_step}")
    }

    pub fn emit(&self, json: bool) -> ExitCode {
        if json {
            println!("{}", self.to_json_envelope());
        } else {
            eprintln!("{}", self.to_human_text());
        }
        ExitCode::from(self.exit_code)
    }
}

pub fn has_json_flag(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--json")
}

pub fn redact_json_value(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, redact_json_value(value)))
                .collect(),
        ),
        other => other,
    }
}

fn format_age_ms(age_ms: u64) -> String {
    if age_ms < 1_000 {
        format!("{age_ms}ms")
    } else {
        format!("{}s", age_ms / 1_000)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for CLI refusal observed_at_ms timestamps"
)]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(i64::MAX)
        })
}
