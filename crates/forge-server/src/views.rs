//! JSON responses shared by the CLI and the local API.

use std::sync::Arc;

use forge_query::clock::FixedClock;
use forge_query::model::{DoctorFindingView, DoctorStorageRoleView, Envelope};
use forge_query::{OfflineQueryEngine, QueryConfig};
use forge_store::{StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;

fn empty_engine() -> OfflineQueryEngine {
    OfflineQueryEngine::new(QueryConfig::default(), Arc::new(FixedClock::new(0)))
}

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

pub fn trunk_for(engine: &OfflineQueryEngine) -> Value {
    serde_json::to_value(Envelope::ok("trunk", engine.query_trunk())).expect("trunk envelope")
}

pub fn trunk() -> Value {
    trunk_for(&empty_engine())
}

pub fn next_for(engine: &OfflineQueryEngine, limit: Option<usize>) -> Value {
    let data = engine.query_next(limit);
    let env = if data.partial {
        Envelope::err("next", data)
    } else {
        Envelope::ok("next", data)
    };
    serde_json::to_value(env).expect("next envelope")
}

pub fn next(limit: Option<usize>) -> Value {
    next_for(&empty_engine(), limit)
}

pub fn why_for(engine: &OfflineQueryEngine, change: &str) -> Value {
    serde_json::to_value(Envelope::ok("why", engine.query_why(change))).expect("why envelope")
}

pub fn why(change: &str) -> Value {
    why_for(&empty_engine(), change)
}

pub fn incidents_for(engine: &OfflineQueryEngine) -> Value {
    serde_json::to_value(Envelope::ok("incident", engine.query_incidents()))
        .expect("incident envelope")
}

pub fn incidents() -> Value {
    incidents_for(&empty_engine())
}

pub fn doctor_for(
    engine: &OfflineQueryEngine,
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
) -> Value {
    let mut data = engine.query_doctor();
    let (warnings, next_step) = match warnings {
        Ok(warnings) => (warnings, "check the Mergify queue with the operator"),
        Err(_) => (
            vec!["could not read local queue pause state".to_owned()],
            "check access to the Supremal store",
        ),
    };
    for warning in warnings {
        data.findings.push(DoctorFindingView {
            check: "queue_pause".to_owned(),
            status: "warning".to_owned(),
            value: redact_secrets(&warning),
            next_step: next_step.to_owned(),
        });
    }
    let ok = config.is_ok();
    match config {
        Ok(config) => {
            for status in config.role_statuses() {
                let authority = if status.authoritative {
                    "authoritative"
                } else {
                    "rebuildable"
                };
                data.findings.push(DoctorFindingView {
                    check: format!("storage_{}", status.role),
                    status: "ok".to_owned(),
                    value: format!("{} ({authority})", status.backend),
                    next_step: "none".to_owned(),
                });
                data.storage.push(DoctorStorageRoleView {
                    role: status.role.as_str().to_owned(),
                    backend: status.backend,
                    authoritative: status.authoritative,
                    guarantees: status.guarantees.iter().map(ToString::to_string).collect(),
                });
            }
        }
        Err(err) => {
            data.findings.push(DoctorFindingView {
                check: "storage_config".to_owned(),
                status: "error".to_owned(),
                value: redact_secrets(&err.to_string()),
                next_step: "check the Supremal storage configuration".to_owned(),
            });
        }
    }
    let env = if ok {
        Envelope::ok("doctor", data)
    } else {
        Envelope::err("doctor", data)
    };
    serde_json::to_value(env).expect("doctor envelope")
}

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
) -> Value {
    doctor_for(&empty_engine(), warnings, config)
}

pub const LANDING_REPORT_DATA: &str = concat!(
    r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""open":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""abandoned":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0},"#,
    r#""largest_cause":"none","#,
    r#""caveat":"Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.","#,
    r#""data_limits":["Does not show when an agent started working before first publication.","#,
    r#""Commit timestamps stand in for push times when push events are absent.","#,
    r#""Review timing is unmeasured when review events are absent."]}"#,
);

pub fn landing_report() -> Value {
    envelope(
        "report landing",
        true,
        serde_json::from_str(LANDING_REPORT_DATA).expect("valid landing report"),
    )
}

pub use forge_core::packet::redact_secrets;
