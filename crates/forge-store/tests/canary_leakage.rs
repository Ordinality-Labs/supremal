use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_core::mirror::MirrorConfig;
use forge_store::export::{ExportOptions, ExportSource, export_bundle};
use forge_store::roles::RecordsStore;
use forge_store::{
    BareGitDataStore, DerivedRecord, NewAction, NewActionLogEntry, ObservationInput, RecordKind,
    SqliteStore, sha256_hex,
};

struct CanaryToken {
    kind: &'static str,
    value: String,
    marker: String,
}

fn build_canary_tokens() -> Vec<CanaryToken> {
    let ghp_body = ["Canary9Pat012345", "6789AbCdEfGhIjKlMnOp"].concat();
    let ghr_body = ["Canary9Ref012345", "6789AbCdEfGhIjKlMnOp"].concat();
    let fg_part_a = ["11CANARY0123", "456789abcd"].concat();
    let fg_part_b = [
        "0123456789ABCDEFGHIJ",
        "KLMNOPQRSTUVWXYZabcd",
        "efghijklmnopqrstuvw",
    ]
    .concat();
    let gl_body = ["Canary9Git", "Lab0123456"].concat();
    let bearer_body = [
        "canaryHeaderVal_",
        "9a8b7c6d",
        "5e4f3a2b",
        "1c0d9e8f",
        "7a6b5c4d",
    ]
    .concat();
    let jwt_sig = ["Q2FuYXJ5", "U2lnbmF0dXJlMDEyMzQ1Njc4OUFiQ2RFZkdI"].concat();

    vec![
        CanaryToken {
            kind: "github_pat",
            value: format!("{}{}{}", "gh", "p_", ghp_body),
            marker: ghp_body,
        },
        CanaryToken {
            kind: "github_refresh",
            value: format!("{}{}{}", "gh", "r_", ghr_body),
            marker: ghr_body,
        },
        CanaryToken {
            kind: "github_fine_grained_pat",
            value: format!("{}{}{}_{}", "github_", "pat_", fg_part_a, fg_part_b),
            marker: fg_part_b,
        },
        CanaryToken {
            kind: "gitlab_pat",
            value: format!("{}{}{}", "gl", "pat-", gl_body),
            marker: gl_body,
        },
        CanaryToken {
            kind: "bearer_header",
            value: format!("{}{} {}", "Bea", "rer", bearer_body),
            marker: bearer_body,
        },
        CanaryToken {
            kind: "forgejo_jwt",
            value: format!(
                "{}.{}.{}",
                ["eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"].concat(),
                ["eyJ", "zdWIiOiJjYW5hcnkiLCJpc3MiOiJmb3JnZWpvIn0"].concat(),
                jwt_sig
            ),
            marker: jwt_sig,
        },
    ]
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-store-canary-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn find_canary_leaks(root: &Path, tokens: &[CanaryToken]) -> Vec<(PathBuf, &'static str)> {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    let mut leaks = Vec::new();
    for path in files {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        for token in tokens {
            let value_bytes = token.value.as_bytes();
            let marker_bytes = token.marker.as_bytes();
            if bytes.windows(value_bytes.len()).any(|w| w == value_bytes)
                || bytes.windows(marker_bytes.len()).any(|w| w == marker_bytes)
            {
                leaks.push((path.clone(), token.kind));
            }
        }
    }
    leaks
}

#[test]
fn seeded_canaries_never_reach_sqlite_wal_or_export_bundle() {
    let tokens = build_canary_tokens();
    let data_dir = temp_dir("data");
    let bundle_dir = temp_dir("bundle");
    let db_path = data_dir.join("supremal.db");

    let mut store = SqliteStore::open(&db_path).unwrap();
    let opaque_access = ["canaryAccess_", "9a8b", "7c6d", "5e4f"].concat();
    let opaque_api_key = ["canaryApiKey_", "1f2e", "3d4c", "5b6a"].concat();
    let opaque_auth_tok = ["canaryAuthTok_", "7e6d", "5c4b", "3a29"].concat();
    let keyed_canaries = vec![
        CanaryToken {
            kind: "json_access_token",
            value: opaque_access.clone(),
            marker: opaque_access.clone(),
        },
        CanaryToken {
            kind: "json_x_api_key",
            value: opaque_api_key.clone(),
            marker: opaque_api_key.clone(),
        },
        CanaryToken {
            kind: "json_authorization_token",
            value: format!("token {opaque_auth_tok}"),
            marker: opaque_auth_tok.clone(),
        },
    ];
    let mirror_pass = ["canaryMirrorPass", "0a1b2c3d4e5f"].concat();
    let mirror_url = format!("https://mirror-bot:{mirror_pass}@git.example.test/org/repo.git");
    let mirror_canaries = vec![CanaryToken {
        kind: "mirror_remote_address",
        value: mirror_url.clone(),
        marker: mirror_pass.clone(),
    }];

    for (idx, token) in tokens.iter().enumerate() {
        let ts = 1_700_000_000_000 + (idx as i64) * 1_000;
        let obs_payload = format!(
            r#"{{"kind":"pr","number":{},"auth":"Authorization: {}"}}"#,
            idx + 1,
            token.value
        );
        let seq = store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct-canary".into(),
                native_id: format!("obs-canary-{idx}"),
                observed_at_ms: ts,
                occurred_at_ms: ts,
                payload_digest: sha256_hex(obs_payload.as_bytes()),
                payload: obs_payload,
            })
            .unwrap()
            .unwrap();

        store
            .upsert_view(&DerivedRecord {
                kind: RecordKind::Incident,
                id: format!("inc-canary-{idx}"),
                source_seq: seq,
                payload: format!(r#"{{"summary":"incident with {}"}}"#, token.value),
            })
            .unwrap();

        store
            .record_action(&NewAction {
                id: format!("act-canary-{idx}"),
                idempotency_key: format!("idem-canary-{idx}"),
                action_class: "local_write".into(),
                state: "done".into(),
                actor: "human:reviewer".into(),
                account: "acct-canary".into(),
                grant_id: None,
                payload: format!(r#"{{"header":"Authorization: {}"}}"#, token.value),
                outcome: Some(format!(r#"{{"error":"rejected {}"}}"#, token.value)),
                created_at_ms: ts,
                updated_at_ms: ts + 50,
            })
            .unwrap();

        store
            .append_action_log(&NewActionLogEntry {
                action_id: format!("act-canary-{idx}"),
                idempotency_key: format!("idem-canary-{idx}"),
                event_kind: "completed".into(),
                state: "done".into(),
                initiator: "human:reviewer".into(),
                agent: None,
                executor: "local".into(),
                account: "acct-canary".into(),
                grant_id: None,
                detail: format!("connector log: {}", token.value),
                created_at_ms: ts + 50,
            })
            .unwrap();

        store
            .save_credential_ref(&CredentialRef {
                id: format!("cred-canary-{idx}"),
                provider: Provider::GitHub,
                instance: "github.com".into(),
                provider_user_id: format!("uid-canary-{idx}"),
                login: format!("canary-user-{idx}"),
                scopes: "read:org".into(),
                store_backend: "os-keyring".into(),
                status: CredentialStatus::Active,
                expires_at_ms: None,
                created_at_ms: ts,
                updated_at_ms: ts,
            })
            .unwrap();
    }

    // Seed JSON payloads with opaque key-dependent secrets (redacted at write-time and export-time).
    let keyed_ts = 1_700_000_050_000;
    let keyed_obs_payload = serde_json::json!({
        "kind": "oauth_exchange",
        "access_token": opaque_access,
        "headers": {
            "x-api-key": opaque_api_key,
            "Authorization": format!("token {opaque_auth_tok}"),
        },
        "token": "page-cursor-keep"
    })
    .to_string();
    let keyed_seq = store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-canary".into(),
            native_id: "obs-canary-keyed-json".into(),
            observed_at_ms: keyed_ts,
            occurred_at_ms: keyed_ts,
            payload_digest: sha256_hex(keyed_obs_payload.as_bytes()),
            payload: keyed_obs_payload,
        })
        .unwrap()
        .unwrap();
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Incident,
            id: "inc-canary-keyed-json".into(),
            source_seq: keyed_seq,
            payload: serde_json::json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key,
                "Authorization": format!("token {opaque_auth_tok}")
            })
            .to_string(),
        })
        .unwrap();
    store
        .record_action(&NewAction {
            id: "act-canary-keyed-json".into(),
            idempotency_key: "idem-canary-keyed-json".into(),
            action_class: "local_write".into(),
            state: "done".into(),
            actor: "human:reviewer".into(),
            account: "acct-canary".into(),
            grant_id: None,
            payload: serde_json::json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key
            })
            .to_string(),
            outcome: Some(
                serde_json::json!({
                    "Authorization": format!("token {opaque_auth_tok}")
                })
                .to_string(),
            ),
            created_at_ms: keyed_ts,
            updated_at_ms: keyed_ts + 50,
        })
        .unwrap();
    store
        .append_action_log(&NewActionLogEntry {
            action_id: "act-canary-keyed-json".into(),
            idempotency_key: "idem-canary-keyed-json".into(),
            event_kind: "completed".into(),
            state: "done".into(),
            initiator: "human:reviewer".into(),
            agent: None,
            executor: "local".into(),
            account: "acct-canary".into(),
            grant_id: None,
            detail: serde_json::json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key,
                "Authorization": format!("token {opaque_auth_tok}")
            })
            .to_string(),
            created_at_ms: keyed_ts + 50,
        })
        .unwrap();

    // Seed a credentialed mirror URL (stored for sync, must be redacted on export).
    let mirror_repo_dir = data_dir.join("canary-mirror.git");
    BareGitDataStore::open(&mirror_repo_dir).unwrap();
    store
        .create_mirror(
            "repo:canary-mirror",
            &MirrorConfig::Incoming { source: mirror_url },
            mirror_repo_dir.to_str().unwrap(),
            3600,
            keyed_ts,
        )
        .unwrap();

    let mut all_stored_canaries = tokens;
    all_stored_canaries.extend(keyed_canaries);

    // Check raw SQLite database and live WAL sidecars before closing the writer.
    let active_leaks = find_canary_leaks(&data_dir, &all_stored_canaries);
    assert!(
        active_leaks.is_empty(),
        "raw canary bytes found in active SQLite/WAL files: {active_leaks:?}"
    );

    drop(store);

    // Check raw SQLite database bytes again after writer close/checkpoint.
    let closed_leaks = find_canary_leaks(&data_dir, &all_stored_canaries);
    assert!(
        closed_leaks.is_empty(),
        "raw canary bytes found in closed SQLite files: {closed_leaks:?}"
    );

    // Export bundle and inspect every records/*.jsonl file and manifest.json.
    let source = ExportSource::from_data_root(&data_dir);
    let manifest = export_bundle(
        &source,
        &bundle_dir,
        ExportOptions {
            exported_at_ms: 1_700_000_100_000,
        },
    )
    .unwrap();
    assert_eq!(manifest.counts.tables.get("observations").copied(), Some(7));
    assert_eq!(manifest.counts.tables.get("actions").copied(), Some(7));
    assert_eq!(manifest.counts.tables.get("action_log").copied(), Some(7));
    assert_eq!(
        manifest.counts.tables.get("repository_mirrors").copied(),
        Some(1)
    );

    let mut all_export_canaries = all_stored_canaries;
    all_export_canaries.extend(mirror_canaries);
    let export_leaks = find_canary_leaks(&bundle_dir, &all_export_canaries);
    assert!(
        export_leaks.is_empty(),
        "raw canary bytes found in exported bundle: {export_leaks:?}"
    );

    // Confirm redaction placeholders actually reached persisted records and exported JSONL.
    for table in [
        "observations",
        "view_incidents",
        "actions",
        "action_log",
        "repository_mirrors",
    ] {
        let jsonl = fs::read_to_string(bundle_dir.join(format!("records/{table}.jsonl"))).unwrap();
        assert!(
            jsonl.contains("[REDACTED]"),
            "expected [REDACTED] placeholder in records/{table}.jsonl"
        );
    }
    let mirrors_jsonl =
        fs::read_to_string(bundle_dir.join("records/repository_mirrors.jsonl")).unwrap();
    assert!(
        mirrors_jsonl.contains("https://[REDACTED]@git.example.test/org/repo.git"),
        "expected redacted mirror URL in records/repository_mirrors.jsonl, got: {mirrors_jsonl}"
    );

    fs::remove_dir_all(&data_dir).unwrap();
    fs::remove_dir_all(&bundle_dir).unwrap();
}

#[test]
fn canary_scanner_catches_unredacted_sqlite_and_export_bytes() {
    let tokens = build_canary_tokens();
    let dir = temp_dir("negative-detector");
    let db_path = dir.join("raw.db");

    // Deliberately write an unredacted canary via raw rusqlite to verify detection.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute("CREATE TABLE leak_probe (body TEXT NOT NULL)", [])
        .unwrap();
    conn.execute(
        "INSERT INTO leak_probe (body) VALUES (?1)",
        [&tokens[0].value],
    )
    .unwrap();
    drop(conn);

    let leaks = find_canary_leaks(&dir, &tokens);
    assert!(
        leaks
            .iter()
            .any(|(path, kind)| path == &db_path && *kind == "github_pat"),
        "expected scanner to catch deliberate raw SQLite canary: {leaks:?}"
    );

    // Also verify detection on a deliberately unredacted records/*.jsonl file.
    let records_dir = dir.join("records");
    fs::create_dir_all(&records_dir).unwrap();
    let jsonl_path = records_dir.join("observations.jsonl");
    fs::write(
        &jsonl_path,
        format!(r#"{{"payload":"{}"}}"#, tokens[3].value),
    )
    .unwrap();
    let jsonl_leaks = find_canary_leaks(&records_dir, &tokens);
    assert!(
        jsonl_leaks
            .iter()
            .any(|(path, kind)| path == &jsonl_path && *kind == "gitlab_pat"),
        "expected scanner to catch deliberate raw JSONL canary: {jsonl_leaks:?}"
    );

    fs::remove_dir_all(&dir).unwrap();
}
