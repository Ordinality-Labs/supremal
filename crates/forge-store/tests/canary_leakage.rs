use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::action::ActionKind;
use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewDraft, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw,
};
use forge_store::export::{ExportOptions, ExportSource, export_bundle};
use forge_store::roles::RecordsStore;
use forge_store::{
    DerivedRecord, NewAction, NewActionLogEntry, ObservationInput, RecordKind, SqliteStore,
    sha256_hex,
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
    let review_source = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "acct-canary".into(),
    };
    let mut review_items = Vec::with_capacity(tokens.len());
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

        let review_target = ReviewTarget {
            source: review_source.clone(),
            repository: "owner/repo".into(),
            change: format!("{}", idx + 1),
        };
        review_items.push(ReviewInboxItem {
            id: format!("rev-canary-{idx}"),
            target: review_target.clone(),
            title: format!("Review item with {}", token.value),
            kind: ReviewItemKind::ReviewRequest,
            facts: FourFacts {
                host_says: HostSays {
                    approval_state: Some("review_required".into()),
                    approval_rules: Some(format!("rule {}", token.value)),
                },
                supremal_saw: SupremalSaw {
                    revision: format!("rev-{idx}"),
                    trunk: None,
                    rehearsal: None,
                    observed_at_ms: ts,
                },
                proof_verifies: ProofVerifies::NotRequired,
                allowed_now: AllowedNow {
                    actions: vec![ActionKind::Comment],
                },
            },
            approvals: vec![],
        });

        store
            .save_review_draft(&ReviewDraft {
                id: format!("draft-canary-{idx}"),
                target: review_target,
                revision: format!("rev-{idx}"),
                body: format!("Draft body containing {}", token.value),
            })
            .unwrap();
    }
    store
        .replace_review_items(&review_source, &review_items)
        .unwrap();

    // Check raw SQLite database and live WAL sidecars before closing the writer.
    let active_leaks = find_canary_leaks(&data_dir, &tokens);
    assert!(
        active_leaks.is_empty(),
        "raw canary bytes found in active SQLite/WAL files: {active_leaks:?}"
    );

    drop(store);

    // Check raw SQLite database bytes again after writer close/checkpoint.
    let closed_leaks = find_canary_leaks(&data_dir, &tokens);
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
    assert_eq!(
        manifest.counts.tables.get("observations").copied(),
        Some(tokens.len())
    );
    assert_eq!(
        manifest.counts.tables.get("actions").copied(),
        Some(tokens.len())
    );
    assert_eq!(
        manifest.counts.tables.get("action_log").copied(),
        Some(tokens.len())
    );
    assert_eq!(
        manifest.counts.tables.get("review_items").copied(),
        Some(tokens.len())
    );
    assert_eq!(
        manifest.counts.tables.get("review_drafts").copied(),
        Some(tokens.len())
    );

    let export_leaks = find_canary_leaks(&bundle_dir, &tokens);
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
        "review_items",
        "review_drafts",
    ] {
        let jsonl = fs::read_to_string(bundle_dir.join(format!("records/{table}.jsonl"))).unwrap();
        assert!(
            jsonl.contains("[REDACTED]"),
            "expected [REDACTED] placeholder in records/{table}.jsonl"
        );
    }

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
