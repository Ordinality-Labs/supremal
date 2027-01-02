use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::mirror::MirrorConfig;
use forge_server::mcp::dispatch_tool;
use forge_store::roles::RecordsStore;
use forge_store::{
    BareGitDataStore, DerivedRecord, NewAction, NewActionLogEntry, ObservationInput, RecordKind,
    SqliteStore, sha256_hex,
};
use serde_json::{Value, json};

const ARTIFACT_DIR_ENV: &str = "SUP_CANARY_ARTIFACT_DIR";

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

fn sup_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sup"))
}

fn unique_temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-cli-canary-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn resolve_artifact_dir() -> (PathBuf, bool) {
    if let Ok(raw) = std::env::var(ARTIFACT_DIR_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let dir = PathBuf::from(trimmed);
            fs::create_dir_all(&dir).unwrap();
            return (dir, true);
        }
    }
    (unique_temp_dir("artifacts"), false)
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

fn assert_bytes_clean(surface: &str, bytes: &[u8], tokens: &[CanaryToken]) {
    for token in tokens {
        let val = token.value.as_bytes();
        let marker = token.marker.as_bytes();
        assert!(
            !bytes.windows(val.len()).any(|w| w == val)
                && !bytes.windows(marker.len()).any(|w| w == marker),
            "canary token `{}` leaked on surface `{surface}`",
            token.kind
        );
    }
}

fn assert_dir_clean(root: &Path, tokens: &[CanaryToken]) {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    assert!(
        !files.is_empty(),
        "expected generated artifacts under {}",
        root.display()
    );
    for path in files {
        let bytes = fs::read(&path).unwrap();
        assert_bytes_clean(&path.display().to_string(), &bytes, tokens);
    }
}

fn run_sup(data_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(sup_bin())
        .args(args)
        .env("SUPREMAL_DB", data_dir.join("supremal.db"))
        .output()
        .unwrap()
}

fn write_stream_pair(outputs_dir: &Path, name: &str, output: &std::process::Output) {
    fs::write(outputs_dir.join(format!("{name}.stdout")), &output.stdout).unwrap();
    fs::write(outputs_dir.join(format!("{name}.stderr")), &output.stderr).unwrap();
}

#[test]
fn cli_subcommands_never_leak_seeded_canaries_into_outputs_store_or_exports() {
    let tokens = build_canary_tokens();
    let combined = tokens
        .iter()
        .map(|t| t.value.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    let (artifact_dir, retain_artifacts) = resolve_artifact_dir();
    let data_dir = artifact_dir.join("data");
    let bundle_dir = artifact_dir.join("export-bundle");
    let outputs_dir = artifact_dir.join("outputs");

    // Reset subdirectories so repeated runs into SUP_CANARY_ARTIFACT_DIR are idempotent.
    for sub in [&data_dir, &bundle_dir, &outputs_dir] {
        let _ = fs::remove_dir_all(sub);
    }
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&outputs_dir).unwrap();

    // 1. Seed SQLite store under data_dir with all canary token formats.
    let opaque_access = ["canaryCliAccess_", "9a8b", "7c6d", "5e4f"].concat();
    let opaque_api_key = ["canaryCliApiKey_", "1f2e", "3d4c", "5b6a"].concat();
    let opaque_auth_tok = ["canaryCliAuthTok_", "7e6d", "5c4b", "3a29"].concat();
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
    let mirror_pass = ["canaryCliMirrorPass", "0a1b2c3d4e5f"].concat();
    let mirror_url = format!("https://mirror-bot:{mirror_pass}@git.example.test/org/repo.git");
    let mirror_canaries = vec![CanaryToken {
        kind: "mirror_remote_address",
        value: mirror_url.clone(),
        marker: mirror_pass.clone(),
    }];

    let db_path = data_dir.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    for (idx, token) in tokens.iter().enumerate() {
        let ts = 1_700_000_000_000 + (idx as i64) * 1_000;
        let payload = format!(
            r#"{{"kind":"pr","number":{},"auth":"Authorization: {}"}}"#,
            idx + 1,
            token.value
        );
        let seq = store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct-cli-canary".into(),
                native_id: format!("cli-obs-{idx}"),
                observed_at_ms: ts,
                occurred_at_ms: ts,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload,
            })
            .unwrap()
            .unwrap();
        store
            .upsert_view(&DerivedRecord {
                kind: RecordKind::Change,
                id: format!("pr-canary-{idx}"),
                source_seq: seq,
                payload: format!(r#"{{"title":"change with {}"}}"#, token.value),
            })
            .unwrap();
        store
            .record_action(&NewAction {
                id: format!("cli-act-{idx}"),
                idempotency_key: format!("cli-idem-{idx}"),
                action_class: "local_write".into(),
                state: "done".into(),
                actor: "human:reviewer".into(),
                account: "acct-cli-canary".into(),
                grant_id: None,
                payload: format!(r#"{{"token":"{}"}}"#, token.value),
                outcome: Some(format!(r#"{{"detail":"{}"}}"#, token.value)),
                created_at_ms: ts,
                updated_at_ms: ts + 10,
            })
            .unwrap();
        store
            .append_action_log(&NewActionLogEntry {
                action_id: format!("cli-act-{idx}"),
                idempotency_key: format!("cli-idem-{idx}"),
                event_kind: "completed".into(),
                state: "done".into(),
                initiator: "human:reviewer".into(),
                agent: None,
                executor: "local".into(),
                account: "acct-cli-canary".into(),
                grant_id: None,
                detail: format!("log detail {}", token.value),
                created_at_ms: ts + 10,
            })
            .unwrap();
    }

    // Seed JSON payloads with opaque key-dependent secrets and a credentialed mirror URL.
    let keyed_ts = 1_700_000_050_000;
    let keyed_obs_payload = json!({
        "kind": "oauth_exchange",
        "access_token": opaque_access,
        "headers": {
            "x-api-key": opaque_api_key,
            "Authorization": format!("token {opaque_auth_tok}")
        }
    })
    .to_string();
    let keyed_seq = store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-cli-canary".into(),
            native_id: "cli-obs-keyed-json".into(),
            observed_at_ms: keyed_ts,
            occurred_at_ms: keyed_ts,
            payload_digest: sha256_hex(keyed_obs_payload.as_bytes()),
            payload: keyed_obs_payload,
        })
        .unwrap()
        .unwrap();
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Change,
            id: "pr-canary-keyed-json".into(),
            source_seq: keyed_seq,
            payload: json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key,
                "Authorization": format!("token {opaque_auth_tok}")
            })
            .to_string(),
        })
        .unwrap();
    store
        .record_action(&NewAction {
            id: "cli-act-keyed-json".into(),
            idempotency_key: "cli-idem-keyed-json".into(),
            action_class: "local_write".into(),
            state: "done".into(),
            actor: "human:reviewer".into(),
            account: "acct-cli-canary".into(),
            grant_id: None,
            payload: json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key
            })
            .to_string(),
            outcome: Some(
                json!({
                    "Authorization": format!("token {opaque_auth_tok}")
                })
                .to_string(),
            ),
            created_at_ms: keyed_ts,
            updated_at_ms: keyed_ts + 10,
        })
        .unwrap();
    store
        .append_action_log(&NewActionLogEntry {
            action_id: "cli-act-keyed-json".into(),
            idempotency_key: "cli-idem-keyed-json".into(),
            event_kind: "completed".into(),
            state: "done".into(),
            initiator: "human:reviewer".into(),
            agent: None,
            executor: "local".into(),
            account: "acct-cli-canary".into(),
            grant_id: None,
            detail: json!({
                "access_token": opaque_access,
                "x-api-key": opaque_api_key,
                "Authorization": format!("token {opaque_auth_tok}")
            })
            .to_string(),
            created_at_ms: keyed_ts + 10,
        })
        .unwrap();
    let mirror_repo_dir = data_dir.join("cli-canary-mirror.git");
    BareGitDataStore::open(&mirror_repo_dir).unwrap();
    store
        .create_mirror(
            "repo:cli-canary-mirror",
            &MirrorConfig::Incoming { source: mirror_url },
            mirror_repo_dir.to_str().unwrap(),
            3600,
            keyed_ts,
        )
        .unwrap();
    drop(store);

    let mut all_stored_tokens = tokens;
    all_stored_tokens.extend(keyed_canaries);
    let tokens = all_stored_tokens;

    // 2. `sup why` (JSON and human output) with seeded canaries.
    let why_json = run_sup(&data_dir, &["why", &combined, "--json"]);
    assert!(why_json.status.success());
    assert_bytes_clean("sup why --json stdout", &why_json.stdout, &tokens);
    assert_bytes_clean("sup why --json stderr", &why_json.stderr, &tokens);
    assert!(String::from_utf8_lossy(&why_json.stdout).contains("[REDACTED]"));
    write_stream_pair(&outputs_dir, "why-json", &why_json);

    let why_human = run_sup(&data_dir, &["why", &combined]);
    assert!(why_human.status.success());
    assert_bytes_clean("sup why stdout", &why_human.stdout, &tokens);
    assert_bytes_clean("sup why stderr", &why_human.stderr, &tokens);
    assert!(String::from_utf8_lossy(&why_human.stdout).contains("[REDACTED]"));
    write_stream_pair(&outputs_dir, "why-human", &why_human);

    // 3. `sup trunk` (error stream on invalid --fail-on and normal --json).
    let trunk_err = run_sup(&data_dir, &["trunk", "--fail-on", &combined]);
    assert_eq!(trunk_err.status.code(), Some(64));
    assert_bytes_clean("sup trunk --fail-on stdout", &trunk_err.stdout, &tokens);
    assert_bytes_clean("sup trunk --fail-on stderr", &trunk_err.stderr, &tokens);
    assert!(String::from_utf8_lossy(&trunk_err.stderr).contains("[REDACTED]"));
    write_stream_pair(&outputs_dir, "trunk-error", &trunk_err);

    let trunk_ok = run_sup(&data_dir, &["trunk", "--json"]);
    assert!(trunk_ok.status.success());
    assert_bytes_clean("sup trunk --json stdout", &trunk_ok.stdout, &tokens);
    assert_bytes_clean("sup trunk --json stderr", &trunk_ok.stderr, &tokens);
    write_stream_pair(&outputs_dir, "trunk-json", &trunk_ok);

    // 4. `sup export` against the seeded data directory.
    let bundle_arg = bundle_dir.to_str().unwrap();
    let data_arg = data_dir.to_str().unwrap();
    let export_out = run_sup(
        &data_dir,
        &[
            "export",
            "--output",
            bundle_arg,
            "--data-dir",
            data_arg,
            "--json",
        ],
    );
    assert!(
        export_out.status.success(),
        "sup export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    assert_bytes_clean("sup export stdout", &export_out.stdout, &tokens);
    assert_bytes_clean("sup export stderr", &export_out.stderr, &tokens);
    assert_bytes_clean("sup export stdout", &export_out.stdout, &mirror_canaries);
    assert_bytes_clean("sup export stderr", &export_out.stderr, &mirror_canaries);
    let export_val: Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(export_val["ok"], true);
    write_stream_pair(&outputs_dir, "export-json", &export_out);

    let db_arg = db_path.to_str().unwrap();
    let mirror_status_json = run_sup(&data_dir, &["mirror", "status", "--db", db_arg, "--json"]);
    assert!(
        mirror_status_json.status.success(),
        "sup mirror status --json failed: {}",
        String::from_utf8_lossy(&mirror_status_json.stderr)
    );
    assert_bytes_clean(
        "sup mirror status --json stdout",
        &mirror_status_json.stdout,
        &mirror_canaries,
    );
    assert_bytes_clean(
        "sup mirror status --json stderr",
        &mirror_status_json.stderr,
        &mirror_canaries,
    );
    assert!(
        String::from_utf8_lossy(&mirror_status_json.stdout)
            .contains("https://[REDACTED]@git.example.test/org/repo.git")
    );
    write_stream_pair(&outputs_dir, "mirror-status-json", &mirror_status_json);

    let mirror_status_human = run_sup(&data_dir, &["mirror", "status", "--db", db_arg]);
    assert!(mirror_status_human.status.success());
    assert_bytes_clean(
        "sup mirror status stdout",
        &mirror_status_human.stdout,
        &mirror_canaries,
    );
    assert_bytes_clean(
        "sup mirror status stderr",
        &mirror_status_human.stderr,
        &mirror_canaries,
    );
    write_stream_pair(&outputs_dir, "mirror-status-human", &mirror_status_human);

    // 5. `sup packet` (untruncated and truncated) using a scratch input file outside artifact_dir.
    let scratch_dir = unique_temp_dir("scratch-inputs");
    let packet_input_path = scratch_dir.join("packet-input.json");
    let packet_input = json!({
        "revision": "rev-canary",
        "base": "base-canary",
        "failure_kind": "test",
        "signature": format!("Authorization: {combined}"),
        "log_excerpt": format!("job log output: {combined}"),
        "reproduction_command": "cargo test",
        "paths": ["src/main.rs"],
        "checks": ["canary-check"],
        "repository_text": format!("repo: {combined}"),
        "pr_body": format!("body: {combined}"),
        "branch_name": format!("branch-{combined}"),
        "change_text": format!("text: {combined}")
    });
    fs::write(&packet_input_path, packet_input.to_string()).unwrap();

    let packet_input_arg = packet_input_path.to_str().unwrap();
    let packet_out = run_sup(
        &data_dir,
        &[
            "packet",
            &format!("pr-canary-{combined}"),
            "--input",
            packet_input_arg,
            "--json",
        ],
    );
    assert!(
        packet_out.status.success(),
        "sup packet failed: {}",
        String::from_utf8_lossy(&packet_out.stderr)
    );
    assert_bytes_clean("sup packet stdout", &packet_out.stdout, &tokens);
    assert_bytes_clean("sup packet stderr", &packet_out.stderr, &tokens);
    assert!(String::from_utf8_lossy(&packet_out.stdout).contains("[REDACTED]"));
    write_stream_pair(&outputs_dir, "packet-json", &packet_out);

    let packet_trunc = run_sup(
        &data_dir,
        &[
            "packet",
            &format!("pr-canary-{combined}"),
            "--input",
            packet_input_arg,
            "--max-log-bytes",
            "32",
            "--json",
        ],
    );
    assert!(packet_trunc.status.success());
    assert_bytes_clean("sup packet truncated stdout", &packet_trunc.stdout, &tokens);
    assert_bytes_clean("sup packet truncated stderr", &packet_trunc.stderr, &tokens);
    assert!(String::from_utf8_lossy(&packet_trunc.stdout).contains(r#""truncated":true"#));
    write_stream_pair(&outputs_dir, "packet-truncated-json", &packet_trunc);

    // Immediately remove raw scratch input so unredacted input is never retained.
    fs::remove_dir_all(&scratch_dir).unwrap();

    // 6. Emit MCP `forge_packet` and `forge_why` envelopes into outputs/ for CI Gitleaks scanning.
    let mcp_packet = dispatch_tool(
        "forge_packet",
        &json!({
            "change": format!("mcp-pr-{combined}"),
            "log_excerpt": format!("Authorization: {combined}")
        })
        .to_string(),
    )
    .unwrap();
    assert_bytes_clean("mcp forge_packet", mcp_packet.as_bytes(), &tokens);
    assert!(mcp_packet.contains("[REDACTED]"));
    fs::write(outputs_dir.join("mcp-packet.json"), mcp_packet.as_bytes()).unwrap();

    let mcp_why = dispatch_tool(
        "forge_why",
        &json!({
            "params": { "arguments": { "change": format!("mcp-why-{combined}") } }
        })
        .to_string(),
    )
    .unwrap();
    assert_bytes_clean("mcp forge_why", mcp_why.as_bytes(), &tokens);
    assert!(mcp_why.contains("[REDACTED]"));
    fs::write(outputs_dir.join("mcp-why.json"), mcp_why.as_bytes()).unwrap();

    // 7. Scan every generated file across SQLite data/, export-bundle/, and outputs/.
    assert_dir_clean(&artifact_dir, &tokens);
    assert_dir_clean(&bundle_dir, &mirror_canaries);
    assert_dir_clean(&outputs_dir, &mirror_canaries);
    let exported_mirrors =
        fs::read_to_string(bundle_dir.join("records/repository_mirrors.jsonl")).unwrap();
    assert!(
        exported_mirrors.contains("https://[REDACTED]@git.example.test/org/repo.git"),
        "expected redacted mirror URL in exported records/repository_mirrors.jsonl"
    );

    if !retain_artifacts {
        fs::remove_dir_all(&artifact_dir).unwrap();
    }
}
