use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

struct TestStore(PathBuf);

impl TestStore {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sup-claims-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn command(&self, command: &str) -> Command {
        let mut invocation = Command::new(env!("CARGO_BIN_EXE_sup"));
        invocation
            .current_dir(&self.0)
            .args([command, "--store", "claims.db"]);
        invocation
    }

    fn run(&self, command: &str, args: &[&str], code: i32) -> Value {
        let out = self
            .command(command)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["schema"], "ordinality.forge.v1");
        assert_eq!(result["ok"], code == 0);
        result["data"].clone()
    }
}

impl Drop for TestStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ISSUE: &[&str] = &[
    "--human",
    "oncall",
    "--agent",
    "bot",
    "--scope",
    "incident",
    "--repository",
    "org/repo",
    "--target",
    "1",
    "--delegation-id",
    "d1",
    "--ttl-ms",
    "3600000",
    "--max-attempts",
    "3",
];
const CLAIM: &[&str] = &[
    "--actor",
    "bot",
    "--scope",
    "incident",
    "--repository",
    "org/repo",
    "--target",
    "1",
    "--delegation-id",
    "d1",
    "--ttl-ms",
    "300000",
];

#[test]
fn sup_lists_claims_transfers_ownership_and_surfaces_incident_decision() {
    let store = TestStore::new("cli");
    assert_eq!(store.run("claims", &[], 0), json!({"claims":[]}));
    assert_eq!(
        store.run("claim", CLAIM, 1)["reason_code"],
        "delegation_required"
    );
    assert_eq!(store.run("delegate", ISSUE, 0)["issued_by"], "oncall");
    let claim = store.run("claim", CLAIM, 0);
    let id = claim["claim_id"].to_string();
    assert_eq!(store.run("claims", &[], 0)["claims"], json!([claim]));
    assert_eq!(
        store.run(
            "takeover",
            &["--human", "oncall", "--claim-id", &id, "--ttl-ms", "300000"],
            0
        )["owner"],
        "oncall"
    );
    assert_eq!(
        store.run("release", &["--actor", "bot", "--claim-id", &id], 1)["reason_code"],
        "not_claim_owner"
    );
    assert_eq!(
        store.run("release", &["--human", "oncall", "--claim-id", &id], 0)["released"],
        true
    );
    let second = store.run("claim", CLAIM, 0)["claim_id"].to_string();
    store.run("release", &["--actor", "bot", "--claim-id", &second], 0);
    assert_eq!(
        store.run("claim", CLAIM, 1),
        json!({
            "reason_code":"incident_attempt_limit","decision_required":true
        })
    );
}

#[test]
fn stop_without_store_override_revokes_active_default_database_claims() {
    let store = TestStore::new("stop-default");
    let run = |args: &[&str], expected: i32| {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&store.0)
            .env_remove("SUP_STORE_PATH")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"].clone()
    };
    run(&[&["delegate"][..], ISSUE].concat(), 0);
    let claim = run(&[&["claim"][..], CLAIM].concat(), 0);
    assert_eq!(run(&["claims"], 0)["claims"], json!([claim]));
    let stop = run(&["stop"], 0);
    assert_eq!(stop["stopped"], true);
    assert_eq!(stop["revoked_claims"], 1);
    assert_eq!(run(&["claims"], 0)["claims"], json!([]));
    let id = claim["claim_id"].to_string();
    run(
        &[
            "heartbeat",
            "--actor",
            "bot",
            "--claim-id",
            &id,
            "--ttl-ms",
            "300000",
        ],
        1,
    );
}

#[test]
fn sup_mcp_uses_session_identity_and_shares_cli_claims() {
    let store = TestStore::new("mcp");
    store.run("delegate", ISSUE, 0);
    let mut proc = store
        .command("mcp")
        .args(["--actor", "bot"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    let args = json!({"scope":"incident","repository":"org/repo","target":"1",
                      "delegation_id":"d1","ttl_ms":300000});
    let mut spoofed = args.clone();
    spoofed["actor"] = json!("oncall");
    let call = |id, name, arguments| {
        json!({
            "jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":name,"arguments":arguments}
        })
    };
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        call(2, "forge_claim", spoofed),
        call(3, "forge_claim", args),
        call(4, "forge_takeover", json!({"claim_id":1,"ttl_ms":300000})),
        call(5, "forge_heartbeat", json!({"claim_id":1,"ttl_ms":300000})),
        call(6, "forge_claims", json!({})),
        call(7, "forge_release", json!({"claim_id":1})),
        json!({"jsonrpc":"2.0","id":"probe","method":"ping"}),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[7], json!({"jsonrpc":"2.0","id":"probe","result":{}}));
    assert!(
        lines[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "forge_claim")
    );
    let data = |index: usize| {
        let envelope: Value = serde_json::from_str(
            lines[index]["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        envelope["data"].clone()
    };
    assert_eq!(data(1)["reason_code"], "invalid_arguments");
    assert_eq!(data(2)["owner"], "bot");
    assert_eq!(data(3)["reason_code"], "human_required");
    assert_eq!(data(4)["owner"], "bot");
    assert_eq!(data(5)["claims"], json!([data(4)]));
    assert_eq!(data(6)["released"], true);
    assert_eq!(store.run("claims", &[], 0), json!({"claims":[]}));
}

#[test]
fn sup_claims_reads_missing_readonly_and_writer_locked_databases() {
    let store = TestStore::new("readonly");
    let db = store.0.join("claims.db");

    assert_eq!(store.run("claims", &[], 0), json!({"claims": []}));
    assert!(!db.exists());

    store.run("delegate", ISSUE, 0);
    let claim = store.run("claim", CLAIM, 0);

    let writer = forge_store::SqliteStore::open(&db).unwrap();
    assert_eq!(store.run("claims", &[], 0)["claims"], json!([claim]));
    drop(writer);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(&db).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&db, perms).unwrap();
    }
    assert_eq!(store.run("claims", &[], 0)["claims"], json!([claim]));
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = db.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        if candidate.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            #[cfg(not(unix))]
            {
                let mut perms = std::fs::metadata(&candidate).unwrap().permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                std::fs::set_permissions(&candidate, perms).unwrap();
            }
        }
    }
}

#[test]
fn sup_mcp_without_actor_runs_read_only_without_creating_sqlite_store() {
    let dir = TestStore::new("mcp-readonly");
    let mut proc = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"forge_trunk","arguments":{}}
        }),
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"forge_claim","arguments":{}}
        }),
        json!({"jsonrpc":"2.0","id":"probe","method":"ping"}),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[4], json!({"jsonrpc":"2.0","id":"probe","result":{}}));

    let tool_names: Vec<&str> = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "forge_trunk",
            "forge_next",
            "forge_why",
            "forge_packet",
            "forge_rehearse",
        ]
    );
    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[3]["result"]["isError"], true);
    assert!(
        lines[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown or disallowed tool: forge_claim")
    );
    assert!(!dir.0.join(".supremal").exists());
}

#[test]
fn bare_sup_mcp_validates_forge_next_limit_and_isolates_output() {
    let dir = TestStore::new("mcp-readonly-next");
    let mut proc = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    let call = |id, name, arguments| {
        json!({
            "jsonrpc":"2.0", "id":id, "method":"tools/call",
            "params":{"name":name,"arguments":arguments}
        })
    };
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        call(3, "forge_next", json!({})),
        call(4, "forge_next", json!({"limit": 3})),
        call(5, "forge_next", json!({"limit": 0})),
        call(6, "forge_next", json!({"limit": "three"})),
        call(7, "forge_claim", json!({})),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        !dir.0.join(".supremal").exists(),
        "read-only sup mcp must not open or create a claims store"
    );

    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 7);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "sup");

    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    let next_tool = tools
        .iter()
        .find(|tool| tool["name"] == "forge_next")
        .unwrap();
    assert_eq!(
        next_tool["inputSchema"]["properties"]["limit"],
        json!({"type": "integer", "minimum": 1})
    );

    for idx in [2, 3] {
        assert_eq!(lines[idx]["result"]["isError"], false);
        let envelope: Value =
            serde_json::from_str(lines[idx]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(envelope["schema"], "ordinality.forge.v1");
        assert_eq!(envelope["command"], "next");
        assert_eq!(envelope["ok"], true);
        assert_eq!(
            envelope["data"],
            json!({
                "items": [],
                "total": 0,
                "shown": 0,
                "partial": false,
                "next_cursor": null,
                "has_more": false,
                "reason": "no_observations",
                "untrusted_context": []
            })
        );
    }

    assert_eq!(lines[4]["result"]["isError"], true);
    assert_eq!(lines[5]["result"]["isError"], true);
    assert_eq!(lines[6]["result"]["isError"], true);
}

#[test]
fn sup_mcp_without_actor_supports_events_replay_and_rejects_unreadable_events() {
    let dir = TestStore::new("mcp-readonly-events");
    let events_path = dir.0.join("events.jsonl");
    std::fs::write(
        &events_path,
        "{\"kind\":\"pr_landed\",\"number\":42,\"timestamp_ms\":1,\"sequence\":0}\n",
    )
    .unwrap();

    let mut proc = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .args(["mcp", "--events", events_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"forge_why","arguments":{"change":"42"}}
        })
    )
    .unwrap();
    drop(stdin);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let response: Value =
        serde_json::from_str(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
    assert_eq!(response["result"]["isError"], false);
    let envelope: Value =
        serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["data"]["reason_code"], "landed");
    assert_eq!(envelope["data"]["untrusted_context"][0]["text"], "#42");
    assert!(!dir.0.join(".supremal").exists());

    let missing = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .args(["mcp", "--events", "missing-events.jsonl"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(74), "{missing:?}");
    assert!(!dir.0.join(".supremal").exists());
}

#[test]
fn sup_mcp_store_without_actor_exits_with_usage_error() {
    let dir = TestStore::new("mcp-store-no-actor");
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .args(["mcp", "--store", "claims.db"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("invalid_arguments"), "{stderr}");
    assert!(stderr.contains("--actor"), "{stderr}");
    assert!(stderr.contains("--human"), "{stderr}");
    assert!(stderr.contains("Usage: sup mcp"), "{stderr}");
    assert!(!dir.0.join("claims.db").exists());
    assert!(!dir.0.join(".supremal").exists());
}

#[test]
fn sup_mcp_readonly_framing_queries_and_why_validation() {
    let dir = TestStore::new("mcp-readonly-e2e");
    let events_path = dir.0.join("events.jsonl");
    std::fs::write(
        &events_path,
        concat!(
            r#"{"kind":"main","timestamp_ms":1000,"sequence":0,"oid":"trunk1","ratchet_broken":true,"ratchet_files":["scripts/baseline.json"]}"#,
            "\n",
            r#"{"kind":"pr_opened","number":42,"timestamp_ms":2000,"sequence":1}"#,
            "\n",
            r#"{"kind":"revision","number":42,"timestamp_ms":2000,"sequence":2,"oid":"rev42","index":0}"#,
            "\n",
        ),
    )
    .unwrap();

    let mut proc = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .args(["mcp", "--events", events_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    writeln!(stdin, "{{malformed json").unwrap();
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}})
    )
    .unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"forge_trunk","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"forge_next","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"forge_why","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"forge_why","arguments":{"change":"   "}}}),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);

    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    // 1 parse error + 5 responses; notification produced no output.
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert_eq!(lines[0]["id"], Value::Null);
    assert_eq!(lines[0]["error"]["code"], -32700);

    let rehearse = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "forge_rehearse")
        .unwrap();
    assert_eq!(
        rehearse["inputSchema"]["properties"]["changes"]["items"]["required"],
        json!(["id"])
    );
    assert_eq!(
        rehearse["inputSchema"]["properties"]["conflicts"]["items"]["required"],
        json!(["change_a", "change_b"])
    );
    assert_eq!(
        rehearse["inputSchema"]["properties"]["derived_files"]["items"]["required"],
        json!(["path", "rule"])
    );

    let trunk_env: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(trunk_env["data"]["health"], "broken");
    assert_eq!(trunk_env["data"]["source"], "replay");

    let next_env: Value =
        serde_json::from_str(lines[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(next_env["data"]["total"], 1);
    assert_eq!(next_env["data"]["items"][0]["change_id"]["text"], "#42");

    for idx in [4, 5] {
        assert_eq!(lines[idx]["result"]["isError"], true);
        let why_env: Value =
            serde_json::from_str(lines[idx]["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(why_env["ok"], false);
        assert_eq!(why_env["data"]["reason_code"], "invalid_arguments");
    }
    assert!(!dir.0.join(".supremal").exists());
}

#[test]
fn sup_mcp_actor_session_queries_sqlite_store_views_and_redacts_startup_errors() {
    use forge_store::roles::RecordsStore as _;
    let dir = TestStore::new("mcp-store-views");
    let db_path = dir.0.join("views.db");
    let mut sqlite = forge_store::SqliteStore::open(&db_path).unwrap();
    let seq = sqlite
        .append_observation(&forge_store::ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct".into(),
            native_id: "obs-1".into(),
            observed_at_ms: 1000,
            occurred_at_ms: 1000,
            payload_digest: forge_store::sha256_hex(b"{}"),
            payload: "{}".into(),
        })
        .unwrap()
        .unwrap();
    sqlite
        .upsert_view(&forge_store::DerivedRecord {
            kind: forge_store::RecordKind::Incident,
            id: "inc-1".into(),
            source_seq: seq,
            payload: r#"{"id":"inc-1","status":"open"}"#.into(),
        })
        .unwrap();
    sqlite
        .upsert_view(&forge_store::DerivedRecord {
            kind: forge_store::RecordKind::Change,
            id: "pr-77".into(),
            source_seq: seq,
            payload: r#"{"change_id":"pr-77","step":"wait","reason_code":"open_incident","do_not_push":true}"#.into(),
        })
        .unwrap();
    drop(sqlite);

    let mut proc = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .args([
            "mcp",
            "--actor",
            "bot",
            "--store",
            db_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = proc.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"forge_trunk","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"forge_next","arguments":{}}}),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let trunk_env: Value =
        serde_json::from_str(lines[0]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(trunk_env["data"]["health"], "broken");
    assert_eq!(trunk_env["data"]["reason"], "open_incident");
    assert_eq!(trunk_env["data"]["source"], "store");

    let next_env: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(next_env["data"]["total"], 1);
    assert_eq!(next_env["data"]["items"][0]["change_id"]["text"], "pr-77");
    assert_eq!(next_env["data"]["items"][0]["do_not_push"], true);
    assert_eq!(next_env["data"]["items"][0]["source"], "store");

    // Missing --events file exits 74 with path, cause, hint, and redacts credentials.
    let seeded = concat!("ghp_", "mockStartupErrorToken987654");
    let bad_path = format!("missing-{seeded}.jsonl");
    let missing = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_STORE_PATH")
        .args(["mcp", "--events", &bad_path])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(74), "{missing:?}");
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(stderr.contains("store_error"), "{stderr}");
    assert!(stderr.contains("missing-[REDACTED].jsonl"), "{stderr}");
    assert!(!stderr.contains(seeded), "{stderr}");
    assert!(stderr.contains("\"cause\""), "{stderr}");
    assert!(stderr.contains("\"hint\""), "{stderr}");
}
