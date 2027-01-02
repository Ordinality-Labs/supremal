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
    let trunk_envelope: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let trunk_schema: Value =
        serde_json::from_str(include_str!("../../../docs/schemas/trunk.schema.json")).unwrap();
    for key in trunk_schema["required"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        assert!(
            trunk_envelope.get(key).is_some(),
            "missing top-level key {key}"
        );
    }
    assert_eq!(
        trunk_envelope["schema"],
        trunk_schema["properties"]["schema"]["const"]
    );
    assert_eq!(
        trunk_envelope["command"],
        trunk_schema["properties"]["command"]["const"]
    );
    assert_eq!(trunk_envelope["ok"], true);
    let trunk_data = &trunk_envelope["data"];
    for key in trunk_schema["properties"]["data"]["required"]
        .as_array()
        .unwrap()
    {
        let key = key.as_str().unwrap();
        assert!(trunk_data.get(key).is_some(), "missing data.{key}");
    }
    assert_eq!(trunk_data["health"], "unknown");
    assert_eq!(trunk_data["host_gate"], "unknown");
    assert_eq!(trunk_data["checks"], json!([]));
    assert_eq!(trunk_data["reason"], "no_observations");
    assert_eq!(trunk_data["data_status"], "partial");
    assert_eq!(
        trunk_data["missing_sources"],
        json!(["rulesets", "historical_checks"])
    );
    assert_eq!(trunk_data["exposure"], json!([]));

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
    assert!(!dir.0.join("claims.db").exists());
    assert!(!dir.0.join(".supremal").exists());
}

#[test]
fn sup_cli_rejects_oversized_claim_ttls_while_allowing_long_delegations() {
    let store = TestStore::new("cli-ttl-cap");
    // 1-hour delegation (3600000 ms) remains allowed even though claim leases are capped at 30 minutes.
    assert_eq!(store.run("delegate", ISSUE, 0)["issued_by"], "oncall");

    assert_eq!(
        store.run(
            "claim",
            &[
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
                "1800001",
            ],
            1
        ),
        json!({"reason_code": "invalid_input", "decision_required": false})
    );
    assert_eq!(store.run("claims", &[], 0), json!({"claims": []}));

    let claim = store.run("claim", CLAIM, 0);
    let id = claim["claim_id"].to_string();
    assert_eq!(
        store.run(
            "heartbeat",
            &["--actor", "bot", "--claim-id", &id, "--ttl-ms", "1800001",],
            1
        )["reason_code"],
        "invalid_input"
    );
    assert_eq!(
        store.run(
            "takeover",
            &[
                "--human",
                "oncall",
                "--claim-id",
                &id,
                "--ttl-ms",
                "1800001",
            ],
            1
        )["reason_code"],
        "invalid_input"
    );
    assert_eq!(store.run("claims", &[], 0)["claims"], json!([claim]));
}

#[test]
fn sup_mcp_rejects_oversized_claim_heartbeat_and_takeover_ttls() {
    let store = TestStore::new("mcp-ttl-cap");
    store.run("delegate", ISSUE, 0);

    let call = |id: i64, name: &str, arguments: Value| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        })
    };
    let run_mcp = |identity: &[&str], requests: Vec<Value>| -> Vec<Value> {
        let mut proc = store
            .command("mcp")
            .args(identity)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = proc.stdin.take().unwrap();
        for request in requests {
            writeln!(stdin, "{request}").unwrap();
        }
        drop(stdin);
        let out = proc.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let data = |line: &Value| -> Value {
        let envelope: Value =
            serde_json::from_str(line["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        envelope["data"].clone()
    };

    let agent_lines = run_mcp(
        &["--actor", "bot"],
        vec![
            call(
                1,
                "forge_claim",
                json!({
                    "scope": "incident",
                    "repository": "org/repo",
                    "target": "1",
                    "delegation_id": "d1",
                    "ttl_ms": 1_800_001
                }),
            ),
            call(
                2,
                "forge_claim",
                json!({
                    "scope": "incident",
                    "repository": "org/repo",
                    "target": "1",
                    "delegation_id": "d1",
                    "ttl_ms": 1_800_000
                }),
            ),
            call(
                3,
                "forge_heartbeat",
                json!({"claim_id": 1, "ttl_ms": 1_800_001}),
            ),
        ],
    );
    assert_eq!(agent_lines[0]["result"]["isError"], true);
    assert_eq!(data(&agent_lines[0])["reason_code"], "invalid_input");
    assert_eq!(agent_lines[1]["result"]["isError"], false);
    assert_eq!(data(&agent_lines[1])["owner"], "bot");
    assert_eq!(agent_lines[2]["result"]["isError"], true);
    assert_eq!(data(&agent_lines[2])["reason_code"], "invalid_input");

    let human_lines = run_mcp(
        &["--human", "oncall"],
        vec![
            call(
                1,
                "forge_takeover",
                json!({"claim_id": 1, "ttl_ms": 1_800_001}),
            ),
            call(
                2,
                "forge_takeover",
                json!({"claim_id": 1, "ttl_ms": 1_800_000}),
            ),
            call(
                3,
                "forge_heartbeat",
                json!({"claim_id": 1, "ttl_ms": 1_800_001}),
            ),
        ],
    );
    assert_eq!(human_lines[0]["result"]["isError"], true);
    assert_eq!(data(&human_lines[0])["reason_code"], "invalid_input");
    assert_eq!(human_lines[1]["result"]["isError"], false);
    assert_eq!(data(&human_lines[1])["owner"], "oncall");
    assert_eq!(human_lines[2]["result"]["isError"], true);
    assert_eq!(data(&human_lines[2])["reason_code"], "invalid_input");
}
