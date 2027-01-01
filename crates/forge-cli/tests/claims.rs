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
fn sup_decide_unblocks_incident_for_humans_and_refuses_agents_via_cli_and_mcp() {
    let store = TestStore::new("decide");
    let issue = &[
        "--human",
        "oncall",
        "--agent",
        "bot",
        "--scope",
        "incident",
        "--repository",
        "org/repo",
        "--target",
        "inc-1",
        "--delegation-id",
        "d-decide",
        "--ttl-ms",
        "3600000",
        "--max-attempts",
        "5",
    ];
    let claim = &[
        "--actor",
        "bot",
        "--scope",
        "incident",
        "--repository",
        "org/repo",
        "--target",
        "inc-1",
        "--delegation-id",
        "d-decide",
        "--ttl-ms",
        "300000",
    ];
    store.run("delegate", issue, 0);

    for _ in 0..2 {
        let id = store.run("claim", claim, 0)["claim_id"].to_string();
        store.run("release", &["--actor", "bot", "--claim-id", &id], 0);
    }
    assert_eq!(
        store.run("claim", claim, 1),
        json!({"reason_code":"incident_attempt_limit","decision_required":true})
    );

    // Agent CLI decide must fail with human_required and not unblock the incident.
    assert_eq!(
        store.run(
            "decide",
            &[
                "--actor",
                "bot",
                "--repository",
                "org/repo",
                "--target",
                "inc-1",
                "--extra-attempts",
                "1",
                "--reason",
                "self-approve",
            ],
            1,
        )["reason_code"],
        "human_required"
    );
    assert_eq!(
        store.run("claim", claim, 1)["reason_code"],
        "incident_attempt_limit"
    );

    // Agent MCP forge_decide must fail with human_required and write no decision row.
    let mut agent_mcp = store
        .command("mcp")
        .args(["--actor", "bot"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = agent_mcp.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{
                "name":"forge_decide",
                "arguments":{
                    "repository":"org/repo","target":"inc-1",
                    "extra_attempts":1,"reason":"agent bypass"
                }
            }
        }),
    ] {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let out = agent_mcp.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        lines[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "forge_decide")
    );
    let agent_envelope: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(agent_envelope["ok"], false);
    assert_eq!(agent_envelope["data"]["reason_code"], "human_required");

    // Human CLI decide with mixed-case repo unblocks exactly 1 extra attempt.
    let decision = store.run(
        "decide",
        &[
            "--human",
            "oncall",
            "--repository",
            "Org/Repo",
            "--target",
            "inc-1",
            "--extra-attempts",
            "1",
            "--reason",
            "fixed flaky test",
        ],
        0,
    );
    assert_eq!(decision["repository"], "org/repo");
    assert_eq!(decision["target"], "inc-1");
    assert_eq!(decision["human"], "oncall");
    assert_eq!(decision["extra_attempts"], 1);
    assert_eq!(decision["reason"], "fixed flaky test");
    assert_eq!(decision["attempts"], 2);
    assert_eq!(decision["max_attempts"], 3);

    let third = store.run("claim", claim, 0)["claim_id"].to_string();
    store.run("release", &["--actor", "bot", "--claim-id", &third], 0);
    assert_eq!(
        store.run("claim", claim, 1),
        json!({"reason_code":"incident_attempt_limit","decision_required":true})
    );

    // Human MCP forge_decide grants 1 more attempt cumulatively.
    let mut human_mcp = store
        .command("mcp")
        .args(["--human", "oncall"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = human_mcp.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{
                "name":"forge_decide",
                "arguments":{
                    "repository":"ORG/REPO","target":"inc-1",
                    "extra_attempts":1,"reason":"second review"
                }
            }
        })
    )
    .unwrap();
    drop(stdin);
    let out = human_mcp.wait_with_output().unwrap();
    assert!(out.status.success());
    let resp: Value = serde_json::from_str(
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let human_envelope: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(human_envelope["ok"], true);
    assert_eq!(human_envelope["data"]["attempts"], 3);
    assert_eq!(human_envelope["data"]["max_attempts"], 4);

    let fourth = store.run("claim", claim, 0)["claim_id"].to_string();
    store.run("release", &["--actor", "bot", "--claim-id", &fourth], 0);
}
