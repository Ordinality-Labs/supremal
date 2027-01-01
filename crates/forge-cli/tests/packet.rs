use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "supremal-packet-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn repo(&self) -> PathBuf {
        let path = self.0.join("source");
        fs::create_dir(&path).unwrap();
        git(&path, "init -b main");
        git(&path, "config core.autocrlf false");
        identify(&path);
        path
    }

    fn packet(&self, snapshot: &Value) -> Value {
        let path = self.0.join("packet.json");
        fs::write(&path, snapshot.to_string()).unwrap();
        let output = sup(&[
            "packet",
            "pr-42",
            "--input",
            path.to_str().unwrap(),
            "--json",
        ]);
        let packet = response(output, 0);
        assert_eq!(packet["ok"], true);
        packet["data"].clone()
    }

    fn checkout(&self, packet: &Value) -> PathBuf {
        let clean = self.0.join("clean");
        success(
            Command::new("git")
                .current_dir(&self.0)
                .args([
                    "clone",
                    "--config",
                    "core.autocrlf=false",
                    "source",
                    "clean",
                ])
                .output()
                .unwrap(),
        );
        identify(&clean);
        git(
            &clean,
            &format!("checkout --detach {}", text(&packet["revision"])),
        );
        assert_eq!(git(&clean, "rev-parse HEAD"), text(&packet["revision"]));
        assert_eq!(git(&clean, "status --porcelain"), "");
        clean
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn identify(repo: &Path) {
    git(repo, "config user.name PacketTest");
    git(repo, "config user.email packet@example.test");
    git(repo, "config commit.gpgsign false");
}

fn git(repo: &Path, args: &str) -> String {
    success(run_git(repo, args))
}

fn run_git(repo: &Path, args: &str) -> Output {
    Command::new("git")
        .current_dir(repo)
        .args(args.split_ascii_whitespace())
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn commit(repo: &Path, message: &str) -> String {
    git(repo, &format!("commit -m {message}"));
    git(repo, "rev-parse HEAD")
}

fn write(repo: &Path, path: &str, contents: &str) {
    fs::write(repo.join(path), contents).unwrap();
}

fn add_check(repo: &Path, body: &str) {
    write(repo, "check.sh", body);
    git(repo, "add --chmod=+x check.sh");
}

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap()
}

fn response(output: Output, exit_code: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit_code), "{output:?}");
    let packet: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(packet["schema"], "ordinality.forge.v1");
    assert_eq!(packet["command"], "packet");
    packet
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn context<'a>(packet: &'a Value, source: &str) -> &'a Value {
    let item = packet["untrusted_context"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["source"] == source)
        .unwrap();
    assert_eq!(item["trust"], "untrusted");
    item
}

fn run_command(repo: &Path, command: &Value) -> Output {
    run_git(repo, text(command).strip_prefix("git ").unwrap())
}

fn assert_reproduces(repo: &Path, packet: &Value) {
    assert_eq!(packet["step"], "repair");
    let output = run_command(repo, &packet["reproduction_command"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let output = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    assert!(output.contains(text(&packet["signature"])), "{output}");
}

fn assert_checks_pass(repo: &Path, packet: &Value) {
    for check in packet["checks"].as_array().unwrap() {
        success(run_command(repo, check));
    }
}

const CHECK: &str = "git -c alias.packet-check=!./check.sh packet-check";

#[test]
fn reproduces_and_repairs_ratchet_from_packet() {
    let fixture = Fixture::new();
    let repo = fixture.repo();
    add_check(
        &repo,
        "#!/bin/sh\nactual=$(wc -l < source.txt | tr -d ' ')\nif [ \"$actual\" != \"$(cat expected-lines)\" ]; then\n  echo \"ratchet mismatch: $actual\"\n  exit 1\nfi\n",
    );
    write(&repo, "source.txt", "one\n");
    write(&repo, "expected-lines", "1\n");
    git(&repo, "add source.txt expected-lines");
    let base = commit(&repo, "base");
    write(&repo, "source.txt", "one\ntwo\n");
    git(&repo, "add source.txt");
    let revision = commit(&repo, "ratchet-mismatch");
    let packet = fixture.packet(&json!({
        "revision":revision, "base":base, "failure_kind":"ratchet", "signature":"ratchet mismatch",
        "log_excerpt":"ratchet mismatch: 2", "reproduction_command":CHECK,
        "paths":["expected-lines"], "checks":[CHECK]
    }));
    assert_eq!(packet["base"], base);
    let clean = fixture.checkout(&packet);
    assert_reproduces(&clean, &packet);
    let log = text(&context(&packet, "job_log")["text"]);
    let count = log.split_once(": ").unwrap().1;
    write(&clean, text(&packet["paths"][0]), &format!("{count}\n"));
    assert_checks_pass(&clean, &packet);
}

#[test]
fn reproduces_and_repairs_test_failure_from_packet() {
    let fixture = Fixture::new();
    let repo = fixture.repo();
    add_check(
        &repo,
        "#!/bin/sh\nif [ \"$(cat greeting.txt)\" != hello ]; then\n  echo 'expected greeting: hello'\n  exit 1\nfi\n",
    );
    write(&repo, "greeting.txt", "hello\n");
    git(&repo, "add greeting.txt");
    let base = commit(&repo, "base");
    write(&repo, "greeting.txt", "goodbye\n");
    git(&repo, "add greeting.txt");
    let revision = commit(&repo, "break-greeting");
    let packet = fixture.packet(&json!({
        "revision":revision, "base":base, "failure_kind":"test", "signature":"expected greeting",
        "log_excerpt":"expected greeting: hello", "reproduction_command":CHECK,
        "paths":["greeting.txt"], "checks":[CHECK]
    }));
    let clean = fixture.checkout(&packet);
    assert_reproduces(&clean, &packet);
    let log = text(&context(&packet, "job_log")["text"]);
    let expected = log.split_once(": ").unwrap().1;
    write(&clean, text(&packet["paths"][0]), &format!("{expected}\n"));
    assert_checks_pass(&clean, &packet);
}

#[test]
fn reproduces_and_repairs_conflict_from_packet() {
    let fixture = Fixture::new();
    let repo = fixture.repo();
    add_check(
        &repo,
        "#!/bin/sh\ntest -z \"$(git ls-files -u)\" && grep -qx left settings && grep -qx right settings\n",
    );
    write(&repo, "settings", "original\n");
    git(&repo, "add settings");
    let base = commit(&repo, "base");
    git(&repo, "checkout -b other");
    write(&repo, "settings", "right\n");
    git(&repo, "add settings");
    let other = commit(&repo, "other");
    git(&repo, "checkout main");
    write(&repo, "settings", "left\n");
    git(&repo, "add settings");
    let revision = commit(&repo, "change");
    let packet = fixture.packet(&json!({
        "revision":revision, "base":base, "failure_kind":"conflict", "signature":"CONFLICT (content)",
        "log_excerpt":"Both changes add a setting; keep both.", "reproduction_command": format!("git merge --no-edit {other}"),
        "paths":["settings"], "checks":[CHECK], "other_change":"other",
        "ord_repair_package":{
            "schema":"ordinality.cli.v1","command":"rehearse package","ok":true,
            "data":{"schema":"pqvcs/repair-package/v1","conflicts":[{"path":"settings","kind":"content"}]}
        }
    }));
    let clean = fixture.checkout(&packet);
    assert_reproduces(&clean, &packet);
    let conflict = &packet["conflict"];
    assert_eq!(
        context(&packet, text(&conflict["other_change"]))["text"],
        "other"
    );
    let package: Value = serde_json::from_str(text(
        &context(&packet, text(&conflict["ord_repair_package"]["source"]))["text"],
    ))
    .unwrap();
    assert_eq!(package["schema"], "pqvcs/repair-package/v1");
    assert_eq!(package["conflicts"][0]["path"], conflict["paths"][0]);
    let path = text(&conflict["paths"][0]);
    let ours = git(&clean, &format!("show :2:{path}"));
    let theirs = git(&clean, &format!("show :3:{path}"));
    write(&clean, path, &format!("{ours}\n{theirs}\n"));
    git(&clean, &format!("add -- {path}"));
    assert_checks_pass(&clean, &packet);
}

#[test]
fn incident_packet_bounds_context_and_protects_other_branches() {
    let fixture = Fixture::new();
    let path = fixture.0.join("incident.json");
    let secrets = [
        "ghp_mockIncident",
        "privatePemBody",
        "fakeBearer",
        "sk-mockApp0123456789",
    ];
    fs::write(&path, json!({
        "incident":secrets[0], "revision":"revision", "base":"base", "failure_kind":"trunk_incident",
        "signature":"failed", "reproduction_command":CHECK,
        "log_excerpt":format!("🦀Bearer {} followed by more log", secrets[2]),
        "repository_text":format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----", secrets[1]),
        "pr_body":secrets[3], "max_log_bytes":500
    }).to_string()).unwrap();
    let result = response(
        sup(&[
            "packet",
            secrets[0],
            "--input",
            path.to_str().unwrap(),
            "--max-log-bytes",
            "14",
            "--json",
        ]),
        0,
    );
    for secret in secrets {
        assert!(!result.to_string().contains(secret));
    }
    let packet = &result["data"];
    assert_eq!(packet["target_kind"], "incident");
    assert_eq!(packet["do_not_push"], true);
    assert!(
        packet["do_not"]
            .to_string()
            .contains("leave their branches alone")
    );
    let log = context(packet, "job_log");
    assert_eq!(log["truncated"], true);
    assert_eq!(text(&log["text"]).len(), 14);
    assert_eq!(log["text"], "🦀[REDACTED]");
}

#[test]
fn unknown_without_input_and_refuses_stale_or_invalid_input() {
    let unknown = response(sup(&["packet", "incident:broken", "--json"]), 0);
    assert_eq!(unknown["data"]["step"], "unknown");
    assert_eq!(unknown["data"]["reason_code"], "data_missing_or_stale");
    assert_eq!(context(&unknown["data"], "incident_id")["text"], "broken");
    assert!(unknown["data"].get("incident").is_none());

    let fixture = Fixture::new();
    let path = fixture.0.join("stale.json");
    let args = [
        "packet",
        "pr-42",
        "--input",
        path.to_str().unwrap(),
        "--json",
    ];
    let missing = response(sup(&args), 74);
    assert_eq!(missing["ok"], false);
    fs::write(&path, r#"{"revision":"old","current_revision":"new"}"#).unwrap();
    let stale = response(sup(&args), 1);
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["data"]["reason_code"], "revision_replaced");
    assert_eq!(stale["data"]["requested"], "old");
    assert_eq!(stale["data"]["current"], "new");
    fs::write(&path, r#"{"log_excerpt":"ghp_secret",}"#).unwrap();
    let invalid = response(sup(&args), 1);
    assert_eq!(invalid["data"]["reason_code"], "invalid_packet_input");
    assert!(!invalid.to_string().contains("ghp_secret"));
    assert_eq!(
        sup(&["packet", "pr-42", "--max-log-bytes", "-1"])
            .status
            .code(),
        Some(64)
    );
}

fn assert_matches_packet_schema(envelope: &Value) {
    assert_eq!(envelope["schema"], "ordinality.forge.v1");
    assert_eq!(envelope["command"], "packet");
    assert_eq!(envelope["ok"], true);
    let data = envelope["data"].as_object().expect("data must be object");
    assert_eq!(data["mode"], "read_only");
    assert!(matches!(data["step"].as_str(), Some("repair" | "unknown")));
    assert!(data["reason_code"].is_string());
    assert!(matches!(
        data["target_kind"].as_str(),
        Some("change" | "incident")
    ));
    assert!(data["revision"].is_string() || data["revision"].is_null());
    assert!(data["base"].is_string() || data["base"].is_null());
    assert!(matches!(
        data["failure_kind"].as_str(),
        Some("ratchet" | "test" | "conflict" | "trunk_incident" | "other")
    ));
    assert!(data["signature"].is_string() || data["signature"].is_null());
    assert!(data["reproduction_command"].is_string() || data["reproduction_command"].is_null());
    assert!(data["paths"].is_array());
    assert!(data["checks"].is_array());
    assert!(data["conflict"].is_object() || data["conflict"].is_null());
    let limits = data["limits"].as_object().expect("limits must be object");
    assert!(limits["max_attempts"].is_u64());
    assert!(limits["max_time_secs"].is_u64());
    assert!(limits["max_concurrent_repairs"].is_u64());
    assert!(data["do_not_push"].is_boolean());
    assert!(data["do_not"].is_array());
    let ctx = data["untrusted_context"]
        .as_array()
        .expect("untrusted_context must be array");
    for item in ctx {
        assert_eq!(item["trust"], "untrusted");
        assert!(item["source"].is_string());
        assert!(item["truncated"].is_boolean());
        assert!(item["text"].is_string());
    }
}

fn seed_packet_db(db_path: &Path) -> forge_store::SqliteStore {
    let mut store = forge_store::SqliteStore::open(db_path).unwrap();
    let seq = store
        .append_observation(&forge_store::ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "bot".into(),
            native_id: "pr:4791".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: "digest-4791".into(),
            payload: "{}".into(),
        })
        .unwrap()
        .unwrap();
    store
        .rebuild_views(1, |_| {
            vec![
                forge_store::DerivedRecord {
                    kind: forge_store::RecordKind::Change,
                    id: "4791".into(),
                    source_seq: seq,
                    payload: json!({
                        "number": 4791,
                        "current_revision": "1111111111111111111111111111111111111111",
                        "base": "2222222222222222222222222222222222222222",
                    })
                    .to_string(),
                },
                forge_store::DerivedRecord {
                    kind: forge_store::RecordKind::Check,
                    id: "chk-4791".into(),
                    source_seq: seq,
                    payload: json!({
                        "change": "4791",
                        "revision": "1111111111111111111111111111111111111111",
                        "name": "check (linux)",
                        "conclusion": "FAILURE",
                        "signature": "cli integration failure",
                        "reproduction_command": "cargo test --locked -p forge-cli",
                        "paths": ["crates/forge-cli/src/packet.rs"],
                    })
                    .to_string(),
                },
                forge_store::DerivedRecord {
                    kind: forge_store::RecordKind::Incident,
                    id: "inc-open-1".into(),
                    source_seq: seq,
                    payload: json!({
                        "id": "inc-open-1",
                        "status": "open",
                        "revision": "3333333333333333333333333333333333333333",
                        "base": "2222222222222222222222222222222222222222",
                        "signature": "trunk ratchet broken",
                        "reproduction_command": "cargo test --locked --workspace",
                        "checks": ["check (linux)"],
                    })
                    .to_string(),
                },
            ]
        })
        .unwrap();
    store
}

#[test]
fn sup_packet_resolves_from_store_default_store_and_overrides() {
    let fixture = Fixture::new();
    let default_dir = fixture.0.join(".supremal");
    fs::create_dir_all(&default_dir).unwrap();
    let db_path = default_dir.join("supremal.db");

    // Hold the writer lock open to prove `sup packet` is strictly read-only.
    let _writer = seed_packet_db(&db_path);

    let explicit = response(
        sup(&[
            "packet",
            "4791",
            "--store",
            db_path.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    assert_matches_packet_schema(&explicit);
    assert_eq!(explicit["data"]["step"], "repair");
    assert_eq!(
        explicit["data"]["revision"],
        "1111111111111111111111111111111111111111"
    );
    assert_eq!(
        explicit["data"]["base"],
        "2222222222222222222222222222222222222222"
    );
    assert_eq!(explicit["data"]["signature"], "cli integration failure");
    assert_eq!(
        explicit["data"]["reproduction_command"],
        "cargo test --locked -p forge-cli"
    );
    assert_eq!(explicit["data"]["checks"], json!(["check (linux)"]));

    // Default `.supremal/supremal.db` resolution without --store or --input.
    let default_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&fixture.0)
        .args(["packet", "4791", "--json"])
        .output()
        .unwrap();
    let default_packet = response(default_out, 0);
    assert_matches_packet_schema(&default_packet);
    assert_eq!(default_packet["data"]["step"], "repair");

    // Open trunk incident resolution.
    let inc = response(
        sup(&[
            "packet",
            "incident:inc-open-1",
            "--store",
            db_path.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    assert_matches_packet_schema(&inc);
    assert_eq!(inc["data"]["step"], "repair");
    assert_eq!(inc["data"]["do_not_push"], true);
    assert!(
        inc["data"]["do_not"]
            .to_string()
            .contains("leave their branches alone")
    );

    // Override fields via --input while preserving resolved defaults.
    let override_file = fixture.0.join("override.json");
    fs::write(&override_file, r#"{"signature":"overridden sig"}"#).unwrap();
    let overridden = response(
        sup(&[
            "packet",
            "4791",
            "--store",
            db_path.to_str().unwrap(),
            "--input",
            override_file.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    assert_eq!(overridden["data"]["step"], "repair");
    assert_eq!(overridden["data"]["signature"], "overridden sig");
    assert_eq!(
        overridden["data"]["revision"],
        "1111111111111111111111111111111111111111"
    );

    // Reject stale requested_revision via --input against resolved current_revision.
    let stale_file = fixture.0.join("stale_override.json");
    fs::write(
        &stale_file,
        r#"{"requested_revision":"0000000000000000000000000000000000000000"}"#,
    )
    .unwrap();
    let stale = response(
        sup(&[
            "packet",
            "4791",
            "--store",
            db_path.to_str().unwrap(),
            "--input",
            stale_file.to_str().unwrap(),
            "--json",
        ]),
        1,
    );
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["data"]["reason_code"], "revision_replaced");
    assert_eq!(
        stale["data"]["requested"],
        "0000000000000000000000000000000000000000"
    );
    assert_eq!(
        stale["data"]["current"],
        "1111111111111111111111111111111111111111"
    );

    // Unknown ID returns clean unknown packet.
    let missing = response(
        sup(&[
            "packet",
            "9999",
            "--store",
            db_path.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    assert_matches_packet_schema(&missing);
    assert_eq!(missing["data"]["step"], "unknown");
    assert_eq!(missing["data"]["reason_code"], "data_missing_or_stale");
}

#[test]
fn sup_packet_and_mcp_resolve_from_events_log() {
    use std::io::Write as _;
    use std::process::Stdio;

    let fixture = Fixture::new();
    let events_path = fixture.0.join("events.jsonl");
    let db_path = fixture.0.join("mcp.db");
    fs::write(
        &events_path,
        concat!(
            r#"{"timestamp_ms":1000,"sequence":1,"kind":"main","oid":"base9999","ratchet_broken":false}"#, "\n",
            r#"{"timestamp_ms":2000,"sequence":2,"kind":"revision","number":4791,"index":0,"oid":"rev9999"}"#, "\n",
            r#"{"timestamp_ms":3000,"sequence":3,"kind":"pr_check","number":4791,"index":0,"name":"check (linux)","conclusion":"FAILURE","signature":"replay failure","reproduction_command":"cargo test --locked -p forge-server"}"#, "\n",
        ),
    )
    .unwrap();

    let cli_packet = response(
        sup(&[
            "packet",
            "4791",
            "--events",
            events_path.to_str().unwrap(),
            "--json",
        ]),
        0,
    );
    assert_matches_packet_schema(&cli_packet);
    assert_eq!(cli_packet["data"]["step"], "repair");
    assert_eq!(cli_packet["data"]["revision"], "rev9999");
    assert_eq!(cli_packet["data"]["base"], "base9999");

    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "mcp",
            "--actor",
            "bot",
            "--store",
            db_path.to_str().unwrap(),
            "--events",
            events_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"forge_packet","arguments":{{"change":"4791"}}}}}}"#
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let rpc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rpc["result"]["isError"], false);
    let envelope: Value =
        serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_matches_packet_schema(&envelope);
    assert_eq!(envelope["data"]["step"], "repair");
    assert_eq!(envelope["data"]["revision"], "rev9999");
    assert_eq!(envelope["data"]["base"], "base9999");
    assert_eq!(envelope["data"]["signature"], "replay failure");
}
