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

fn contexts<'a>(packet: &'a Value, source: &str) -> Vec<&'a Value> {
    packet["untrusted_context"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["source"] == source)
        .inspect(|item| assert_eq!(item["trust"], "untrusted"))
        .collect()
}

fn run_command(repo: &Path, command: &Value) -> Output {
    run_git(repo, text(command).strip_prefix("git ").unwrap())
}

fn assert_reproduces(repo: &Path, packet: &Value) {
    assert_eq!(packet["step"], "repair");
    let repro = context(packet, text(&packet["reproduction_command"]));
    let output = run_command(repo, &repro["text"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let output = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    let sig = context(packet, text(&packet["signature"]));
    assert!(output.contains(text(&sig["text"])), "{output}");
}

fn assert_checks_pass(repo: &Path, packet: &Value) {
    for check in contexts(packet, text(&packet["checks"])) {
        success(run_command(repo, &check["text"]));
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
    let paths = contexts(&packet, text(&packet["paths"]));
    write(&clean, text(&paths[0]["text"]), &format!("{count}\n"));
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
    let paths = contexts(&packet, text(&packet["paths"]));
    write(&clean, text(&paths[0]["text"]), &format!("{expected}\n"));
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
    let conflict_paths = contexts(&packet, text(&conflict["paths"]));
    assert_eq!(package["conflicts"][0]["path"], conflict_paths[0]["text"]);
    let path = text(&conflict_paths[0]["text"]);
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
