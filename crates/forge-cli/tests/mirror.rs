use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "sup-mirror-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn sup(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&self.0)
            .env_remove("SUP_DATA_DIR")
            .args(["mirror", args[0], "--db", "mirror.db"])
            .args(&args[1..])
            .output()
            .unwrap()
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn human(out: Output, ok: bool) -> String {
    assert_eq!(
        out.status.success(),
        ok,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(if ok { out.stdout } else { out.stderr }).unwrap()
}

fn json(out: Output, ok: bool) -> Value {
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.success(), ok, "{response}");
    assert_eq!(response["schema"], "ordinality.forge.v1");
    assert_eq!(response["command"], "mirror");
    assert_eq!(response["ok"], ok);
    response["data"].clone()
}

#[test]
fn incoming_status_refusal_lost_access_and_prune() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "-b", "parking", "source.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "one",
    ]);
    dir.git(&["-C", "work", "push", "../source.git", "main"]);
    assert!(human(dir.sup(&["status"]), true).contains("No repository mirrors"));
    let add = json(
        dir.sup(&[
            "add",
            "--repo",
            "org/project",
            "--direction",
            "incoming",
            "--remote",
            "source.git",
            "--path",
            "local.git",
            "--json",
        ]),
        true,
    );
    assert_eq!(add["retention_secs"], 14 * 24 * 60 * 60);
    assert_eq!(add["state"], "never_synced");
    assert_eq!(add["authority"], "remote");
    let address = add["authoritative_address"].as_str().unwrap();
    assert!(address.ends_with("source.git"));
    assert!(human(dir.sup(&["push-check", "--repo", "org/project"]), false).contains(address));
    let refusal = json(
        dir.sup(&["push-check", "--repo", "org/project", "--json"]),
        false,
    );
    assert_eq!(refusal["allowed"], false);
    assert_eq!(refusal["authoritative_address"], address);

    assert!(human(dir.sup(&["sync", "--repo", "org/project"]), true).contains("1 refs updated"));
    let synced = json(dir.sup(&["sync", "--repo", "org/project", "--json"]), true);
    assert_eq!(synced["updated_refs"], 0);
    let status = json(
        dir.sup(&["status", "--repo", "org/project", "--json"]),
        true,
    );
    assert_eq!(status["state"], "active");
    assert_eq!(status["lag_secs"], 0);
    assert_eq!(status["refs_behind"], 0);
    dir.git(&["-C", "work", "push", "../source.git", ":main"]);
    let sync = json(dir.sup(&["sync", "--repo", "org/project", "--json"]), true);
    assert_eq!(sync["retained"], 1);
    let prune = json(
        dir.sup(&[
            "prune-retained",
            "--repo",
            "org/project",
            "--now-ms",
            "9223372036854775807",
            "--json",
        ]),
        true,
    );
    assert_eq!(prune["pruned"], 1);
    fs::rename(dir.0.join("source.git"), dir.0.join("offline")).unwrap();
    let error = json(dir.sup(&["sync", "--repo", "org/project", "--json"]), false);
    assert!(error["error"].as_str().unwrap().contains("lost access"));
    assert!(human(dir.sup(&["status", "--repo", "org/project"]), true).contains("lost access"));
    let status = json(dir.sup(&["status", "--json"]), true);
    assert_eq!(status["mirrors"][0]["state"], "stopped");
    assert_eq!(status["mirrors"][0]["refs_behind"], Value::Null);
}

#[test]
fn outgoing_registration_and_bad_inputs() {
    let dir = Sandbox::new();
    assert!(
        human(
            dir.sup(&[
                "add",
                "--repo",
                "out",
                "--direction",
                "outgoing",
                "--remote",
                "target.git",
                "--retention-days",
                "1",
            ]),
            true
        )
        .contains("outgoing, local authority")
    );
    assert!(human(dir.sup(&["push-check", "--repo", "out"]), true).contains("Push allowed"));
    assert_eq!(
        json(dir.sup(&["push-check", "--repo", "out", "--json"]), true)["allowed"],
        true
    );
    let missing = json(dir.sup(&["status", "--repo", "missing", "--json"]), false);
    assert!(
        missing["error"]
            .as_str()
            .unwrap()
            .contains("mirror not found")
    );
    let malformed = json(dir.sup(&["sync", "--json"]), false);
    assert!(
        malformed["error"]
            .as_str()
            .unwrap()
            .contains("Usage: sup mirror")
    );
    let unsafe_remote = json(
        dir.sup(&[
            "add",
            "--repo",
            "unsafe",
            "--direction",
            "outgoing",
            "--remote",
            "https://user:embedded-password@example.invalid/repo.git",
            "--json",
        ]),
        false,
    );
    assert!(!unsafe_remote.to_string().contains("embedded-password"));
}

#[test]
fn backup_restores_mirror_repositories_retention_and_outgoing_leases() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "-b", "parking", "source.git"]);
    dir.git(&["init", "--bare", "destination.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "original",
    ]);
    dir.git(&[
        "-C",
        "work",
        "push",
        "../source.git",
        "main",
        "HEAD:refs/heads/topic",
    ]);

    json(
        dir.sup(&[
            "add",
            "--repo",
            "in",
            "--direction",
            "incoming",
            "--remote",
            "source.git",
            "--path",
            "external.git",
            "--json",
        ]),
        true,
    );
    json(dir.sup(&["sync", "--repo", "in", "--json"]), true);
    dir.git(&["-C", "work", "push", "../source.git", ":refs/heads/topic"]);
    assert_eq!(
        json(dir.sup(&["sync", "--repo", "in", "--json"]), true)["retained"],
        1
    );

    let out = json(
        dir.sup(&[
            "add",
            "--repo",
            "out",
            "--direction",
            "outgoing",
            "--remote",
            "destination.git",
            "--json",
        ]),
        true,
    );
    let out_path = out["path"].as_str().unwrap();
    assert!(PathBuf::from(out_path).starts_with(dir.0.join("git").canonicalize().unwrap()));
    let out_name = forge_store::mirror::mirror_repository_name("out");
    dir.git(&["-C", "work", "push", &format!("../git/{out_name}"), "main"]);
    save_mirror_grant(
        &dir.0.join("mirror.db"),
        "grant-backup",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );
    json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-backup",
            "--json",
        ]),
        true,
    );

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&dir.0)
            .env_remove("SUP_DATA_DIR")
            .args(args)
            .output()
            .unwrap()
    };
    let export = run(&[
        "export",
        "--db",
        "mirror.db",
        "--output",
        "backup",
        "--json",
    ]);
    let export = human(export, true);
    let export: Value = serde_json::from_str(&export).unwrap();
    let counts = &export["data"]["manifest"]["counts"];
    assert_eq!(counts["git_repositories"], 2);
    assert_eq!(counts["tables"]["repository_mirrors"], 2);
    assert_eq!(counts["tables"]["mirror_retained_commits"], 1);
    assert_eq!(counts["tables"]["mirror_remote_refs"], 1);
    human(
        run(&["restore", "--bundle", "backup", "--target", "restored"]),
        true,
    );

    let db = forge_store::SqliteStore::open(dir.0.join("restored/supremal.db")).unwrap();
    let restored = db.get_mirror("in").unwrap().unwrap();
    let retained = db.list_retained_mirror_commits("in").unwrap();
    assert_eq!(retained.len(), 1);
    assert!(
        PathBuf::from(&restored.local_path)
            .starts_with(dir.0.join("restored/git").canonicalize().unwrap())
    );
    let path = PathBuf::from(restored.local_path);
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(&path)
            .args(args)
            .output()
            .unwrap()
    };
    assert_eq!(
        human(git(&["rev-parse", &retained[0].retention_ref]), true).trim(),
        retained[0].old_oid
    );
    assert_eq!(
        human(git(&["config", "--get", "receive.hideRefs"]), true).trim(),
        "refs/"
    );
    assert_eq!(db.mirror_remote_refs("out").unwrap().len(), 1);
}

fn save_mirror_grant(
    db_path: &std::path::Path,
    id: &str,
    actor: &str,
    repository: &str,
    kinds: &str,
    expires_at_ms: i64,
) {
    let mut store = forge_store::SqliteStore::open(db_path).unwrap();
    store
        .save_grant(&forge_store::GrantRecord {
            id: id.to_owned(),
            actor: actor.to_owned(),
            repository: repository.to_owned(),
            max_class: "A2".to_owned(),
            kinds: kinds.to_owned(),
            expires_at_ms,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human-operator".to_owned(),
            created_at_ms: 1,
        })
        .unwrap();
}

#[test]
fn outgoing_sync_requires_valid_grant_and_records_action_log() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "destination.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "initial",
    ]);
    json(
        dir.sup(&[
            "add",
            "--repo",
            "out",
            "--direction",
            "outgoing",
            "--remote",
            "destination.git",
            "--path",
            "local-out.git",
            "--json",
        ]),
        true,
    );
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);

    // 1. Missing grant: refused, no push, action_log records refusal.
    let refused = json(dir.sup(&["sync", "--repo", "out", "--json"]), false);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("no matching unexpired grant")
    );
    let dest_refs = Command::new("git")
        .current_dir(&dir.0)
        .args(["-C", "destination.git", "for-each-ref"])
        .output()
        .unwrap();
    assert!(dest_refs.stdout.is_empty());

    let db_path = dir.0.join("mirror.db");
    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    let actions = store.list_actions().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].state, "refused");
    let refused_log = store.list_action_log(&actions[0].id).unwrap();
    let refused_states: Vec<&str> = refused_log
        .iter()
        .map(|entry| entry.entry.state.as_str())
        .collect();
    assert_eq!(refused_states, vec!["drafted", "previewed", "refused"]);
    drop(store);

    // 2. Expired grant: refused, no push.
    save_mirror_grant(
        &db_path,
        "grant-expired",
        "mirror-bot",
        "out",
        "push_mirror",
        10,
    );
    let expired = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-expired",
            "--agent",
            "mirror-bot",
            "--json",
        ]),
        false,
    );
    assert!(
        expired["error"]
            .as_str()
            .unwrap()
            .contains("no matching unexpired grant")
    );

    // 3. Valid grant with separated actors: pushes refs, updates store, records full audit trail.
    save_mirror_grant(
        &db_path,
        "grant-valid",
        "mirror-bot",
        "out",
        "push_mirror",
        i64::MAX,
    );
    let synced = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-valid",
            "--initiator",
            "alice",
            "--agent",
            "mirror-bot",
            "--executor",
            "sup-cli",
            "--account",
            "local:mirror:alice",
            "--json",
        ]),
        true,
    );
    assert_eq!(synced["updated_refs"], 1);
    let action_id = synced["action_id"].as_str().unwrap();

    let dest_refs = Command::new("git")
        .current_dir(&dir.0)
        .args(["-C", "destination.git", "for-each-ref", "refs/heads/main"])
        .output()
        .unwrap();
    assert!(!dest_refs.stdout.is_empty());

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(
        store.get_mirror("out").unwrap().unwrap().state,
        forge_core::mirror::MirrorState::Active
    );
    assert_eq!(store.mirror_remote_refs("out").unwrap().len(), 1);
    let log = store.list_action_log(action_id).unwrap();
    let states: Vec<&str> = log.iter().map(|entry| entry.entry.state.as_str()).collect();
    assert_eq!(
        states,
        vec!["drafted", "previewed", "approved", "sending", "confirmed"]
    );
    for entry in &log {
        assert_eq!(entry.entry.initiator, "alice");
        assert_eq!(entry.entry.agent.as_deref(), Some("mirror-bot"));
        assert_eq!(entry.entry.executor, "sup-cli");
        assert_eq!(entry.entry.account, "local:mirror:alice");
        assert_eq!(entry.entry.grant_id.as_deref(), Some("grant-valid"));
    }
}

#[test]
fn outgoing_sync_supersedes_on_remote_divergence_and_logs_it() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "destination.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "base",
    ]);
    json(
        dir.sup(&[
            "add",
            "--repo",
            "out",
            "--direction",
            "outgoing",
            "--remote",
            "destination.git",
            "--path",
            "local-out.git",
            "--json",
        ]),
        true,
    );
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-diverge",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );
    json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-diverge",
            "--json",
        ]),
        true,
    );

    // Diverge destination directly and advance local bare mirror with a different commit.
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "remote-only",
    ]);
    dir.git(&["-C", "work", "push", "../destination.git", "main"]);
    let dest_head_before = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "destination.git", "rev-parse", "refs/heads/main"])
            .output()
            .unwrap(),
        true,
    );
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "local-only",
    ]);
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);

    let diverged = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-diverge",
            "--json",
        ]),
        false,
    );
    assert!(
        diverged["error"]
            .as_str()
            .unwrap()
            .contains("destination diverged")
    );
    let dest_head_after = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "destination.git", "rev-parse", "refs/heads/main"])
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(dest_head_before, dest_head_after);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    let actions = store.list_actions().unwrap();
    assert!(actions.iter().any(|action| action.state == "superseded"));
}

#[test]
fn emergency_stop_pauses_outgoing_mirrors_and_blocks_all_mirror_mutations() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "-b", "parking", "source.git"]);
    dir.git(&["init", "--bare", "destination.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "one",
    ]);
    dir.git(&["-C", "work", "push", "../source.git", "main"]);

    json(
        dir.sup(&[
            "add",
            "--repo",
            "in",
            "--direction",
            "incoming",
            "--remote",
            "source.git",
            "--path",
            "local-in.git",
            "--json",
        ]),
        true,
    );
    json(dir.sup(&["sync", "--repo", "in", "--json"]), true);

    json(
        dir.sup(&[
            "add",
            "--repo",
            "out",
            "--direction",
            "outgoing",
            "--remote",
            "destination.git",
            "--path",
            "local-out.git",
            "--json",
        ]),
        true,
    );
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-stop-test",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );
    json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-stop-test",
            "--json",
        ]),
        true,
    );

    // Run sup stop and check both JSON and text output report paused_mirrors.
    let stop_json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env("SUP_STORE_PATH", &db_path)
        .args(["stop", "--reason", "incident", "--json"])
        .output()
        .unwrap();
    assert!(stop_json_out.status.success());
    let stop_json: Value = serde_json::from_slice(&stop_json_out.stdout).unwrap();
    assert_eq!(stop_json["data"]["stopped"], true);
    assert_eq!(stop_json["data"]["revoked_grants"], 1);
    assert_eq!(stop_json["data"]["paused_mirrors"], 1);

    let stop_text_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env("SUP_STORE_PATH", &db_path)
        .args(["stop", "--reason", "incident"])
        .output()
        .unwrap();
    assert!(stop_text_out.status.success());
    let stop_text = String::from_utf8(stop_text_out.stdout).unwrap();
    assert!(stop_text.contains("paused 0 outgoing mirrors"));

    // Status (read-only) still works and shows the outgoing mirror as stopped.
    let out_status = json(dir.sup(&["status", "--repo", "out", "--json"]), true);
    assert_eq!(out_status["state"], "stopped");
    assert_eq!(out_status["reason"], "incident");

    // Advance local repo and verify outgoing sync is blocked while stopped and logged in action_log.
    dir.git(&[
        "-C",
        "work",
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-m",
        "two",
    ]);
    let before_dest = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "destination.git", "rev-parse", "refs/heads/main"])
            .output()
            .unwrap(),
        true,
    );
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);
    let blocked_out = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-stop-test",
            "--json",
        ]),
        false,
    );
    assert!(
        blocked_out["error"]
            .as_str()
            .unwrap()
            .contains("automation is stopped")
    );
    let after_dest = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "destination.git", "rev-parse", "refs/heads/main"])
            .output()
            .unwrap(),
        true,
    );
    assert_eq!(before_dest, after_dest);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    let stopped_action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.state == "refused")
        .expect("stopped sync recorded refusal action");
    let stopped_log = store.list_action_log(&stopped_action.id).unwrap();
    assert!(
        stopped_log
            .iter()
            .any(|entry| entry.entry.event_kind == "automation_stopped"
                && entry.entry.state == "refused")
    );
    drop(store);

    // Incoming sync, add, and prune-retained are all blocked while stopped.
    let blocked_in = json(dir.sup(&["sync", "--repo", "in", "--json"]), false);
    assert!(
        blocked_in["error"]
            .as_str()
            .unwrap()
            .contains("automation is stopped")
    );
    let blocked_add = json(
        dir.sup(&[
            "add",
            "--repo",
            "blocked-new",
            "--direction",
            "outgoing",
            "--remote",
            "destination.git",
            "--json",
        ]),
        false,
    );
    assert!(
        blocked_add["error"]
            .as_str()
            .unwrap()
            .contains("automation is stopped")
    );
    let blocked_prune = json(
        dir.sup(&["prune-retained", "--repo", "in", "--json"]),
        false,
    );
    assert!(
        blocked_prune["error"]
            .as_str()
            .unwrap()
            .contains("automation is stopped")
    );
}

#[test]
fn mirror_status_and_push_check_on_missing_db_do_not_create_files() {
    let dir = Sandbox::new();
    let db = dir.0.join("missing.db");
    let lock = dir.0.join("missing.db.writer.lock");

    let status_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "status", "--db"])
        .arg(&db)
        .output()
        .unwrap();
    assert!(human(status_out, true).contains("No repository mirrors configured."));
    assert!(!db.exists(), "status must not create missing database");
    assert!(!lock.exists(), "status must not create writer lock");

    let status_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "status", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(json(status_json, true)["mirrors"], serde_json::json!([]));
    assert!(!db.exists());
    assert!(!lock.exists());

    let repo_status = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "status", "--repo", "org/missing", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        json(repo_status, false)["error"]
            .as_str()
            .unwrap()
            .contains("mirror not found")
    );
    assert!(!db.exists());
    assert!(!lock.exists());

    let push_check = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "push-check", "--repo", "org/missing", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        json(push_check, false)["error"]
            .as_str()
            .unwrap()
            .contains("mirror not found")
    );
    assert!(!db.exists(), "push-check must not create missing database");
    assert!(!lock.exists(), "push-check must not create writer lock");
}

#[test]
fn mirror_status_and_push_check_succeed_under_writer_lock_and_readonly_dir() {
    let dir = Sandbox::new();
    let store_dir = dir.0.join("store");
    fs::create_dir_all(&store_dir).unwrap();
    let db = store_dir.join("mirror.db");

    let add = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args([
            "mirror",
            "add",
            "--repo",
            "org/out",
            "--direction",
            "outgoing",
            "--remote",
            "target.git",
            "--db",
        ])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    json(add, true);

    // Hold WriterLock in this process and verify read-only mirror commands succeed.
    let writer = forge_store::SqliteStore::open(&db).unwrap();
    let status_locked = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "status", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        json(status_locked, true)["mirrors"][0]["repo_id"],
        "org/out"
    );

    let push_locked = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args(["mirror", "push-check", "--repo", "org/out", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(json(push_locked, true)["allowed"], true);
    drop(writer);

    // Lock the store directory to 0o555 and verify read-only mirror commands still succeed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = RestoreMode(store_dir.clone());

        let status_ro = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&dir.0)
            .env_remove("SUP_DATA_DIR")
            .args(["mirror", "status", "--db"])
            .arg(&db)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(json(status_ro, true)["mirrors"][0]["repo_id"], "org/out");

        let push_ro = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&dir.0)
            .env_remove("SUP_DATA_DIR")
            .args(["mirror", "push-check", "--repo", "org/out", "--db"])
            .arg(&db)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(json(push_ro, true)["allowed"], true);
    }
}
