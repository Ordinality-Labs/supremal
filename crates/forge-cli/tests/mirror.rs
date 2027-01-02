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
fn outgoing_namespace_conflict_splits_into_unblock_and_apply_actions() {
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
    let head = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "work", "rev-parse", "HEAD"])
            .output()
            .unwrap(),
        true,
    )
    .trim()
    .to_owned();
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
    dir.git(&[
        "-C",
        "work",
        "push",
        "../local-out.git",
        "main",
        "HEAD:refs/heads/topic",
    ]);
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-ns",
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
            "grant-ns",
            "--idempotency-key",
            "initial-sync",
            "--json",
        ]),
        true,
    );

    // Replace refs/heads/topic with refs/heads/topic/child (namespace conflict).
    dir.git(&[
        "-C",
        "local-out.git",
        "update-ref",
        "-d",
        "refs/heads/topic",
    ]);
    dir.git(&[
        "-C",
        "local-out.git",
        "update-ref",
        "refs/heads/topic/child",
        &head,
    ]);

    let synced = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-ns",
            "--idempotency-key",
            "ns-sync",
            "--json",
        ]),
        true,
    );
    assert_eq!(synced["updated_refs"], 2);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    let unblock = store
        .get_action_by_idempotency_key("ns-sync:unblock")
        .unwrap()
        .expect("unblock action recorded");
    let apply = store
        .get_action_by_idempotency_key("ns-sync:apply")
        .unwrap()
        .expect("apply action recorded");
    assert_eq!(unblock.state, "confirmed");
    assert_eq!(apply.state, "confirmed");
    assert!(
        store
            .get_action_by_idempotency_key("ns-sync")
            .unwrap()
            .is_none()
    );
    let remote_refs = store.mirror_remote_refs("out").unwrap();
    assert!(!remote_refs.contains_key("refs/heads/topic"));
    assert_eq!(remote_refs.get("refs/heads/topic/child"), Some(&head));
}

#[cfg(unix)]
#[test]
fn outgoing_namespace_conflict_batch2_failure_persists_intermediate_and_recovers_on_replay() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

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
    let head = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "work", "rev-parse", "HEAD"])
            .output()
            .unwrap(),
        true,
    )
    .trim()
    .to_owned();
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
    dir.git(&[
        "-C",
        "work",
        "push",
        "../local-out.git",
        "main",
        "HEAD:refs/heads/topic",
    ]);
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-ns-recover",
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
            "grant-ns-recover",
            "--json",
        ]),
        true,
    );

    // Replace refs/heads/topic with refs/heads/topic/child (namespace conflict).
    dir.git(&[
        "-C",
        "local-out.git",
        "update-ref",
        "-d",
        "refs/heads/topic",
    ]);
    dir.git(&[
        "-C",
        "local-out.git",
        "update-ref",
        "refs/heads/topic/child",
        &head,
    ]);

    // Install a pre-receive hook that allows batch 1 (deleting refs/heads/topic),
    // and signals + blocks on batch 2 (creating refs/heads/topic/child) so we can kill it mid-flight.
    let sentinel = dir.0.join("batch2-started");
    let hook = dir.0.join("destination.git/hooks/pre-receive");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nwhile read old new ref; do\n  if [ \"$ref\" = \"refs/heads/topic/child\" ]; then\n    touch '{}'\n    sleep 30\n    exit 1\n  fi\ndone\nexit 0\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args([
            "mirror",
            "sync",
            "--db",
            "mirror.db",
            "--repo",
            "out",
            "--grant-id",
            "grant-ns-recover",
            "--idempotency-key",
            "ns-recover",
            "--json",
        ])
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !sentinel.exists() {
        assert!(Instant::now() < deadline, "batch 2 hook never started");
        std::thread::park_timeout(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();

    // Batch 1 is Confirmed and intermediate_refs is persisted; batch 2 was killed mid-Sending.
    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    let unblock = store
        .get_action_by_idempotency_key("ns-recover:unblock")
        .unwrap()
        .expect("unblock action recorded");
    assert_eq!(unblock.state, "confirmed");
    let apply = store
        .get_action_by_idempotency_key("ns-recover:apply")
        .unwrap()
        .expect("apply action recorded");
    assert_eq!(apply.state, "sending");
    let intermediate = store.mirror_remote_refs("out").unwrap();
    assert!(!intermediate.contains_key("refs/heads/topic"));
    assert!(!intermediate.contains_key("refs/heads/topic/child"));
    assert_eq!(intermediate.get("refs/heads/main"), Some(&head));
    drop(store);

    // Remove the hook and replay with the same --idempotency-key.
    fs::remove_file(&hook).unwrap();
    let recovered = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-ns-recover",
            "--idempotency-key",
            "ns-recover",
            "--json",
        ]),
        true,
    );
    assert_eq!(recovered["updated_refs"], 1);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(
        store
            .get_action_by_idempotency_key("ns-recover:unblock")
            .unwrap()
            .unwrap()
            .state,
        "confirmed"
    );
    assert_eq!(
        store
            .get_action_by_idempotency_key("ns-recover:apply")
            .unwrap()
            .unwrap()
            .state,
        "confirmed"
    );
    let final_refs = store.mirror_remote_refs("out").unwrap();
    assert_eq!(final_refs.get("refs/heads/topic/child"), Some(&head));
    assert_eq!(final_refs.get("refs/heads/main"), Some(&head));
}

#[test]
fn outgoing_replay_after_landed_push_reconciles_remote_refs_without_intent_mismatch() {
    use forge_connect::action::{MirrorActionTransport, refs_digest};
    use forge_core::mirror::Refs;
    use forge_store::{NewAction, NewActionLogEntry, SqliteStore};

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
    let head = human(
        Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "work", "rev-parse", "HEAD"])
            .output()
            .unwrap(),
        true,
    )
    .trim()
    .to_owned();
    let add = json(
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
    let remote = add["remote"].as_str().unwrap().to_owned();
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);
    // Simulate push already landing on destination before local mirror_remote_refs updated.
    dir.git(&["-C", "work", "push", "../destination.git", "main"]);

    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-replay",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );

    let mut desired = Refs::new();
    desired.insert("refs/heads/main".to_owned(), head.clone());
    let pre_digest = refs_digest(&Refs::new());
    let desired_digest = refs_digest(&desired);
    let key = "explicit-replay-key";
    let action_id = MirrorActionTransport::action_id_for_key(key);
    let effect = format!("push 1 refs to {remote} (refs_sha256={desired_digest})");
    let payload = serde_json::json!({
        "kind": "push_mirror",
        "class": "A2",
        "repository": "out",
        "subject": format!("mirror:{remote}"),
        "expected_revision": pre_digest,
        "effect": effect,
        "cost": "remote mirror ref update (no monetary cost)",
        "account": "local:mirror:operator",
        "actor_account": "local:mirror:operator",
        "initiator": "local-operator",
        "agent": Value::Null,
        "executor": "sup-mirror-cli",
        "approval": Value::Null,
    })
    .to_string();

    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .record_action_with_log(
            &NewAction {
                id: action_id.clone(),
                idempotency_key: key.to_owned(),
                action_class: "A2".to_owned(),
                state: "unconfirmed".to_owned(),
                actor: "local-operator".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some("grant-replay".to_owned()),
                payload,
                outcome: None,
                created_at_ms: 100,
                updated_at_ms: 100,
            },
            &NewActionLogEntry {
                action_id: action_id.clone(),
                idempotency_key: key.to_owned(),
                event_kind: "unconfirmed".to_owned(),
                state: "unconfirmed".to_owned(),
                initiator: "local-operator".to_owned(),
                agent: None,
                executor: "sup-mirror-cli".to_owned(),
                account: "local:mirror:operator".to_owned(),
                grant_id: Some("grant-replay".to_owned()),
                detail: "simulated crash after push landed".to_owned(),
                created_at_ms: 100,
            },
        )
        .unwrap();
    drop(store);

    // Replay with the same --idempotency-key must confirm and reconcile mirror_remote_refs.
    let replayed = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-replay",
            "--idempotency-key",
            key,
            "--json",
        ]),
        true,
    );
    assert_eq!(replayed["action_id"], action_id);

    let store = SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(
        store
            .get_action_by_idempotency_key(key)
            .unwrap()
            .unwrap()
            .state,
        "confirmed"
    );
    assert_eq!(store.mirror_remote_refs("out").unwrap(), desired);
    drop(store);

    // Reusing the same key for a different local commit must still fail with intent mismatch.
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
        "second",
    ]);
    dir.git(&["-C", "work", "push", "../local-out.git", "main"]);
    let mismatch = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-replay",
            "--idempotency-key",
            key,
            "--json",
        ]),
        false,
    );
    assert!(
        mismatch["error"]
            .as_str()
            .unwrap()
            .contains("different intent"),
        "expected intent mismatch error, got: {mismatch}"
    );
}

#[test]
fn outgoing_noop_skips_action_pipeline_and_preserves_grant_rate_limit() {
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
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-noop",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );
    let first = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-noop",
            "--json",
        ]),
        true,
    );
    assert_eq!(first["updated_refs"], 1);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(store.list_actions().unwrap().len(), 1);
    assert_eq!(store.count_grant_actions_since("grant-noop", 0).unwrap(), 1);
    drop(store);

    // Repeated sync when remote is already up to date must skip ActionPipeline.
    let second = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-noop",
            "--json",
        ]),
        true,
    );
    assert_eq!(second["updated_refs"], 0);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(store.list_actions().unwrap().len(), 1);
    assert_eq!(store.count_grant_actions_since("grant-noop", 0).unwrap(), 1);
}

#[test]
fn stopped_outgoing_sync_isolates_audit_key_and_allows_retry_after_resume() {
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
    let db_path = dir.0.join("mirror.db");
    save_mirror_grant(
        &db_path,
        "grant-stop-retry",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );

    let stop_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env("SUP_STORE_PATH", &db_path)
        .args(["stop", "--reason", "drill"])
        .output()
        .unwrap();
    assert!(stop_out.status.success());

    let blocked = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-stop-retry",
            "--idempotency-key",
            "retry-after-resume",
            "--json",
        ]),
        false,
    );
    assert!(
        blocked["error"]
            .as_str()
            .unwrap()
            .contains("automation is stopped")
    );

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert!(
        store
            .get_action_by_idempotency_key("retry-after-resume")
            .unwrap()
            .is_none(),
        "caller idempotency key must not be poisoned by stopped-automation refusal"
    );
    let stopped_audit = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.idempotency_key.starts_with("push-mirror-stopped:"))
        .expect("stopped refusal recorded under separate audit key");
    assert_eq!(stopped_audit.state, "refused");
    let audit_log = store.list_action_log(&stopped_audit.id).unwrap();
    assert!(audit_log.iter().any(|entry| {
        entry.entry.event_kind == "automation_stopped"
            && entry.entry.detail.contains("retry-after-resume")
    }));
    drop(store);

    // Resume automation, re-issue grant, and retry the exact same --idempotency-key.
    let mut store = forge_store::SqliteStore::open(&db_path).unwrap();
    store
        .resume_automation(forge_core::action::ActorRole::Human)
        .unwrap();
    drop(store);
    save_mirror_grant(
        &db_path,
        "grant-stop-retry",
        "local-operator",
        "out",
        "push_mirror",
        i64::MAX,
    );

    let retried = json(
        dir.sup(&[
            "sync",
            "--repo",
            "out",
            "--grant-id",
            "grant-stop-retry",
            "--idempotency-key",
            "retry-after-resume",
            "--json",
        ]),
        true,
    );
    assert_eq!(retried["updated_refs"], 1);

    let store = forge_store::SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(
        store
            .get_action_by_idempotency_key("retry-after-resume")
            .unwrap()
            .unwrap()
            .state,
        "confirmed"
    );
}
