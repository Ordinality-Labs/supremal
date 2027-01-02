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
    let db_path = dir.0.join("mirror.db");
    let alice = forge_core::account::AccountId::new("github", "github.com", "42").unwrap();
    {
        let mut store = forge_store::SqliteStore::open(&db_path).unwrap();
        store.activate_account(&alice).unwrap();
    }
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
            "--account",
            &alice.to_string(),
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

    // 3. Valid grant: arbitrary unvalidated --account fails closed, bound active AccountId succeeds.
    save_mirror_grant(
        &db_path,
        "grant-valid",
        "mirror-bot",
        "out",
        "push_mirror",
        i64::MAX,
    );
    let bad_account = json(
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
        false,
    );
    assert!(
        bad_account["error"]
            .as_str()
            .unwrap()
            .contains("does not match")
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
            &alice.to_string(),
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
        assert_eq!(entry.entry.account, alice.to_string());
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
fn network_mirror_enforces_account_resolution_status_and_disconnect() {
    let dir = Sandbox::new();
    let profile = forge_store::profile::Profile::new(&dir.0, "work").unwrap();
    let db_path = profile.database();
    let first = forge_core::account::AccountId::new("github", "github.com", "1").unwrap();
    let second = forge_core::account::AccountId::new("github", "github.com", "2").unwrap();
    {
        let mut store = forge_store::SqliteStore::open(&db_path).unwrap();
        store.activate_account(&first).unwrap();
        store.activate_account(&second).unwrap();
    }

    let sup_profile = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&dir.0)
            .env_remove("SUP_DATA_DIR")
            .args(["mirror", args[0], "--db", db_path.to_str().unwrap()])
            .args(&args[1..])
            .output()
            .unwrap()
    };

    // 1. Ambiguous active accounts with no binding: add fails closed without creating bare repo.
    let bare_path = dir.0.join("never-created.git");
    let ambiguous = json(
        sup_profile(&[
            "add",
            "--repo",
            "org/repo",
            "--direction",
            "incoming",
            "--remote",
            "https://github.com/org/repo.git",
            "--path",
            bare_path.to_str().unwrap(),
            "--json",
        ]),
        false,
    );
    assert!(
        ambiguous["error"]
            .as_str()
            .unwrap()
            .contains("more than one account")
    );
    assert!(
        !bare_path.exists(),
        "failed add must not invoke git init or create bare mirror"
    );

    // 2. Unsupported SSH remote fails closed.
    let ssh_err = json(
        sup_profile(&[
            "add",
            "--repo",
            "org/ssh-repo",
            "--direction",
            "outgoing",
            "--remote",
            "ssh://git@github.com/org/ssh-repo.git",
            "--account",
            &first.to_string(),
            "--json",
        ]),
        false,
    );
    assert!(
        ssh_err["error"]
            .as_str()
            .unwrap()
            .contains("unsupported network mirror remote")
    );

    // 3. Explicit --account binds mirror and appears in status text and JSON.
    let added = json(
        sup_profile(&[
            "add",
            "--repo",
            "org/repo",
            "--direction",
            "outgoing",
            "--remote",
            "https://github.com/org/repo.git",
            "--account",
            &first.to_string(),
            "--json",
        ]),
        true,
    );
    assert_eq!(added["account"], first.to_string());
    let status_json = json(
        sup_profile(&["status", "--repo", "org/repo", "--json"]),
        true,
    );
    assert_eq!(status_json["account"], first.to_string());
    let status_text = human(sup_profile(&["status", "--repo", "org/repo"]), true);
    assert!(
        status_text.contains(&format!("account: {first}")),
        "{status_text}"
    );

    // 4. Sync with mismatched or unvalidated --account fails closed.
    let wrong_account = json(
        sup_profile(&[
            "sync",
            "--repo",
            "org/repo",
            "--account",
            &second.to_string(),
            "--json",
        ]),
        false,
    );
    assert!(
        wrong_account["error"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    let arbitrary = json(
        sup_profile(&[
            "sync",
            "--repo",
            "org/repo",
            "--account",
            "not-a-valid-account",
            "--json",
        ]),
        false,
    );
    assert!(
        arbitrary["error"]
            .as_str()
            .unwrap()
            .contains("invalid --account")
    );

    // 5. Disconnecting bound account stops the mirror and blocks subsequent syncs.
    {
        let mut store = forge_store::SqliteStore::open(&db_path).unwrap();
        store.disconnect_account(&first).unwrap();
    }
    let stopped_status = json(
        sup_profile(&["status", "--repo", "org/repo", "--json"]),
        true,
    );
    assert_eq!(stopped_status["state"], "stopped");
    assert!(
        stopped_status["reason"]
            .as_str()
            .unwrap()
            .contains("disconnected")
    );
    let sync_after_disconnect = json(
        sup_profile(&["sync", "--repo", "org/repo", "--json"]),
        false,
    );
    assert!(
        sync_after_disconnect["error"]
            .as_str()
            .unwrap()
            .contains("disconnected")
    );

    // 6. Legacy network mirror with NULL account_id fails closed on sync.
    {
        let store = forge_store::SqliteStore::open(&db_path).unwrap();
        store
            .create_mirror(
                "org/legacy",
                &forge_core::mirror::MirrorConfig::Incoming {
                    source: "https://github.com/org/legacy.git".to_owned(),
                },
                dir.0.join("legacy.git").to_str().unwrap(),
                60,
                1,
                None,
            )
            .unwrap();
    }
    let null_sync = json(
        sup_profile(&["sync", "--repo", "org/legacy", "--json"]),
        false,
    );
    assert!(
        null_sync["error"]
            .as_str()
            .unwrap()
            .contains("no bound account")
    );
}

#[cfg(unix)]
#[test]
fn local_mirror_sync_scrubs_ambient_credentials_from_child_git() {
    use std::os::unix::fs::PermissionsExt;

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
        "one",
    ]);
    let hook = dir.0.join("destination.git/hooks/pre-receive");
    fs::write(
        &hook,
        "#!/bin/sh\n\
for v in GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN GH_CONFIG_DIR GIT_ASKPASS SSH_ASKPASS SSH_AUTH_SOCK GIT_SSH_COMMAND; do\n\
  eval \"val=\\${$v-}\"\n\
  if [ -n \"$val\" ]; then\n\
    echo \"leaked $v\" >&2\n\
    exit 1\n\
  fi\n\
done\n\
exit 0\n",
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

    json(
        dir.sup(&[
            "add",
            "--repo",
            "local-clean",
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
    save_mirror_grant(
        &dir.0.join("mirror.db"),
        "grant-clean",
        "local-operator",
        "local-clean",
        "push_mirror",
        i64::MAX,
    );

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .env("GH_TOKEN", "ambient-gh-token")
        .env("GITHUB_TOKEN", "ambient-github-token")
        .env("GH_ENTERPRISE_TOKEN", "ambient-ghe-token")
        .env("GITHUB_ENTERPRISE_TOKEN", "ambient-github-ent-token")
        .env("GH_CONFIG_DIR", "/tmp/ambient-gh-config")
        .env("GIT_ASKPASS", "/bin/true")
        .env("SSH_ASKPASS", "/bin/true")
        .env("SSH_AUTH_SOCK", "/tmp/ambient-ssh.sock")
        .env("GIT_SSH_COMMAND", "ssh -F /tmp/ambient")
        .args([
            "mirror",
            "sync",
            "--db",
            "mirror.db",
            "--repo",
            "local-clean",
            "--grant-id",
            "grant-clean",
            "--json",
        ])
        .output()
        .unwrap();
    let synced = json(out, true);
    assert_eq!(synced["updated_refs"], 1);
}
