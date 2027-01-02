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
    json(dir.sup(&["sync", "--repo", "out", "--json"]), true);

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

#[test]
fn outgoing_crash_after_push_recovers_when_local_advances_while_external_push_still_stops() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "destination.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    let commit = |msg: &str| {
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
            msg,
        ]);
        let out = Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "work", "rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    let commit_a = commit("A");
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
    let out_path = out["path"].as_str().unwrap().to_owned();
    dir.git(&["-C", "work", "push", &out_path, "main"]);
    json(dir.sup(&["sync", "--repo", "out", "--json"]), true);

    // Simulate a sync that persisted pending intent for commit B, pushed B to destination,
    // and crashed before calling record_mirror_success (mirror_remote_refs stays at A).
    let commit_b = commit("B");
    dir.git(&["-C", "work", "push", &out_path, "main"]);
    {
        let mut store = forge_store::SqliteStore::open(dir.0.join("mirror.db")).unwrap();
        let expected = store.mirror_remote_refs("out").unwrap();
        assert_eq!(expected.get("refs/heads/main"), Some(&commit_a));
        let pending = store.pending_outgoing_refs("out").unwrap();
        forge_git::mirror::sync_outgoing_with_intent(
            std::path::Path::new(&out_path),
            dir.0.join("destination.git").to_str().unwrap(),
            &expected,
            &pending,
            |planned| {
                store
                    .record_pending_outgoing_refs("out", planned)
                    .map_err(|err| err.to_string())
            },
        )
        .unwrap();
        // Simulated crash: do NOT call store.record_mirror_success(...)!
        assert_eq!(
            store
                .mirror_remote_refs("out")
                .unwrap()
                .get("refs/heads/main"),
            Some(&commit_a)
        );
        assert!(
            store
                .pending_outgoing_refs("out")
                .unwrap()
                .get("refs/heads/main")
                .is_some_and(|targets| targets.contains(&Some(commit_b.clone())))
        );
    }

    // Local development advances to commit C before retry.
    let commit_c = commit("C");
    dir.git(&["-C", "work", "push", &out_path, "main"]);

    // Next `sup mirror sync` must recover via pending intent, push C, and update SQLite.
    let synced = json(dir.sup(&["sync", "--repo", "out", "--json"]), true);
    assert_eq!(synced["updated_refs"], 1);
    let dest_head = Command::new("git")
        .current_dir(&dir.0)
        .args(["-C", "destination.git", "rev-parse", "refs/heads/main"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(dest_head.stdout).unwrap().trim(),
        commit_c
    );
    let store = forge_store::SqliteStore::open(dir.0.join("mirror.db")).unwrap();
    assert_eq!(
        store
            .mirror_remote_refs("out")
            .unwrap()
            .get("refs/heads/main"),
        Some(&commit_c)
    );
    assert!(store.pending_outgoing_refs("out").unwrap().is_empty());
    drop(store);

    // An external push not in pending intents still triggers divergence stop.
    let _external = commit("external");
    dir.git(&["-C", "work", "push", "../destination.git", "main"]);
    let err = json(dir.sup(&["sync", "--repo", "out", "--json"]), false);
    assert!(
        err["error"]
            .as_str()
            .unwrap()
            .contains("destination diverged"),
        "{err}"
    );
}

#[test]
fn incoming_crash_after_update_refs_preserves_retained_commit_audit_row_on_retry() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "-b", "parking", "source.git"]);
    dir.git(&["init", "-b", "main", "work"]);
    let commit = |msg: &str| {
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
            msg,
        ]);
        let out = Command::new("git")
            .current_dir(&dir.0)
            .args(["-C", "work", "rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    let base = commit("base");
    let old_oid = commit("replaced");
    dir.git(&["-C", "work", "push", "../source.git", "main"]);

    let add = json(
        dir.sup(&[
            "add",
            "--repo",
            "in",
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
    let local_path = add["path"].as_str().unwrap().to_owned();
    json(dir.sup(&["sync", "--repo", "in", "--json"]), true);

    // Force-push main on source.
    dir.git(&["-C", "work", "reset", "--hard", &base]);
    let _replacement = commit("replacement");
    dir.git(&["-C", "work", "push", "--force", "../source.git", "main"]);

    // Simulate incoming sync that persists pending retention plan, runs update_refs,
    // and crashes before record_mirror_success.
    let crashed_at_ms = 55_000i64;
    let planned_retained = {
        let mut store = forge_store::SqliteStore::open(dir.0.join("mirror.db")).unwrap();
        let mirror = store.get_mirror("in").unwrap().unwrap();
        let summary = forge_git::mirror::sync_incoming_with_intent(
            std::path::Path::new(&local_path),
            dir.0.join("source.git").to_str().unwrap(),
            mirror.retention_secs,
            crashed_at_ms,
            &[],
            |planned| {
                let rows: Vec<forge_store::mirror::RetainedCommit> = planned
                    .iter()
                    .map(|c| forge_store::mirror::RetainedCommit {
                        ref_name: c.ref_name.clone(),
                        old_oid: c.old_oid.clone(),
                        change_kind: c.change_kind.clone(),
                        retention_ref: c.retention_ref.clone(),
                        retained_at_ms: c.retained_at_ms,
                        expires_at_ms: c.expires_at_ms,
                    })
                    .collect();
                store
                    .record_pending_retained_commits("in", &rows)
                    .map_err(|err| err.to_string())
            },
        )
        .unwrap();
        assert_eq!(summary.retained.len(), 1);
        // Also insert an unapplied pending entry whose ref does not exist in Git.
        store
            .record_pending_retained_commits(
                "in",
                &[forge_store::mirror::RetainedCommit {
                    ref_name: "refs/heads/phantom".into(),
                    old_oid: "0000000000000000000000000000000000000000".into(),
                    change_kind: "deleted_branch".into(),
                    retention_ref: "refs/supremal/retained/99999/0".into(),
                    retained_at_ms: 1,
                    expires_at_ms: 99_999,
                }],
            )
            .unwrap();
        // Simulated crash: do NOT call store.record_mirror_success(...)!
        assert!(store.list_retained_mirror_commits("in").unwrap().is_empty());
        summary.retained.into_iter().next().unwrap()
    };

    // Next `sup mirror sync` must reconcile pending retention entries:
    // promote the present retention ref with exact metadata, discard the phantom one,
    // and clear pending retention rows.
    let synced = json(dir.sup(&["sync", "--repo", "in", "--json"]), true);
    assert_eq!(synced["retained"], 1);

    let store = forge_store::SqliteStore::open(dir.0.join("mirror.db")).unwrap();
    assert!(
        store
            .pending_retained_mirror_commits("in")
            .unwrap()
            .is_empty()
    );
    let rows = store.list_retained_mirror_commits("in").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ref_name, "refs/heads/main");
    assert_eq!(rows[0].old_oid, old_oid);
    assert_eq!(rows[0].change_kind, "force_push");
    assert_eq!(rows[0].retention_ref, planned_retained.retention_ref);
    assert_eq!(rows[0].retained_at_ms, crashed_at_ms);
    assert_eq!(rows[0].expires_at_ms, planned_retained.expires_at_ms);
}

#[test]
fn mirror_add_recovers_after_interrupted_pre_receive_write() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "source.git"]);
    dir.git(&["init", "--bare", "local.git"]);
    let hooks = dir.0.join("local.git/supremal-mirror-hooks");
    fs::create_dir_all(&hooks).unwrap();
    fs::write(hooks.join("pre-receive"), b"#!/bin/sh\ntruncated").unwrap();

    let added = json(
        dir.sup(&[
            "add",
            "--repo",
            "in",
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
    assert_eq!(added["state"], "never_synced");
    let hook_contents = fs::read_to_string(hooks.join("pre-receive")).unwrap();
    assert!(hook_contents.contains("Incoming mirror is read-only"));
}
