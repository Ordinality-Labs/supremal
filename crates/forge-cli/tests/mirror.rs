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
fn hosted_mirror_reuses_hosted_storage_and_runs_full_switch_lifecycle_and_rollback() {
    let dir = Sandbox::new();
    dir.git(&["init", "--bare", "-b", "main", "source.git"]);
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
        "seed",
    ]);
    dir.git(&["-C", "work", "push", "../source.git", "main"]);

    // 1. Create hosted repo via `sup repo create`.
    let repo_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&dir.0)
        .env_remove("SUP_DATA_DIR")
        .args([
            "repo",
            "create",
            "alice/app",
            "--actor",
            "alice",
            "--store",
            "mirror.db",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        repo_out.status.success(),
        "{}",
        String::from_utf8_lossy(&repo_out.stderr)
    );
    let repo_json: Value = serde_json::from_slice(&repo_out.stdout).unwrap();
    let hosted_id = repo_json["data"]["id"].as_str().unwrap().to_owned();

    // 2. Attach incoming mirror to hosted repo; verify zero duplicate bare dirs under git/repository-mirrors.
    let add = json(
        dir.sup(&[
            "add",
            "--hosted-repo",
            "alice/app",
            "--direction",
            "incoming",
            "--remote",
            "source.git",
            "--json",
        ]),
        true,
    );
    assert_eq!(add["hosted_repo_id"], hosted_id);
    assert_eq!(add["direction"], "incoming");
    assert_eq!(add["switch"]["step"], "mirror");
    assert_eq!(add["switch"]["authority"], "remote");
    assert_eq!(add["switch"]["epoch"], 1);
    let mirror_path = PathBuf::from(add["path"].as_str().unwrap());
    assert!(
        mirror_path.to_string_lossy().contains("hosted-repos"),
        "expected hosted-repos path, got {}",
        mirror_path.display()
    );
    assert!(
        mirror_path
            .file_name()
            .is_some_and(|name| name == format!("{hosted_id}.git").as_str()),
        "expected <id>.git, got {}",
        mirror_path.display()
    );
    assert!(
        !dir.0.join("git/repository-mirrors").exists(),
        "must not create duplicate bare directory under git/repository-mirrors"
    );

    // Push-check refuses while Remote.
    let pc_remote = json(
        dir.sup(&["push-check", "--repo", "alice/app", "--json"]),
        false,
    );
    assert_eq!(pc_remote["allowed"], false);
    assert_eq!(pc_remote["authority"], "remote");

    // 3. FreezeSource -> Frozen, epoch 2, push-check refuses with frozen error.
    let frozen = json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "freeze_source",
            "--json",
        ]),
        true,
    );
    assert_eq!(frozen["step"], "freeze_source");
    assert_eq!(frozen["authority"], "frozen");
    assert_eq!(frozen["epoch"], 2);
    let pc_frozen = json(
        dir.sup(&["push-check", "--repo", "alice/app", "--json"]),
        false,
    );
    assert_eq!(pc_frozen["allowed"], false);
    assert!(pc_frozen["reason"].as_str().unwrap().contains("frozen"));

    // 4. FinalSyncAndCompare with --sync verifies refs match.
    let synced = json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "final_sync_and_compare",
            "--sync",
            "--json",
        ]),
        true,
    );
    assert_eq!(synced["step"], "final_sync_and_compare");
    assert_eq!(synced["authority"], "frozen");
    assert_eq!(synced["refs_matched"], true);

    // 5. Switch with --approve promotes Supremal, flips mirror to outgoing, and allows pushes.
    let switched = json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "switch",
            "--approve",
            "--json",
        ]),
        true,
    );
    assert_eq!(switched["step"], "switch");
    assert_eq!(switched["authority"], "supremal");
    assert_eq!(switched["epoch"], 3);
    let st_switched = json(dir.sup(&["status", "--repo", "alice/app", "--json"]), true);
    assert_eq!(st_switched["direction"], "outgoing");
    let pc_supremal = json(
        dir.sup(&["push-check", "--repo", "alice/app", "--json"]),
        true,
    );
    assert_eq!(pc_supremal["allowed"], true);

    // 6. Unsealed rollback returns authority to Remote, increments epoch, and restores incoming mirror.
    let rolled = json(
        dir.sup(&[
            "switch",
            "rollback",
            "--repo",
            "alice/app",
            "--writes-carried-back",
            "--approve",
            "--json",
        ]),
        true,
    );
    assert_eq!(rolled["step"], "mirror");
    assert_eq!(rolled["authority"], "remote");
    assert_eq!(rolled["epoch"], 4);
    let st_rolled = json(dir.sup(&["status", "--repo", "alice/app", "--json"]), true);
    assert_eq!(st_rolled["direction"], "incoming");
    let pc_rolled = json(
        dir.sup(&["push-check", "--repo", "alice/app", "--json"]),
        false,
    );
    assert_eq!(pc_rolled["allowed"], false);

    // 7. Complete full cutover through MirrorBack -> Seal and verify rollback is blocked.
    json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "freeze_source",
            "--json",
        ]),
        true,
    );
    json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "final_sync_and_compare",
            "--sync",
            "--json",
        ]),
        true,
    );
    json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "switch",
            "--approve",
            "--json",
        ]),
        true,
    );
    json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "mirror_back",
            "--json",
        ]),
        true,
    );
    let sealed = json(
        dir.sup(&[
            "switch",
            "advance",
            "--repo",
            "alice/app",
            "--step",
            "seal",
            "--approve",
            "--json",
        ]),
        true,
    );
    assert_eq!(sealed["step"], "seal");
    assert_eq!(sealed["sealed"], true);
    assert_eq!(sealed["authority"], "supremal");

    let status_sealed = json(
        dir.sup(&["switch", "status", "--repo", "alice/app", "--json"]),
        true,
    );
    assert_eq!(status_sealed["sealed"], true);

    let rollback_sealed = json(
        dir.sup(&[
            "switch",
            "rollback",
            "--repo",
            "alice/app",
            "--writes-carried-back",
            "--approve",
            "--json",
        ]),
        false,
    );
    assert!(
        rollback_sealed["error"]
            .as_str()
            .unwrap()
            .contains("sealed")
    );
}
