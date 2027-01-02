use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "sup-reproduce-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let repo = path.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "ReproductionTest"]);
        git(
            &repo,
            &["config", "user.email", "reproduction@example.test"],
        );
        git(&repo, &["config", "commit.gpgsign", "false"]);
        git(&repo, &["config", "core.autocrlf", "false"]);
        fs::write(
            repo.join("failure.py"),
            "import os,unittest\nassert os.environ.get('ACCESS_TOKEN') == '__SUPREMAL_SECRET_ACCESS_TOKEN__'\nassert 'SUP_REPRODUCE_AMBIENT' not in os.environ\nclass TestRecorded(unittest.TestCase):\n def test_failure(self): self.assertEqual(1, 2)\nunittest.main()\n",
        )
        .unwrap();
        fs::write(
            repo.join("recorded.rs"),
            "#[test] fn recorded_failure() { assert_eq!(1, 2); }\n",
        )
        .unwrap();
        fs::write(repo.join("ratchet.py"), "import pathlib,sys\nn=len(pathlib.Path('large.rs').read_text().splitlines())\nprint('file-size ratchet: large.rs exceeds 10 lines')\nsys.exit(1 if n>10 else 0)\n").unwrap();
        fs::write(repo.join("large.rs"), "// line\n".repeat(12)).unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "recorded-failure"]);
        fs::write(
            repo.join("failure.py"),
            "dirty checkout must be preserved\n",
        )
        .unwrap();
        Self(path)
    }
    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }
    fn recording(&self) -> Value {
        json!({
            "schema":"supremal.reproduction.v1", "job":"job-42",
            "commit":git(&self.repo(), &["rev-parse", "HEAD"]), "tree":git(&self.repo(), &["rev-parse", "HEAD^{tree}"]),
            "command":["python3", "failure.py"], "exit_code":1, "signature":"AssertionError: 1 != 2", "timeout_secs":15,
            "environment":{"platform":"linux", "arch":"x86_64", "image":"recorded-image@sha256:unknown", "tools":[], "services":[]},
            "secrets":["ACCESS_TOKEN"]
        })
    }
    fn run(&self, recording: &Value, execute: bool, image: &str) -> Output {
        let input = self.0.join("job.json");
        fs::write(&input, recording.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_sup"));
        command
            .args(["reproduce", "job-42", "--input"])
            .arg(input)
            .arg("--repo")
            .arg(self.repo())
            .args(["--image", image, "--json"]);
        if execute {
            command.arg("--run");
        }
        command
            .env("ACCESS_TOKEN", "synthetic-private-host-credential")
            .env("SUP_REPRODUCE_AMBIENT", "synthetic-private-host-credential")
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn data(output: &Output, exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    assert_eq!(value["command"], "reproduce");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-private-host-credential"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-private-host-credential"));
    value["data"].clone()
}

#[test]
fn preparation_preserves_dirty_checkout_refs_index_and_worktree_registration() {
    let fixture = Fixture::new();
    let before = git(&fixture.repo(), &["status", "--porcelain=v1"]);
    let refs = git(&fixture.repo(), &["show-ref"]);
    let worktrees = git(&fixture.repo(), &["worktree", "list", "--porcelain"]);
    let index = fs::read(fixture.repo().join(".git/index")).unwrap();
    let recording = fixture.recording();
    let result = data(
        &fixture.run(&recording, false, "operator-selected-image"),
        0,
    );
    assert_eq!(result["status"], "prepared");
    assert_eq!(result["commit"], recording["commit"]);
    assert_eq!(result["tree"], recording["tree"]);
    assert_eq!(result["command"], recording["command"]);
    assert_eq!(
        result["secret_placeholders"][0]["placeholder"],
        "__SUPREMAL_SECRET_ACCESS_TOKEN__"
    );
    assert_eq!(result["fix_verified"], false);
    assert_eq!(git(&fixture.repo(), &["status", "--porcelain=v1"]), before);
    assert_eq!(git(&fixture.repo(), &["show-ref"]), refs);
    assert_eq!(
        git(&fixture.repo(), &["worktree", "list", "--porcelain"]),
        worktrees
    );
    assert_eq!(fs::read(fixture.repo().join(".git/index")).unwrap(), index);
    assert_eq!(
        fs::read_to_string(fixture.repo().join("failure.py")).unwrap(),
        "dirty checkout must be preserved\n"
    );
}

#[test]
fn invalid_recordings_and_missing_objects_cannot_execute() {
    let fixture = Fixture::new();
    for (key, invalid) in [
        ("job", json!("other")),
        ("schema", json!("other")),
        ("commit", json!("HEAD")),
        ("commit", json!("f".repeat(40))),
        ("tree", json!("0".repeat(40))),
        ("command", json!([])),
        ("exit_code", json!(0)),
        ("exit_code", json!(127)),
        ("timeout_secs", json!(0)),
        ("signature", json!("one\ntwo")),
        ("secrets", json!(["BASH_ENV"])),
        ("secrets", json!(["BAD=KEY"])),
    ] {
        let mut recording = fixture.recording();
        recording[key] = invalid;
        assert_eq!(
            data(&fixture.run(&recording, true, "absent-test-image"), 64)["status"],
            "cannot_reproduce"
        );
    }
}

#[test]
fn unavailable_runtime_or_image_and_external_services_are_explicit() {
    let fixture = Fixture::new();
    let mut recording = fixture.recording();
    let output = fixture.run(
        &recording,
        true,
        "supremal-intentionally-missing-image:never",
    );
    let result = data(&output, 2);
    assert_eq!(result["status"], "cannot_reproduce");
    assert!(String::from_utf8_lossy(&output.stderr).contains("before job execution"));
    recording["environment"]["services"] = json!(["production-database"]);
    let result = data(&fixture.run(&recording, true, "absent-test-image"), 2);
    assert_eq!(result["missing_services"], json!(["production-database"]));
    assert!(result["reason"].as_str().unwrap().contains("services"));
}

#[test]
fn dry_run_and_early_exits_skip_mirror_and_worktree_creation() {
    let fixture = Fixture::new();
    let unusable_tmp = fixture.0.join("must-not-exist-tmp");
    let run_with_unusable_tmp = |recording: &Value, execute: bool, image: &str| {
        let input = fixture.0.join("job.json");
        fs::write(&input, recording.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_sup"));
        command
            .args(["reproduce", "job-42", "--input"])
            .arg(input)
            .arg("--repo")
            .arg(fixture.repo())
            .args(["--image", image, "--json"])
            .env("TMPDIR", &unusable_tmp)
            .env("TEMP", &unusable_tmp)
            .env("TMP", &unusable_tmp)
            .env("ACCESS_TOKEN", "synthetic-private-host-credential")
            .env("SUP_REPRODUCE_AMBIENT", "synthetic-private-host-credential");
        if execute {
            command.arg("--run");
        }
        command.output().unwrap()
    };

    let recording = fixture.recording();
    let dry_run = data(
        &run_with_unusable_tmp(&recording, false, "operator-selected-image"),
        0,
    );
    assert_eq!(dry_run["status"], "prepared");
    assert_eq!(dry_run["commit"], recording["commit"]);
    assert_eq!(dry_run["tree"], recording["tree"]);
    assert!(!unusable_tmp.exists());

    let mut with_services = fixture.recording();
    with_services["environment"]["services"] = json!(["production-database"]);
    let services_exit = data(
        &run_with_unusable_tmp(&with_services, true, "absent-test-image"),
        2,
    );
    assert_eq!(services_exit["status"], "cannot_reproduce");
    assert!(!unusable_tmp.exists());

    let missing_image_exit = data(
        &run_with_unusable_tmp(
            &recording,
            true,
            "supremal-intentionally-missing-image:never",
        ),
        2,
    );
    assert_eq!(missing_image_exit["status"], "cannot_reproduce");
    assert!(!unusable_tmp.exists());
}

#[test]
#[ignore = "requires local Docker and scripts/reproduction/Dockerfile image"]
fn live_recorded_failures_and_a_local_pass() {
    let image = std::env::var("SUP_REPRODUCTION_TEST_IMAGE")
        .expect("set SUP_REPRODUCTION_TEST_IMAGE to the prebuilt test image");
    let fixture = Fixture::new();
    let cases = [
        (
            json!(["python3", "ratchet.py"]),
            1,
            "file-size ratchet: large.rs exceeds 10 lines",
        ),
        (
            json!(["python3", "failure.py"]),
            1,
            "AssertionError: 1 != 2",
        ),
        (
            json!([
                "/bin/sh",
                "-c",
                "rustc --test recorded.rs -o /tmp/recorded && /tmp/recorded --color never"
            ]),
            101,
            "test recorded_failure ... FAILED",
        ),
    ];
    for (command, exit, signature) in cases {
        let mut recording = fixture.recording();
        recording["command"] = command;
        recording["exit_code"] = json!(exit);
        recording["signature"] = json!(signature);
        recording["environment"]["tools"] = json!([
            {"program":"python3", "version_args":["--version"], "version":"different recorded version"}
        ]);
        let result = data(&fixture.run(&recording, true, &image), 0);
        assert_eq!(result["status"], "reproduced");
        assert_eq!(result["tools"][0]["status"], "different_version");
    }
    let mut recording = fixture.recording();
    recording["command"] = json!(["python3", "-c", "pass"]);
    let result = data(&fixture.run(&recording, true, &image), 1);
    assert_eq!(result["status"], "did_not_reproduce");
    assert_eq!(result["fix_verified"], false);
    recording["command"] = json!(["/bin/sh", "-c", "echo different-failure; exit 1"]);
    assert_eq!(
        data(&fixture.run(&recording, true, &image), 1)["status"],
        "different_failure"
    );
    recording["command"] = json!(["supremal-no-such-tool"]);
    assert_eq!(
        data(&fixture.run(&recording, true, &image), 2)["status"],
        "cannot_reproduce"
    );
}
