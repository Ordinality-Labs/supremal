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
fn record_validates_inputs_and_rejects_remote_docker_host() {
    let fixture = Fixture::new();
    let out_file = fixture.0.join("recorded.json");
    for bad_args in [
        // exit code 0 is invalid
        vec![
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "img:1",
            "--exit-code",
            "0",
            "--signature",
            "err",
            "--output",
            out_file.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ],
        // multiline signature is invalid
        vec![
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "img:1",
            "--exit-code",
            "1",
            "--signature",
            "line1\nline2",
            "--output",
            out_file.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ],
        // forbidden secret name
        vec![
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "img:1",
            "--exit-code",
            "1",
            "--signature",
            "err",
            "--secret",
            "BASH_ENV",
            "--output",
            out_file.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ],
        // missing command after --
        vec![
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "img:1",
            "--exit-code",
            "1",
            "--signature",
            "err",
            "--output",
            out_file.to_str().unwrap(),
            "--json",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(&bad_args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(64), "{bad_args:?}: {output:?}");
    }

    // Remote DOCKER_HOST is explicitly rejected for both record and reproduce --run.
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "img:1",
            "--exit-code",
            "1",
            "--signature",
            "err",
            "--output",
            out_file.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ])
        .env("DOCKER_HOST", "tcp://127.0.0.1:2375")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["command"], "reproduce record");
    assert_eq!(envelope["data"]["status"], "cannot_record");
    assert_eq!(
        envelope["data"]["sandbox_error"],
        "remote_endpoint_rejected"
    );

    let input = fixture.0.join("remote-test.json");
    fs::write(&input, fixture.recording().to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["reproduce", "job-42", "--input"])
        .arg(&input)
        .arg("--repo")
        .arg(fixture.repo())
        .args(["--image", "img:1", "--run", "--json"])
        .env("DOCKER_HOST", "ssh://remote-docker.example.com")
        .output()
        .unwrap();
    let result = data(&output, 2);
    assert_eq!(result["status"], "cannot_reproduce");
    assert_eq!(result["sandbox_error"], "remote_endpoint_rejected");
}

#[cfg(unix)]
#[test]
fn record_produces_valid_recording_and_reproduce_reports_structured_diagnostics() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    let fake_bin = fixture.0.join("fake-bin");
    let fake_state = fixture.0.join("fake-state");
    fs::create_dir(&fake_bin).unwrap();
    fs::create_dir(&fake_state).unwrap();
    let fake_docker = fake_bin.join("docker");
    let image_id = format!("sha256:{}", "a".repeat(64));
    let script = format!(
        r#"#!/bin/sh
set -eu
STATE="{state}"
IMAGE_ID="{image_id}"
while [ $# -gt 0 ]; do
    case "$1" in
        --config|--host) shift 2 ;;
        *) break ;;
    esac
done
sub="$1"; shift
case "$sub" in
    info)
        printf 'linux true true true\n'
        exit 0
        ;;
    image)
        shift # inspect
        printf 'empty linux %s\n' "$IMAGE_ID"
        exit 0
        ;;
    create)
        tree_src=""
        entrypoint=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --mount=type=bind,source=*,target=/tree,*)
                    rest="${{1#--mount=type=bind,source=}}"
                    tree_src="${{rest%%,target=/tree,*}}"
                    shift
                    ;;
                --entrypoint=*)
                    entrypoint="${{1#--entrypoint=}}"
                    shift
                    ;;
                --)
                    shift
                    shift # image id
                    break
                    ;;
                *)
                    shift
                    ;;
            esac
        done
        cid=$(printf '%064x' "$$")
        dir="$STATE/$cid"
        mkdir -p "$dir"
        printf '%s\n' "$tree_src" > "$dir/tree"
        printf '%s\n' "$entrypoint" > "$dir/entrypoint"
        i=0
        for arg in "$@"; do
            printf '%s' "$arg" > "$dir/arg.$i"
            i=$((i + 1))
        done
        printf '%d\n' "$i" > "$dir/argc"
        printf '%s\n' "$cid"
        exit 0
        ;;
    start)
        if [ "$1" = "--attach" ]; then shift; fi
        cid="$1"
        dir="$STATE/$cid"
        tree_src=$(cat "$dir/tree")
        entrypoint=$(cat "$dir/entrypoint")
        argc=$(cat "$dir/argc")
        tmp="$dir/tmp"
        mkdir -p "$tmp"
        set --
        i=0
        while [ "$i" -lt "$argc" ]; do
            set -- "$@" "$(cat "$dir/arg.$i")"
            i=$((i + 1))
        done
        set +e
        (cd "$tree_src" && TMPDIR="$tmp" "$entrypoint" "$@")
        rc=$?
        set -e
        printf '%d\n' "$rc" > "$dir/exit"
        exit "$rc"
        ;;
    inspect)
        cid=""
        for a in "$@"; do cid="$a"; done
        rc=$(cat "$STATE/$cid/exit")
        printf 'exited %s false\n' "$rc"
        exit 0
        ;;
    rm)
        exit 0
        ;;
    *)
        exit 1
        ;;
esac
"#,
        state = fake_state.display(),
        image_id = image_id,
    );
    fs::write(&fake_docker, script).unwrap();
    let mut perms = fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_docker, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let socket_path = fixture.0.join("fake-docker.sock");
    let docker_host = format!("unix://{}", socket_path.display());
    let recorded_path = fixture.0.join("recorded-by-cli.json");

    // 1. Run `sup reproduce record` to generate a supremal.reproduction.v1 file.
    let rec_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "record",
            "job-42",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--rev",
            "HEAD",
            "--image",
            "fake-local-image:1",
            "--exit-code",
            "1",
            "--signature",
            "AssertionError: 1 != 2",
            "--tool",
            "python3",
            "--secret",
            "ACCESS_TOKEN",
            "--output",
            recorded_path.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ])
        .env("PATH", &path_env)
        .env("DOCKER_HOST", &docker_host)
        .output()
        .unwrap();
    assert_eq!(rec_out.status.code(), Some(0), "{rec_out:?}");
    let rec_env: Value = serde_json::from_slice(&rec_out.stdout).unwrap();
    assert_eq!(rec_env["schema"], "ordinality.forge.v1");
    assert_eq!(rec_env["command"], "reproduce record");
    assert_eq!(rec_env["data"]["status"], "recorded");
    assert_eq!(
        rec_env["data"]["commit"],
        git(&fixture.repo(), &["rev-parse", "HEAD"])
    );
    assert_eq!(
        rec_env["data"]["tree"],
        git(&fixture.repo(), &["rev-parse", "HEAD^{tree}"])
    );

    // 2. Feed the generated recording directly into `sup reproduce --run --json`.
    let run_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "job-42",
            "--input",
            recorded_path.to_str().unwrap(),
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "fake-local-image:1",
            "--run",
            "--json",
        ])
        .env("PATH", &path_env)
        .env("DOCKER_HOST", &docker_host)
        .env("ACCESS_TOKEN", "synthetic-private-host-credential")
        .output()
        .unwrap();
    let result = data(&run_out, 0);
    assert_eq!(result["status"], "reproduced");
    assert_eq!(result["fix_verified"], false);
    assert_eq!(result["actual_exit_code"], 1);
    assert_eq!(result["mismatch_cause"], Value::Null);
    assert!(result["differences"][1]["local"].as_str().is_some());
    assert_eq!(result["differences"][1]["matches"], true);
    assert_eq!(result["differences"][2]["matches"], true);
    assert_eq!(result["tools"][0]["status"], "matches");
    assert!(
        result["tools"][0]["local_version"]
            .as_str()
            .unwrap()
            .contains("Python")
    );

    // 3. Verify distinct exit-code mismatch vs signature mismatch diagnostics + local_version on mismatch.
    let mut mismatch: Value =
        serde_json::from_str(&fs::read_to_string(&recorded_path).unwrap()).unwrap();
    mismatch["environment"]["tools"][0]["version"] = json!("Python 0.0.0-recorded");
    mismatch["command"] = json!(["/bin/sh", "-c", "echo AssertionError: 1 != 2; exit 7"]);
    let exit_mismatch_path = fixture.0.join("exit-mismatch.json");
    fs::write(&exit_mismatch_path, mismatch.to_string()).unwrap();
    let exit_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "job-42",
            "--input",
            exit_mismatch_path.to_str().unwrap(),
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "fake-local-image:1",
            "--run",
            "--json",
        ])
        .env("PATH", &path_env)
        .env("DOCKER_HOST", &docker_host)
        .output()
        .unwrap();
    let exit_res = data(&exit_out, 1);
    assert_eq!(exit_res["status"], "different_failure");
    assert_eq!(exit_res["actual_exit_code"], 7);
    assert_eq!(exit_res["mismatch_cause"], "exit_code_mismatch");
    assert!(exit_res["reason"].as_str().unwrap().contains("exit code 7"));
    assert_eq!(exit_res["tools"][0]["status"], "different_version");
    assert!(
        exit_res["tools"][0]["local_version"]
            .as_str()
            .unwrap()
            .contains("Python")
    );

    mismatch["command"] = json!([
        "/bin/sh",
        "-c",
        "printf '%s%s\\n' runtime-log -never-leaked; exit 1"
    ]);
    let sig_mismatch_path = fixture.0.join("sig-mismatch.json");
    fs::write(&sig_mismatch_path, mismatch.to_string()).unwrap();
    let sig_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "job-42",
            "--input",
            sig_mismatch_path.to_str().unwrap(),
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            "fake-local-image:1",
            "--run",
            "--json",
        ])
        .env("PATH", &path_env)
        .env("DOCKER_HOST", &docker_host)
        .output()
        .unwrap();
    let sig_res = data(&sig_out, 1);
    assert_eq!(sig_res["status"], "different_failure");
    assert_eq!(sig_res["actual_exit_code"], 1);
    assert_eq!(sig_res["mismatch_cause"], "signature_mismatch");
    assert!(sig_res["reason"].as_str().unwrap().contains("signature"));
    assert!(!String::from_utf8_lossy(&sig_out.stdout).contains("runtime-log-never-leaked"));
    assert!(!String::from_utf8_lossy(&sig_out.stderr).contains("runtime-log-never-leaked"));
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
        (
            json!([
                "python3",
                "-c",
                "import sys; assert sys.argv[1] == '{tree}' and sys.argv[2] == '{tool}'; print('literal-ok'); sys.exit(1)",
                "{tree}",
                "{tool}"
            ]),
            1,
            "literal-ok",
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
        assert_eq!(result["actual_exit_code"], exit);
        assert!(result["differences"][1]["local"].as_str().is_some());
        assert_eq!(result["tools"][0]["status"], "different_version");
        assert!(
            result["tools"][0]["local_version"]
                .as_str()
                .unwrap()
                .contains("Python")
        );
    }
    let mut recording = fixture.recording();
    recording["command"] = json!(["python3", "-c", "pass"]);
    let result = data(&fixture.run(&recording, true, &image), 1);
    assert_eq!(result["status"], "did_not_reproduce");
    assert_eq!(result["actual_exit_code"], 0);
    assert_eq!(result["fix_verified"], false);

    recording["command"] = json!(["/bin/sh", "-c", "echo AssertionError: 1 != 2; exit 7"]);
    let exit_mismatch = data(&fixture.run(&recording, true, &image), 1);
    assert_eq!(exit_mismatch["status"], "different_failure");
    assert_eq!(exit_mismatch["actual_exit_code"], 7);
    assert_eq!(exit_mismatch["mismatch_cause"], "exit_code_mismatch");

    recording["command"] = json!(["/bin/sh", "-c", "echo different-failure; exit 1"]);
    let sig_mismatch = data(&fixture.run(&recording, true, &image), 1);
    assert_eq!(sig_mismatch["status"], "different_failure");
    assert_eq!(sig_mismatch["actual_exit_code"], 1);
    assert_eq!(sig_mismatch["mismatch_cause"], "signature_mismatch");

    recording["command"] = json!(["supremal-no-such-tool"]);
    assert_eq!(
        data(&fixture.run(&recording, true, &image), 2)["status"],
        "cannot_reproduce"
    );

    // End-to-end live `sup reproduce record` -> `sup reproduce --run` round-trip.
    let recorded_file = fixture.0.join("live-recorded.json");
    let rec = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "record",
            "job-live",
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--rev",
            "HEAD",
            "--image",
            &image,
            "--exit-code",
            "1",
            "--signature",
            "AssertionError: 1 != 2",
            "--tool",
            "python3",
            "--secret",
            "ACCESS_TOKEN",
            "--output",
            recorded_file.to_str().unwrap(),
            "--json",
            "--",
            "python3",
            "failure.py",
        ])
        .output()
        .unwrap();
    assert_eq!(rec.status.code(), Some(0), "{rec:?}");
    let run_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reproduce",
            "job-live",
            "--input",
            recorded_file.to_str().unwrap(),
            "--repo",
            fixture.repo().to_str().unwrap(),
            "--image",
            &image,
            "--run",
            "--json",
        ])
        .output()
        .unwrap();
    let live_res = data(&run_out, 0);
    assert_eq!(live_res["status"], "reproduced");
    assert_eq!(live_res["tools"][0]["status"], "matches");
    assert_eq!(live_res["differences"][1]["matches"], true);
    assert_eq!(live_res["differences"][2]["matches"], true);
}
