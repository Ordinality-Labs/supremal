use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::account::AccountId;
use forge_store::SqliteStore;
use forge_store::profile::{CachedRepository, Profile};
use serde_json::{Value, json};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-output-contract-{}-{}-{}",
            label,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap()
}

fn assert_not_raw_json(label: &str, text: &str) {
    let trimmed = text.trim();
    assert!(
        !trimmed.starts_with('{') && !trimmed.starts_with('['),
        "{label} printed raw JSON in default human mode:\n{trimmed}"
    );
}

#[test]
fn all_audited_subcommands_emit_json_envelope_on_stdout_for_usage_errors() {
    let cases: &[(&str, &[&str])] = &[
        ("auth", &["auth", "--json"]),
        ("auth login", &["auth", "login", "--json"]),
        ("backup", &["backup", "--json"]),
        ("backup schedule", &["backup", "schedule", "--json"]),
        ("browse", &["browse", "--json"]),
        ("browse file", &["browse", "file", "--json"]),
        ("budget", &["budget", "--json"]),
        ("budget set", &["budget", "set", "--day", "bad", "--json"]),
        ("claim", &["claim", "--json"]),
        ("classify", &["classify", "--json"]),
        ("diff", &["diff", "--json"]),
        ("export", &["export", "--json"]),
        ("mirror", &["mirror", "--json"]),
        ("packet", &["packet", "--json"]),
        ("profile", &["profile", "--json"]),
        ("refresh", &["refresh", "--json"]),
        ("rehearse", &["rehearse", "--head", "--json"]),
        ("repo", &["repo", "--json"]),
        ("reproduce", &["reproduce", "--json"]),
        ("restore", &["restore", "--json"]),
        ("result", &["result", "--json"]),
        ("resume", &["resume", "--json"]),
        ("reviews", &["reviews", "draft", "bogus", "--json"]),
        ("route-sim", &["route-sim", "--bad-flag", "--json"]),
        ("runner", &["runner", "--json"]),
        ("serve", &["serve", "--bind", "not-an-addr", "--json"]),
        ("serve --git", &["serve", "--git", "--json"]),
        ("stop", &["stop", "--reason", "--json"]),
        ("ui", &["ui", "--port", "not-a-port", "--json"]),
    ];

    for (label, args) in cases {
        let output = sup(args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{label}: expected exit 64, got {:?}\nstdout: {}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            output.stderr.is_empty(),
            "{label}: expected empty stderr with --json, got: {}",
            String::from_utf8_lossy(&output.stderr),
        );
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "{label}: stdout is not valid JSON ({err}): {}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
        assert_eq!(envelope["schema"], "ordinality.forge.v1", "{label}");
        assert_eq!(envelope["ok"], false, "{label}");
        assert!(
            envelope["data"].is_object(),
            "{label}: expected JSON object data, got {envelope}"
        );
    }
}

#[test]
fn budget_human_output_formats_dollars_and_iso_dates() {
    let dir = TempDir::new("budget-human");
    let db = dir.path().join("budget.db");
    let db_str = db.to_str().unwrap();

    let empty = sup(&["budget", "list", "--store", db_str]);
    assert!(empty.status.success());
    let empty_text = String::from_utf8(empty.stdout).unwrap();
    assert_not_raw_json("budget list empty", &empty_text);
    assert!(empty_text.contains("No budgets configured."));

    let set = sup(&[
        "budget",
        "set",
        "--day",
        "2027-01-01",
        "--repository",
        "org/repo",
        "--money",
        "1500000",
        "--minutes",
        "30",
        "--store",
        db_str,
    ]);
    assert!(set.status.success());
    let set_text = String::from_utf8(set.stdout).unwrap();
    assert_not_raw_json("budget set", &set_text);
    assert!(set_text.contains("Budget 1 saved."));

    let list = sup(&["budget", "list", "--day", "2027-01-01", "--store", db_str]);
    assert!(list.status.success());
    let list_text = String::from_utf8(list.stdout).unwrap();
    assert_not_raw_json("budget list", &list_text);
    assert!(list_text.contains("$1.50"), "{list_text}");
    assert!(list_text.contains("2027-01-01"), "{list_text}");
    assert!(list_text.contains("30m"), "{list_text}");
    assert!(!list_text.contains("usd_micros"), "{list_text}");
    assert!(!list_text.contains("utc_day_since_epoch"), "{list_text}");
}

#[test]
fn browse_human_output_formats_paths_and_content_without_raw_json() {
    let dir = TempDir::new("browse-human");
    let repo = dir.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "ContractTest"]);
    git(&["config", "user.email", "contract@example.invalid"]);
    fs::write(repo.join("hello.txt"), "hello world\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "initial commit"]);

    let repo_str = repo.to_str().unwrap();
    let tree = sup(&["browse", "tree", "--repo", repo_str]);
    assert!(tree.status.success());
    let tree_text = String::from_utf8(tree.stdout).unwrap();
    assert_not_raw_json("browse tree", &tree_text);
    assert!(tree_text.contains("hello.txt"), "{tree_text}");
    assert!(!tree_text.contains("path_hex"), "{tree_text}");

    let file = sup(&["browse", "file", "--repo", repo_str, "--path", "hello.txt"]);
    assert!(file.status.success());
    let file_text = String::from_utf8(file.stdout).unwrap();
    assert_not_raw_json("browse file", &file_text);
    assert!(file_text.contains("hello world"), "{file_text}");

    let history = sup(&["browse", "history", "--repo", repo_str]);
    assert!(history.status.success());
    let history_text = String::from_utf8(history.stdout).unwrap();
    assert_not_raw_json("browse history", &history_text);
    assert!(history_text.contains("initial commit"), "{history_text}");

    let blame = sup(&["browse", "blame", "--repo", repo_str, "--path", "hello.txt"]);
    assert!(blame.status.success());
    let blame_text = String::from_utf8(blame.stdout).unwrap();
    assert_not_raw_json("browse blame", &blame_text);
    assert!(blame_text.contains("hello world"), "{blame_text}");
}

#[test]
fn claims_packet_profile_reviews_runner_and_reproduce_human_output_are_readable() {
    let dir = TempDir::new("human-groups");
    let db = dir.path().join("store.db");
    let db_str = db.to_str().unwrap();

    // claims (human output + human error)
    let claims = sup(&["claims", "--store", db_str]);
    assert!(claims.status.success());
    let claims_text = String::from_utf8(claims.stdout).unwrap();
    assert_not_raw_json("claims", &claims_text);
    assert!(claims_text.contains("No active claims."));

    let bad_claim = sup(&["claim", "--store", db_str]);
    assert_eq!(bad_claim.status.code(), Some(64));
    let bad_claim_err = String::from_utf8(bad_claim.stderr).unwrap();
    assert_not_raw_json("claim error", &bad_claim_err);
    assert!(
        bad_claim_err.contains("invalid arguments"),
        "{bad_claim_err}"
    );

    // packet (human output + human error)
    let packet = sup(&["packet", "pr-42"]);
    assert!(packet.status.success());
    let packet_text = String::from_utf8(packet.stdout).unwrap();
    assert_not_raw_json("packet", &packet_text);
    assert!(packet_text.contains("Packet (change):"), "{packet_text}");

    let bad_packet = sup(&["packet", "pr-42", "--input", "no-such-file.json"]);
    assert_eq!(bad_packet.status.code(), Some(74));
    let bad_packet_err = String::from_utf8(bad_packet.stderr).unwrap();
    assert_not_raw_json("packet error", &bad_packet_err);
    assert!(
        bad_packet_err.contains("cannot read packet input"),
        "{bad_packet_err}"
    );

    // profile (human output)
    let profile_root = dir.path().join("profiles");
    let account = AccountId::new("github", "github.com", "42").unwrap();
    let work = Profile::new(&profile_root, "work").unwrap();
    let mut store = SqliteStore::open(work.database()).unwrap();
    store.activate_account(&account).unwrap();
    store
        .cache_repository(&CachedRepository {
            account: account.clone(),
            repository: "org/demo".into(),
            payload: r#"{"private":false}"#.into(),
        })
        .unwrap();
    drop(store);
    let profile_search = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &profile_root)
        .args(["profile", "work", "search", "demo"])
        .output()
        .unwrap();
    assert!(profile_search.status.success());
    let profile_text = String::from_utf8(profile_search.stdout).unwrap();
    assert_not_raw_json("profile search", &profile_text);
    assert!(profile_text.contains("org/demo"), "{profile_text}");

    // reviews (human output)
    let review_db = dir.path().join("reviews.db");
    let _ = SqliteStore::open(&review_db).unwrap();
    let reviews = sup(&["reviews", "--store", review_db.to_str().unwrap()]);
    assert!(reviews.status.success());
    let reviews_text = String::from_utf8(reviews.stdout).unwrap();
    assert_not_raw_json("reviews", &reviews_text);
    assert!(reviews_text.contains("No review items."), "{reviews_text}");

    // runner (human output)
    let runner_list = sup(&["runner", "list", "--store", db_str]);
    assert!(runner_list.status.success());
    let runner_text = String::from_utf8(runner_list.stdout).unwrap();
    assert_not_raw_json("runner list", &runner_text);
    assert!(
        runner_text.contains("No runners registered."),
        "{runner_text}"
    );

    // reproduce (human output on invalid recording returns readable text, not JSON)
    let bad_recording = dir.path().join("recording.json");
    fs::write(&bad_recording, json!({}).to_string()).unwrap();
    let reproduce = sup(&[
        "reproduce",
        "job-1",
        "--input",
        bad_recording.to_str().unwrap(),
        "--repo",
        dir.path().to_str().unwrap(),
        "--image",
        "alpine:latest",
    ]);
    assert_eq!(reproduce.status.code(), Some(64));
    let repro_text = String::from_utf8(reproduce.stdout).unwrap();
    assert_not_raw_json("reproduce", &repro_text);
    assert!(
        repro_text.contains("Reproduce: cannot_reproduce"),
        "{repro_text}"
    );
}

#[test]
fn auth_status_json_returns_valid_envelope_for_empty_and_missing_ref() {
    let dir = TempDir::new("auth-json");
    let db = dir.path().join("auth.db");
    let db_str = db.to_str().unwrap();

    let empty = sup(&["auth", "status", "--store", db_str, "--json"]);
    assert!(empty.status.success());
    assert!(empty.stderr.is_empty());
    let val: Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(val["schema"], "ordinality.forge.v1");
    assert_eq!(val["command"], "auth status");
    assert_eq!(val["ok"], true);
    assert_eq!(val["data"]["accounts"], json!([]));

    let missing = sup(&[
        "auth",
        "status",
        "--id",
        "cred_missing",
        "--store",
        db_str,
        "--json",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stderr.is_empty());
    let err_val: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(err_val["schema"], "ordinality.forge.v1");
    assert_eq!(err_val["command"], "auth status");
    assert_eq!(err_val["ok"], false);
    assert!(
        err_val["data"]["error"]
            .as_str()
            .unwrap()
            .contains("No such credential reference")
    );
}
