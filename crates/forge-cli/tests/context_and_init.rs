use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use forge_store::ci_evidence::CiScope;
use forge_store::{ObservationInput, SqliteStore, sha256_hex};
use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-ctx-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Self(dir);
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Supremal Test"]);
        repo.git(&["config", "user.email", "test@supremal.local"]);
        fs::write(repo.0.join("file.txt"), "base\n").unwrap();
        repo.git(&["add", "file.txt"]);
        repo.git(&["commit", "-m", "Initial commit"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(&self.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn sup(&self, cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
        cmd.current_dir(cwd)
            .env_remove("SUP_DATA_DIR")
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUPREMAL_STORAGE_CONFIG")
            .args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().expect("run sup")
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON ({err}): stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn sup_init_bootstraps_from_subdirectory_and_is_idempotent() {
    let repo = TempRepo::new("init");
    let sub = repo.0.join("nested/work");
    fs::create_dir_all(&sub).unwrap();

    // First init from nested subdirectory (text mode)
    let first = repo.sup(&sub, &["init"], &[]);
    assert_eq!(first.status.code(), Some(0), "{:?}", first.stderr);
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("Supremal initialized"), "{stdout}");
    assert!(stdout.contains("trunk: main"), "{stdout}");

    let db_path = repo.0.join(".supremal/supremal.db");
    let storage_path = repo.0.join(".supremal/storage.json");
    let repo_config_path = repo.0.join(".supremal/repo.json");
    assert!(db_path.is_file(), "expected {}", db_path.display());
    assert!(
        storage_path.is_file(),
        "expected {}",
        storage_path.display()
    );
    assert!(
        repo_config_path.is_file(),
        "expected {}",
        repo_config_path.display()
    );

    // Seed an observation and customize storage.json to verify idempotency
    let mut store = SqliteStore::open(&db_path).unwrap();
    let payload = r#"{"kind":"note","text":"preserve-me"}"#;
    store
        .append_observation(&ObservationInput {
            provider: "local".into(),
            instance: "local".into(),
            account: "dev".into(),
            native_id: "obs-1".into(),
            observed_at_ms: 1000,
            occurred_at_ms: 1000,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.into(),
        })
        .unwrap();
    drop(store);

    let custom_storage = r#"{"files":{"backend":"filesystem"}}"#;
    fs::write(&storage_path, custom_storage).unwrap();

    // Second init (--json mode) must preserve DB records and custom storage.json
    let second = repo.sup(&sub, &["init", "--json"], &[]);
    assert_eq!(second.status.code(), Some(0), "{:?}", second.stderr);
    let body = parse_json(&second);
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "init");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["status"], "ready");
    assert_eq!(body["data"]["already_initialized"], true);
    assert_eq!(body["data"]["vcs"], "git");
    assert_eq!(body["data"]["default_trunk"], "main");
    assert_eq!(body["data"]["storage_config_created"], false);

    assert_eq!(fs::read_to_string(&storage_path).unwrap(), custom_storage);
    let store = SqliteStore::open_readonly(&db_path).unwrap();
    assert_eq!(store.observation_count().unwrap(), 1);
}

#[test]
fn sup_init_honors_sup_data_dir_and_storage_config_env() {
    let repo = TempRepo::new("init-env");
    let custom_data = repo.0.join("custom-data");
    let custom_cfg = repo.0.join("custom-storage.json");
    fs::write(&custom_cfg, r#"{"files":{"backend":"filesystem"}}"#).unwrap();

    let out = repo.sup(
        &repo.0,
        &["init", "--json"],
        &[
            ("SUP_DATA_DIR", custom_data.to_str().unwrap()),
            ("SUPREMAL_STORAGE_CONFIG", custom_cfg.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let body = parse_json(&out);
    assert_eq!(body["ok"], true);
    assert!(custom_data.join("supremal.db").is_file());
    assert!(!repo.0.join(".supremal").exists());
    assert_eq!(body["data"]["storage_config"], custom_cfg.to_str().unwrap());
}

#[test]
fn sup_diff_runs_zero_flag_against_detected_trunk_and_head() {
    let repo = TempRepo::new("diff");
    repo.git(&["checkout", "-b", "feature"]);
    fs::write(repo.0.join("file.txt"), "base\nfeature line\n").unwrap();
    repo.git(&["commit", "-am", "Feature edit"]);

    let sub = repo.0.join("subdir");
    fs::create_dir_all(&sub).unwrap();

    let text = repo.sup(&sub, &["diff"], &[]);
    assert_eq!(text.status.code(), Some(0), "{:?}", text.stderr);
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("1 files, +1"), "{stdout}");

    let json_out = repo.sup(&sub, &["diff", "--json"], &[]);
    assert_eq!(json_out.status.code(), Some(0), "{:?}", json_out.stderr);
    let body = parse_json(&json_out);
    assert_eq!(body["command"], "diff");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["total_files"], 1);
    assert_eq!(body["data"]["total_additions"], 1);
}

#[test]
fn sup_refresh_infers_context_and_open_incidents_from_store() {
    let repo = TempRepo::new("refresh");
    assert_eq!(repo.sup(&repo.0, &["init"], &[]).status.code(), Some(0));

    // Create a conflicting branch against trunk
    repo.git(&["checkout", "-b", "conflicting"]);
    fs::write(repo.0.join("file.txt"), "branch edit\n").unwrap();
    repo.git(&["commit", "-am", "Branch edit"]);

    repo.git(&["checkout", "main"]);
    fs::write(repo.0.join("file.txt"), "trunk edit\n").unwrap();
    repo.git(&["commit", "-am", "Trunk edit"]);
    repo.git(&["checkout", "conflicting"]);

    // Without 6 positional args, refresh should resolve repo, data_dir, trunk, HEAD, and detect conflict
    let out = repo.sup(&repo.0, &["refresh"], &[]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let body = parse_json(&out);
    assert_eq!(body["command"], "refresh");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["status"], "agent_packet");
    assert_eq!(
        body["data"]["untrusted_conflict_paths"],
        json!(["file.txt"])
    );

    // Record an incident queue pause in the store; refresh should now avoid due to incident_open
    let db_path = repo.0.join(".supremal/supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .record_queue_pause("local/repo", "incident", 9_999_999_999_999)
        .unwrap();
    drop(store);

    let avoided = repo.sup(&repo.0, &["refresh"], &[]);
    assert_eq!(avoided.status.code(), Some(0), "{:?}", avoided.stderr);
    let avoided_body = parse_json(&avoided);
    assert_eq!(avoided_body["data"]["status"], "avoided");
    assert_eq!(avoided_body["data"]["reason"], "incident_open");
}

#[test]
fn suggest_order_reads_cached_rehearsals_from_store_and_reports_empty_next_steps() {
    let repo = TempRepo::new("suggest");
    assert_eq!(repo.sup(&repo.0, &["init"], &[]).status.code(), Some(0));

    // Empty store reports explicit next steps in text mode
    let empty_text = repo.sup(&repo.0, &["suggest", "order"], &[]);
    assert_eq!(empty_text.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&empty_text.stdout);
    assert!(
        stdout.contains("No rehearsal observations available."),
        "{stdout}"
    );
    assert!(stdout.contains("Next:"), "{stdout}");

    // Create two branches and run `sup rehearse --db .supremal/supremal.db`
    repo.git(&["checkout", "-b", "branch-a"]);
    fs::write(repo.0.join("a.txt"), "a\n").unwrap();
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "Add a"]);

    repo.git(&["checkout", "main"]);
    repo.git(&["checkout", "-b", "branch-b"]);
    fs::write(repo.0.join("b.txt"), "b\n").unwrap();
    repo.git(&["add", "b.txt"]);
    repo.git(&["commit", "-m", "Add b"]);

    let db_path = repo.0.join(".supremal/supremal.db");
    let rehearse = repo.sup(
        &repo.0,
        &["rehearse", "--db", db_path.to_str().unwrap(), "--json"],
        &[],
    );
    assert_eq!(rehearse.status.code(), Some(0), "{:?}", rehearse.stderr);

    // Now `sup suggest order` without --input reads cached rehearsals from SQLite
    let populated = repo.sup(&repo.0, &["suggest", "order", "--json"], &[]);
    assert_eq!(populated.status.code(), Some(0), "{:?}", populated.stderr);
    let body = parse_json(&populated);
    assert_eq!(body["ok"], true);
    let ordered = body["data"]["ordered"].as_array().unwrap();
    assert_eq!(ordered.len(), 2, "{body}");
}

#[test]
fn classify_and_result_explain_read_ci_evidence_from_store_and_flag_missing_evidence() {
    let repo = TempRepo::new("ci-store");
    assert_eq!(repo.sup(&repo.0, &["init"], &[]).status.code(), Some(0));

    // Empty store: classify reports unknown with next_step
    let empty_classify = repo.sup(&repo.0, &["classify", "--json"], &[]);
    assert_eq!(empty_classify.status.code(), Some(0));
    let c_body = parse_json(&empty_classify);
    assert_eq!(c_body["data"]["status"], "unknown");
    assert_eq!(c_body["data"]["reason"], "no_observations");
    assert!(
        c_body["data"]["next_step"]
            .as_str()
            .unwrap()
            .contains("--input")
    );

    // Empty store: result explain exits 2 (cannot-tell, never a pass)
    let empty_explain = repo.sup(&repo.0, &["result", "explain", "--json"], &[]);
    assert_eq!(empty_explain.status.code(), Some(2));
    let e_body = parse_json(&empty_explain);
    assert_eq!(e_body["data"]["status"], "cannot-tell");
    assert_eq!(e_body["data"]["reason"], "no_observations");

    // Empty store: result declare-inputs exits 2 with next step
    let empty_declare = repo.sup(&repo.0, &["result", "declare-inputs", "--json"], &[]);
    assert_eq!(empty_declare.status.code(), Some(2));
    let d_body = parse_json(&empty_declare);
    assert_eq!(d_body["data"]["reason"], "no_observations");

    // Record CI results matching HEAD tree & trunk commit in SQLite
    let head_commit = repo.git(&["rev-parse", "HEAD"]);
    let head_tree = repo.git(&["rev-parse", "HEAD^{tree}"]);
    let db_path = repo.0.join(".supremal/supremal.db");
    let store = SqliteStore::open(&db_path).unwrap();
    let scope = CiScope {
        provider: "github",
        instance: "github.com",
        repository: "local/repo",
    };
    store
        .append_ci_result(
            scope,
            &CiResult {
                binding: CheckBinding {
                    tree: Some(head_tree.clone()),
                    commit: Some(head_commit.clone()),
                    base: Some(head_commit.clone()),
                    check: Some("unit-tests".into()),
                    workflow_digest: Some("wf-1".into()),
                    environment: Some("linux".into()),
                    reporter: Some("runner-1".into()),
                },
                reporter_trust: ReporterTrust::Trusted,
                attempt: Some(1),
                conclusion: Some("failure".into()),
            },
        )
        .unwrap();
    store
        .append_ci_result(
            scope,
            &CiResult {
                binding: CheckBinding {
                    tree: Some(head_tree),
                    commit: Some(head_commit.clone()),
                    base: Some(head_commit),
                    check: Some("lint".into()),
                    workflow_digest: Some("wf-2".into()),
                    environment: Some("linux".into()),
                    reporter: Some("runner-1".into()),
                },
                reporter_trust: ReporterTrust::Trusted,
                attempt: Some(1),
                conclusion: Some("success".into()),
            },
        )
        .unwrap();
    drop(store);

    // classify without --input classifies recorded failure from SQLite
    let classified = repo.sup(&repo.0, &["classify", "--json"], &[]);
    assert_eq!(classified.status.code(), Some(0));
    let c_body = parse_json(&classified);
    assert_eq!(c_body["data"]["failures"].as_array().unwrap().len(), 1);
    assert_eq!(c_body["data"]["failures"][0]["check"], "unit-tests");

    // result explain without --input evaluates matching CI result against HEAD tree
    let explained = repo.sup(
        &repo.0,
        &["result", "explain", "--check", "lint", "--json"],
        &[],
    );
    assert_eq!(explained.status.code(), Some(0), "{:?}", explained.stdout);
    let e_body = parse_json(&explained);
    assert_eq!(e_body["data"]["status"], "applies");
    assert_eq!(e_body["data"]["verdict"], "pass");
}

#[test]
fn why_and_route_sim_read_local_store_and_never_open_hardcoded_fixture() {
    let repo = TempRepo::new("why-route");
    assert_eq!(repo.sup(&repo.0, &["init"], &[]).status.code(), Some(0));

    // Empty store: why prints explicit unknown status with next steps in text mode
    let empty_why = repo.sup(&repo.0, &["why", "pr-99"], &[]);
    assert_eq!(empty_why.status.code(), Some(0));
    let why_text = String::from_utf8_lossy(&empty_why.stdout);
    assert!(why_text.contains("data_missing_or_stale"), "{why_text}");
    assert!(why_text.contains("Next:"), "{why_text}");

    // Empty store: route-sim does NOT open fixtures/ordinality-2026-12-28/events.jsonl.gz
    let empty_route = repo.sup(&repo.0, &["route-sim", "--json"], &[]);
    assert_eq!(empty_route.status.code(), Some(0));
    let r_body = parse_json(&empty_route);
    assert_eq!(r_body["data"]["status"], "unknown");
    assert_eq!(r_body["data"]["reason"], "no_observations");
    assert_eq!(r_body["data"]["decisions"], json!([]));
    assert_eq!(r_body["data"]["recommendation"]["decision"], "Stop");

    // Seed routing events and a change observation into SQLite
    let db_path = repo.0.join(".supremal/supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    for (i, payload) in [
        r#"{"kind":"revision","number":7,"index":0,"committed_at":10}"#,
        r#"{"kind":"pr_check","number":7,"index":0,"sequence":1,"name":"Privacy & hygiene guard","conclusion":"SUCCESS","submitted_at":20,"started_at":30,"completed_at":70}"#,
    ]
    .iter()
    .enumerate()
    {
        store
            .append_observation(&ObservationInput {
                provider: "local".into(),
                instance: "local".into(),
                account: "dev".into(),
                native_id: format!("7-ev-{i}"),
                observed_at_ms: 1000 + i as i64,
                occurred_at_ms: 1000 + i as i64,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: (*payload).into(),
            })
            .unwrap();
    }
    drop(store);

    // route-sim without --events simulates the recorded job from SQLite
    let sim = repo.sup(&repo.0, &["route-sim", "--json"], &[]);
    assert_eq!(sim.status.code(), Some(0), "{:?}", sim.stderr);
    let sim_body = parse_json(&sim);
    assert_eq!(sim_body["data"]["recorded_placement"]["jobs"], 1);
    assert_eq!(sim_body["data"]["recorded_placement"]["wait_secs"], 10);
    assert_eq!(sim_body["data"]["recorded_placement"]["run_secs"], 40);

    // why without --events explains change #7 from SQLite observations
    let why_populated = repo.sup(&repo.0, &["why", "#7", "--json"], &[]);
    assert_eq!(
        why_populated.status.code(),
        Some(0),
        "{:?}",
        why_populated.stderr
    );
    let w_body = parse_json(&why_populated);
    assert_eq!(w_body["command"], "why");
    assert_eq!(w_body["ok"], true);
    assert_eq!(w_body["data"]["timeline"].as_array().unwrap().len(), 2);
}
