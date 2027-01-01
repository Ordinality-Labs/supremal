//! Deterministic benchmark fixtures modeled on the Design §19 reference workload.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use forge_store::{DerivedRecord, ObservationInput, RecordKind, SqliteStore, sha256_hex};
use serde_json::json;

/// Deterministic SQLite fixture with seeded open changes.
pub struct SeededStore {
    pub db_path: PathBuf,
    pub open_changes: usize,
    pub store_bytes: u64,
}

/// Disk-size growth measurement for landed changes.
pub struct StoreGrowth {
    pub landed_changes: usize,
    pub initial_bytes: u64,
    pub final_bytes: u64,
    pub growth_bytes: u64,
    pub bytes_per_1000_landed: u64,
}

/// Deterministic bare Git repository for rehearsal benchmarks.
pub struct SeededGitRepo {
    pub repo_dir: PathBuf,
    pub trunk_oid: String,
    pub existing_heads: Vec<String>,
    pub candidate_head: String,
    pub base_commits: usize,
}

/// Seed a deterministic SQLite store with `open_changes` open changes covering all
/// eight Design §6 next-step decision rules.
pub fn seed_open_changes_store(db_path: &Path, open_changes: usize) -> Result<SeededStore, String> {
    let mut store = SqliteStore::open(db_path).map_err(|e| format!("open sqlite store: {e}"))?;
    let base_ts: i64 = 1_700_000_000_000;

    for idx in 1..=open_changes {
        let change_id = format!("pr-{idx:04}");
        let commit = format!("{idx:040x}");
        let payload = match idx % 8 {
            0 => json!({
                "change": change_id,
                "commit": commit,
                "data_missing_or_stale": true,
                "missing_source": "github_checks",
                "missing_since": "2027-01-01T00:00:00Z",
                "evidence_age_ms": 600_000,
            }),
            1 => json!({
                "change": change_id,
                "commit": commit,
                "own_check_failed_while_trunk_passes": true,
                "failing_job": "check (linux)",
                "failing_summary": "forge-core::next_step::tests::case failed",
                "repro_command": "cargo nextest run -p forge-core",
                "queued": true,
                "evidence_age_ms": 1_200,
            }),
            2 => json!({
                "change": change_id,
                "commit": commit,
                "conflicts_with_trunk": true,
                "trunk_conflict_paths": ["Cargo.toml", "crates/forge-core/src/lib.rs"],
                "trunk_conflict_landing": "landing-420",
                "evidence_age_ms": 2_400,
            }),
            3 => json!({
                "change": change_id,
                "commit": commit,
                "incident_open": true,
                "repairs_open_incident": true,
                "incident_id": "inc-2027-001",
                "queued": true,
                "evidence_age_ms": 900,
            }),
            4 => json!({
                "change": change_id,
                "commit": commit,
                "incident_open": true,
                "incident_id": "inc-2027-001",
                "queued": true,
                "evidence_age_ms": 1_100,
            }),
            5 => json!({
                "change": change_id,
                "commit": commit,
                "needs_decision": true,
                "decision_owner": "maintainer",
                "evidence_age_ms": 5_000,
            }),
            6 => json!({
                "change": change_id,
                "commit": commit,
                "conflicts_with_change_ahead": true,
                "blocking_change": format!("pr-{:04}", idx.saturating_sub(1).max(1)),
                "sibling_conflict_paths": ["docs/design.md"],
                "repair_needed_when": "after pr ahead lands",
                "queued": true,
                "evidence_age_ms": 1_800,
            }),
            _ => json!({
                "change": change_id,
                "commit": commit,
                "queued": true,
                "queue_position": idx as u32,
                "normal_duration_ms": 45_000,
                "evidence_age_ms": 500,
            }),
        }
        .to_string();

        let digest = sha256_hex(payload.as_bytes());
        store
            .append_observation(&ObservationInput {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "bench".to_owned(),
                native_id: format!("pr-{idx:04}"),
                observed_at_ms: base_ts + idx as i64,
                occurred_at_ms: base_ts + idx as i64,
                payload_digest: digest,
                payload,
            })
            .map_err(|e| format!("append observation {idx}: {e}"))?;
    }

    store
        .rebuild_views(1, |obs| {
            vec![DerivedRecord {
                kind: RecordKind::Change,
                id: obs.native_id.clone(),
                source_seq: obs.seq,
                payload: obs.payload.clone(),
            }]
        })
        .map_err(|e| format!("rebuild change views: {e}"))?;

    drop(store);
    let store_bytes = sqlite_total_bytes(db_path);
    Ok(SeededStore {
        db_path: db_path.to_path_buf(),
        open_changes,
        store_bytes,
    })
}

/// Measure SQLite store disk growth for `landed_count` landed changes (observations +
/// derived landing views) and project per 1,000 landed changes against the Design §19 ceiling.
pub fn measure_store_growth_per_1000(
    base_dir: &Path,
    landed_count: usize,
) -> Result<StoreGrowth, String> {
    let db_path = base_dir.join("store-growth.db");
    let mut store = SqliteStore::open(&db_path).map_err(|e| format!("open growth store: {e}"))?;
    let initial_bytes = sqlite_total_bytes(&db_path);
    let base_ts: i64 = 1_700_100_000_000;

    for idx in 1..=landed_count {
        let payload = json!({
            "landing_id": format!("landing-{idx:05}"),
            "change": format!("pr-{idx:05}"),
            "commit": format!("{idx:040x}"),
            "trunk_commit": format!("{:040x}", idx + 100_000),
            "checks_passed": ["fmt", "clippy", "nextest", "core-purity"],
            "duration_ms": 42_000 + (idx as u64 % 15_000),
            "landed_at_ms": base_ts + (idx as i64 * 60_000),
        })
        .to_string();
        let digest = sha256_hex(payload.as_bytes());
        store
            .append_observation(&ObservationInput {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "bench".to_owned(),
                native_id: format!("landing-{idx:05}"),
                observed_at_ms: base_ts + idx as i64,
                occurred_at_ms: base_ts + idx as i64,
                payload_digest: digest,
                payload,
            })
            .map_err(|e| format!("append landed observation {idx}: {e}"))?;
    }

    store
        .rebuild_views(1, |obs| {
            vec![DerivedRecord {
                kind: RecordKind::Landing,
                id: obs.native_id.clone(),
                source_seq: obs.seq,
                payload: obs.payload.clone(),
            }]
        })
        .map_err(|e| format!("rebuild landing views: {e}"))?;

    drop(store);
    let final_bytes = sqlite_total_bytes(&db_path);
    let growth_bytes = final_bytes.saturating_sub(initial_bytes);
    let bytes_per_1000_landed = if landed_count == 0 {
        0
    } else {
        growth_bytes
            .saturating_mul(1_000)
            .div_ceil(landed_count as u64)
    };

    Ok(StoreGrowth {
        landed_changes: landed_count,
        initial_bytes,
        final_bytes,
        growth_bytes,
        bytes_per_1000_landed,
    })
}

/// Sum the sizes of the SQLite database file plus its WAL and SHM sidecar files.
pub fn sqlite_total_bytes(db_path: &Path) -> u64 {
    let mut total = file_size(db_path);
    if let Some(name) = db_path.file_name().and_then(|n| n.to_str()) {
        total = total.saturating_add(file_size(&db_path.with_file_name(format!("{name}-wal"))));
        total = total.saturating_add(file_size(&db_path.with_file_name(format!("{name}-shm"))));
    }
    total
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Create a deterministic bare Git repository using `git fast-import` with `base_commits`
/// linear commits on `refs/heads/main`, `open_heads` open change branches, and one new
/// candidate branch to rehearse against them.
pub fn seed_git_rehearsal_repo(
    repo_dir: &Path,
    open_heads: usize,
    base_commits: usize,
) -> Result<SeededGitRepo, String> {
    fs::create_dir_all(repo_dir).map_err(|e| format!("create git repo dir: {e}"))?;
    let init = Command::new("git")
        .args(["init", "--bare", "--quiet"])
        .arg(repo_dir)
        .output()
        .map_err(|e| format!("spawn git init: {e}"))?;
    if !init.status.success() {
        return Err(format!(
            "git init --bare failed: {}",
            String::from_utf8_lossy(&init.stderr)
        ));
    }

    let mut stream = String::with_capacity(base_commits * 220 + open_heads * 320);
    let mut mark: usize = 1;
    let base_commits = base_commits.max(1);

    // Seed linear trunk history on refs/heads/main.
    for i in 1..=base_commits {
        let ts = 1_700_000_000 + i * 60;
        let _ = writeln!(stream, "commit refs/heads/main");
        let _ = writeln!(stream, "mark :{mark}");
        let _ = writeln!(
            stream,
            "committer Sup Bench <bench@ordinality.invalid> {ts} +0000"
        );
        let msg = format!("trunk commit {i}");
        let _ = writeln!(stream, "data {}", msg.len());
        let _ = writeln!(stream, "{msg}");
        if i > 1 {
            let _ = writeln!(stream, "from :{}", mark - 1);
        }
        let file_idx = i % 16;
        let body = format!("// trunk module {file_idx}\npub const REV: usize = {i};\n");
        let _ = writeln!(stream, "M 100644 inline src/module_{file_idx:02}.rs");
        let _ = writeln!(stream, "data {}", body.len());
        stream.push_str(&body);
        if i == 1 {
            let shared = "pub const SHARED_VERSION: usize = 1;\n";
            let _ = writeln!(stream, "M 100644 inline src/shared.rs");
            let _ = writeln!(stream, "data {}", shared.len());
            stream.push_str(shared);
        }
        mark += 1;
    }
    let trunk_mark = mark - 1;

    // Seed open change branches from trunk.
    for i in 1..=open_heads {
        let ts = 1_700_500_000 + i * 60;
        let _ = writeln!(stream, "commit refs/heads/change-{i:04}");
        let _ = writeln!(stream, "mark :{mark}");
        let _ = writeln!(
            stream,
            "committer Sup Bench <bench@ordinality.invalid> {ts} +0000"
        );
        let msg = format!("open change {i}");
        let _ = writeln!(stream, "data {}", msg.len());
        let _ = writeln!(stream, "{msg}");
        let _ = writeln!(stream, "from :{trunk_mark}");
        let body = format!("pub fn change_{i:04}() -> usize {{ {i} }}\n");
        let _ = writeln!(stream, "M 100644 inline src/changes/change_{i:04}.rs");
        let _ = writeln!(stream, "data {}", body.len());
        stream.push_str(&body);
        // Every 25th open change also edits src/shared.rs to create realistic pair conflicts.
        if i % 25 == 0 {
            let shared = format!("pub const SHARED_VERSION: usize = {};\n", i + 100);
            let _ = writeln!(stream, "M 100644 inline src/shared.rs");
            let _ = writeln!(stream, "data {}", shared.len());
            stream.push_str(&shared);
        }
        mark += 1;
    }

    // Seed one new candidate head branching from trunk that edits its own file and src/shared.rs.
    let ts = 1_700_900_000;
    let _ = writeln!(stream, "commit refs/heads/candidate-new");
    let _ = writeln!(stream, "mark :{mark}");
    let _ = writeln!(
        stream,
        "committer Sup Bench <bench@ordinality.invalid> {ts} +0000"
    );
    let msg = "candidate head for rehearsal";
    let _ = writeln!(stream, "data {}", msg.len());
    let _ = writeln!(stream, "{msg}");
    let _ = writeln!(stream, "from :{trunk_mark}");
    let cand_body = "pub fn candidate_new() -> usize { 9999 }\n";
    let _ = writeln!(stream, "M 100644 inline src/changes/candidate_new.rs");
    let _ = writeln!(stream, "data {}", cand_body.len());
    stream.push_str(cand_body);
    let cand_shared = "pub const SHARED_VERSION: usize = 9999;\n";
    let _ = writeln!(stream, "M 100644 inline src/shared.rs");
    let _ = writeln!(stream, "data {}", cand_shared.len());
    stream.push_str(cand_shared);
    stream.push_str("done\n");

    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(repo_dir)
        .args(["fast-import", "--quiet", "--done"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn git fast-import: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stream.as_bytes())
            .map_err(|e| format!("write git fast-import stream: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait git fast-import: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git fast-import failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let mut rev_names = Vec::with_capacity(open_heads + 2);
    rev_names.push("refs/heads/main".to_owned());
    for i in 1..=open_heads {
        rev_names.push(format!("refs/heads/change-{i:04}"));
    }
    rev_names.push("refs/heads/candidate-new".to_owned());
    let rev_refs: Vec<&str> = rev_names.iter().map(String::as_str).collect();
    let oids = forge_git::resolve_commits(repo_dir, &rev_refs)
        .map_err(|e| format!("resolve seeded git commits: {e}"))?;

    let trunk_oid = oids[0].clone();
    let existing_heads = oids[1..=open_heads].to_vec();
    let candidate_head = oids[open_heads + 1].clone();

    Ok(SeededGitRepo {
        repo_dir: repo_dir.to_path_buf(),
        trunk_oid,
        existing_heads,
        candidate_head,
        base_commits,
    })
}
