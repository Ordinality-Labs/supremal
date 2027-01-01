use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::GzDecoder;
use forge_core::derived::{
    DerivedRuleKind, LooserCap, NumericTable, add_differences, check_looseness,
};
use forge_core::rehearsal::{
    ConflictEdge, ConflictGraph, DEFAULT_SMALL_CHANGE_THRESHOLD, RehearsalChange, RehearsalConfig,
    RehearsalStatus, advise_rehearsal,
};
use forge_git::ManagedMirror;
use forge_git::derived::{DerivedMergeError, load_derived_config};
use serde_json::{Value, json};

const BASELINE: &str = "scripts/file-size-ratchet-baseline.json";
const CHECK: &str = r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
limit = data["max_lines"]
counts = {
    p.name: len(p.read_text().splitlines())
    for p in tree.glob("*.txt")
}
assert data["allowlist"] == {p: n for p, n in counts.items() if n > limit}, data
"#;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn python() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
        {
            return candidate;
        }
    }
    panic!("python3 or python is required for derived-file tests")
}

struct ReplayRepo {
    root: PathBuf,
    source: PathBuf,
    data: PathBuf,
}

impl ReplayRepo {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "sup-recorded-derived-replay-{}-{id}",
            std::process::id()
        ));
        let source = root.join("source");
        let data = root.join("data");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&data).unwrap();
        let repo = Self { root, source, data };
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Supremal Test"]);
        repo.git(&["config", "user.email", "test@example.invalid"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(&self.source)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let full = self.source.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn write_ratchet_config(&self, generator: Option<Vec<Value>>) {
        let mut entry = json!({
            "path": BASELINE,
            "rule": if generator.is_some() { "regenerate" } else { "add_differences" },
            "format": "file_size_ratchet",
            "check": [python(), "{tool}/check.py", "{tree}", "{path}"],
        });
        if let Some(generator_cmd) = generator {
            entry["generate"] = Value::Array(generator_cmd);
        }
        self.write(
            ".supremal.json",
            serde_json::to_string_pretty(&json!({ "derived_files": [entry] })).unwrap(),
        );
    }

    fn write_baseline(&self, allowlist: &BTreeMap<String, usize>) {
        let body = json!({
            "max_lines": 800,
            "allowlist": allowlist,
            "test_allowlist": {},
            "inline_test_allowlist": {},
        });
        self.write(
            BASELINE,
            format!("{}\n", serde_json::to_string_pretty(&body).unwrap()),
        );
    }

    fn mirror(&self) -> ManagedMirror {
        ManagedMirror::ensure_from_local(&self.data, "recorded-replay", &self.source).unwrap()
    }
}

impl Drop for ReplayRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn mirror_refs(mirror: &ManagedMirror) -> String {
    let out = Command::new("git")
        .current_dir(mirror.mirror_dir())
        .args(["for-each-ref"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

fn fixture_events() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let file = File::open(&path).expect("recorded fixture events.jsonl.gz");
    let reader = BufReader::new(GzDecoder::new(file));
    reader
        .lines()
        .filter_map(|line| {
            let line = line.unwrap();
            if !line.contains("\"conflict_replay\"") && !line.contains("\"pairwise_conflict\"") {
                return None;
            }
            Some(serde_json::from_str::<Value>(&line).unwrap())
        })
        .collect()
}

fn string_paths(event: &Value) -> Vec<String> {
    event["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn lines_file(count: usize, prefix: &str) -> String {
    (0..count)
        .map(|i| format!("{prefix}-{i}\n"))
        .collect::<String>()
}

fn baseline_conflict_replays(events: &[Value]) -> Vec<&Value> {
    events
        .iter()
        .filter(|e| e["kind"].as_str() == Some("conflict_replay") && string_paths(e) == [BASELINE])
        .collect()
}

fn replay_git_managed_mirror_slice(start: usize, end: usize) {
    let events = fixture_events();
    let baseline_replays = baseline_conflict_replays(&events);
    assert_eq!(baseline_replays.len(), 13);

    let repo = ReplayRepo::new();
    repo.write("check.py", CHECK);
    repo.write_ratchet_config(None);
    let base_text = lines_file(900, "base");
    repo.write("ratchet.txt", &base_text);
    repo.write_baseline(&BTreeMap::from([("ratchet.txt".into(), 900)]));
    let trunk_oid = repo.commit("base trunk with ratchet config");

    let mut pairs = Vec::with_capacity(end - start);
    for (offset, event) in baseline_replays[start..end].iter().enumerate() {
        let idx = start + offset;
        let pr = event["number"].as_u64().unwrap();
        let breaker = event["breaker_pr"].as_u64().unwrap();
        let pr_delta = (idx % 3) + 1;
        let breaker_delta = 1;

        let pr_branch = format!("replay-{idx}-pr-{pr}");
        let breaker_branch = format!("replay-{idx}-breaker-{breaker}");
        repo.git(&["switch", "-c", &pr_branch, "main"]);
        let pr_prefix: String = (0..pr_delta).map(|i| format!("pr-{pr}-{i}\n")).collect();
        repo.write("ratchet.txt", format!("{pr_prefix}{base_text}"));
        repo.write_baseline(&BTreeMap::from([("ratchet.txt".into(), 900 + pr_delta)]));
        repo.commit(&format!("PR #{pr}"));

        repo.git(&["switch", "-c", &breaker_branch, "main"]);
        repo.write("ratchet.txt", format!("{base_text}breaker-{breaker}\n"));
        repo.write_baseline(&BTreeMap::from([(
            "ratchet.txt".into(),
            900 + breaker_delta,
        )]));
        repo.commit(&format!("Breaker PR #{breaker}"));

        pairs.push((pr_branch, breaker_branch, pr_delta + breaker_delta));
    }

    repo.git(&["switch", "main"]);
    let mirror = repo.mirror();
    let refs_before = mirror_refs(&mirror);
    for (pr_branch, breaker_branch, total_delta) in &pairs {
        let forward = mirror
            .resolve_derived_files(&trunk_oid, &[pr_branch.as_str(), breaker_branch.as_str()])
            .unwrap()
            .expect("derived patch expected");
        let reverse = mirror
            .resolve_derived_files(&trunk_oid, &[breaker_branch.as_str(), pr_branch.as_str()])
            .unwrap()
            .expect("derived patch expected");
        assert_eq!(forward, reverse);
        assert_eq!(forward.trunk, trunk_oid);
        assert_eq!(forward.paths, vec![BASELINE]);
        let expected_cap = format!("\"ratchet.txt\": {}", 900 + total_delta);
        assert!(
            String::from_utf8_lossy(&forward.patch).contains(&expected_cap),
            "patch missing {expected_cap}"
        );
        assert_eq!(mirror_refs(&mirror), refs_before);
    }
}

#[test]
fn replays_all_recorded_pairwise_conflicts_through_rehearsal() {
    let events = fixture_events();

    let mut conflict_replays = Vec::new();
    let mut pairwise_conflicts = Vec::new();
    for event in &events {
        match event["kind"].as_str() {
            Some("conflict_replay") => conflict_replays.push(event),
            Some("pairwise_conflict") => pairwise_conflicts.push(event),
            _ => {}
        }
    }

    assert_eq!(conflict_replays.len(), 96);
    assert_eq!(pairwise_conflicts.len(), 315);

    let baseline_replays = baseline_conflict_replays(&events);
    let baseline_prs: Vec<u64> = baseline_replays
        .iter()
        .map(|e| e["number"].as_u64().unwrap())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(baseline_replays.len(), 13);
    assert_eq!(baseline_prs, vec![3337, 3956, 4030, 4379, 4421, 4485]);

    let baseline_pairs: Vec<&Value> = pairwise_conflicts
        .iter()
        .copied()
        .filter(|e| string_paths(e) == [BASELINE])
        .collect();
    assert_eq!(baseline_pairs.len(), 157);

    // Load .supremal.json from a pinned trusted trunk commit via load_derived_config
    // and feed all 315 recorded pairwise_conflict edges through RehearsalConfig::from_derived_config
    // + advise_rehearsal.
    let repo = ReplayRepo::new();
    repo.write("check.py", CHECK);
    repo.write_ratchet_config(None);
    let base_text = lines_file(900, "base");
    repo.write("ratchet.txt", &base_text);
    repo.write_baseline(&BTreeMap::from([("ratchet.txt".into(), 900)]));
    let trunk_oid = repo.commit("base trunk with ratchet config");

    let derived_config = load_derived_config(&repo.source, &trunk_oid).unwrap();
    assert_eq!(derived_config.files.len(), 1);
    assert_eq!(derived_config.files[0].path, BASELINE);
    assert_eq!(
        derived_config.files[0].kind,
        DerivedRuleKind::AddDifferences
    );

    let rehearsal_config =
        RehearsalConfig::from_derived_config(&derived_config, DEFAULT_SMALL_CHANGE_THRESHOLD);

    let mut pr_ids = BTreeSet::new();
    let mut edges = Vec::with_capacity(pairwise_conflicts.len());
    let mut expected_derived_pairs = BTreeSet::new();
    for row in &pairwise_conflicts {
        let a = format!("pr-{}", row["pr_a"].as_u64().unwrap());
        let b = format!("pr-{}", row["pr_b"].as_u64().unwrap());
        let paths = string_paths(row);
        if paths == [BASELINE] {
            let key = if a < b {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            };
            expected_derived_pairs.insert(key);
        }
        pr_ids.insert(a.clone());
        pr_ids.insert(b.clone());
        edges.push(ConflictEdge {
            change_a: a,
            change_b: b,
            paths,
            derived_rule: None,
            whole_tree_check: None,
        });
    }
    let changes: Vec<RehearsalChange> = pr_ids
        .into_iter()
        .map(|id| RehearsalChange {
            id,
            agent: None,
            diff_size: 10,
            status: RehearsalStatus::Rehearsed,
        })
        .collect();
    let graph = ConflictGraph::new(edges);
    let advice = advise_rehearsal(&changes, &graph, &rehearsal_config);

    // Every canonical undirected baseline-only pairwise conflict edge gets a derived-file suggestion.
    assert_eq!(
        advice.derived_file_suggestions.len(),
        expected_derived_pairs.len()
    );
    assert_eq!(advice.derived_file_suggestions.len(), 157);
    for suggestion in &advice.derived_file_suggestions {
        assert!(suggestion.advisory);
        assert_eq!(suggestion.paths, vec![BASELINE]);
        assert_eq!(suggestion.rules, vec!["add_differences"]);
    }
}

#[test]
fn replays_all_recorded_baseline_conflict_replays_through_derived_core() {
    let events = fixture_events();
    let baseline_replays = baseline_conflict_replays(&events);
    assert_eq!(baseline_replays.len(), 13);

    for (idx, _event) in baseline_replays.iter().enumerate() {
        let pr_delta = (idx % 3) + 1;
        let breaker_delta = 1;

        let trunk_table = NumericTable::from([("ratchet.txt", 900_u64)]);
        let pr_head_table = NumericTable::from([("ratchet.txt", 900 + pr_delta as u64)]);
        let breaker_head_table = NumericTable::from([("ratchet.txt", 900 + breaker_delta as u64)]);
        let expected_budget =
            NumericTable::from([("ratchet.txt", 900 + (pr_delta + breaker_delta) as u64)]);
        let forward_budget = add_differences(
            &trunk_table,
            &[
                (&trunk_table, &pr_head_table),
                (&trunk_table, &breaker_head_table),
            ],
        )
        .unwrap();
        let reverse_budget = add_differences(
            &trunk_table,
            &[
                (&trunk_table, &breaker_head_table),
                (&trunk_table, &pr_head_table),
            ],
        )
        .unwrap();
        assert_eq!(forward_budget, expected_budget);
        assert_eq!(reverse_budget, expected_budget);
        assert_eq!(check_looseness(&forward_budget, &expected_budget), Ok(()));

        let looser =
            NumericTable::from([("ratchet.txt", 900 + (pr_delta + breaker_delta) as u64 + 1)]);
        assert_eq!(
            check_looseness(&forward_budget, &looser),
            Err(vec![LooserCap {
                key: "ratchet.txt",
                allowed: 900 + (pr_delta + breaker_delta) as u64,
                proposed: 900 + (pr_delta + breaker_delta) as u64 + 1,
            }])
        );
    }
}

#[test]
fn replays_recorded_baseline_conflicts_batch_1_through_managed_mirror() {
    replay_git_managed_mirror_slice(0, 3);
}

#[test]
fn replays_recorded_baseline_conflicts_batch_2_through_managed_mirror() {
    replay_git_managed_mirror_slice(3, 6);
}

#[test]
fn replays_recorded_baseline_conflicts_batch_3_through_managed_mirror() {
    replay_git_managed_mirror_slice(6, 9);
}

#[test]
fn replays_recorded_baseline_conflicts_batch_4_through_managed_mirror() {
    replay_git_managed_mirror_slice(9, 11);
}

#[test]
fn replays_recorded_baseline_conflicts_batch_5_through_managed_mirror() {
    replay_git_managed_mirror_slice(11, 13);
}

#[test]
fn refuses_looser_cap_during_recorded_derived_replay() {
    let base_text = lines_file(900, "base");
    let refuse_repo = ReplayRepo::new();
    refuse_repo.write("check.py", CHECK);
    refuse_repo.write(
        "loosen.py",
        r#"
import json
print(json.dumps({"max_lines": 800, "allowlist": {"ratchet.txt": 9999}, "test_allowlist": {}, "inline_test_allowlist": {}}))
"#,
    );
    refuse_repo.write_ratchet_config(Some(vec![json!(python()), json!("{tool}/loosen.py")]));
    refuse_repo.write("ratchet.txt", &base_text);
    refuse_repo.write_baseline(&BTreeMap::from([("ratchet.txt".into(), 900)]));
    let refuse_trunk = refuse_repo.commit("base");
    refuse_repo.git(&["switch", "-c", "pr-3337"]);
    refuse_repo.write("ratchet.txt", format!("added\n{base_text}"));
    refuse_repo.write_baseline(&BTreeMap::from([("ratchet.txt".into(), 901)]));
    refuse_repo.commit("pr-3337");
    refuse_repo.git(&["switch", "main"]);

    let mirror = refuse_repo.mirror();
    let refs_before = mirror_refs(&mirror);
    let err = mirror
        .resolve_derived_files(&refuse_trunk, &["pr-3337"])
        .unwrap_err();
    match err {
        DerivedMergeError::Refused { path, violations } => {
            assert_eq!(path, BASELINE);
            assert_eq!(
                violations,
                vec![LooserCap {
                    key: vec!["allowlist".into(), "ratchet.txt".into()],
                    allowed: 901,
                    proposed: 9999,
                }]
            );
        }
        other => panic!("expected Refused, got {other:?}"),
    }
    assert_eq!(mirror_refs(&mirror), refs_before);
}
