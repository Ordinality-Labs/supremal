use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static NEXT: AtomicU64 = AtomicU64::new(0);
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
    panic!("python3 or python is required for derived CLI tests")
}

struct DerivedRepo(PathBuf);

impl DerivedRepo {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-cli-derived-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let repo = Self(dir);
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Test"]);
        repo.git(&["config", "user.email", "test@example.invalid"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn baseline(&self, lines: usize) {
        let body = json!({
            "max_lines": 800,
            "allowlist": { "large.txt": lines },
            "test_allowlist": {},
            "inline_test_allowlist": {},
        });
        self.write(
            BASELINE,
            format!("{}\n", serde_json::to_string_pretty(&body).unwrap()),
        );
    }

    fn refs(&self) -> String {
        self.git(&["for-each-ref"])
    }
}

impl Drop for DerivedRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn large_file() -> String {
    (0..1000).map(|i| format!("line-{i}\n")).collect()
}

#[test]
fn derived_preview_returns_a0_patch_without_mutating_refs() {
    let repo = DerivedRepo::new();
    let base = large_file();
    repo.write("large.txt", &base);
    repo.write("check.py", CHECK);
    repo.write(
        ".supremal.json",
        serde_json::to_string_pretty(&json!({
            "derived_files": [{
                "path": BASELINE,
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": [python(), "{tool}/check.py", "{tree}", "{path}"]
            }]
        }))
        .unwrap(),
    );
    repo.baseline(1000);
    let trunk = repo.commit("base");

    repo.git(&["switch", "-c", "left"]);
    repo.write("large.txt", format!("left-1\nleft-2\n{base}"));
    repo.baseline(1002);
    repo.commit("left");

    repo.git(&["switch", "-c", "right", "main"]);
    repo.write("large.txt", format!("{base}right-1\n"));
    repo.baseline(1001);
    repo.commit("right");

    repo.git(&["switch", "main"]);
    let refs_before = repo.refs();
    let data_dir = repo.0.join("mirror-data");

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "derived",
            "preview",
            "--repo",
            repo.0.to_str().unwrap(),
            "--trunk",
            "main",
            "--head",
            "left",
            "--head",
            "right",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["schema"], "ordinality.forge.v1");
    assert_eq!(envelope["command"], "derived preview");
    assert_eq!(envelope["ok"], true);
    let data = &envelope["data"];
    assert_eq!(data["mode"], "read_only");
    assert_eq!(data["action_class"], "A0");
    assert_eq!(data["status"], "patch_ready");
    assert_eq!(data["trunk"], trunk);
    assert_eq!(data["paths"][0]["trust"], "untrusted");
    assert_eq!(data["paths"][0]["source"], "file_path");
    assert_eq!(data["paths"][0]["text"], BASELINE);
    assert_eq!(data["patch"]["trust"], "untrusted");
    assert_eq!(data["patch"]["source"], "unified_diff");
    let diff_text = data["patch"]["text"].as_str().unwrap();
    assert!(diff_text.contains("\"large.txt\": 1003"), "{diff_text}");
    assert_eq!(repo.refs(), refs_before);

    // Also verify plain-text output.
    let text_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "derived",
            "preview",
            "--repo",
            repo.0.to_str().unwrap(),
            "--trunk",
            "main",
            "--head",
            "left",
            "--head",
            "right",
        ])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("patch_ready"));
    assert!(stdout.contains(BASELINE));
    assert!(stdout.contains("\"large.txt\": 1003"));
    assert_eq!(repo.refs(), refs_before);

    // Also verify clean_no_derived_changes when head equals trunk.
    let clean_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "derived",
            "preview",
            "--repo",
            repo.0.to_str().unwrap(),
            "--trunk",
            "main",
            "--head",
            "main",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_env: Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_env["ok"], true);
    assert_eq!(clean_env["data"]["status"], "clean_no_derived_changes");
}

#[test]
fn derived_preview_refuses_looser_cap_with_structured_violations_and_nonzero_exit() {
    let repo = DerivedRepo::new();
    let base = large_file();
    repo.write("large.txt", &base);
    repo.write("check.py", CHECK);
    repo.write(
        "loosen.py",
        r#"
import json
print(json.dumps({"max_lines": 800, "allowlist": {"large.txt": 1500}, "test_allowlist": {}, "inline_test_allowlist": {}}))
"#,
    );
    repo.write(
        ".supremal.json",
        serde_json::to_string_pretty(&json!({
            "derived_files": [{
                "path": BASELINE,
                "rule": "regenerate",
                "format": "file_size_ratchet",
                "generate": [python(), "{tool}/loosen.py"],
                "check": [python(), "{tool}/check.py", "{tree}", "{path}"]
            }]
        }))
        .unwrap(),
    );
    repo.baseline(1000);
    repo.commit("base");

    repo.git(&["switch", "-c", "change"]);
    repo.write("large.txt", format!("added\n{base}"));
    repo.baseline(1001);
    repo.commit("change");
    repo.git(&["switch", "main"]);

    let refs_before = repo.refs();
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "derived",
            "preview",
            "--repo",
            repo.0.to_str().unwrap(),
            "--trunk",
            "main",
            "--head",
            "change",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["schema"], "ordinality.forge.v1");
    assert_eq!(envelope["command"], "derived preview");
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["data"]["mode"], "read_only");
    assert_eq!(envelope["data"]["action_class"], "A0");
    assert_eq!(envelope["data"]["status"], "refused");
    assert_eq!(
        envelope["data"]["violations"][0]["key"]["text"],
        "allowlist.large.txt"
    );
    assert_eq!(envelope["data"]["violations"][0]["allowed"], 1001);
    assert_eq!(envelope["data"]["violations"][0]["proposed"], 1500);
    assert_eq!(repo.refs(), refs_before);
}
