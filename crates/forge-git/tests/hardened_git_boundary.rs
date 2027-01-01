use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_git::{safe_git_command, safe_git_command_durable};

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-git-boundary-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn safe_git_command_and_durable_builder_apply_merged_hardening() {
    let args_of = |cmd: &Command| -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    let env_map = |cmd: &Command| -> BTreeMap<String, Option<String>> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect()
    };

    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let expected_flags = [
        format!("core.hooksPath={null}"),
        "core.fsmonitor=false".to_owned(),
        "core.untrackedCache=false".to_owned(),
        "core.autocrlf=false".to_owned(),
        "core.longpaths=true".to_owned(),
        "diff.external=".to_owned(),
        "diff.tool=".to_owned(),
        "merge.tool=".to_owned(),
        "filter.lfs.clean=".to_owned(),
        "filter.lfs.smudge=".to_owned(),
        "filter.lfs.process=".to_owned(),
        "submodule.recurse=false".to_owned(),
        "credential.helper=".to_owned(),
    ];

    let standard = safe_git_command(None, &["rev-parse", "HEAD"], None, false);
    let standard_args = args_of(&standard);
    for flag in &expected_flags {
        assert!(
            standard_args.contains(flag),
            "safe_git_command missing flag {flag}: {standard_args:?}"
        );
    }
    assert!(!standard_args.contains(&"core.fsync=all".to_owned()));
    assert!(!standard_args.contains(&"core.fsyncMethod=fsync".to_owned()));

    let standard_envs = env_map(&standard);
    assert_eq!(
        standard_envs.get("GIT_CONFIG_NOSYSTEM"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(
        standard_envs.get("GIT_CONFIG_GLOBAL"),
        Some(&Some(null.to_owned()))
    );
    assert_eq!(
        standard_envs.get("GIT_TERMINAL_PROMPT"),
        Some(&Some("0".to_owned()))
    );
    assert_eq!(
        standard_envs.get("GIT_NO_REPLACE_OBJECTS"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(
        standard_envs.get("GIT_NO_LAZY_FETCH"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(standard_envs.get("GIT_DIR"), Some(&None));
    assert_eq!(standard_envs.get("GIT_WORK_TREE"), Some(&None));
    assert_eq!(standard_envs.get("GH_TOKEN"), Some(&None));
    assert_eq!(standard_envs.get("GITHUB_TOKEN"), Some(&None));
    assert_eq!(standard_envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(standard_envs.get("SSH_ASKPASS"), Some(&None));

    let durable = safe_git_command_durable(None, &["bundle", "list-heads"]);
    let durable_args = args_of(&durable);
    for flag in &expected_flags {
        assert!(
            durable_args.contains(flag),
            "safe_git_command_durable missing flag {flag}: {durable_args:?}"
        );
    }
    let fsync_pos = durable_args
        .iter()
        .position(|arg| arg == "core.fsync=all")
        .expect("durable command must set core.fsync=all");
    let method_pos = durable_args
        .iter()
        .position(|arg| arg == "core.fsyncMethod=fsync")
        .expect("durable command must set core.fsyncMethod=fsync");
    let subcmd_pos = durable_args
        .iter()
        .position(|arg| arg == "bundle")
        .expect("subcommand must be present");
    assert!(
        fsync_pos < subcmd_pos && method_pos < subcmd_pos,
        "fsync -c flags must precede subcommand: {durable_args:?}"
    );

    let durable_envs = env_map(&durable);
    assert_eq!(
        durable_envs.get("GIT_NO_REPLACE_OBJECTS"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(
        durable_envs.get("GIT_NO_LAZY_FETCH"),
        Some(&Some("1".to_owned()))
    );
    assert_eq!(durable_envs.get("GH_TOKEN"), Some(&None));
    assert_eq!(durable_envs.get("GITHUB_TOKEN"), Some(&None));
    assert_eq!(durable_envs.get("GIT_ASKPASS"), Some(&None));
    assert_eq!(durable_envs.get("SSH_ASKPASS"), Some(&None));
}

#[test]
fn safe_git_command_scrubs_all_inherited_git_env_vars() {
    let temp = TempDir::new("env-scrub");
    let real_repo = temp.0.join("real.git");
    let decoy_repo = temp.0.join("decoy.git");

    for dir in [&real_repo, &decoy_repo] {
        let out = safe_git_command(
            None,
            &["init", "--bare", "--", &dir.to_string_lossy()],
            None,
            false,
        )
        .output()
        .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "safe_git_command_scrubs_all_inherited_git_env_vars_child",
            "--ignored",
        ])
        .env("SUP_TEST_REAL_REPO", &real_repo)
        .env("GIT_DIR", &decoy_repo)
        .env("GIT_WORK_TREE", &temp.0)
        .env("GIT_CONFIG_PARAMETERS", "'core.bare=false'")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.bare")
        .env("GIT_CONFIG_VALUE_0", "false")
        .env("GIT_INDEX_FILE", temp.0.join("nonexistent-index"))
        .env("git_custom_lower", "poison")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "child failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
}

#[test]
#[ignore = "child process helper for safe_git_command_scrubs_all_inherited_git_env_vars"]
fn safe_git_command_scrubs_all_inherited_git_env_vars_child() {
    let real_repo = PathBuf::from(std::env::var_os("SUP_TEST_REAL_REPO").unwrap());

    for mut cmd in [
        safe_git_command(
            Some(&real_repo),
            &["rev-parse", "--is-bare-repository"],
            None,
            false,
        ),
        safe_git_command_durable(Some(&real_repo), &["rev-parse", "--is-bare-repository"]),
    ] {
        let envs: BTreeMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_INDEX_FILE",
        ] {
            assert_eq!(envs.get(key), Some(&None), "expected {key} to be scrubbed");
        }
        assert!(
            envs.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("git_custom_lower") && v.is_none()),
            "expected lowercase git_* variable to be scrubbed"
        );

        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "git failed under poisoned env: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "true");
    }
}

#[test]
fn workspace_production_sources_outside_forge_git_do_not_invoke_raw_git() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/forge-git must be two levels under workspace root");
    let crates_dir = workspace_root.join("crates");
    let mut violations = Vec::new();

    for entry in fs::read_dir(&crates_dir).unwrap() {
        let entry = entry.unwrap();
        let crate_path = entry.path();
        if !crate_path.is_dir() {
            continue;
        }
        if crate_path.file_name().and_then(|n| n.to_str()) == Some("forge-git") {
            continue;
        }
        let src_dir = crate_path.join("src");
        if src_dir.is_dir() {
            scan_production_dir(workspace_root, &src_dir, &mut violations);
        }
    }

    assert!(
        violations.is_empty(),
        "Production source files outside crates/forge-git must use forge_git::safe_git_command* instead of Command::new(\"git\"):\n{}",
        violations.join("\n")
    );
}

fn scan_production_dir(workspace_root: &Path, dir: &Path, violations: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("tests") {
                continue;
            }
            scan_production_dir(workspace_root, &path, violations);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
                continue;
            }
            let content = fs::read_to_string(&path).unwrap();
            let stripped = strip_comments_and_cfg_test(&content);
            for (line_no, line) in stripped.lines().enumerate() {
                if contains_raw_git_command(line) {
                    let rel = path.strip_prefix(workspace_root).unwrap_or(&path);
                    violations.push(format!(
                        "{}:{}: {}",
                        rel.display(),
                        line_no + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
}

fn contains_raw_git_command(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("Command::new(\"git\")")
}

/// Remove Rust comments and `#[cfg(test)]` blocks while preserving line numbers.
fn strip_comments_and_cfg_test(source: &str) -> String {
    let without_comments = strip_comments(source);
    let mut out = String::with_capacity(without_comments.len());
    let lines: Vec<&str> = without_comments.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed == "#[cfg(test)]" || trimmed.starts_with("#[cfg(test)] ") {
            // Preserve newline and skip the annotated item (either `{ ... }` block or `;`).
            out.push('\n');
            i += 1;
            let mut brace_depth: usize = 0;
            let mut seen_brace = false;
            while i < lines.len() {
                let l = lines[i];
                out.push('\n');
                for ch in l.chars() {
                    if ch == '{' {
                        brace_depth += 1;
                        seen_brace = true;
                    } else if ch == '}' {
                        brace_depth = brace_depth.saturating_sub(1);
                    }
                }
                i += 1;
                if seen_brace && brace_depth == 0 {
                    break;
                }
                if !seen_brace && l.contains(';') {
                    break;
                }
            }
            continue;
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }
    out
}

fn strip_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    let mut block_depth: usize = 0;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if in_string {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            if ch == '\\' && i + 1 < bytes.len() {
                i += 1;
                let escaped = source[i..].chars().next().unwrap();
                out.push(escaped);
                i += escaped.len_utf8();
            } else {
                if ch == '"' {
                    in_string = false;
                }
                i += ch.len_utf8();
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }

        let ch = source[i..].chars().next().unwrap();
        if ch == '"' {
            in_string = true;
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}
