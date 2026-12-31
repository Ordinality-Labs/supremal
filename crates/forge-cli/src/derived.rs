use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::derived::DerivedRuleKind;
use forge_git::ManagedMirror;
use forge_git::derived::DerivedMergeError;
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

static NEXT_PREVIEW_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> std::io::Result<Self> {
        let id = NEXT_PREVIEW_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("supremal-cli-derived-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn usage() -> ExitCode {
    eprintln!("Usage: sup derived preview [--repo PATH] [--trunk REF] <HEAD>... [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(json: bool, repo: Option<&str>, trunk: Option<&str>, heads: &[&str]) -> ExitCode {
    if heads.is_empty() {
        return usage();
    }
    let repo_path = repo.unwrap_or(".");
    let trunk_ref = trunk.unwrap_or("main");

    if !Path::new(repo_path).exists() {
        return unreadable(json, "repository path does not exist");
    }

    let Ok(temp_dir) = TempDirGuard::new() else {
        return unreadable(json, "cannot create scratch directory for preview");
    };

    let mirror = match ManagedMirror::ensure_from_local(&temp_dir.0, "preview", repo_path) {
        Ok(mirror) => mirror,
        Err(err) => {
            return unreadable(
                json,
                &format!(
                    "cannot open repository: {}",
                    redact_secrets(&err.to_string())
                ),
            );
        }
    };

    let config = match mirror.load_derived_config(trunk_ref) {
        Ok(config) => config,
        Err(err) => return refused(json, &err),
    };

    match mirror.resolve_derived_files(trunk_ref, heads) {
        Ok(Some(patch)) => {
            let matched_rules: Vec<Value> = patch
                .paths
                .iter()
                .map(|path| {
                    let rule = config.rule_for(path).map_or("unknown", |r| match r.kind {
                        DerivedRuleKind::AddDifferences => "add_differences",
                        DerivedRuleKind::Regenerate => "regenerate",
                    });
                    json!({
                        "path": path,
                        "rule": rule,
                    })
                })
                .collect();
            let patch_text = redact_secrets(&String::from_utf8_lossy(&patch.patch));
            if json {
                let data = json!({
                    "read_only": true,
                    "status": "resolved",
                    "trunk": patch.trunk,
                    "matched_rules": matched_rules,
                    "paths": patch.paths,
                    "patch": patch_text,
                });
                emit_json("derived preview", true, &data.to_string());
            } else {
                println!(
                    "Derived preview (read-only): resolved {} file(s) against {}.",
                    patch.paths.len(),
                    patch.trunk
                );
                for entry in &matched_rules {
                    println!(
                        "  rule: {} ({})",
                        entry["path"].as_str().unwrap_or(""),
                        entry["rule"].as_str().unwrap_or("unknown")
                    );
                }
                println!("{patch_text}");
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(None) => {
            if json {
                let data = json!({
                    "read_only": true,
                    "status": "no_changes",
                    "trunk": redact_secrets(trunk_ref),
                    "matched_rules": [],
                    "paths": [],
                    "patch": Value::Null,
                });
                emit_json("derived preview", true, &data.to_string());
            } else {
                println!("Derived preview (read-only): no derived-file changes needed.");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => refused(json, &err),
    }
}

fn refused(json: bool, err: &DerivedMergeError) -> ExitCode {
    let (reason_code, path, violations) = match err {
        DerivedMergeError::Refused { path, violations } => (
            "loosened_limit",
            Some(path.as_str()),
            violations
                .iter()
                .map(|v| {
                    json!({
                        "key": v.key,
                        "allowed": v.allowed,
                        "proposed": v.proposed,
                    })
                })
                .collect::<Vec<_>>(),
        ),
        DerivedMergeError::UnconfiguredConflict { path } => {
            ("unconfigured_conflict", Some(path.as_str()), Vec::new())
        }
        DerivedMergeError::InvalidBudget { path, .. } => {
            ("invalid_budget", Some(path.as_str()), Vec::new())
        }
        DerivedMergeError::InvalidConfig(_) => ("invalid_config", None, Vec::new()),
        DerivedMergeError::InvalidTable { path, .. } => {
            ("invalid_table", Some(path.as_str()), Vec::new())
        }
        DerivedMergeError::UnsupportedConflict { .. } => ("unsupported_conflict", None, Vec::new()),
        DerivedMergeError::UnsafeCandidate { .. } => ("unsafe_candidate", None, Vec::new()),
        DerivedMergeError::GeneratorFailed { path, .. } => {
            ("generator_failed", Some(path.as_str()), Vec::new())
        }
        DerivedMergeError::CheckFailed { path, .. } => {
            ("check_failed", Some(path.as_str()), Vec::new())
        }
        DerivedMergeError::Git(_) => ("git_error", None, Vec::new()),
    };
    let message = redact_secrets(&err.to_string());

    if json {
        let data = json!({
            "read_only": true,
            "status": "refused",
            "reason_code": reason_code,
            "path": path,
            "message": message,
            "violations": violations,
        });
        emit_json("derived preview", false, &data.to_string());
    } else {
        eprintln!("Derived preview refused ({reason_code}): {message}");
    }
    ExitCode::from(EXIT_FAILED)
}

fn unreadable(json: bool, message: &str) -> ExitCode {
    if json {
        emit_json(
            "derived preview",
            false,
            &json!({
                "read_only": true,
                "status": "unreadable",
                "error": message,
            })
            .to_string(),
        );
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}
