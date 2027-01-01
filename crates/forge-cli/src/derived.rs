use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_git::derived::DerivedMergeError;
use forge_git::{ManagedMirror, local_heads, resolve_commits};
use forge_server::mcp::{untrusted_value, untrusted_value_bounded};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const MAX_CLI_PATCH_BYTES: usize = 1024 * 1024;
static NEXT_PREVIEW_DIR: AtomicU64 = AtomicU64::new(0);

struct PreviewOptions<'a> {
    repo: &'a Path,
    trunk: Option<&'a str>,
    heads: Vec<&'a str>,
    data_dir: Option<&'a Path>,
    json: bool,
}

impl<'a> PreviewOptions<'a> {
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let mut options = Self {
            repo: Path::new("."),
            trunk: None,
            heads: Vec::new(),
            data_dir: None,
            json: false,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--repo" | "--trunk" | "--head" | "--data-dir" => {
                    let value = args
                        .next()
                        .filter(|v| !v.starts_with('-') && !v.is_empty())
                        .ok_or_else(|| format!("Missing value for {arg}"))?;
                    match arg {
                        "--repo" => options.repo = Path::new(value),
                        "--trunk" => options.trunk = Some(value),
                        "--head" => options.heads.push(value),
                        "--data-dir" => options.data_dir = Some(Path::new(value)),
                        _ => unreachable!(),
                    }
                }
                other => return Err(format!("Unsupported option {}", redact_secrets(other))),
            }
        }
        if options.heads.is_empty() {
            return Err("At least one --head revision is required".into());
        }
        Ok(options)
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> std::io::Result<Self> {
        let id = NEXT_PREVIEW_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("sup-derived-preview-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_flag = args.iter().any(|arg| arg == "--json");
    let Some((subcommand, rest)) = args.split_first() else {
        return usage(json_flag, "Missing subcommand");
    };
    if subcommand != "preview" {
        return usage(
            json_flag,
            &format!("Unknown derived subcommand: {}", redact_secrets(subcommand)),
        );
    }
    let options = match PreviewOptions::parse(rest) {
        Ok(options) => options,
        Err(error) => return usage(json_flag, &error),
    };
    run_preview(&options)
}

fn run_preview(options: &PreviewOptions<'_>) -> ExitCode {
    let untrusted_heads: Vec<Value> = options
        .heads
        .iter()
        .map(|h| untrusted_value("branch_name", h))
        .collect();

    let resolved = (|| -> Result<(String, Vec<String>), DerivedMergeError> {
        let trunk_ref = if let Some(trunk) = options.trunk {
            trunk
        } else {
            let branches = local_heads(options.repo, None)?;
            if branches.iter().any(|(name, _)| name == "refs/heads/main") {
                "refs/heads/main"
            } else {
                "HEAD"
            }
        };
        let mut revs = Vec::with_capacity(options.heads.len() + 1);
        revs.push(trunk_ref);
        revs.extend(options.heads.iter().copied());
        let mut commits = resolve_commits(options.repo, &revs)?.into_iter();
        let trunk_oid = commits.next().expect("trunk commit");
        let head_oids: Vec<String> = commits.collect();
        Ok((trunk_oid, head_oids))
    })();

    let (trunk_oid, head_oids) = match resolved {
        Ok(resolved) => resolved,
        Err(error) => return emit_error(options.json, None, &untrusted_heads, &error),
    };

    let temp_dir = if options.data_dir.is_none() {
        match TempDirGuard::new() {
            Ok(dir) => Some(dir),
            Err(error) => {
                let err = DerivedMergeError::from(error);
                return emit_error(options.json, Some(&trunk_oid), &untrusted_heads, &err);
            }
        }
    } else {
        None
    };

    let mirror_root = options
        .data_dir
        .unwrap_or_else(|| temp_dir.as_ref().expect("temp dir").path());
    let head_refs: Vec<&str> = head_oids.iter().map(String::as_str).collect();
    let result = ManagedMirror::ensure_from_local(mirror_root, "derived-preview", options.repo)
        .map_err(DerivedMergeError::from)
        .and_then(|mirror| mirror.resolve_derived_files(&trunk_oid, &head_refs));

    match result {
        Ok(None) => {
            if options.json {
                let data = json!({
                    "mode": "read_only",
                    "action_class": "A0",
                    "status": "clean_no_derived_changes",
                    "trunk": trunk_oid,
                    "heads": untrusted_heads,
                    "paths": [],
                    "patch": Value::Null,
                });
                emit_json("derived preview", true, &data.to_string());
            } else {
                println!(
                    "Derived preview (A0 read-only): clean_no_derived_changes (trunk {trunk_oid})."
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(Some(derived_patch)) => {
            let patch_text = String::from_utf8_lossy(&derived_patch.patch);
            if options.json {
                let data = json!({
                    "mode": "read_only",
                    "action_class": "A0",
                    "status": "patch_ready",
                    "trunk": derived_patch.trunk,
                    "heads": untrusted_heads,
                    "paths": derived_patch
                        .paths
                        .iter()
                        .map(|p| untrusted_value("file_path", p))
                        .collect::<Vec<_>>(),
                    "patch": untrusted_value_bounded("unified_diff", &patch_text, MAX_CLI_PATCH_BYTES),
                });
                emit_json("derived preview", true, &data.to_string());
            } else {
                let redacted_paths: Vec<String> = derived_patch
                    .paths
                    .iter()
                    .map(|p| redact_secrets(p))
                    .collect();
                println!(
                    "Derived preview (A0 read-only): patch_ready (trunk {}).",
                    derived_patch.trunk
                );
                println!("Affected paths: {}", redacted_paths.join(", "));
                print!("{}", redact_secrets(&patch_text));
            }
            ExitCode::from(EXIT_OK)
        }
        Err(
            ref error @ DerivedMergeError::Refused {
                ref path,
                ref violations,
            },
        ) => {
            if options.json {
                let data = json!({
                    "mode": "read_only",
                    "action_class": "A0",
                    "status": "refused",
                    "trunk": trunk_oid,
                    "heads": untrusted_heads,
                    "paths": [untrusted_value("file_path", path)],
                    "patch": Value::Null,
                    "violations": violations
                        .iter()
                        .map(|v| json!({
                            "key": untrusted_value("cap_key", &v.key.join(".")),
                            "allowed": v.allowed,
                            "proposed": v.proposed,
                        }))
                        .collect::<Vec<_>>(),
                    "detail": untrusted_value("error_detail", &error.to_string()),
                });
                emit_json("derived preview", false, &data.to_string());
            } else {
                eprintln!(
                    "Derived preview refused (A0 read-only) for {}:",
                    redact_secrets(path)
                );
                for v in violations {
                    eprintln!(
                        "  LooserCap {}: allowed={}, proposed={}",
                        redact_secrets(&v.key.join(".")),
                        v.allowed,
                        v.proposed
                    );
                }
            }
            ExitCode::from(EXIT_FAILED)
        }
        Err(error) => emit_error(options.json, Some(&trunk_oid), &untrusted_heads, &error),
    }
}

fn emit_error(
    json: bool,
    trunk: Option<&str>,
    untrusted_heads: &[Value],
    error: &DerivedMergeError,
) -> ExitCode {
    if json {
        let data = json!({
            "mode": "read_only",
            "action_class": "A0",
            "status": "error",
            "trunk": trunk,
            "heads": untrusted_heads,
            "paths": [],
            "patch": Value::Null,
            "detail": untrusted_value("error_detail", &error.to_string()),
        });
        emit_json("derived preview", false, &data.to_string());
    } else {
        eprintln!("{}", redact_secrets(&error.to_string()));
    }
    ExitCode::from(EXIT_FAILED)
}

fn usage(json: bool, message: &str) -> ExitCode {
    if json {
        let data = json!({
            "mode": "read_only",
            "action_class": "A0",
            "status": "error",
            "detail": untrusted_value("error_detail", message),
        });
        emit_json("derived preview", false, &data.to_string());
    } else {
        eprintln!("{message}");
        eprintln!(
            "Usage: sup derived preview [--repo PATH] [--trunk REF] --head REV [--head REV...] [--data-dir PATH] [--json]"
        );
    }
    ExitCode::from(EXIT_USAGE)
}
