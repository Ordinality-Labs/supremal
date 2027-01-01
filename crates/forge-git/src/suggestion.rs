//! Preview and confirmed local application of fenced review code suggestions.

use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::{GitError, safe_git_command, validate_safe_rev};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestionRequest {
    pub path: String,
    pub expected_revision: String,
    pub start_line: u32,
    pub end_line: u32,
    pub replacement: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestionPreview {
    pub path: String,
    pub revision: String,
    pub start_line: u32,
    pub end_line: u32,
    pub original_lines: Vec<String>,
    pub replacement_lines: Vec<String>,
    pub unified_diff: String,
}

/// Validate revision freshness and build a patch preview without modifying the worktree.
pub fn preview_local_suggestion(
    repo: &Path,
    request: &SuggestionRequest,
) -> Result<SuggestionPreview, GitError> {
    let resolved = resolve_and_validate(repo, request)?;
    Ok(resolved.preview)
}

/// Validate revision freshness and apply the suggestion to the local worktree
/// only when `confirmed` is explicitly true.
pub fn apply_local_suggestion(
    repo: &Path,
    request: &SuggestionRequest,
    confirmed: bool,
) -> Result<SuggestionPreview, GitError> {
    if !confirmed {
        return Err(GitError::InvalidArg(
            "explicit user confirmation is required before modifying the local worktree".into(),
        ));
    }
    let resolved = resolve_and_validate(repo, request)?;
    fs::write(&resolved.target_path, resolved.updated_content)?;
    Ok(resolved.preview)
}

struct ResolvedSuggestion {
    target_path: PathBuf,
    updated_content: String,
    preview: SuggestionPreview,
}

fn resolve_and_validate(
    repo: &Path,
    request: &SuggestionRequest,
) -> Result<ResolvedSuggestion, GitError> {
    validate_relative_path(&request.path)?;
    validate_safe_rev("expected_revision", &request.expected_revision)?;
    if request.start_line == 0 || request.start_line > request.end_line {
        return Err(GitError::InvalidArg(
            "suggestion line range must be 1-based with start_line <= end_line".into(),
        ));
    }

    let head = current_head(repo)?;
    let expected = resolve_commit(repo, &request.expected_revision)?;
    if head != expected {
        return Err(GitError::InvalidArg(format!(
            "stale suggestion revision: checkout HEAD is {head}, expected {expected}"
        )));
    }

    let repo_root = fs::canonicalize(repo)?;
    let target_path = repo_root.join(&request.path);
    let canonical_target = fs::canonicalize(&target_path).map_err(|_| {
        GitError::InvalidArg(format!(
            "suggestion target file does not exist in local checkout: {}",
            request.path
        ))
    })?;
    if !canonical_target.starts_with(&repo_root) {
        return Err(GitError::InvalidArg(
            "suggestion target escapes repository root".into(),
        ));
    }

    let raw = fs::read_to_string(&canonical_target)?;
    let line_ending = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_newline = raw.ends_with('\n');
    let mut lines: Vec<String> = raw
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line).to_owned())
        .collect();
    if trailing_newline {
        lines.pop();
    }

    let start_idx = (request.start_line - 1) as usize;
    let end_idx = (request.end_line - 1) as usize;
    if end_idx >= lines.len() {
        return Err(GitError::InvalidArg(format!(
            "suggestion line range {}..={} exceeds file length ({})",
            request.start_line,
            request.end_line,
            lines.len()
        )));
    }

    let original_lines = lines[start_idx..=end_idx].to_vec();
    let replacement_lines: Vec<String> = if request.replacement.is_empty() {
        Vec::new()
    } else {
        request
            .replacement
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line).to_owned())
            .collect()
    };

    let unified_diff = build_unified_diff(
        &request.path,
        &lines,
        start_idx,
        end_idx,
        &original_lines,
        &replacement_lines,
    );

    let mut updated_lines = Vec::with_capacity(
        lines
            .len()
            .saturating_sub(original_lines.len())
            .saturating_add(replacement_lines.len()),
    );
    updated_lines.extend_from_slice(&lines[..start_idx]);
    updated_lines.extend(replacement_lines.iter().cloned());
    updated_lines.extend_from_slice(&lines[end_idx + 1..]);

    let mut updated_content = updated_lines.join(line_ending);
    if trailing_newline && !updated_lines.is_empty() {
        updated_content.push_str(line_ending);
    }

    Ok(ResolvedSuggestion {
        target_path: canonical_target,
        updated_content,
        preview: SuggestionPreview {
            path: request.path.clone(),
            revision: head,
            start_line: request.start_line,
            end_line: request.end_line,
            original_lines,
            replacement_lines,
            unified_diff,
        },
    })
}

fn validate_relative_path(path: &str) -> Result<(), GitError> {
    if path.trim().is_empty() || path.contains('\0') || path.starts_with('/') {
        return Err(GitError::InvalidArg("invalid suggestion file path".into()));
    }
    let mut has_component = false;
    for component in Path::new(path).components() {
        match component {
            Component::Normal(part) => {
                if part == ".git" {
                    return Err(GitError::InvalidArg(
                        "cannot apply suggestions inside .git".into(),
                    ));
                }
                has_component = true;
            }
            _ => {
                return Err(GitError::InvalidArg(
                    "suggestion path must be a clean relative path".into(),
                ));
            }
        }
    }
    if !has_component {
        return Err(GitError::InvalidArg("invalid suggestion file path".into()));
    }
    Ok(())
}

fn current_head(repo: &Path) -> Result<String, GitError> {
    resolve_commit(repo, "HEAD")
}

fn resolve_commit(repo: &Path, rev: &str) -> Result<String, GitError> {
    let spec = format!("{rev}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &spec];
    let mut cmd = safe_git_command(Some(repo), &args, None, false);
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "");
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(GitError::CommandFailed {
            args: args.iter().map(|s| (*s).into()).collect(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let oid = std::str::from_utf8(&output.stdout)
        .unwrap_or_default()
        .trim();
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GitError::InvalidArg(
            "Git did not return a commit ID".into(),
        ));
    }
    Ok(oid.to_owned())
}

fn build_unified_diff(
    path: &str,
    lines: &[String],
    start_idx: usize,
    end_idx: usize,
    original: &[String],
    replacement: &[String],
) -> String {
    let ctx_before_start = start_idx.saturating_sub(2);
    let ctx_after_end = (end_idx + 1 + 2).min(lines.len());
    let before = &lines[ctx_before_start..start_idx];
    let after = &lines[end_idx + 1..ctx_after_end];
    let old_start = ctx_before_start + 1;
    let old_count = before.len() + original.len() + after.len();
    let new_count = before.len() + replacement.len() + after.len();

    let mut diff = String::new();
    let _ = writeln!(diff, "--- a/{path}");
    let _ = writeln!(diff, "+++ b/{path}");
    let _ = writeln!(
        diff,
        "@@ -{old_start},{old_count} +{old_start},{new_count} @@"
    );
    for line in before {
        let _ = writeln!(diff, " {line}");
    }
    for line in original {
        let _ = writeln!(diff, "-{line}");
    }
    for line in replacement {
        let _ = writeln!(diff, "+{line}");
    }
    for line in after {
        let _ = writeln!(diff, " {line}");
    }
    diff
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::{NEXT_TEMP_ID, ScratchGuard};

    struct TestRepo(ScratchGuard);

    impl TestRepo {
        fn new() -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("sup-suggest-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            let repo = Self(ScratchGuard { path, _lease: None });
            repo.git(&["init", "-b", "main"]);
            repo.git(&["config", "user.name", "Supremal Test"]);
            repo.git(&["config", "user.email", "test@example.com"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let output = safe_git_command(Some(&self.0.path), args, None, false)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }

        fn write(&self, rel: &str, content: &str) {
            let target = self.0.path.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(target, content).unwrap();
        }

        fn commit(&self, msg: &str) -> String {
            self.git(&["add", "."]);
            self.git(&["commit", "-m", msg]);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    #[test]
    fn previews_and_applies_local_suggestion_only_after_confirmation_and_revision_check() {
        let repo = TestRepo::new();
        repo.write(
            "src/review.rs",
            "fn apply() {\n    let mut tx = begin();\n    stage_patch()?;\n    tx.commit();\n}\n",
        );
        let rev1 = repo.commit("initial");

        let req = SuggestionRequest {
            path: "src/review.rs".into(),
            expected_revision: rev1.clone(),
            start_line: 3,
            end_line: 3,
            replacement: "    if let Err(err) = stage_patch() {\n        tx.rollback();\n        return Err(err);\n    }".into(),
        };

        let preview = preview_local_suggestion(&repo.0.path, &req).unwrap();
        assert_eq!(preview.revision, rev1);
        assert_eq!(preview.original_lines, vec!["    stage_patch()?;"]);
        assert_eq!(preview.replacement_lines.len(), 4);
        assert!(preview.unified_diff.contains("-    stage_patch()?;"));
        assert!(preview.unified_diff.contains("+        tx.rollback();"));

        // Unconfirmed apply must be refused and leave the file untouched.
        assert!(apply_local_suggestion(&repo.0.path, &req, false).is_err());
        let untouched = fs::read_to_string(repo.0.path.join("src/review.rs")).unwrap();
        assert!(untouched.contains("    stage_patch()?;"));

        // Confirmed apply updates the worktree cleanly.
        let applied = apply_local_suggestion(&repo.0.path, &req, true).unwrap();
        assert_eq!(applied.unified_diff, preview.unified_diff);
        let updated = fs::read_to_string(repo.0.path.join("src/review.rs")).unwrap();
        assert!(updated.contains("tx.rollback();"));
        assert!(!updated.contains("    stage_patch()?;"));

        // Advancing HEAD rejects the stale expected_revision.
        let _rev2 = repo.commit("applied suggestion");
        let stale = apply_local_suggestion(&repo.0.path, &req, true).unwrap_err();
        assert!(stale.to_string().contains("stale suggestion revision"));
    }

    #[test]
    fn rejects_path_traversal_and_out_of_bounds_ranges() {
        let repo = TestRepo::new();
        repo.write("a.txt", "one\ntwo\n");
        let rev = repo.commit("init");

        let traversal = SuggestionRequest {
            path: "../escape.txt".into(),
            expected_revision: rev.clone(),
            start_line: 1,
            end_line: 1,
            replacement: "x".into(),
        };
        assert!(preview_local_suggestion(&repo.0.path, &traversal).is_err());

        let git_path = SuggestionRequest {
            path: ".git/config".into(),
            expected_revision: rev.clone(),
            start_line: 1,
            end_line: 1,
            replacement: "x".into(),
        };
        assert!(preview_local_suggestion(&repo.0.path, &git_path).is_err());

        let oob = SuggestionRequest {
            path: "a.txt".into(),
            expected_revision: rev,
            start_line: 2,
            end_line: 5,
            replacement: "x".into(),
        };
        assert!(preview_local_suggestion(&repo.0.path, &oob).is_err());
    }
}
