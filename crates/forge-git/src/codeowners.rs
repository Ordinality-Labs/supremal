//! Trusted-trunk `CODEOWNERS` reading and offline changed-path ownership evaluation.

use std::path::Path;

use forge_core::codeowners::{CODEOWNERS_PATHS, CodeownersEvaluation, CodeownersFile};

use crate::{GitError, ManagedMirror, run_git, validate_safe_rev};

/// Read and parse `CODEOWNERS` from the trusted `trunk_commit` tree in standard
/// GitHub lookup priority order (`.github/CODEOWNERS`, `CODEOWNERS`, `docs/CODEOWNERS`).
///
/// Always reads directly from the Git tree object for `trunk_commit`, never from
/// the working tree or an untrusted candidate branch. Symlinks and non-blob entries
/// are ignored.
pub fn read_codeowners_from_trunk(
    repo: &Path,
    trunk_commit: &str,
) -> Result<Option<(String, CodeownersFile)>, GitError> {
    validate_safe_rev("trunk_commit", trunk_commit)?;
    for path in CODEOWNERS_PATHS {
        if let Some(content) = read_regular_blob(repo, trunk_commit, path)? {
            return Ok(Some((path.to_owned(), CodeownersFile::parse(&content))));
        }
    }
    Ok(None)
}

/// Return repository-relative paths modified by `head_oid` relative to `trunk_oid`.
///
/// Uses three-dot diff (`trunk...head`) so paths changed on trunk after `head`
/// branched are not falsely attributed to `head`, falling back to two-dot
/// `diff-tree` when histories are unrelated.
pub fn changed_paths_from_trunk(
    repo: &Path,
    trunk_oid: &str,
    head_oid: &str,
) -> Result<Vec<String>, GitError> {
    validate_safe_rev("trunk_oid", trunk_oid)?;
    validate_safe_rev("head_oid", head_oid)?;

    let range = format!("{trunk_oid}...{head_oid}");
    let out = run_git(
        Some(repo),
        &["diff", "--name-only", "--no-renames", "-z", &range, "--"],
        None,
        false,
    )?;
    let out = if out.status.success() {
        out
    } else {
        let fallback = run_git(
            Some(repo),
            &[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "--no-renames",
                "-z",
                "-r",
                trunk_oid,
                head_oid,
            ],
            None,
            false,
        )?;
        if !fallback.status.success() {
            return Err(GitError::CommandFailed {
                args: vec![
                    "diff".to_owned(),
                    "--name-only".to_owned(),
                    trunk_oid.to_owned(),
                    head_oid.to_owned(),
                ],
                stderr: String::from_utf8_lossy(&fallback.stderr).into_owned(),
            });
        }
        fallback
    };

    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Evaluate `head_commit`'s changed paths against the `CODEOWNERS` file committed on
/// the trusted `trunk_commit`.
///
/// Returns `Ok(None)` when `trunk_commit` has no `CODEOWNERS` file in any standard
/// location.
pub fn evaluate_codeowners_from_trunk(
    repo: &Path,
    trunk_commit: &str,
    head_commit: &str,
) -> Result<Option<CodeownersEvaluation>, GitError> {
    let Some((_, codeowners)) = read_codeowners_from_trunk(repo, trunk_commit)? else {
        return Ok(None);
    };
    let changed = changed_paths_from_trunk(repo, trunk_commit, head_commit)?;
    Ok(Some(
        codeowners.evaluate_paths(changed.iter().map(String::as_str)),
    ))
}

impl ManagedMirror {
    /// Read and parse `CODEOWNERS` from the trusted `trunk_commit` in this mirror.
    pub fn read_codeowners_from_trunk(
        &self,
        trunk_commit: &str,
    ) -> Result<Option<(String, CodeownersFile)>, GitError> {
        let trunk_oid = self.rev_parse(trunk_commit)?;
        read_codeowners_from_trunk(&self.mirror_dir, &trunk_oid)
    }

    /// Evaluate `head_commit`'s changed paths against `CODEOWNERS` from `trunk_commit`.
    pub fn evaluate_codeowners_from_trunk(
        &self,
        trunk_commit: &str,
        head_commit: &str,
    ) -> Result<Option<CodeownersEvaluation>, GitError> {
        let trunk_oid = self.rev_parse(trunk_commit)?;
        let head_oid = self.rev_parse(head_commit)?;
        evaluate_codeowners_from_trunk(&self.mirror_dir, &trunk_oid, &head_oid)
    }
}

fn read_regular_blob(repo: &Path, commit: &str, path: &str) -> Result<Option<String>, GitError> {
    let out = run_git(
        Some(repo),
        &["ls-tree", "-z", commit, "--", path],
        None,
        false,
    )?;
    if !out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["ls-tree".to_owned(), commit.to_owned(), path.to_owned()],
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    let entry = out
        .stdout
        .split(|byte| *byte == 0)
        .find(|slice| !slice.is_empty());
    let Some(entry) = entry else {
        return Ok(None);
    };
    let entry_str = String::from_utf8_lossy(entry);
    let Some((meta, entry_path)) = entry_str.split_once('\t') else {
        return Ok(None);
    };
    if entry_path != path {
        return Ok(None);
    }
    let mut parts = meta.split_whitespace();
    let mode = parts.next().unwrap_or("");
    let obj_type = parts.next().unwrap_or("");
    let oid = parts.next().unwrap_or("");
    // Accept only regular file blobs (not symlinks 120000, trees 040000, or gitlinks 160000).
    if !matches!(mode, "100644" | "100755") || obj_type != "blob" || oid.is_empty() {
        return Ok(None);
    }
    let blob = run_git(Some(repo), &["cat-file", "blob", oid], None, false)?;
    if !blob.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["cat-file".to_owned(), "blob".to_owned(), oid.to_owned()],
            stderr: String::from_utf8_lossy(&blob.stderr).into_owned(),
        });
    }
    Ok(Some(String::from_utf8_lossy(&blob.stdout).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::codeowners::CodeOwner;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempRepo(PathBuf);

    impl TempRepo {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sup-codeowners-git-{}-{}",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            let repo = Self(dir);
            repo.git(&["init", "-b", "main"]);
            repo.git(&["config", "user.name", "Test"]);
            repo.git(&["config", "user.email", "test@example.invalid"]);
            repo.write("README.md", "hello\n");
            repo.git(&["add", "."]);
            repo.git(&["commit", "-m", "initial"]);
            repo
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }

        fn git(&self, args: &[&str]) -> String {
            let out = run_git(Some(&self.0), args, None, false).unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn returns_none_when_trunk_has_no_codeowners() {
        let repo = TempRepo::new();
        let trunk = repo.git(&["rev-parse", "main"]);
        assert!(
            read_codeowners_from_trunk(&repo.0, &trunk)
                .unwrap()
                .is_none()
        );
        assert!(
            evaluate_codeowners_from_trunk(&repo.0, &trunk, &trunk)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn respects_priority_order_for_standard_codeowners_locations() {
        let repo = TempRepo::new();
        repo.write("docs/CODEOWNERS", "* @docs-owner\n");
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "add docs codeowners"]);
        let trunk1 = repo.git(&["rev-parse", "main"]);
        let (path1, file1) = read_codeowners_from_trunk(&repo.0, &trunk1)
            .unwrap()
            .unwrap();
        assert_eq!(path1, "docs/CODEOWNERS");
        assert_eq!(
            file1.owners_for_path("README.md"),
            &[CodeOwner::User("docs-owner".into())]
        );

        repo.write("CODEOWNERS", "* @root-owner\n");
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "add root codeowners"]);
        let trunk2 = repo.git(&["rev-parse", "main"]);
        let (path2, file2) = read_codeowners_from_trunk(&repo.0, &trunk2)
            .unwrap()
            .unwrap();
        assert_eq!(path2, "CODEOWNERS");
        assert_eq!(
            file2.owners_for_path("README.md"),
            &[CodeOwner::User("root-owner".into())]
        );

        repo.write(".github/CODEOWNERS", "* @github-owner\n");
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "add github codeowners"]);
        let trunk3 = repo.git(&["rev-parse", "main"]);
        let (path3, file3) = read_codeowners_from_trunk(&repo.0, &trunk3)
            .unwrap()
            .unwrap();
        assert_eq!(path3, ".github/CODEOWNERS");
        assert_eq!(
            file3.owners_for_path("README.md"),
            &[CodeOwner::User("github-owner".into())]
        );
    }

    #[test]
    fn untrusted_branch_edit_to_codeowners_cannot_weaken_trunk_rules() {
        let repo = TempRepo::new();
        repo.write(".github/CODEOWNERS", "/src/ @security-team\n");
        repo.write("src/auth.rs", "fn auth() {}\n");
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "add trunk codeowners"]);
        let trunk = repo.git(&["rev-parse", "main"]);

        // Candidate branch attempts to remove ownership from /src/ and edits src/auth.rs.
        repo.git(&["checkout", "-b", "untrusted-edit"]);
        repo.write(".github/CODEOWNERS", "/src/\n");
        repo.write("src/auth.rs", "fn auth() { /* weakened */ }\n");
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "attempt to clear codeowners"]);
        let head = repo.git(&["rev-parse", "HEAD"]);

        let eval = evaluate_codeowners_from_trunk(&repo.0, &trunk, &head)
            .unwrap()
            .expect("trunk CODEOWNERS must be evaluated");
        assert_eq!(
            eval.required_owners,
            vec![CodeOwner::User("security-team".into())]
        );
    }
}
