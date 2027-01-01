//! Read-only review diffs from local Git objects.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::Ordering;

use forge_core::derived::DerivedFileConfig;
use forge_core::diff::{
    CommentAnchor, CommentSide, DEFAULT_MIN_MOVE_LINES, DiffLimits, FileChangeKind, FileDiff,
    FileKind, ImageBlob, ReviewDiff, classify_file_kind, detect_moved_code, diff_since_last_review,
    parse_unified_diff, relocate_comments,
};

use crate::{
    GitError, NEXT_TEMP_ID, ScratchGuard, create_private_dir, resolve_common_dir, safe_git_command,
    validate_safe_rev,
};

pub type DiffError = GitError;

pub fn compare_revisions(
    repo: &Path,
    base_rev: &str,
    head_rev: &str,
    derived: &DerivedFileConfig,
    limits: &DiffLimits,
    anchors: &[CommentAnchor],
) -> Result<ReviewDiff, DiffError> {
    let base = commit(repo, base_rev)?;
    let head = commit(repo, head_rev)?;
    let mut files = patch(repo, &base, &head, derived, limits)?;
    detect_moved_code(&mut files, DEFAULT_MIN_MOVE_LINES);
    for file in &mut files {
        load_images(repo, &base, &head, file, limits)?;
    }
    let base_contents = anchor_contents(repo, &base, anchors, CommentSide::Old, &[], limits)?;
    let head_contents = anchor_contents(repo, &head, anchors, CommentSide::New, &files, limits)?;
    Ok(ReviewDiff {
        base_rev: base_rev.into(),
        head_rev: head_rev.into(),
        compared_against_rev: None,
        trunk_changes_removed: false,
        total_files: files.len(),
        total_additions: files.iter().map(|file| file.additions).sum(),
        total_deletions: files.iter().map(|file| file.deletions).sum(),
        comments: relocate_comments(anchors, &[], &base_contents, &files, &head_contents),
        files,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn compare_since_last_review(
    repo: &Path,
    old_base: &str,
    old_head: &str,
    new_base: &str,
    new_head: &str,
    derived: &DerivedFileConfig,
    limits: &DiffLimits,
    anchors: &[CommentAnchor],
) -> Result<ReviewDiff, DiffError> {
    let (old_base_id, old_head_id) = (commit(repo, old_base)?, commit(repo, old_head)?);
    let (new_base_id, new_head_id) = (commit(repo, new_base)?, commit(repo, new_head)?);

    let objects_dir = resolve_common_dir(repo)?.join("objects");
    let scratch = create_diff_scratch_dir()?;
    let scratch_objects = Some((scratch.path.as_path(), objects_dir.as_path()));

    let mut review = match merge_tree_replay(
        repo,
        &scratch.path,
        &objects_dir,
        &old_base_id,
        &old_head_id,
        &new_base_id,
    )? {
        MergeTreeOutcome::Unsupported => {
            let old = patch(repo, &old_base_id, &old_head_id, derived, limits)?;
            let new = patch(repo, &new_base_id, &new_head_id, derived, limits)?;
            fallback_since_last_review(
                repo,
                &old_base_id,
                &old_head_id,
                &new_base_id,
                &new_head_id,
                old_head,
                new_base,
                new_head,
                old,
                new,
                limits,
            )?
        }
        MergeTreeOutcome::Synthesized {
            tree_oid,
            conflict_paths,
        } => {
            let mut synthetic_files = patch_with_scratch(
                repo,
                scratch_objects,
                &tree_oid,
                &new_head_id,
                derived,
                limits,
            )?;
            let fallback_files = if conflict_paths.is_empty() {
                Vec::new()
            } else {
                let old_patch = patch(repo, &old_base_id, &old_head_id, derived, limits)?;
                let new_patch = patch(repo, &new_base_id, &new_head_id, derived, limits)?;
                let fallback_paths = expand_conflict_paths(
                    &conflict_paths,
                    &synthetic_files,
                    &old_patch,
                    &new_patch,
                );
                synthetic_files.retain(|file| !file_touches_any(file, &fallback_paths));
                let old_fallback = old_patch
                    .into_iter()
                    .filter(|file| file_touches_any(file, &fallback_paths))
                    .collect();
                let new_fallback = new_patch
                    .into_iter()
                    .filter(|file| file_touches_any(file, &fallback_paths))
                    .collect();
                fallback_since_last_review(
                    repo,
                    &old_base_id,
                    &old_head_id,
                    &new_base_id,
                    &new_head_id,
                    old_head,
                    new_base,
                    new_head,
                    old_fallback,
                    new_fallback,
                    limits,
                )?
                .files
            };

            detect_moved_code(&mut synthetic_files, DEFAULT_MIN_MOVE_LINES);
            for file in &mut synthetic_files {
                load_images_with_scratch(
                    repo,
                    scratch_objects,
                    &tree_oid,
                    &new_head_id,
                    file,
                    limits,
                )?;
            }

            let mut files = synthetic_files;
            if !fallback_files.is_empty() {
                files.extend(fallback_files);
                files.sort_by(|a, b| {
                    a.path
                        .cmp(&b.path)
                        .then_with(|| a.old_path.cmp(&b.old_path))
                });
            }
            ReviewDiff {
                base_rev: new_base.into(),
                head_rev: new_head.into(),
                compared_against_rev: Some(old_head.into()),
                trunk_changes_removed: true,
                total_files: files.len(),
                total_additions: files.iter().map(|file| file.additions).sum(),
                total_deletions: files.iter().map(|file| file.deletions).sum(),
                files,
                comments: Vec::new(),
            }
        }
    };

    drop(scratch);

    if !anchors.is_empty() {
        let has_old = anchors.iter().any(|anchor| anchor.side == CommentSide::Old);
        let has_new = anchors.iter().any(|anchor| anchor.side == CommentSide::New);
        let base_rewrites = if has_old && old_base_id != new_base_id {
            patch(repo, &old_base_id, &new_base_id, derived, limits)?
        } else {
            Vec::new()
        };
        let head_rewrites = if has_new && old_head_id != new_head_id {
            patch(repo, &old_head_id, &new_head_id, derived, limits)?
        } else {
            Vec::new()
        };
        let base_contents = if has_old {
            anchor_contents(
                repo,
                &new_base_id,
                anchors,
                CommentSide::Old,
                &base_rewrites,
                limits,
            )?
        } else {
            BTreeMap::new()
        };
        let head_contents = if has_new {
            anchor_contents(
                repo,
                &new_head_id,
                anchors,
                CommentSide::New,
                &head_rewrites,
                limits,
            )?
        } else {
            BTreeMap::new()
        };
        review.comments = relocate_comments(
            anchors,
            &base_rewrites,
            &base_contents,
            &head_rewrites,
            &head_contents,
        );
    }
    Ok(review)
}

enum MergeTreeOutcome {
    Synthesized {
        tree_oid: String,
        conflict_paths: BTreeSet<String>,
    },
    Unsupported,
}

fn create_diff_scratch_dir() -> Result<ScratchGuard, DiffError> {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("supremal-diff-scratch-{}-{id}", std::process::id()));
    create_private_dir(&path)?;
    Ok(ScratchGuard { path, _lease: None })
}

fn is_hex_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_unsupported_merge_tree_error(status: Option<i32>, stderr: &str) -> bool {
    if status == Some(129) {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown option")
        || lower.contains("unrecognized")
        || lower.contains("usage: git merge-tree")
}

fn merge_tree_replay(
    repo: &Path,
    scratch: &Path,
    objects_dir: &Path,
    old_base_id: &str,
    old_head_id: &str,
    new_base_id: &str,
) -> Result<MergeTreeOutcome, DiffError> {
    let merge_base_arg = format!("--merge-base={old_base_id}");
    let args = [
        "merge-tree",
        "--write-tree",
        &merge_base_arg,
        "--name-only",
        "--no-messages",
        "-z",
        old_head_id,
        new_base_id,
    ];
    let output = git_with_scratch(repo, &args, Some((scratch, objects_dir))).output()?;
    match output.status.code() {
        Some(code @ (0 | 1)) => {
            let mut fields = output.stdout.split(|&byte| byte == 0);
            let Some(tree_bytes) = fields.next().filter(|tree| !tree.is_empty()) else {
                return Ok(MergeTreeOutcome::Unsupported);
            };
            let tree_oid = String::from_utf8_lossy(tree_bytes).into_owned();
            if !is_hex_oid(&tree_oid) {
                return Ok(MergeTreeOutcome::Unsupported);
            }
            let conflict_paths: BTreeSet<String> = fields
                .take_while(|path| !path.is_empty())
                .map(|path| String::from_utf8_lossy(path).into_owned())
                .collect();
            if code == 1 && conflict_paths.is_empty() {
                return Ok(MergeTreeOutcome::Unsupported);
            }
            Ok(MergeTreeOutcome::Synthesized {
                tree_oid,
                conflict_paths,
            })
        }
        code => {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if is_unsupported_merge_tree_error(code, &stderr) {
                Ok(MergeTreeOutcome::Unsupported)
            } else {
                Err(GitError::CommandFailed {
                    args: args.iter().map(|s| (*s).into()).collect(),
                    stderr,
                })
            }
        }
    }
}

fn file_touches_any(file: &FileDiff, paths: &BTreeSet<String>) -> bool {
    paths.contains(&file.path)
        || file
            .old_path
            .as_deref()
            .is_some_and(|old| paths.contains(old))
}

fn expand_conflict_paths(
    conflict_paths: &BTreeSet<String>,
    synthetic: &[FileDiff],
    old_patch: &[FileDiff],
    new_patch: &[FileDiff],
) -> BTreeSet<String> {
    let mut expanded = conflict_paths.clone();
    loop {
        let mut changed = false;
        for file in synthetic.iter().chain(old_patch).chain(new_patch) {
            if file_touches_any(file, &expanded) {
                changed |= expanded.insert(file.path.clone());
                if let Some(old_path) = &file.old_path {
                    changed |= expanded.insert(old_path.clone());
                }
            }
        }
        if !changed {
            break;
        }
    }
    expanded
}

#[allow(clippy::too_many_arguments)]
fn fallback_since_last_review(
    repo: &Path,
    old_base_id: &str,
    old_head_id: &str,
    new_base_id: &str,
    new_head_id: &str,
    old_head: &str,
    new_base: &str,
    new_head: &str,
    mut old: Vec<FileDiff>,
    mut new: Vec<FileDiff>,
    limits: &DiffLimits,
) -> Result<ReviewDiff, DiffError> {
    let mut unchanged = BTreeSet::new();
    let new_by_path: BTreeMap<_, _> = new.iter().map(|file| (file.path.as_str(), file)).collect();
    for file in &old {
        if let Some(current) = new_by_path.get(file.path.as_str()) {
            if current.file_kind != FileKind::Text
                && file.change_kind == current.change_kind
                && (matches!(file.change_kind, FileChangeKind::Added)
                    || same_entry(
                        repo,
                        old_base_id,
                        new_base_id,
                        file.old_path.as_deref().unwrap_or(&file.path),
                    )?)
                && (matches!(file.change_kind, FileChangeKind::Deleted)
                    || same_entry(repo, old_head_id, new_head_id, &file.path)?)
            {
                unchanged.insert(file.path.clone());
            }
        } else if !new.iter().any(|current| {
            current.old_path.as_deref() == Some(&file.path)
                || file.old_path.is_some() && current.old_path == file.old_path
        }) && adopted_by_trunk(
            repo,
            old_base_id,
            old_head_id,
            new_base_id,
            new_head_id,
            file,
        )? {
            unchanged.insert(file.path.clone());
        }
    }
    old.retain(|file| !unchanged.contains(&file.path));
    new.retain(|file| !unchanged.contains(&file.path));
    let mut review = diff_since_last_review(&old, &new, old_head, new_head);
    review.base_rev = new_base.into();
    for file in &mut review.files {
        if matches!(file.file_kind, FileKind::Image { .. }) {
            let reviewed = old
                .iter()
                .find(|old| old.path == file.path || file.old_path.as_deref() == Some(&old.path));
            if let Some(reviewed) = reviewed {
                file.image_old =
                    image_blob(repo, old_head_id, &reviewed.path, limits.max_image_bytes)?;
                file.image_new = image_blob(repo, new_head_id, &file.path, limits.max_image_bytes)?;
            } else {
                load_images(repo, new_base_id, new_head_id, file, limits)?;
            }
        }
    }
    Ok(review)
}

fn adopted_by_trunk(
    repo: &Path,
    old_base: &str,
    old_head: &str,
    new_base: &str,
    new_head: &str,
    file: &FileDiff,
) -> Result<bool, DiffError> {
    let adopted_removal = |path: &str| -> Result<bool, DiffError> {
        Ok(!tree_entry(repo, old_base, path)?.is_empty()
            && tree_entry(repo, old_head, path)?.is_empty()
            && tree_entry(repo, new_base, path)?.is_empty()
            && tree_entry(repo, new_head, path)?.is_empty())
    };
    if file.change_kind == FileChangeKind::Deleted {
        return adopted_removal(&file.path);
    }
    if !same_entry(repo, old_head, new_base, &file.path)?
        || !same_entry(repo, old_head, new_head, &file.path)?
    {
        return Ok(false);
    }
    match &file.change_kind {
        FileChangeKind::Renamed { from, .. } => adopted_removal(from),
        _ => Ok(true),
    }
}

fn tree_entry(repo: &Path, rev: &str, path: &str) -> Result<Vec<u8>, DiffError> {
    let args = [
        "--literal-pathspecs",
        "ls-tree",
        "-z",
        "--full-tree",
        rev,
        "--",
        path,
    ];
    checked(&args, git(repo, &args).output()?)
}

fn same_entry(repo: &Path, left: &str, right: &str, path: &str) -> Result<bool, DiffError> {
    let left = tree_entry(repo, left, path)?;
    Ok(!left.is_empty() && left == tree_entry(repo, right, path)?)
}

pub fn read_derived_config(repo: &Path, revision: &str) -> Result<DerivedFileConfig, DiffError> {
    let rev = commit(repo, revision)?;
    let path = ".supremal.json";
    let Some(size) = blob_size(repo, &rev, path)? else {
        return Ok(DerivedFileConfig::default());
    };
    if size > DiffLimits::default().max_file_bytes {
        return Err(GitError::InvalidArg(
            "derived file configuration exceeds the size limit".into(),
        ));
    }
    let bytes = show_blob(repo, &rev, path)?;
    crate::derived::parse_diff_rules(&bytes)
        .map_err(|error| GitError::InvalidArg(error.to_string()))
}

fn git_with_scratch(
    repo: &Path,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
) -> Command {
    let mut cmd = safe_git_command(Some(repo), args, scratch_objects, false);
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "");
    cmd
}

fn git(repo: &Path, args: &[&str]) -> Command {
    git_with_scratch(repo, args, None)
}

fn checked(args: &[&str], output: Output) -> Result<Vec<u8>, DiffError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(GitError::CommandFailed {
            args: args.iter().map(|s| (*s).into()).collect(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

fn commit(repo: &Path, revision: &str) -> Result<String, DiffError> {
    validate_safe_rev("revision", revision)?;
    let rev = format!("{revision}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &rev];
    let data = checked(&args, git(repo, &args).output()?)?;
    let oid = std::str::from_utf8(&data).unwrap_or_default().trim();
    if !is_hex_oid(oid) {
        return Err(GitError::InvalidArg(
            "Git did not return a commit ID".into(),
        ));
    }
    Ok(oid.into())
}

fn patch(
    repo: &Path,
    base: &str,
    head: &str,
    derived: &DerivedFileConfig,
    limits: &DiffLimits,
) -> Result<Vec<FileDiff>, DiffError> {
    patch_with_scratch(repo, None, base, head, derived, limits)
}

fn patch_with_scratch(
    repo: &Path,
    scratch_objects: Option<(&Path, &Path)>,
    base: &str,
    head: &str,
    derived: &DerivedFileConfig,
    limits: &DiffLimits,
) -> Result<Vec<FileDiff>, DiffError> {
    let args = [
        "-c",
        "diff.suppressBlankEmpty=false",
        "diff",
        "-M",
        "-C",
        "-U3",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--submodule=short",
        "--no-relative",
        base,
        head,
        "--",
    ];
    let bytes = checked(
        &args,
        git_with_scratch(repo, &args, scratch_objects).output()?,
    )?;
    Ok(parse_unified_diff(
        &String::from_utf8_lossy(&bytes),
        derived,
        limits,
    ))
}

fn blob_size(repo: &Path, revision: &str, path: &str) -> Result<Option<usize>, DiffError> {
    blob_size_with_scratch(repo, None, revision, path)
}

fn blob_size_with_scratch(
    repo: &Path,
    scratch_objects: Option<(&Path, &Path)>,
    revision: &str,
    path: &str,
) -> Result<Option<usize>, DiffError> {
    if path.contains('\0') {
        return Ok(None);
    }
    let object = format!("{revision}:{path}");
    let args = ["cat-file", "-t", &object];
    let output = git_with_scratch(repo, &args, scratch_objects).output()?;
    if !output.status.success() || output.stdout.trim_ascii() != b"blob" {
        return Ok(None);
    }
    let args = ["cat-file", "-s", &object];
    let size = checked(
        &args,
        git_with_scratch(repo, &args, scratch_objects).output()?,
    )?;
    std::str::from_utf8(&size)
        .unwrap_or_default()
        .trim()
        .parse()
        .map(Some)
        .map_err(|_| GitError::InvalidArg("Git did not return a blob size".into()))
}

fn show_blob(repo: &Path, revision: &str, path: &str) -> Result<Vec<u8>, DiffError> {
    show_blob_with_scratch(repo, None, revision, path)
}

fn show_blob_with_scratch(
    repo: &Path,
    scratch_objects: Option<(&Path, &Path)>,
    revision: &str,
    path: &str,
) -> Result<Vec<u8>, DiffError> {
    let object = format!("{revision}:{path}");
    let args = [
        "show",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &object,
        "--",
    ];
    checked(
        &args,
        git_with_scratch(repo, &args, scratch_objects).output()?,
    )
}

fn load_images(
    repo: &Path,
    base: &str,
    head: &str,
    file: &mut FileDiff,
    limits: &DiffLimits,
) -> Result<(), DiffError> {
    load_images_with_scratch(repo, None, base, head, file, limits)
}

fn load_images_with_scratch(
    repo: &Path,
    scratch_objects: Option<(&Path, &Path)>,
    base: &str,
    head: &str,
    file: &mut FileDiff,
    limits: &DiffLimits,
) -> Result<(), DiffError> {
    if !matches!(file.file_kind, FileKind::Image { .. }) {
        return Ok(());
    }
    if file.change_kind != FileChangeKind::Added {
        let path = file.old_path.as_deref().unwrap_or(&file.path);
        file.image_old =
            image_blob_with_scratch(repo, scratch_objects, base, path, limits.max_image_bytes)?;
    }
    if file.change_kind != FileChangeKind::Deleted {
        file.image_new = image_blob_with_scratch(
            repo,
            scratch_objects,
            head,
            &file.path,
            limits.max_image_bytes,
        )?;
    }
    Ok(())
}

fn image_blob(
    repo: &Path,
    rev: &str,
    path: &str,
    limit: usize,
) -> Result<Option<ImageBlob>, DiffError> {
    image_blob_with_scratch(repo, None, rev, path, limit)
}

fn image_blob_with_scratch(
    repo: &Path,
    scratch_objects: Option<(&Path, &Path)>,
    rev: &str,
    path: &str,
    limit: usize,
) -> Result<Option<ImageBlob>, DiffError> {
    let FileKind::Image { mime } = classify_file_kind(path, false) else {
        return Ok(None);
    };
    let Some(byte_size) = blob_size_with_scratch(repo, scratch_objects, rev, path)? else {
        return Ok(None);
    };
    let truncated = byte_size > limit;
    let data_base64 = if truncated {
        None
    } else {
        Some(base64(&show_blob_with_scratch(
            repo,
            scratch_objects,
            rev,
            path,
        )?))
    };
    Ok(Some(ImageBlob {
        mime,
        byte_size,
        data_base64,
        truncated,
    }))
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let (a, b, c) = (
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        );
        encoded.push(ALPHABET[(a >> 2) as usize] as char);
        encoded.push(ALPHABET[((a & 3) << 4 | b >> 4) as usize] as char);
        encoded.push(if chunk.len() >= 2 {
            ALPHABET[((b & 15) << 2 | c >> 6) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() == 3 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn anchor_contents(
    repo: &Path,
    revision: &str,
    anchors: &[CommentAnchor],
    side: CommentSide,
    files: &[FileDiff],
    limits: &DiffLimits,
) -> Result<BTreeMap<String, Vec<String>>, DiffError> {
    if !anchors.iter().any(|anchor| anchor.side == side) {
        return Ok(BTreeMap::new());
    }
    let renames: BTreeMap<_, _> = files
        .iter()
        .filter_map(|file| {
            let FileChangeKind::Renamed { from, .. } = &file.change_kind else {
                return None;
            };
            Some((from.as_str(), file.path.as_str()))
        })
        .collect();
    let paths: BTreeSet<_> = anchors
        .iter()
        .filter(|anchor| anchor.side == side)
        .map(|anchor| {
            renames
                .get(anchor.path.as_str())
                .copied()
                .unwrap_or(&anchor.path)
        })
        .collect();
    let mut contents = BTreeMap::new();
    for path in paths {
        if blob_size(repo, revision, path)?.is_some_and(|size| size <= limits.max_file_bytes)
            && let Ok(text) = String::from_utf8(show_blob(repo, revision, path)?)
        {
            let lines = text.split_terminator('\n').map(str::to_owned).collect();
            contents.insert(path.into(), lines);
        }
    }
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::process::Stdio;
    use std::sync::atomic::Ordering;

    use forge_core::diff::{CommentPlacement, DiffLineKind, to_split_rows};

    use super::*;
    use crate::{NEXT_TEMP_ID, ScratchGuard};

    struct Repo(ScratchGuard);

    impl Repo {
        fn new() -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("sup-diff-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            let repo = Self(ScratchGuard { path, _lease: None });
            repo.git(&["init", "-b", "main"]);
            repo.git(&["config", "user.name", "Test"]);
            repo.git(&["config", "user.email", "test@example.invalid"]);
            repo
        }

        fn git(&self, args: &[&str]) -> Vec<u8> {
            checked(args, git(&self.0.path, args).output().unwrap()).unwrap()
        }

        fn put(&self, path: &str, data: impl AsRef<[u8]>) {
            fs::write(self.0.path.join(path), data).unwrap();
        }

        fn commit(&self) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-m", "fixture"]);
            commit(&self.0.path, "HEAD").unwrap()
        }

        fn review(&self, base: &str, head: &str, limit: usize) -> ReviewDiff {
            compare_revisions(
                &self.0.path,
                base,
                head,
                &DerivedFileConfig::default(),
                &DiffLimits {
                    max_image_bytes: limit,
                    ..DiffLimits::default()
                },
                &[],
            )
            .unwrap()
        }

        fn since(
            &self,
            old_base: &str,
            old_head: &str,
            new_base: &str,
            anchors: &[CommentAnchor],
        ) -> ReviewDiff {
            compare_since_last_review(
                &self.0.path,
                old_base,
                old_head,
                new_base,
                "HEAD",
                &DerivedFileConfig::default(),
                &DiffLimits::default(),
                anchors,
            )
            .unwrap()
        }
    }

    #[test]
    fn reads_real_patches_and_bounds_local_image_blobs() {
        const PNG: &[u8] = &[
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1,
            8, 4, 0, 0, 0, 181, 28, 12, 2, 0, 0, 0, 11, 73, 68, 65, 84, 120, 218, 99, 100, 248, 15,
            0, 1, 5, 1, 1, 39, 24, 227, 102, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ];
        let repo = Repo::new();
        repo.put("old name.txt", "unique rename content\n");
        repo.put("source", "before\nalpha\nbeta\ngamma\nafter\n");
        repo.put("destination", "start\n");
        repo.put("pair", "before\nold\nafter\n");
        let base = repo.commit();
        repo.git(&["mv", "old name.txt", "new name.txt"]);
        repo.put("source", "before\nafter\n");
        repo.put("destination", "start\nalpha\nbeta\ngamma\n");
        repo.put("pair", "before\nnew\nafter\n");
        repo.put("picture.png", PNG);
        repo.put(
            "picture.svg",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"/>\n",
        );
        repo.put("plain.bin", [0, 1, 2]);
        let head = repo.commit();
        let review = repo.review(&base, &head, PNG.len());
        let file = |path| review.files.iter().find(|f| f.path == path).unwrap();
        assert_eq!(review.total_files, 7);
        assert_eq!(
            file("new name.txt").old_path.as_deref(),
            Some("old name.txt")
        );
        assert!(matches!(
            file("new name.txt").change_kind,
            FileChangeKind::Renamed {
                similarity: 100,
                ..
            }
        ));
        let hunk = &file("pair").hunks[0];
        assert_eq!(hunk.lines[1].text, "old");
        assert_eq!(hunk.lines[2].text, "new");
        let rows = to_split_rows(hunk);
        assert_eq!(rows[1].left.as_ref().unwrap().text, "old");
        assert_eq!(rows[1].right.as_ref().unwrap().text, "new");
        let DiffLineKind::MovedFrom { group_id } = file("source").hunks[0].lines[1].kind else {
            panic!("no move")
        };
        assert_eq!(
            file("destination").hunks[0].lines[1].kind,
            DiffLineKind::MovedTo { group_id }
        );
        assert_eq!(file("plain.bin").file_kind, FileKind::Binary);
        assert_eq!(file("picture.svg").file_kind, FileKind::Text);
        assert!(file("picture.svg").image_new.is_none());
        let png = file("picture.png");
        assert!(png.image_old.is_none());
        assert_eq!(png.image_new, Some(ImageBlob {
            mime: "image/png".into(), byte_size: PNG.len(), truncated: false,
            data_base64: Some("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=".into()),
        }));
        let limited = repo.review(&base, &head, PNG.len() - 1);
        let blob = limited
            .files
            .iter()
            .find_map(|f| f.image_new.as_ref())
            .unwrap();
        assert!(blob.truncated && blob.data_base64.is_none());
        assert_eq!(blob.byte_size, PNG.len());
        let removed = repo.review(&head, &base, PNG.len());
        let png = removed
            .files
            .iter()
            .find(|f| f.path == "picture.png")
            .unwrap();
        assert!(png.image_old.is_some() && png.image_new.is_none());
    }

    fn rebased() -> (Repo, String, String, String) {
        let repo = Repo::new();
        repo.put(
            "review.txt",
            "before\ntarget\nafter\nlong stable content for rename detection\n",
        );
        let old_base = repo.commit();
        repo.git(&["checkout", "-b", "review"]);
        repo.put("feature.txt", "reviewed feature\n");
        let old_head = repo.commit();
        repo.git(&["checkout", "main"]);
        repo.put("trunk.txt", "unrelated trunk change\n");
        repo.commit();
        repo.put(
            "review.txt",
            "trunk prefix\nbefore\ntarget\nafter\nlong stable content for rename detection\n",
        );
        let new_base = repo.commit();
        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);
        (repo, old_base, old_head, new_base)
    }

    #[test]
    fn clean_rebase_has_no_review_changes() {
        let (repo, old_base, old_head, new_base) = rebased();
        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert!(review.trunk_changes_removed);
        assert_eq!(
            review.compared_against_rev.as_deref(),
            Some(old_head.as_str())
        );
        assert_eq!(review.base_rev, new_base);
        assert_eq!(review.total_files, 0);
        assert!(review.files.is_empty());
    }

    #[test]
    fn shows_only_the_new_edit_after_rebase() {
        let (repo, old_base, old_head, new_base) = rebased();
        repo.put("after.txt", "new edit\n");
        repo.commit();
        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert!(review.trunk_changes_removed);
        assert_eq!(review.total_files, 1);
        assert_eq!(review.files[0].path, "after.txt");
        assert_eq!(review.files[0].hunks[0].lines[0].text, "new edit");
    }

    #[test]
    fn trunk_adoption_does_not_look_like_a_revert() {
        let repo = Repo::new();
        repo.put("base", "base\n");
        let base = repo.commit();
        repo.git(&["checkout", "-b", "review"]);
        repo.put("adopted", "adopted addition\n");
        repo.put("reverted", "reverted addition\n");
        let reviewed = repo.commit();
        repo.git(&["checkout", "main"]);
        repo.put("adopted", "adopted addition\n");
        let trunk = repo.commit();
        let result = repo.since(&base, &reviewed, &trunk, &[]);
        assert_eq!(result.total_files, 1);
        assert_eq!(result.files[0].path, "reverted");
        assert_eq!(result.files[0].change_kind, FileChangeKind::Deleted);
        assert!(!same_entry(&repo.0.path, &reviewed, &trunk, "missing").unwrap());
    }

    #[test]
    fn trunk_adopts_a_deletion_and_rename_but_does_not_adopt_a_reverted_deletion() {
        let repo = Repo::new();
        repo.put("deleted", "adopted deletion\n");
        repo.put("restored", "reverted deletion\n");
        repo.put("source", "renamed content\n");
        let base = repo.commit();
        repo.git(&["checkout", "-b", "review"]);
        repo.git(&["rm", "deleted", "restored"]);
        repo.git(&["mv", "source", "target"]);
        let reviewed = repo.commit();
        repo.git(&["checkout", "main"]);
        repo.git(&["rm", "deleted"]);
        repo.git(&["mv", "source", "target"]);
        let trunk = repo.commit();
        let result = repo.since(&base, &reviewed, &trunk, &[]);
        assert_eq!(result.total_files, 1);
        assert_eq!(result.files[0].path, "restored");
        assert_eq!(result.files[0].change_kind, FileChangeKind::Added);
    }

    #[test]
    fn reports_reverted_non_utf8_path_when_both_tree_lookups_miss() {
        let repo = Repo::new();
        repo.put("base", "base\n");
        let base = repo.commit();
        let mut entries = repo.git(&["ls-tree", "-z", &base]);
        let blob = String::from_utf8(repo.git(&["hash-object", "-w", "base"])).unwrap();
        entries.extend_from_slice(format!("100644 blob {}\treverted-", blob.trim()).as_bytes());
        entries.extend_from_slice(b"\xff\0");
        let args = ["mktree", "-z"];
        let mut child = git(&repo.0.path, &args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&entries).unwrap();
        let tree =
            String::from_utf8(checked(&args, child.wait_with_output().unwrap()).unwrap()).unwrap();
        let reviewed = String::from_utf8(repo.git(&[
            "commit-tree",
            tree.trim(),
            "-p",
            &base,
            "-m",
            "review fixture",
        ]))
        .unwrap();
        let result = repo.since(&base, reviewed.trim(), &base, &[]);
        assert_eq!(result.total_files, 1);
        assert_eq!(result.files[0].path, "reverted-\u{fffd}");
        assert_eq!(result.files[0].change_kind, FileChangeKind::Deleted);
        let result = compare_since_last_review(
            &repo.0.path,
            reviewed.trim(),
            &base,
            reviewed.trim(),
            reviewed.trim(),
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &[],
        )
        .unwrap();
        assert_eq!(result.total_files, 1);
        assert_eq!(result.files[0].path, "reverted-\u{fffd}");
        assert_eq!(result.files[0].change_kind, FileChangeKind::Added);
    }

    #[test]
    fn hides_unchanged_binary_and_image_patches_and_uses_reviewed_image_before() {
        let repo = Repo::new();
        repo.put("pic.png", [0, 1, 2]);
        repo.put("data.bin", [0, 5, 6]);
        repo.put("deleted.bin", [0, 8, 9]);
        let base = repo.commit();
        repo.git(&["checkout", "-b", "review"]);
        repo.put("pic.png", [0, 2, 3]);
        repo.put("data.bin", [0, 6, 7]);
        repo.put("added.bin", [0, 9, 8]);
        fs::remove_file(repo.0.path.join("deleted.bin")).unwrap();
        let reviewed = repo.commit();
        repo.git(&["checkout", "main"]);
        repo.put("trunk", "unrelated\n");
        let trunk = repo.commit();
        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);
        assert!(repo.since(&base, &reviewed, &trunk, &[]).files.is_empty());
        repo.put("pic.png", [0, 3, 4]);
        repo.commit();
        let result = repo.since(&base, &reviewed, &trunk, &[]);
        assert_eq!(result.total_files, 1);
        let image = &result.files[0];
        assert_eq!(image.path, "pic.png");
        assert_eq!(
            image.image_old.as_ref().unwrap().data_base64.as_deref(),
            Some("AAID")
        );
        assert_eq!(
            image.image_new.as_ref().unwrap().data_base64.as_deref(),
            Some("AAME")
        );
    }

    #[test]
    fn overrides_git_blank_context_suppression() {
        let repo = Repo::new();
        repo.git(&["config", "diff.suppressBlankEmpty", "true"]);
        repo.put("f", "before\n\nold\n");
        let base = repo.commit();
        repo.put("f", "before\n\nnew\n");
        let head = repo.commit();
        let review = repo.review(&base, &head, 0);
        let lines = &review.files[0].hunks[0].lines;
        assert_eq!(lines[1].old_line, Some(2));
        assert_eq!(lines[1].new_line, Some(2));
        assert_eq!(lines[1].text, "");
        assert_eq!(lines[2].old_line, Some(3));
        assert_eq!(lines[3].new_line, Some(3));
    }

    #[test]
    fn rebase_and_rename_only_relocate_certain_comments() {
        let (repo, old_base, old_head, new_base) = rebased();
        let anchor = CommentAnchor {
            id: "review".into(),
            author: "Reviewer".into(),
            body: "Why?".into(),
            path: "review.txt".into(),
            revision: old_head.clone(),
            side: CommentSide::New,
            line: 2,
            target_line: "target".into(),
            context_before: vec!["before".into()],
            context_after: vec!["after".into()],
        };
        let placement = || {
            repo.since(
                &old_base,
                &old_head,
                &new_base,
                std::slice::from_ref(&anchor),
            )
            .comments
            .remove(0)
            .placement
        };
        assert_eq!(
            placement(),
            CommentPlacement::Current {
                path: "review.txt".into(),
                line: 3,
                side: CommentSide::New
            }
        );
        repo.git(&["mv", "review.txt", "renamed.txt"]);
        repo.commit();
        assert_eq!(
            placement(),
            CommentPlacement::Current {
                path: "renamed.txt".into(),
                line: 3,
                side: CommentSide::New
            }
        );
        repo.put("renamed.txt", "trunk prefix\nbefore\ntarget\nafter\nlong stable content for rename detection\nbefore\ntarget\nafter\n");
        repo.commit();
        assert_eq!(
            placement(),
            CommentPlacement::Outdated {
                original_path: anchor.path.clone(),
                original_revision: old_head.clone(),
                original_line: 2,
                reason: "ambiguous match across multiple lines".into(),
            }
        );
        repo.put(
            "renamed.txt",
            "trunk prefix\nbefore\nedited\nafter\nlong stable content for rename detection\n",
        );
        repo.commit();
        assert!(matches!(placement(), CommentPlacement::Outdated { .. }));
    }

    #[test]
    fn compare_revisions_relocates_old_side_anchors_against_base() {
        let repo = Repo::new();
        repo.put("edited.txt", "before\nremoved line\nafter\n");
        repo.put("deleted.txt", "top\ngone line\nbottom\n");
        let base = repo.commit();
        repo.put("edited.txt", "before\nreplacement line\nafter\n");
        repo.git(&["rm", "deleted.txt"]);
        let head = repo.commit();

        let anchors = [
            CommentAnchor {
                id: "old-removed".into(),
                author: "Reviewer".into(),
                body: "Why remove this?".into(),
                path: "edited.txt".into(),
                revision: base.clone(),
                side: CommentSide::Old,
                line: 2,
                target_line: "removed line".into(),
                context_before: vec!["before".into()],
                context_after: vec!["after".into()],
            },
            CommentAnchor {
                id: "old-deleted-file".into(),
                author: "Reviewer".into(),
                body: "Still in base".into(),
                path: "deleted.txt".into(),
                revision: base.clone(),
                side: CommentSide::Old,
                line: 2,
                target_line: "gone line".into(),
                context_before: vec!["top".into()],
                context_after: vec!["bottom".into()],
            },
            CommentAnchor {
                id: "new-deleted-file".into(),
                author: "Reviewer".into(),
                body: "Gone in head".into(),
                path: "deleted.txt".into(),
                revision: head.clone(),
                side: CommentSide::New,
                line: 2,
                target_line: "gone line".into(),
                context_before: vec!["top".into()],
                context_after: vec!["bottom".into()],
            },
        ];

        let review = compare_revisions(
            &repo.0.path,
            &base,
            &head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        assert_eq!(
            review.comments[0].placement,
            CommentPlacement::Current {
                path: "edited.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[1].placement,
            CommentPlacement::Current {
                path: "deleted.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[2].placement,
            CommentPlacement::Outdated {
                original_path: "deleted.txt".into(),
                original_revision: head,
                original_line: 2,
                reason: "file deleted or unavailable".into(),
            }
        );
    }

    #[test]
    fn compare_since_last_review_relocates_old_and_new_anchors_across_base_shifts_and_renames() {
        let repo = Repo::new();
        repo.put(
            "shared.txt",
            "before\ntarget\nafter\nlong stable content for rename detection\n",
        );
        repo.put(
            "removed.txt",
            "keep-1\nkeep-2\nold-only\nkeep-3\nlong stable content for rename detection\n",
        );
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        // Head shifts the block far down in shared.txt and removes old-only from removed.txt.
        repo.put(
            "shared.txt",
            concat!(
                "h1\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10\n",
                "before\ntarget\nafter\nlong stable content for rename detection\n",
            ),
        );
        repo.put(
            "removed.txt",
            "keep-1\nkeep-2\nkeep-3\nlong stable content for rename detection\n",
        );
        let old_head = repo.commit();

        // Advance main: shift shared.txt by 3 lines and rename removed.txt -> renamed-base.txt.
        repo.git(&["checkout", "main"]);
        repo.put(
            "shared.txt",
            "b1\nb2\nb3\nbefore\ntarget\nafter\nlong stable content for rename detection\n",
        );
        repo.git(&["mv", "removed.txt", "renamed-base.txt"]);
        let new_base = repo.commit();

        // Rebase review branch onto main.
        repo.git(&["checkout", "review"]);
        repo.put(
            "shared.txt",
            concat!(
                "b1\nb2\nb3\n",
                "h1\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10\n",
                "before\ntarget\nafter\nlong stable content for rename detection\n",
            ),
        );
        repo.git(&["rm", "-f", "removed.txt"]);
        repo.put(
            "renamed-base.txt",
            "keep-1\nkeep-2\nkeep-3\nlong stable content for rename detection\n",
        );
        let new_head = repo.commit();

        let anchors = [
            CommentAnchor {
                id: "old-shifted".into(),
                author: "Reviewer".into(),
                body: "Base line".into(),
                path: "shared.txt".into(),
                revision: old_base.clone(),
                side: CommentSide::Old,
                line: 2,
                target_line: "target".into(),
                context_before: vec!["before".into()],
                context_after: vec!["after".into()],
            },
            CommentAnchor {
                id: "new-shifted".into(),
                author: "Reviewer".into(),
                body: "Head line".into(),
                path: "shared.txt".into(),
                revision: old_head.clone(),
                side: CommentSide::New,
                line: 12,
                target_line: "target".into(),
                context_before: vec!["before".into()],
                context_after: vec!["after".into()],
            },
            CommentAnchor {
                id: "old-base-renamed".into(),
                author: "Reviewer".into(),
                body: "Deleted in head, renamed in base".into(),
                path: "removed.txt".into(),
                revision: old_base.clone(),
                side: CommentSide::Old,
                line: 3,
                target_line: "old-only".into(),
                context_before: vec!["keep-2".into()],
                context_after: vec!["keep-3".into()],
            },
        ];

        let review = compare_since_last_review(
            &repo.0.path,
            &old_base,
            &old_head,
            &new_base,
            &new_head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        assert_eq!(
            review.comments[0].placement,
            CommentPlacement::Current {
                path: "shared.txt".into(),
                line: 5,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[1].placement,
            CommentPlacement::Current {
                path: "shared.txt".into(),
                line: 15,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            review.comments[2].placement,
            CommentPlacement::Current {
                path: "renamed-base.txt".into(),
                line: 3,
                side: CommentSide::Old,
            }
        );

        // If base modifies or deletes the file in old_base..new_base, Old anchors become Outdated.
        repo.git(&["checkout", "main"]);
        repo.put(
            "shared.txt",
            "b1\nb2\nb3\nbefore\nmodified-in-base\nafter\nlong stable content for rename detection\n",
        );
        repo.git(&["rm", "renamed-base.txt"]);
        let modified_base = repo.commit();

        let outdated_review = compare_since_last_review(
            &repo.0.path,
            &old_base,
            &old_head,
            &modified_base,
            &new_head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        assert_eq!(
            outdated_review.comments[0].placement,
            CommentPlacement::Outdated {
                original_path: "shared.txt".into(),
                original_revision: old_base.clone(),
                original_line: 2,
                reason: "target line or surrounding context changed".into(),
            }
        );
        assert_eq!(
            outdated_review.comments[1].placement,
            CommentPlacement::Current {
                path: "shared.txt".into(),
                line: 15,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            outdated_review.comments[2].placement,
            CommentPlacement::Outdated {
                original_path: "removed.txt".into(),
                original_revision: old_base.clone(),
                original_line: 3,
                reason: "file deleted or unavailable".into(),
            }
        );

        // When old_base == new_base, Old anchors still relocate against base without base rewrites.
        let same_base_review = compare_since_last_review(
            &repo.0.path,
            &old_base,
            &old_head,
            &old_base,
            &new_head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();
        assert_eq!(
            same_base_review.comments[0].placement,
            CommentPlacement::Current {
                path: "shared.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            same_base_review.comments[2].placement,
            CommentPlacement::Current {
                path: "removed.txt".into(),
                line: 3,
                side: CommentSide::Old,
            }
        );
    }

    #[test]
    fn rejects_option_like_and_unresolvable_revisions() {
        let repo = Repo::new();
        assert!(matches!(
            commit(&repo.0.path, "--all"),
            Err(GitError::InvalidArg(_))
        ));
        assert!(matches!(
            commit(&repo.0.path, "missing"),
            Err(GitError::CommandFailed { .. })
        ));
    }

    fn numbered_lines(prefix: &str, count: usize) -> String {
        let mut out = String::new();
        for i in 1..=count {
            out.push_str(&format!("{prefix} {i}\n"));
        }
        out
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<std::path::PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                if path.is_dir() {
                    walk(base, &path, out);
                } else {
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn partial_hunk_edit_across_twenty_line_trunk_shift_emits_single_line_diff_without_moves() {
        let repo = Repo::new();
        let mut base_lines: Vec<String> = (1..=30).map(|i| format!("orig line {i}")).collect();
        repo.put("code.txt", format!("{}\n", base_lines.join("\n")));
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        let mut reviewed_lines = base_lines.clone();
        for (i, line) in reviewed_lines.iter_mut().enumerate().take(20).skip(10) {
            *line = format!("reviewed line {}", i + 1);
        }
        repo.put("code.txt", format!("{}\n", reviewed_lines.join("\n")));
        let old_head = repo.commit();

        repo.git(&["checkout", "main"]);
        let mut trunk_lines: Vec<String> = (1..=20).map(|i| format!("trunk header {i}")).collect();
        trunk_lines.append(&mut base_lines);
        repo.put("code.txt", format!("{}\n", trunk_lines.join("\n")));
        let new_base = repo.commit();

        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);
        let mut updated_lines: Vec<String> =
            (1..=20).map(|i| format!("trunk header {i}")).collect();
        updated_lines.extend(reviewed_lines);
        // Edit 1 line inside the 10-line reviewed hunk (1-based line 35 in new revision).
        updated_lines[34] = "reviewed line 15 updated".into();
        repo.put("code.txt", format!("{}\n", updated_lines.join("\n")));
        repo.commit();

        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 1);
        assert_eq!(review.total_additions, 1);
        assert_eq!(review.total_deletions, 1);
        let file = &review.files[0];
        assert_eq!(file.path, "code.txt");
        assert_eq!(file.hunks.len(), 1);
        let hunk = &file.hunks[0];
        assert!(hunk.lines.iter().all(|line| !matches!(
            line.kind,
            DiffLineKind::MovedFrom { .. } | DiffLineKind::MovedTo { .. }
        )));
        let removed = hunk
            .lines
            .iter()
            .find(|line| line.kind == DiffLineKind::Removed)
            .unwrap();
        let added = hunk
            .lines
            .iter()
            .find(|line| line.kind == DiffLineKind::Added)
            .unwrap();
        assert_eq!(removed.text, "reviewed line 15");
        assert_eq!(added.text, "reviewed line 15 updated");
        assert_eq!(removed.old_line, Some(35));
        assert_eq!(added.new_line, Some(35));
    }

    #[test]
    fn renaming_modified_file_with_zero_content_edits_across_rebase_emits_pure_rename() {
        let repo = Repo::new();
        let base_content = numbered_lines("stable line", 15);
        repo.put("original.txt", &base_content);
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        let modified = base_content.replace("stable line 10", "modified line 10");
        repo.put("original.txt", &modified);
        let old_head = repo.commit();

        repo.git(&["checkout", "main"]);
        let trunk_shifted = format!("trunk top 1\ntrunk top 2\n{base_content}");
        repo.put("original.txt", &trunk_shifted);
        let new_base = repo.commit();

        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);
        repo.git(&["mv", "original.txt", "renamed.txt"]);
        repo.commit();

        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 1);
        assert_eq!(review.total_additions, 0);
        assert_eq!(review.total_deletions, 0);
        let file = &review.files[0];
        assert_eq!(file.path, "renamed.txt");
        assert_eq!(file.old_path.as_deref(), Some("original.txt"));
        assert!(matches!(
            file.change_kind,
            FileChangeKind::Renamed { ref from, similarity: 100 } if from == "original.txt"
        ));
        assert!(file.hunks.is_empty());
    }

    #[test]
    fn partial_and_whole_hunk_trunk_adoption_emit_zero_false_reverts() {
        let repo = Repo::new();
        let mut partial_base: Vec<String> = (1..=25).map(|i| format!("partial {i}")).collect();
        let mut whole_base: Vec<String> = (1..=25).map(|i| format!("whole {i}")).collect();
        repo.put("partial.txt", format!("{}\n", partial_base.join("\n")));
        repo.put("whole.txt", format!("{}\n", whole_base.join("\n")));
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        let mut partial_branch = partial_base.clone();
        partial_branch[2] = "partial 3 branch".into();
        partial_branch[21] = "partial 22 branch".into();
        let mut whole_branch = whole_base.clone();
        whole_branch[4] = "whole 5 branch".into();
        repo.put("partial.txt", format!("{}\n", partial_branch.join("\n")));
        repo.put("whole.txt", format!("{}\n", whole_branch.join("\n")));
        let old_head = repo.commit();

        repo.git(&["checkout", "main"]);
        // Trunk adopts 1 of 2 hunks in partial.txt, and adopts the whole hunk in whole.txt
        // alongside an unrelated trunk edit.
        partial_base[2] = "partial 3 branch".into();
        whole_base[4] = "whole 5 branch".into();
        whole_base[20] = "whole 21 unrelated trunk edit".into();
        repo.put("partial.txt", format!("{}\n", partial_base.join("\n")));
        repo.put("whole.txt", format!("{}\n", whole_base.join("\n")));
        let new_base = repo.commit();

        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);

        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 0);
        assert!(review.files.is_empty());
    }

    #[test]
    fn merged_hunks_via_trunk_deletion_and_shifted_duplicate_edits_emit_zero_spurious_hunks() {
        let repo = Repo::new();
        let merge_base = concat!(
            "head 1\nhead 2\nhead 3\n",
            "first target\n",
            "middle 1\nmiddle 2\nmiddle 3\nmiddle 4\nmiddle 5\nmiddle 6\nmiddle 7\n",
            "second target\n",
            "tail 1\ntail 2\ntail 3\n"
        );
        let dup_base = concat!(
            "section a\nctx a1\nkeep a\nitem = 1\nctx a2\n",
            "spacer 1\nspacer 2\nspacer 3\nspacer 4\nspacer 5\nspacer 6\nspacer 7\n",
            "section b\nctx b1\nkeep b\nitem = 1\nctx b2\n"
        );
        repo.put("merge.txt", merge_base);
        repo.put("dup.txt", dup_base);
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        repo.put(
            "merge.txt",
            merge_base
                .replace("first target", "first reviewed")
                .replace("second target", "second reviewed"),
        );
        repo.put("dup.txt", dup_base.replace("item = 1", "item = 2"));
        let old_head = repo.commit();

        repo.git(&["checkout", "main"]);
        // Delete middle lines so the two branch hunks merge into one hunk after rebase.
        repo.put(
            "merge.txt",
            merge_base.replace("middle 2\nmiddle 3\nmiddle 4\nmiddle 5\nmiddle 6\n", ""),
        );
        // Shift context near one of the duplicate edits.
        repo.put(
            "dup.txt",
            dup_base.replace("ctx b1\n", "trunk shifted ctx b1\n"),
        );
        let new_base = repo.commit();

        repo.git(&["checkout", "review"]);
        repo.git(&["rebase", "main"]);

        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 0);
        assert!(review.files.is_empty());
    }

    #[test]
    fn conflict_on_one_file_uses_clean_synthetic_diff_for_others_and_never_leaks_markers() {
        let repo = Repo::new();
        let mut clean_base: Vec<String> = (1..=30).map(|i| format!("clean {i}")).collect();
        repo.put("clean.txt", format!("{}\n", clean_base.join("\n")));
        repo.put("conflict.txt", "header\nshared line\nfooter\n");
        let old_base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        let mut clean_reviewed = clean_base.clone();
        for (i, line) in clean_reviewed.iter_mut().enumerate().take(20).skip(10) {
            *line = format!("clean reviewed {}", i + 1);
        }
        repo.put("clean.txt", format!("{}\n", clean_reviewed.join("\n")));
        repo.put("conflict.txt", "header\nbranch version\nfooter\n");
        let old_head = repo.commit();

        repo.git(&["checkout", "main"]);
        let mut clean_trunk: Vec<String> = (1..=20).map(|i| format!("trunk top {i}")).collect();
        clean_trunk.append(&mut clean_base);
        repo.put("clean.txt", format!("{}\n", clean_trunk.join("\n")));
        repo.put("conflict.txt", "header\ntrunk version\nfooter\n");
        let new_base = repo.commit();

        // Simulate a resolved rebase on top of new_base with a 1-line follow-up edit in clean.txt.
        repo.git(&["checkout", "-B", "review", &new_base]);
        let mut clean_final: Vec<String> = (1..=20).map(|i| format!("trunk top {i}")).collect();
        clean_final.extend(clean_reviewed);
        clean_final[34] = "clean reviewed 15 edited".into();
        repo.put("clean.txt", format!("{}\n", clean_final.join("\n")));
        repo.put("conflict.txt", "header\nresolved version\nfooter\n");
        repo.commit();

        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 2);
        let clean = review.files.iter().find(|f| f.path == "clean.txt").unwrap();
        assert_eq!((clean.additions, clean.deletions), (1, 1));
        assert!(
            clean
                .hunks
                .iter()
                .flat_map(|h| &h.lines)
                .all(|line| !matches!(
                    line.kind,
                    DiffLineKind::MovedFrom { .. } | DiffLineKind::MovedTo { .. }
                ))
        );
        let conflict = review
            .files
            .iter()
            .find(|f| f.path == "conflict.txt")
            .unwrap();
        assert!(!conflict.hunks.is_empty());
        for file in &review.files {
            for hunk in &file.hunks {
                for line in &hunk.lines {
                    assert!(
                        !line.text.starts_with("<<<<<<<")
                            && !line.text.starts_with("=======")
                            && !line.text.starts_with(">>>>>>>"),
                        "conflict marker leaked in {}: {:?}",
                        file.path,
                        line.text
                    );
                }
            }
        }
    }

    #[test]
    fn compare_since_last_review_leaves_repo_byte_identical_and_cleans_scratch_dirs() {
        let (repo, old_base, old_head, new_base) = rebased();
        repo.put("after.txt", "new edit\n");
        repo.commit();

        let scratch = create_diff_scratch_dir().unwrap();
        let scratch_path = scratch.path.clone();
        assert!(scratch_path.is_dir());
        drop(scratch);
        assert!(!scratch_path.exists());

        let before_repo = snapshot_tree(&repo.0.path);
        let review = repo.since(&old_base, &old_head, &new_base, &[]);
        assert_eq!(review.total_files, 1);
        let after_repo = snapshot_tree(&repo.0.path);
        assert_eq!(before_repo, after_repo);
    }

    #[test]
    fn detects_unsupported_merge_tree_errors_for_fallback() {
        assert!(is_unsupported_merge_tree_error(
            Some(129),
            "error: unknown option `merge-base'"
        ));
        assert!(is_unsupported_merge_tree_error(
            Some(1),
            "usage: git merge-tree <base-tree> <branch1> <branch2>"
        ));
        assert!(!is_unsupported_merge_tree_error(
            Some(128),
            "fatal: not a git repository"
        ));
    }
}
