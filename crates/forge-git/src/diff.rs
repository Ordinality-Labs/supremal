//! Read-only review diffs from local Git objects.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Output};

use forge_core::derived::DerivedFileConfig;
use forge_core::diff::{
    AnchorFileStatus, AnchorPathChange, CommentAnchor, CommentPlacement, CommentSide,
    DEFAULT_MIN_MOVE_LINES, DiffLimits, FileChangeKind, FileDiff, FileKind, ImageBlob,
    RelocatedComment, ReviewDiff, classify_file_kind, detect_moved_code, diff_since_last_review,
    parse_unified_diff, relocate_comments_with_status,
};

use crate::{GitError, safe_git_command, validate_safe_rev};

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
    let comments = relocate_anchors(repo, &base, &head, anchors, limits)?;
    Ok(ReviewDiff {
        base_rev: base_rev.into(),
        head_rev: head_rev.into(),
        compared_against_rev: None,
        trunk_changes_removed: false,
        total_files: files.len(),
        total_additions: files.iter().map(|file| file.additions).sum(),
        total_deletions: files.iter().map(|file| file.deletions).sum(),
        comments,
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
    let mut old = patch(repo, &old_base_id, &old_head_id, derived, limits)?;
    let mut new = patch(repo, &new_base_id, &new_head_id, derived, limits)?;
    let mut unchanged = BTreeSet::new();
    let new_by_path: BTreeMap<_, _> = new.iter().map(|file| (file.path.as_str(), file)).collect();
    for file in &old {
        if let Some(current) = new_by_path.get(file.path.as_str()) {
            if current.file_kind != FileKind::Text
                && file.change_kind == current.change_kind
                && (matches!(file.change_kind, FileChangeKind::Added)
                    || same_entry(
                        repo,
                        &old_base_id,
                        &new_base_id,
                        file.old_path.as_deref().unwrap_or(&file.path),
                    )?)
                && (matches!(file.change_kind, FileChangeKind::Deleted)
                    || same_entry(repo, &old_head_id, &new_head_id, &file.path)?)
            {
                unchanged.insert(file.path.clone());
            }
        } else if !new.iter().any(|current| {
            current.old_path.as_deref() == Some(&file.path)
                || file.old_path.is_some() && current.old_path == file.old_path
        }) && adopted_by_trunk(
            repo,
            &old_base_id,
            &old_head_id,
            &new_base_id,
            &new_head_id,
            file,
        )? {
            unchanged.insert(file.path.clone());
        }
    }
    old.retain(|file| !unchanged.contains(&file.path));
    new.retain(|file| !unchanged.contains(&file.path));
    let mut review = diff_since_last_review(&old, &new, old_head, new_head);
    review.base_rev = new_base.into();
    detect_moved_code(&mut review.files, DEFAULT_MIN_MOVE_LINES);
    for file in &mut review.files {
        if matches!(file.file_kind, FileKind::Image { .. }) {
            let reviewed = old
                .iter()
                .find(|old| old.path == file.path || file.old_path.as_deref() == Some(&old.path));
            if let Some(reviewed) = reviewed {
                file.image_old =
                    image_blob(repo, &old_head_id, &reviewed.path, limits.max_image_bytes)?;
                file.image_new =
                    image_blob(repo, &new_head_id, &file.path, limits.max_image_bytes)?;
            } else {
                load_images(repo, &new_base_id, &new_head_id, file, limits)?;
            }
        }
    }
    review.comments = relocate_anchors(repo, &new_base_id, &new_head_id, anchors, limits)?;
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

fn git(repo: &Path, args: &[&str]) -> Command {
    let mut cmd = safe_git_command(Some(repo), args, None, false);
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "");
    cmd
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
    if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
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
    let bytes = checked(&args, git(repo, &args).output()?)?;
    Ok(parse_unified_diff(
        &String::from_utf8_lossy(&bytes),
        derived,
        limits,
    ))
}

fn blob_size(repo: &Path, revision: &str, path: &str) -> Result<Option<usize>, DiffError> {
    if path.contains('\0') {
        return Ok(None);
    }
    let object = format!("{revision}:{path}");
    let args = ["cat-file", "-t", &object];
    let output = git(repo, &args).output()?;
    if !output.status.success() || output.stdout.trim_ascii() != b"blob" {
        return Ok(None);
    }
    let args = ["cat-file", "-s", &object];
    let size = checked(&args, git(repo, &args).output()?)?;
    std::str::from_utf8(&size)
        .unwrap_or_default()
        .trim()
        .parse()
        .map(Some)
        .map_err(|_| GitError::InvalidArg("Git did not return a blob size".into()))
}

fn show_blob(repo: &Path, revision: &str, path: &str) -> Result<Vec<u8>, DiffError> {
    let object = format!("{revision}:{path}");
    let args = [
        "show",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &object,
        "--",
    ];
    checked(&args, git(repo, &args).output()?)
}

fn load_images(
    repo: &Path,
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
        file.image_old = image_blob(repo, base, path, limits.max_image_bytes)?;
    }
    if file.change_kind != FileChangeKind::Deleted {
        file.image_new = image_blob(repo, head, &file.path, limits.max_image_bytes)?;
    }
    Ok(())
}

fn image_blob(
    repo: &Path,
    rev: &str,
    path: &str,
    limit: usize,
) -> Result<Option<ImageBlob>, DiffError> {
    let FileKind::Image { mime } = classify_file_kind(path, false) else {
        return Ok(None);
    };
    let Some(byte_size) = blob_size(repo, rev, path)? else {
        return Ok(None);
    };
    let truncated = byte_size > limit;
    let data_base64 = if truncated {
        None
    } else {
        Some(base64(&show_blob(repo, rev, path)?))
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

fn relocate_anchors(
    repo: &Path,
    base_rev: &str,
    head_rev: &str,
    anchors: &[CommentAnchor],
    limits: &DiffLimits,
) -> Result<Vec<RelocatedComment>, DiffError> {
    if anchors.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_side_and_revision: BTreeMap<(bool, &str), Vec<usize>> = BTreeMap::new();
    for (index, anchor) in anchors.iter().enumerate() {
        let is_new = anchor.side == CommentSide::New;
        by_side_and_revision
            .entry((is_new, anchor.revision.as_str()))
            .or_default()
            .push(index);
    }
    let mut results: Vec<Option<RelocatedComment>> = vec![None; anchors.len()];
    let mut base_loaded_paths = BTreeSet::new();
    let mut base_file_statuses = BTreeMap::new();
    let mut head_loaded_paths = BTreeSet::new();
    let mut head_file_statuses = BTreeMap::new();

    for ((is_new, revision), indices) in by_side_and_revision {
        let anchor_oid = if revision.is_empty() {
            None
        } else {
            match commit(repo, revision) {
                Ok(oid) => Some(oid),
                Err(GitError::InvalidArg(_) | GitError::CommandFailed { .. }) => None,
                Err(err) => return Err(err),
            }
        };
        let Some(anchor_oid) = anchor_oid else {
            for index in indices {
                let anchor = &anchors[index];
                results[index] = Some(RelocatedComment {
                    id: anchor.id.clone(),
                    author: anchor.author.clone(),
                    body: anchor.body.clone(),
                    placement: CommentPlacement::Outdated {
                        original_path: anchor.path.clone(),
                        original_revision: anchor.revision.clone(),
                        original_line: anchor.line,
                        reason: "anchor revision is missing or unresolvable".into(),
                    },
                });
            }
            continue;
        };

        let (target_rev, loaded_paths, file_statuses) = if is_new {
            (head_rev, &mut head_loaded_paths, &mut head_file_statuses)
        } else {
            (base_rev, &mut base_loaded_paths, &mut base_file_statuses)
        };

        let path_changes = if anchor_oid == target_rev {
            BTreeMap::new()
        } else {
            diff_path_changes(repo, &anchor_oid, target_rev)?
        };

        let group_anchors: Vec<CommentAnchor> =
            indices.iter().map(|&i| anchors[i].clone()).collect();
        anchor_contents(
            repo,
            target_rev,
            &group_anchors,
            &path_changes,
            limits,
            loaded_paths,
            file_statuses,
        )?;
        let relocated = relocate_comments_with_status(&group_anchors, &path_changes, file_statuses);
        for (index, comment) in indices.into_iter().zip(relocated) {
            results[index] = Some(comment);
        }
    }

    Ok(results.into_iter().flatten().collect())
}

fn diff_path_changes(
    repo: &Path,
    from_rev: &str,
    to_rev: &str,
) -> Result<BTreeMap<String, AnchorPathChange>, DiffError> {
    let args = [
        "diff",
        "--name-status",
        "-z",
        "-B",
        "-M",
        "-C",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        from_rev,
        to_rev,
        "--",
    ];
    let bytes = checked(&args, git(repo, &args).output()?)?;
    let mut renames = BTreeMap::new();
    let mut rename_destinations = BTreeSet::new();
    let mut copies_from: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut broken_rewrites = BTreeSet::new();
    let mut deleted = BTreeSet::new();

    let mut fields = bytes.split(|&b| b == 0);
    while let Some(status) = fields.next() {
        if status.is_empty() {
            break;
        }
        match status[0] {
            b'R' => {
                let (Some(old), Some(new)) = (fields.next(), fields.next()) else {
                    break;
                };
                let old = String::from_utf8_lossy(old).into_owned();
                let new = String::from_utf8_lossy(new).into_owned();
                if old != new {
                    rename_destinations.insert(new.clone());
                    renames.insert(old, new);
                }
            }
            b'C' => {
                let (Some(old), Some(new)) = (fields.next(), fields.next()) else {
                    break;
                };
                let old = String::from_utf8_lossy(old).into_owned();
                let new = String::from_utf8_lossy(new).into_owned();
                copies_from.entry(old).or_default().push(new);
            }
            b'D' => {
                let Some(path) = fields.next() else { break };
                deleted.insert(String::from_utf8_lossy(path).into_owned());
            }
            b'M' => {
                let Some(path) = fields.next() else { break };
                if status.len() > 1 {
                    broken_rewrites.insert(String::from_utf8_lossy(path).into_owned());
                }
            }
            _ => {
                let _ = fields.next();
            }
        }
    }

    let mut changes = BTreeMap::new();
    for (old, new) in renames {
        changes.insert(old, AnchorPathChange::Renamed(new));
    }
    for path in broken_rewrites {
        if changes.contains_key(&path) {
            continue;
        }
        if let Some(dests) = copies_from.get(&path)
            && dests.len() == 1
        {
            changes.insert(path, AnchorPathChange::Renamed(dests[0].clone()));
        } else {
            changes.insert(path, AnchorPathChange::Replaced);
        }
    }
    for path in deleted {
        changes.entry(path).or_insert(AnchorPathChange::Deleted);
    }
    for dest in rename_destinations {
        changes.entry(dest).or_insert(AnchorPathChange::Replaced);
    }
    Ok(changes)
}

fn anchor_contents(
    repo: &Path,
    revision: &str,
    anchors: &[CommentAnchor],
    path_changes: &BTreeMap<String, AnchorPathChange>,
    limits: &DiffLimits,
    loaded_paths: &mut BTreeSet<String>,
    file_statuses: &mut BTreeMap<String, AnchorFileStatus>,
) -> Result<(), DiffError> {
    let paths: BTreeSet<&str> = anchors
        .iter()
        .filter_map(|anchor| match path_changes.get(&anchor.path) {
            Some(AnchorPathChange::Deleted | AnchorPathChange::Replaced) => None,
            Some(AnchorPathChange::Renamed(new_path)) => Some(new_path.as_str()),
            None => Some(anchor.path.as_str()),
        })
        .collect();
    for path in paths {
        if !loaded_paths.insert(path.into()) {
            continue;
        }
        let Some(size) = blob_size(repo, revision, path)? else {
            continue;
        };
        if size > limits.max_file_bytes {
            file_statuses.insert(path.into(), AnchorFileStatus::TooLarge);
            continue;
        }
        if let Ok(text) = String::from_utf8(show_blob(repo, revision, path)?) {
            let lines = text
                .split_terminator('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line).to_owned())
                .collect();
            file_statuses.insert(path.into(), AnchorFileStatus::Lines(lines));
        }
    }
    Ok(())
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

    fn make_large_body(prefix: &str, target_block: &str) -> String {
        let mut body = String::from(target_block);
        for index in 0..25 {
            body.push_str(&format!(
                "{prefix} stable filler line number {index:03} for rename detection\n"
            ));
        }
        body
    }

    fn make_anchor(id: &str, path: &str, revision: &str, line: u32) -> CommentAnchor {
        CommentAnchor {
            id: id.into(),
            author: "Reviewer".into(),
            body: "Check this".into(),
            path: path.into(),
            revision: revision.into(),
            line,
            side: CommentSide::New,
            context_before: vec!["before".into()],
            target_line: "target".into(),
            context_after: vec!["after".into()],
        }
    }

    #[test]
    fn multi_round_rename_plus_replace_uses_anchor_revision() {
        let repo = Repo::new();
        repo.put("base.txt", "base\n");
        let base = repo.commit();

        // Round 1: original file at a.txt (anchor created here).
        let original = make_large_body("alpha", "before\ntarget\nafter\n");
        repo.put("a.txt", &original);
        let round1 = repo.commit();

        // Round 2 (last review): a.txt renamed to b.txt.
        repo.git(&["mv", "a.txt", "b.txt"]);
        let round2 = repo.commit();

        // Round 3: unrelated file added at a.txt (even containing the same lines!).
        let unrelated = make_large_body("unrelated", "extra\nbefore\ntarget\nafter\n");
        repo.put("a.txt", &unrelated);
        let round3 = repo.commit();

        let anchor_round1 = make_anchor("r1", "a.txt", &round1, 2);
        let anchor_round3 = make_anchor("r3", "a.txt", &round3, 3);
        let anchors = [anchor_round1, anchor_round3];

        let since = compare_since_last_review(
            &repo.0.path,
            &base,
            &round2,
            &base,
            &round3,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();
        assert_eq!(since.comments.len(), 2);
        assert_eq!(since.comments[0].id, "r1");
        assert_eq!(
            since.comments[0].placement,
            CommentPlacement::Current {
                path: "b.txt".into(),
                line: 2,
                side: CommentSide::New,
            }
        );
        assert_eq!(since.comments[1].id, "r3");
        assert_eq!(
            since.comments[1].placement,
            CommentPlacement::Current {
                path: "a.txt".into(),
                line: 3,
                side: CommentSide::New,
            }
        );
    }

    #[test]
    fn single_step_move_plus_replace_routes_to_moved_path_and_marks_in_place_replace_outdated() {
        let repo = Repo::new();
        let original = make_large_body("alpha", "before\ntarget\nafter\n");
        let replaced_only = make_large_body("beta", "before\ntarget\nafter\n");
        repo.put("moved.txt", &original);
        repo.put("replaced.txt", &replaced_only);
        let rev1 = repo.commit();

        // Single commit: move moved.txt -> moved_dest.txt AND put unrelated content at moved.txt,
        // and replace replaced.txt in place with unrelated content that happens to contain matching lines.
        repo.git(&["mv", "moved.txt", "moved_dest.txt"]);
        repo.put(
            "moved.txt",
            make_large_body("new_unrelated", "pad\nbefore\ntarget\nafter\n"),
        );
        repo.put(
            "replaced.txt",
            make_large_body("totally_different", "pad\nbefore\ntarget\nafter\n"),
        );
        let rev2 = repo.commit();

        let anchors = [
            make_anchor("moved", "moved.txt", &rev1, 2),
            make_anchor("replaced", "replaced.txt", &rev1, 2),
        ];
        let diff = compare_revisions(
            &repo.0.path,
            &rev1,
            &rev2,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        assert_eq!(
            diff.comments[0].placement,
            CommentPlacement::Current {
                path: "moved_dest.txt".into(),
                line: 2,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            diff.comments[1].placement,
            CommentPlacement::Outdated {
                original_path: "replaced.txt".into(),
                original_revision: rev1,
                original_line: 2,
                reason: "file replaced by an unrelated file".into(),
            }
        );
    }

    #[test]
    fn relocates_crlf_files_and_reports_oversized_non_utf8_and_bad_revision_anchors() {
        let repo = Repo::new();
        repo.put("crlf.txt", "before\r\ntarget\r\nafter\r\n");
        repo.put("big.txt", "before\ntarget\nafter\n");
        repo.put("bin.txt", [0xff, 0xfe, 0x00, 0x01]);
        let rev1 = repo.commit();

        repo.put("crlf.txt", "prefix\r\nbefore\r\ntarget\r\nafter\r\n");
        repo.put(
            "big.txt",
            format!("before\ntarget\nafter\n{}", "x".repeat(256)),
        );
        let rev2 = repo.commit();

        let anchors = [
            make_anchor("crlf", "crlf.txt", &rev1, 2),
            make_anchor("big", "big.txt", &rev1, 2),
            make_anchor("bin", "bin.txt", &rev1, 1),
            make_anchor("empty_rev", "crlf.txt", "", 2),
            make_anchor("bad_rev", "crlf.txt", "nonexistent-rev", 2),
        ];
        let diff = compare_revisions(
            &repo.0.path,
            &rev1,
            &rev2,
            &DerivedFileConfig::default(),
            &DiffLimits {
                max_file_bytes: 64,
                ..DiffLimits::default()
            },
            &anchors,
        )
        .unwrap();

        assert_eq!(
            diff.comments[0].placement,
            CommentPlacement::Current {
                path: "crlf.txt".into(),
                line: 3,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            diff.comments[1].placement,
            CommentPlacement::Outdated {
                original_path: "big.txt".into(),
                original_revision: rev1.clone(),
                original_line: 2,
                reason: "file exceeds maximum size limit".into(),
            }
        );
        assert_eq!(
            diff.comments[2].placement,
            CommentPlacement::Outdated {
                original_path: "bin.txt".into(),
                original_revision: rev1,
                original_line: 1,
                reason: "file deleted or unavailable".into(),
            }
        );
        assert_eq!(
            diff.comments[3].placement,
            CommentPlacement::Outdated {
                original_path: "crlf.txt".into(),
                original_revision: String::new(),
                original_line: 2,
                reason: "anchor revision is missing or unresolvable".into(),
            }
        );
        assert_eq!(
            diff.comments[4].placement,
            CommentPlacement::Outdated {
                original_path: "crlf.txt".into(),
                original_revision: "nonexistent-rev".into(),
                original_line: 2,
                reason: "anchor revision is missing or unresolvable".into(),
            }
        );
    }
}
