//! Read-only review diffs from local Git objects.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;

use forge_core::derived::DerivedFileConfig;
use forge_core::diff::{
    CommentAnchor, CommentSide, DEFAULT_MIN_MOVE_LINES, DiffLimits, FileChangeKind, FileDiff,
    FileKind, ImageBlob, ReviewDiff, classify_file_kind, detect_moved_code, diff_since_last_review,
    parse_unified_diff, relocate_comments,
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
    load_diff_images(repo, &base, &head, &mut files, limits)?;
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
    let mut old = patch(repo, &old_base_id, &old_head_id, derived, limits)?;
    let mut new = patch(repo, &new_base_id, &new_head_id, derived, limits)?;
    let mut unchanged = BTreeSet::new();
    let new_by_path: BTreeMap<_, _> = new.iter().map(|file| (file.path.as_str(), file)).collect();
    let new_old_paths: BTreeSet<_> = new
        .iter()
        .filter_map(|file| file.old_path.as_deref())
        .collect();
    let has_new_rename_from = |file: &FileDiff| {
        new_old_paths.contains(file.path.as_str())
            || file
                .old_path
                .as_deref()
                .is_some_and(|old_path| new_old_paths.contains(old_path))
    };
    let mut paths_by_rev: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for file in &old {
        if let Some(current) = new_by_path.get(file.path.as_str()) {
            if current.file_kind != FileKind::Text && file.change_kind == current.change_kind {
                if !matches!(file.change_kind, FileChangeKind::Added) {
                    let old_path = file.old_path.as_deref().unwrap_or(&file.path);
                    paths_by_rev
                        .entry(old_base_id.as_str())
                        .or_default()
                        .insert(old_path);
                    paths_by_rev
                        .entry(new_base_id.as_str())
                        .or_default()
                        .insert(old_path);
                }
                if !matches!(file.change_kind, FileChangeKind::Deleted) {
                    paths_by_rev
                        .entry(old_head_id.as_str())
                        .or_default()
                        .insert(file.path.as_str());
                    paths_by_rev
                        .entry(new_head_id.as_str())
                        .or_default()
                        .insert(file.path.as_str());
                }
            }
        } else if !has_new_rename_from(file) {
            if file.change_kind == FileChangeKind::Deleted {
                for rev in [
                    old_base_id.as_str(),
                    old_head_id.as_str(),
                    new_base_id.as_str(),
                    new_head_id.as_str(),
                ] {
                    paths_by_rev
                        .entry(rev)
                        .or_default()
                        .insert(file.path.as_str());
                }
            } else {
                for rev in [
                    old_head_id.as_str(),
                    new_base_id.as_str(),
                    new_head_id.as_str(),
                ] {
                    paths_by_rev
                        .entry(rev)
                        .or_default()
                        .insert(file.path.as_str());
                }
                if let FileChangeKind::Renamed { from, .. } = &file.change_kind {
                    for rev in [
                        old_base_id.as_str(),
                        old_head_id.as_str(),
                        new_base_id.as_str(),
                        new_head_id.as_str(),
                    ] {
                        paths_by_rev.entry(rev).or_default().insert(from.as_str());
                    }
                }
            }
        }
    }
    let mut trees: BTreeMap<&str, TreeEntries> = BTreeMap::new();
    for (rev, paths) in &paths_by_rev {
        if !paths.is_empty() {
            let path_list: Vec<&str> = paths.iter().copied().collect();
            trees.insert(*rev, tree_entries(repo, rev, &path_list)?);
        }
    }
    let empty_tree = TreeEntries::new();
    let old_base_entries = trees.get(old_base_id.as_str()).unwrap_or(&empty_tree);
    let old_head_entries = trees.get(old_head_id.as_str()).unwrap_or(&empty_tree);
    let new_base_entries = trees.get(new_base_id.as_str()).unwrap_or(&empty_tree);
    let new_head_entries = trees.get(new_head_id.as_str()).unwrap_or(&empty_tree);
    for file in &old {
        if let Some(current) = new_by_path.get(file.path.as_str()) {
            if current.file_kind != FileKind::Text
                && file.change_kind == current.change_kind
                && (matches!(file.change_kind, FileChangeKind::Added)
                    || same_entry(
                        old_base_entries,
                        new_base_entries,
                        file.old_path.as_deref().unwrap_or(&file.path),
                    ))
                && (matches!(file.change_kind, FileChangeKind::Deleted)
                    || same_entry(old_head_entries, new_head_entries, &file.path))
            {
                unchanged.insert(file.path.clone());
            }
        } else if !has_new_rename_from(file)
            && adopted_by_trunk(
                old_base_entries,
                old_head_entries,
                new_base_entries,
                new_head_entries,
                file,
            )
        {
            unchanged.insert(file.path.clone());
        }
    }
    old.retain(|file| !unchanged.contains(&file.path));
    new.retain(|file| !unchanged.contains(&file.path));
    let mut review = diff_since_last_review(&old, &new, old_head, new_head);
    review.base_rev = new_base.into();
    detect_moved_code(&mut review.files, DEFAULT_MIN_MOVE_LINES);
    load_since_last_review_images(
        repo,
        &old,
        &old_head_id,
        &new_base_id,
        &new_head_id,
        &mut review.files,
        limits,
    )?;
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

type TreeEntries = BTreeMap<Vec<u8>, Vec<u8>>;

const MAX_LS_TREE_ARG_BYTES: usize = 16 * 1024;

fn adopted_by_trunk(
    old_base: &TreeEntries,
    old_head: &TreeEntries,
    new_base: &TreeEntries,
    new_head: &TreeEntries,
    file: &FileDiff,
) -> bool {
    let adopted_removal = |path: &str| {
        let key = path.as_bytes();
        old_base.contains_key(key)
            && !old_head.contains_key(key)
            && !new_base.contains_key(key)
            && !new_head.contains_key(key)
    };
    if file.change_kind == FileChangeKind::Deleted {
        return adopted_removal(&file.path);
    }
    if !same_entry(old_head, new_base, &file.path) || !same_entry(old_head, new_head, &file.path) {
        return false;
    }
    match &file.change_kind {
        FileChangeKind::Renamed { from, .. } => adopted_removal(from),
        _ => true,
    }
}

fn tree_entries(repo: &Path, rev: &str, paths: &[&str]) -> Result<TreeEntries, DiffError> {
    let mut entries = TreeEntries::new();
    if paths.is_empty() {
        return Ok(entries);
    }
    let mut index = 0;
    while index < paths.len() {
        let start = index;
        let mut arg_bytes = 0usize;
        while index < paths.len() {
            let next_bytes = paths[index].len().saturating_add(3);
            if index > start && arg_bytes.saturating_add(next_bytes) > MAX_LS_TREE_ARG_BYTES {
                break;
            }
            arg_bytes = arg_bytes.saturating_add(next_bytes);
            index += 1;
        }
        let mut args = Vec::with_capacity(6 + (index - start));
        args.extend_from_slice(&[
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--full-tree",
            rev,
            "--",
        ]);
        args.extend_from_slice(&paths[start..index]);
        let output = checked(&args, git(repo, &args).output()?)?;
        for record in output.split(|&byte| byte == 0) {
            if record.is_empty() {
                continue;
            }
            if let Some(tab) = record.iter().position(|&byte| byte == b'\t') {
                entries.insert(record[tab + 1..].to_vec(), record[..tab].to_vec());
            }
        }
    }
    Ok(entries)
}

fn same_entry(left: &TreeEntries, right: &TreeEntries, path: &str) -> bool {
    let key = path.as_bytes();
    left.get(key)
        .is_some_and(|entry| right.get(key) == Some(entry))
}

pub fn read_derived_config(repo: &Path, revision: &str) -> Result<DerivedFileConfig, DiffError> {
    let rev = commit(repo, revision)?;
    let path = ".supremal.json";
    let Some(meta) = batch_blob_meta(repo, &[(&rev, path)])?
        .into_iter()
        .next()
        .flatten()
    else {
        return Ok(DerivedFileConfig::default());
    };
    if meta.size > DiffLimits::default().max_file_bytes {
        return Err(GitError::InvalidArg(
            "derived file configuration exceeds the size limit".into(),
        ));
    }
    let mut blobs = batch_read_blobs(repo, &[meta.oid.as_str()])?;
    let bytes = blobs
        .remove(&meta.oid)
        .ok_or_else(|| GitError::InvalidArg("Git did not return blob contents".into()))?;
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
    if !is_oid(oid) {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct BlobMeta {
    oid: String,
    size: usize,
}

fn is_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn run_git_with_stdin(repo: &Path, args: &[&str], input: Vec<u8>) -> Result<Vec<u8>, DiffError> {
    let mut child = git(repo, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output();
    let write_result = writer.join().expect("Git stdin writer panicked");
    let stdout = checked(args, output?)?;
    write_result?;
    Ok(stdout)
}

fn batch_blob_meta(
    repo: &Path,
    requests: &[(&str, &str)],
) -> Result<Vec<Option<BlobMeta>>, DiffError> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let mut unique_requests = Vec::new();
    let mut unique_indices: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut slots = Vec::with_capacity(requests.len());
    for &(rev, path) in requests {
        if rev.contains('\0') || path.contains('\0') {
            slots.push(None);
            continue;
        }
        let idx = *unique_indices.entry((rev, path)).or_insert_with(|| {
            let idx = unique_requests.len();
            unique_requests.push((rev, path));
            idx
        });
        slots.push(Some(idx));
    }
    if unique_requests.is_empty() {
        return Ok(vec![None; requests.len()]);
    }
    let mut input = Vec::new();
    for &(rev, path) in &unique_requests {
        input.extend_from_slice(rev.as_bytes());
        input.push(b':');
        input.extend_from_slice(path.as_bytes());
        input.push(0);
    }
    let args = [
        "cat-file",
        "-Z",
        "--batch-check=%(objectname) %(objecttype) %(objectsize)",
    ];
    let stdout = run_git_with_stdin(repo, &args, input)?;
    let Some(body) = stdout.strip_suffix(&[0]) else {
        return Err(GitError::InvalidArg(
            "Git did not terminate batch-check output with NUL".into(),
        ));
    };
    let records: Vec<&[u8]> = body.split(|&b| b == 0).collect();
    if records.len() != unique_requests.len() {
        return Err(GitError::InvalidArg(
            "Git returned unexpected batch-check record count".into(),
        ));
    }
    let mut unique_metas = Vec::with_capacity(records.len());
    for record in records {
        let Ok(line) = std::str::from_utf8(record) else {
            unique_metas.push(None);
            continue;
        };
        let mut parts = line.split(' ');
        let (Some(oid), Some(kind), Some(size_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            unique_metas.push(None);
            continue;
        };
        if !is_oid(oid) || kind != "blob" {
            unique_metas.push(None);
            continue;
        }
        let size = size_str
            .parse()
            .map_err(|_| GitError::InvalidArg("Git did not return a blob size".into()))?;
        unique_metas.push(Some(BlobMeta {
            oid: oid.to_owned(),
            size,
        }));
    }
    Ok(slots
        .into_iter()
        .map(|slot| slot.and_then(|idx| unique_metas[idx].clone()))
        .collect())
}

fn batch_read_blobs(repo: &Path, oids: &[&str]) -> Result<BTreeMap<String, Vec<u8>>, DiffError> {
    let unique_oids: Vec<&str> = oids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique_oids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut input = Vec::new();
    for &oid in &unique_oids {
        if !is_oid(oid) {
            return Err(GitError::InvalidArg("expected a full blob ID".into()));
        }
        input.extend_from_slice(oid.as_bytes());
        input.push(b'\n');
    }
    let args = ["cat-file", "--batch"];
    let stdout = run_git_with_stdin(repo, &args, input)?;
    let mut blobs = BTreeMap::new();
    let mut pos = 0;
    for &expected_oid in &unique_oids {
        let Some(rel_nl) = stdout[pos..].iter().position(|&b| b == b'\n') else {
            return Err(GitError::InvalidArg(
                "Git returned truncated cat-file --batch header".into(),
            ));
        };
        let header = std::str::from_utf8(&stdout[pos..pos + rel_nl]).map_err(|_| {
            GitError::InvalidArg("Git returned non-UTF-8 cat-file --batch header".into())
        })?;
        pos += rel_nl + 1;
        let mut parts = header.split(' ');
        let (Some(oid), Some(kind), Some(size_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(GitError::InvalidArg(
                "Git returned malformed cat-file --batch header".into(),
            ));
        };
        if oid != expected_oid || kind != "blob" {
            return Err(GitError::InvalidArg(
                "Git returned unexpected object in cat-file --batch".into(),
            ));
        }
        let size: usize = size_str
            .parse()
            .map_err(|_| GitError::InvalidArg("Git did not return a blob size".into()))?;
        let end = pos
            .checked_add(size)
            .ok_or_else(|| GitError::InvalidArg("Git blob size overflowed".into()))?;
        let next = end
            .checked_add(1)
            .ok_or_else(|| GitError::InvalidArg("Git blob size overflowed".into()))?;
        if next > stdout.len() || stdout[end] != b'\n' {
            return Err(GitError::InvalidArg(
                "Git returned truncated cat-file --batch payload".into(),
            ));
        }
        blobs.insert(oid.to_owned(), stdout[pos..end].to_vec());
        pos = next;
    }
    if pos != stdout.len() {
        return Err(GitError::InvalidArg(
            "Git returned trailing data from cat-file --batch".into(),
        ));
    }
    Ok(blobs)
}

#[derive(Clone, Copy)]
enum ImageSlot {
    Old,
    New,
}

struct ImageRequest<'a> {
    file_index: usize,
    slot: ImageSlot,
    rev: &'a str,
    path: &'a str,
    mime: String,
}

fn push_image_request<'a>(
    requests: &mut Vec<ImageRequest<'a>>,
    file_index: usize,
    slot: ImageSlot,
    rev: &'a str,
    path: &'a str,
) {
    if let FileKind::Image { mime } = classify_file_kind(path, false) {
        requests.push(ImageRequest {
            file_index,
            slot,
            rev,
            path,
            mime,
        });
    }
}

fn push_diff_image_requests<'a>(
    requests: &mut Vec<ImageRequest<'a>>,
    file_index: usize,
    base: &'a str,
    head: &'a str,
    file: &'a FileDiff,
) {
    if !matches!(file.file_kind, FileKind::Image { .. }) {
        return;
    }
    if file.change_kind != FileChangeKind::Added {
        let path = file.old_path.as_deref().unwrap_or(&file.path);
        push_image_request(requests, file_index, ImageSlot::Old, base, path);
    }
    if file.change_kind != FileChangeKind::Deleted {
        push_image_request(requests, file_index, ImageSlot::New, head, &file.path);
    }
}

fn fetch_image_requests(
    repo: &Path,
    requests: &[ImageRequest<'_>],
    limit: usize,
) -> Result<Vec<(usize, ImageSlot, Option<ImageBlob>)>, DiffError> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let meta_queries: Vec<(&str, &str)> = requests.iter().map(|req| (req.rev, req.path)).collect();
    let metas = batch_blob_meta(repo, &meta_queries)?;
    let oids_to_read: Vec<&str> = metas
        .iter()
        .flatten()
        .filter(|meta| meta.size <= limit)
        .map(|meta| meta.oid.as_str())
        .collect();
    let blobs = batch_read_blobs(repo, &oids_to_read)?;
    let mut results = Vec::with_capacity(requests.len());
    for (req, meta) in requests.iter().zip(metas) {
        let image = meta.map(|meta| {
            let truncated = meta.size > limit;
            let data_base64 = if truncated {
                None
            } else {
                blobs.get(&meta.oid).map(|bytes| base64(bytes))
            };
            ImageBlob {
                mime: req.mime.clone(),
                byte_size: meta.size,
                data_base64,
                truncated,
            }
        });
        results.push((req.file_index, req.slot, image));
    }
    Ok(results)
}

fn apply_image_results(
    files: &mut [FileDiff],
    results: Vec<(usize, ImageSlot, Option<ImageBlob>)>,
) {
    for (file_index, slot, image) in results {
        match slot {
            ImageSlot::Old => files[file_index].image_old = image,
            ImageSlot::New => files[file_index].image_new = image,
        }
    }
}

fn load_diff_images(
    repo: &Path,
    base: &str,
    head: &str,
    files: &mut [FileDiff],
    limits: &DiffLimits,
) -> Result<(), DiffError> {
    let mut requests = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        push_diff_image_requests(&mut requests, file_index, base, head, file);
    }
    let results = fetch_image_requests(repo, &requests, limits.max_image_bytes)?;
    apply_image_results(files, results);
    Ok(())
}

fn load_since_last_review_images(
    repo: &Path,
    old: &[FileDiff],
    old_head_id: &str,
    new_base_id: &str,
    new_head_id: &str,
    files: &mut [FileDiff],
    limits: &DiffLimits,
) -> Result<(), DiffError> {
    let mut requests = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        if !matches!(file.file_kind, FileKind::Image { .. }) {
            continue;
        }
        let reviewed = old
            .iter()
            .find(|old| old.path == file.path || file.old_path.as_deref() == Some(&old.path));
        if let Some(reviewed) = reviewed {
            push_image_request(
                &mut requests,
                file_index,
                ImageSlot::Old,
                old_head_id,
                &reviewed.path,
            );
            push_image_request(
                &mut requests,
                file_index,
                ImageSlot::New,
                new_head_id,
                &file.path,
            );
        } else {
            push_diff_image_requests(&mut requests, file_index, new_base_id, new_head_id, file);
        }
    }
    let results = fetch_image_requests(repo, &requests, limits.max_image_bytes)?;
    apply_image_results(files, results);
    Ok(())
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
    let paths: Vec<&str> = anchors
        .iter()
        .filter(|anchor| anchor.side == side)
        .map(|anchor| {
            renames
                .get(anchor.path.as_str())
                .copied()
                .unwrap_or(&anchor.path)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let meta_queries: Vec<(&str, &str)> = paths.iter().map(|&path| (revision, path)).collect();
    let metas = batch_blob_meta(repo, &meta_queries)?;
    let eligible: Vec<(&str, &str)> = paths
        .iter()
        .zip(&metas)
        .filter_map(|(&path, meta)| {
            meta.as_ref()
                .filter(|meta| meta.size <= limits.max_file_bytes)
                .map(|meta| (path, meta.oid.as_str()))
        })
        .collect();
    let oids: Vec<&str> = eligible.iter().map(|&(_, oid)| oid).collect();
    let blobs = batch_read_blobs(repo, &oids)?;
    let mut contents = BTreeMap::new();
    for (path, oid) in eligible {
        if let Some(bytes) = blobs.get(oid)
            && let Ok(text) = std::str::from_utf8(bytes)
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
        let reviewed_entries = tree_entries(&repo.0.path, &reviewed, &["missing"]).unwrap();
        let trunk_entries = tree_entries(&repo.0.path, &trunk, &["missing"]).unwrap();
        assert!(!same_entry(&reviewed_entries, &trunk_entries, "missing"));
    }

    #[test]
    fn batched_trunk_adoption_handles_multiple_modified_deleted_and_renamed_files() {
        let repo = Repo::new();
        repo.put("mod_adopted_1.txt", "before 1\n");
        repo.put("mod_adopted_2.txt", "before 2\n");
        repo.put("mod_reverted.txt", "before reverted\n");
        repo.put("-dash-file.txt", "before dash\n");
        repo.put("del_adopted_1.txt", "delete me 1\n");
        repo.put("del_adopted_2.txt", "delete me 2\n");
        repo.put("del_reverted.txt", "keep me\n");
        repo.put("ren_from_1.txt", "unique rename payload one\n");
        repo.put("ren_from_2.txt", "unique rename payload two\n");
        repo.put("ren_reverted_from.txt", "unique rename payload reverted\n");
        let base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        repo.put("mod_adopted_1.txt", "after 1\n");
        repo.put("mod_adopted_2.txt", "after 2\n");
        repo.put("mod_reverted.txt", "after reverted\n");
        repo.put("-dash-file.txt", "after dash\n");
        repo.git(&[
            "rm",
            "del_adopted_1.txt",
            "del_adopted_2.txt",
            "del_reverted.txt",
        ]);
        repo.git(&["mv", "ren_from_1.txt", "ren_to_1.txt"]);
        repo.git(&["mv", "ren_from_2.txt", "ren_to_2.txt"]);
        repo.git(&["mv", "ren_reverted_from.txt", "ren_reverted_to.txt"]);
        let reviewed = repo.commit();

        repo.git(&["checkout", "main"]);
        repo.put("mod_adopted_1.txt", "after 1\n");
        repo.put("mod_adopted_2.txt", "after 2\n");
        repo.put("-dash-file.txt", "after dash\n");
        repo.git(&["rm", "del_adopted_1.txt", "del_adopted_2.txt"]);
        repo.git(&["mv", "ren_from_1.txt", "ren_to_1.txt"]);
        repo.git(&["mv", "ren_from_2.txt", "ren_to_2.txt"]);
        let trunk = repo.commit();

        let result = repo.since(&base, &reviewed, &trunk, &[]);
        let summary: BTreeMap<_, _> = result
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.change_kind.clone()))
            .collect();
        assert_eq!(result.total_files, 3);
        assert_eq!(
            summary.get("mod_reverted.txt"),
            Some(&FileChangeKind::Modified)
        );
        assert_eq!(
            summary.get("del_reverted.txt"),
            Some(&FileChangeKind::Added)
        );
        assert_eq!(
            summary.get("ren_reverted_from.txt"),
            Some(&FileChangeKind::Renamed {
                from: "ren_reverted_to.txt".into(),
                similarity: 100,
            })
        );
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
    fn compare_since_last_review_preserves_base_path_on_follow_up_rename_for_old_side_comments() {
        let repo = Repo::new();
        repo.put(
            "a.txt",
            "header\nold-target\nfooter\nstable line 1\nstable line 2\nstable line 3\n",
        );
        let base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        repo.git(&["mv", "a.txt", "b.txt"]);
        repo.put(
            "b.txt",
            "header\nmid-target\nfooter\nstable line 1\nstable line 2\nstable line 3\n",
        );
        let old_head = repo.commit();

        repo.git(&["mv", "b.txt", "c.txt"]);
        repo.put(
            "c.txt",
            "header\nnew-target\nfooter\nstable line 1\nstable line 2\nstable line 3\n",
        );
        let new_head = repo.commit();

        let anchors = [
            CommentAnchor {
                id: "old-on-base".into(),
                author: "Reviewer".into(),
                body: "Check base line".into(),
                path: "a.txt".into(),
                revision: base.clone(),
                side: CommentSide::Old,
                line: 2,
                target_line: "old-target".into(),
                context_before: vec!["header".into()],
                context_after: vec!["footer".into()],
            },
            CommentAnchor {
                id: "new-on-head".into(),
                author: "Reviewer".into(),
                body: "Check footer".into(),
                path: "b.txt".into(),
                revision: old_head.clone(),
                side: CommentSide::New,
                line: 3,
                target_line: "footer".into(),
                context_before: vec![],
                context_after: vec!["stable line 1".into()],
            },
        ];

        let review = compare_since_last_review(
            &repo.0.path,
            &base,
            &old_head,
            &base,
            &new_head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        assert_eq!(review.files.len(), 1);
        assert_eq!(review.files[0].path, "c.txt");
        assert_eq!(review.files[0].old_path.as_deref(), Some("b.txt"));
        assert_eq!(review.files[0].base_path.as_deref(), Some("a.txt"));
        assert_eq!(
            review.comments[0].placement,
            CommentPlacement::Current {
                path: "a.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[1].placement,
            CommentPlacement::Current {
                path: "c.txt".into(),
                line: 3,
                side: CommentSide::New,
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

    #[test]
    fn batches_multiple_modified_images_including_truncated_and_missing_blobs() {
        let repo = Repo::new();
        repo.put("small.png", [0, 1, 2, 3]);
        repo.put("shrunk.png", [9, 8, 7, 6, 5, 4, 3, 2]);
        repo.put("removed.png", [4, 5, 6]);
        let base = repo.commit();

        repo.git(&["checkout", "-b", "review"]);
        repo.put("small.png", [0, 2, 4, 6]);
        repo.put("shrunk.png", [1, 2]);
        repo.put("large.png", [7, 7, 7, 7, 7, 7, 7]);
        fs::remove_file(repo.0.path.join("removed.png")).unwrap();
        let reviewed = repo.commit();

        let review = repo.review(&base, &reviewed, 4);
        let file = |path| review.files.iter().find(|f| f.path == path).unwrap();

        let small = file("small.png");
        assert_eq!(
            small.image_old,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 4,
                data_base64: Some(base64(&[0, 1, 2, 3])),
                truncated: false,
            })
        );
        assert_eq!(
            small.image_new,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 4,
                data_base64: Some(base64(&[0, 2, 4, 6])),
                truncated: false,
            })
        );

        let shrunk = file("shrunk.png");
        assert_eq!(
            shrunk.image_old,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 8,
                data_base64: None,
                truncated: true,
            })
        );
        assert_eq!(
            shrunk.image_new,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 2,
                data_base64: Some(base64(&[1, 2])),
                truncated: false,
            })
        );

        let large = file("large.png");
        assert!(large.image_old.is_none());
        assert_eq!(
            large.image_new,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 7,
                data_base64: None,
                truncated: true,
            })
        );

        let removed = file("removed.png");
        assert_eq!(
            removed.image_old,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 3,
                data_base64: Some(base64(&[4, 5, 6])),
                truncated: false,
            })
        );
        assert!(removed.image_new.is_none());

        // Update one reviewed image and add a brand-new image for compare_since_last_review.
        repo.put("small.png", [1, 3, 5, 7]);
        repo.put("fresh.png", [8, 9, 10, 11, 12]);
        let latest = repo.commit();

        let since = compare_since_last_review(
            &repo.0.path,
            &base,
            &reviewed,
            &base,
            &latest,
            &DerivedFileConfig::default(),
            &DiffLimits {
                max_image_bytes: 4,
                ..DiffLimits::default()
            },
            &[],
        )
        .unwrap();
        let since_file = |path| since.files.iter().find(|f| f.path == path).unwrap();

        let since_small = since_file("small.png");
        assert_eq!(
            since_small.image_old.as_ref().unwrap().data_base64,
            Some(base64(&[0, 2, 4, 6]))
        );
        assert_eq!(
            since_small.image_new.as_ref().unwrap().data_base64,
            Some(base64(&[1, 3, 5, 7]))
        );

        let fresh = since_file("fresh.png");
        assert!(fresh.image_old.is_none());
        assert_eq!(
            fresh.image_new,
            Some(ImageBlob {
                mime: "image/png".into(),
                byte_size: 5,
                data_base64: None,
                truncated: true,
            })
        );
    }

    #[test]
    fn batches_comment_anchors_on_both_sides_and_skips_non_utf8_and_oversized_files() {
        let repo = Repo::new();
        repo.put("alpha.txt", "a0\nold alpha\na2\n");
        repo.put("beta.txt", "b0\nold beta\nb2\n");
        repo.put("invalid.txt", [0xff, 0xfe, b'\n', b'x', b'\n']);
        repo.put("huge.txt", "012345678901234567890123456789\n");
        let base = repo.commit();

        repo.put("alpha.txt", "prefix\na0\nnew alpha\na2\n");
        repo.put("beta.txt", "b0\nnew beta\nb2\n");
        repo.put("invalid.txt", [0xff, 0xfe, b'\n', b'y', b'\n']);
        repo.put("huge.txt", "abcdefghijklmnopqrstuvwxyz0123\n");
        let head = repo.commit();

        let make_anchor =
            |id: &str, path: &str, rev: &str, side: CommentSide, target: &str| CommentAnchor {
                id: id.into(),
                author: "Reviewer".into(),
                body: "Check".into(),
                path: path.into(),
                revision: rev.into(),
                side,
                line: 2,
                target_line: target.into(),
                context_before: vec![],
                context_after: vec![],
            };

        let anchors = [
            make_anchor(
                "old-alpha",
                "alpha.txt",
                &base,
                CommentSide::Old,
                "old alpha",
            ),
            make_anchor("old-beta", "beta.txt", &base, CommentSide::Old, "old beta"),
            make_anchor(
                "new-alpha",
                "alpha.txt",
                &head,
                CommentSide::New,
                "new alpha",
            ),
            make_anchor("new-beta", "beta.txt", &head, CommentSide::New, "new beta"),
            make_anchor("non-utf8", "invalid.txt", &head, CommentSide::New, "y"),
            make_anchor(
                "oversized",
                "huge.txt",
                &head,
                CommentSide::New,
                "abcdefghijklmnopqrstuvwxyz0123",
            ),
            make_anchor("missing", "absent.txt", &head, CommentSide::New, "nope"),
        ];

        let review = compare_revisions(
            &repo.0.path,
            &base,
            &head,
            &DerivedFileConfig::default(),
            &DiffLimits {
                max_file_bytes: 28,
                ..DiffLimits::default()
            },
            &anchors,
        )
        .unwrap();

        assert_eq!(
            review.comments[0].placement,
            CommentPlacement::Current {
                path: "alpha.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[1].placement,
            CommentPlacement::Current {
                path: "beta.txt".into(),
                line: 2,
                side: CommentSide::Old,
            }
        );
        assert_eq!(
            review.comments[2].placement,
            CommentPlacement::Current {
                path: "alpha.txt".into(),
                line: 3,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            review.comments[3].placement,
            CommentPlacement::Current {
                path: "beta.txt".into(),
                line: 2,
                side: CommentSide::New,
            }
        );
        for index in 4..=6 {
            assert_eq!(
                review.comments[index].placement,
                CommentPlacement::Outdated {
                    original_path: anchors[index].path.clone(),
                    original_revision: head.clone(),
                    original_line: 2,
                    reason: "file deleted or unavailable".into(),
                }
            );
        }
    }

    #[test]
    fn handles_paths_with_spaces_newlines_and_nul_safely() {
        let repo = Repo::new();
        fs::create_dir_all(repo.0.path.join("dir with space")).unwrap();
        repo.put(
            "dir with space/note name.txt",
            "top\nspace target\nbottom\n",
        );
        repo.put("dir with space/pic name.png", [1, 2, 3]);
        let base = repo.commit();

        repo.put(
            "dir with space/note name.txt",
            "inserted\ntop\nspace target\nbottom\n",
        );
        repo.put("dir with space/pic name.png", [4, 5, 6, 7]);
        let head = repo.commit();

        // Build a commit containing a filename with a literal newline via mktree -z so the test
        // works across platforms (including Windows where '\n' is invalid in filesystem paths).
        let nl_blob_args = ["hash-object", "-w", "--stdin"];
        let nl_oid = String::from_utf8(
            run_git_with_stdin(
                &repo.0.path,
                &nl_blob_args,
                b"first\nnewline target\nlast\n".to_vec(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut tree_entries = repo.git(&["ls-tree", "-z", &head]);
        tree_entries.extend_from_slice(
            format!("100644 blob {}\tline\nbreak.txt\0", nl_oid.trim()).as_bytes(),
        );
        let tree_oid = String::from_utf8(
            run_git_with_stdin(&repo.0.path, &["mktree", "-z"], tree_entries).unwrap(),
        )
        .unwrap();
        let nl_head = String::from_utf8(repo.git(&[
            "commit-tree",
            tree_oid.trim(),
            "-p",
            &head,
            "-m",
            "newline path",
        ]))
        .unwrap();
        let nl_head = nl_head.trim().to_owned();

        // Direct batch_blob_meta check for NUL rejection, non-blob tree entry, spaces, and newlines.
        let metas = batch_blob_meta(
            &repo.0.path,
            &[
                (&nl_head, "bad\0path.txt"),
                (&nl_head, "dir with space"),
                (&nl_head, "dir with space/note name.txt"),
                (&nl_head, "line\nbreak.txt"),
                (&nl_head, "missing\npath.txt"),
            ],
        )
        .unwrap();
        assert!(metas[0].is_none());
        assert!(metas[1].is_none());
        assert!(metas[2].is_some());
        assert_eq!(metas[3].as_ref().unwrap().oid, nl_oid.trim());
        assert_eq!(
            metas[3].as_ref().unwrap().size,
            "first\nnewline target\nlast\n".len()
        );
        assert!(metas[4].is_none());

        let anchors = [
            CommentAnchor {
                id: "space-path".into(),
                author: "Reviewer".into(),
                body: "Space".into(),
                path: "dir with space/note name.txt".into(),
                revision: base.clone(),
                side: CommentSide::New,
                line: 2,
                target_line: "space target".into(),
                context_before: vec!["top".into()],
                context_after: vec!["bottom".into()],
            },
            CommentAnchor {
                id: "newline-path".into(),
                author: "Reviewer".into(),
                body: "Newline".into(),
                path: "line\nbreak.txt".into(),
                revision: nl_head.clone(),
                side: CommentSide::New,
                line: 2,
                target_line: "newline target".into(),
                context_before: vec!["first".into()],
                context_after: vec!["last".into()],
            },
            CommentAnchor {
                id: "nul-path".into(),
                author: "Reviewer".into(),
                body: "NUL".into(),
                path: "bad\0path.txt".into(),
                revision: nl_head.clone(),
                side: CommentSide::New,
                line: 1,
                target_line: "anything".into(),
                context_before: vec![],
                context_after: vec![],
            },
        ];

        let review = compare_revisions(
            &repo.0.path,
            &base,
            &nl_head,
            &DerivedFileConfig::default(),
            &DiffLimits::default(),
            &anchors,
        )
        .unwrap();

        let pic = review
            .files
            .iter()
            .find(|f| f.path == "dir with space/pic name.png")
            .unwrap();
        assert_eq!(
            pic.image_old.as_ref().unwrap().data_base64,
            Some(base64(&[1, 2, 3]))
        );
        assert_eq!(
            pic.image_new.as_ref().unwrap().data_base64,
            Some(base64(&[4, 5, 6, 7]))
        );
        assert_eq!(
            review.comments[0].placement,
            CommentPlacement::Current {
                path: "dir with space/note name.txt".into(),
                line: 3,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            review.comments[1].placement,
            CommentPlacement::Current {
                path: "line\nbreak.txt".into(),
                line: 2,
                side: CommentSide::New,
            }
        );
        assert_eq!(
            review.comments[2].placement,
            CommentPlacement::Outdated {
                original_path: "bad\0path.txt".into(),
                original_revision: nl_head,
                original_line: 1,
                reason: "file deleted or unavailable".into(),
            }
        );
    }
}
