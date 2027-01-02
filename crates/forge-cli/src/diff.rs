use std::path::Path;
use std::process::ExitCode;

use forge_core::derived::DerivedRuleKind;
use forge_core::diff::{
    DiffLimits, DiffLine, DiffLineKind, DiffMode, FileChangeKind, FileDiff, FileKind, ImageBlob,
    ReviewDiff, to_split_rows,
};
use forge_git::ManagedMirror;
use forge_git::diff::{compare_revisions, compare_since_last_review, read_derived_config};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, MirrorRefreshMetadata, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup diff (--repo <PATH> | --data-dir <DIR> --mirror-id <ID>) --base <REV> --head <REV> [--since-base <REV> --since-head <REV>] [--mode unified|split] [--json]";

enum RepoSource<'a> {
    Path(&'a Path),
    ManagedMirror {
        data_dir: &'a Path,
        mirror_id: &'a str,
    },
}

struct Options<'a> {
    source: RepoSource<'a>,
    base: &'a str,
    head: &'a str,
    since: Option<(&'a str, &'a str)>,
    mode: DiffMode,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [String]) -> Option<Self> {
        let (
            mut repo,
            mut data_dir,
            mut mirror_id,
            mut base,
            mut head,
            mut since_base,
            mut since_head,
            mut mode,
        ) = (None, None, None, None, None, None, None, None);
        let mut json = false;
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let slot = match arg {
                "--json" if !json => {
                    json = true;
                    continue;
                }
                "--repo" => &mut repo,
                "--data-dir" => &mut data_dir,
                "--mirror-id" => &mut mirror_id,
                "--base" => &mut base,
                "--head" => &mut head,
                "--since-base" => &mut since_base,
                "--since-head" => &mut since_head,
                "--mode" => &mut mode,
                _ => return None,
            };
            let value = args
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with('-'))?;
            if slot.replace(value).is_some() {
                return None;
            }
        }
        let source = match (repo, data_dir, mirror_id) {
            (Some(repo), None, None) => RepoSource::Path(Path::new(repo)),
            (None, Some(data_dir), Some(mirror_id)) => RepoSource::ManagedMirror {
                data_dir: Path::new(data_dir),
                mirror_id,
            },
            _ => return None,
        };
        Some(Self {
            source,
            base: base?,
            head: head?,
            since: match (since_base, since_head) {
                (None, None) => None,
                (Some(base), Some(head)) => Some((base, head)),
                _ => return None,
            },
            mode: match mode {
                None | Some("unified") => DiffMode::Unified,
                Some("split") => DiffMode::Split,
                _ => return None,
            },
        })
    }
}

pub fn run(args: &[String]) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    let Some(options) = Options::parse(args) else {
        return failure(json, EXIT_USAGE, USAGE);
    };
    let (mirror, mirror_meta) = match options.source {
        RepoSource::Path(_) => (None, None),
        RepoSource::ManagedMirror {
            data_dir,
            mirror_id,
        } => match ManagedMirror::open_existing(data_dir, mirror_id) {
            Ok(mirror) => {
                let meta = MirrorRefreshMetadata::from_mirror(&mirror);
                (Some(mirror), Some(meta))
            }
            Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
        },
    };
    let repo_path = match (&options.source, &mirror) {
        (RepoSource::Path(path), None) => *path,
        (_, Some(mirror)) => mirror.mirror_dir(),
        _ => unreachable!("validated source"),
    };
    let limits = DiffLimits::default();
    let result =
        read_derived_config(repo_path, options.base).and_then(|derived| match options.since {
            Some((old_base, old_head)) => compare_since_last_review(
                repo_path,
                old_base,
                old_head,
                options.base,
                options.head,
                &derived,
                &limits,
                &[],
            ),
            None => compare_revisions(
                repo_path,
                options.base,
                options.head,
                &derived,
                &limits,
                &[],
            ),
        });
    let review = match result {
        Ok(review) => review,
        Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
    };
    if json {
        emit_json(
            "diff",
            true,
            &review_json(&review, options.mode, mirror_meta).to_string(),
        );
    } else {
        print_summary(&review, mirror_meta);
    }
    ExitCode::from(EXIT_OK)
}

fn failure(json: bool, code: u8, message: &str) -> ExitCode {
    let message = redact_secrets(message);
    if json {
        emit_json("diff", false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}

fn mode_name(mode: DiffMode) -> &'static str {
    match mode {
        DiffMode::Unified => "unified",
        DiffMode::Split => "split",
    }
}

fn derived_name(rule: DerivedRuleKind) -> &'static str {
    match rule {
        DerivedRuleKind::Regenerate => "regenerate",
        DerivedRuleKind::AddDifferences => "add_differences",
    }
}

fn review_json(
    review: &ReviewDiff,
    mode: DiffMode,
    mirror_meta: Option<MirrorRefreshMetadata>,
) -> Value {
    let mut value = json!({
        "mode": mode_name(mode),
        "base_rev": review.base_rev,
        "head_rev": review.head_rev,
        "compared_against_rev": review.compared_against_rev,
        "trunk_changes_removed": review.trunk_changes_removed,
        "total_files": review.total_files,
        "total_additions": review.total_additions,
        "total_deletions": review.total_deletions,
        "files": review.files.iter().map(|file| file_json(file, mode)).collect::<Vec<_>>(),
        "comments": [],
    });
    if let Some(meta) = mirror_meta {
        value["mirror_last_refreshed_at_ms"] = json!(meta.last_refreshed_at_ms);
        value["mirror_refresh_age_ms"] = json!(meta.refresh_age_ms);
    }
    value
}

fn file_json(file: &FileDiff, mode: DiffMode) -> Value {
    let (change, similarity) = match file.change_kind {
        FileChangeKind::Added => ("added", None),
        FileChangeKind::Deleted => ("deleted", None),
        FileChangeKind::Modified => ("modified", None),
        FileChangeKind::Renamed { similarity, .. } => ("renamed", Some(similarity)),
        FileChangeKind::Copied { similarity, .. } => ("copied", Some(similarity)),
    };
    let (kind, mime) = match &file.file_kind {
        FileKind::Text => ("text", None),
        FileKind::Binary => ("binary", None),
        FileKind::Image { mime } => ("image", Some(mime)),
    };
    let hunks: Vec<_> = file
        .hunks
        .iter()
        .map(|hunk| {
            let mut value = json!({
                "old_start": hunk.old_start, "old_count": hunk.old_count,
                "new_start": hunk.new_start, "new_count": hunk.new_count,
                "header": hunk.header,
            });
            match mode {
                DiffMode::Unified => {
                    value["lines"] = json!(hunk.lines.iter().map(line_json).collect::<Vec<_>>());
                }
                DiffMode::Split => {
                    let rows = to_split_rows(hunk)
                        .into_iter()
                        .map(|row| {
                            json!({
                                "left": row.left.as_ref().map(line_json),
                                "right": row.right.as_ref().map(line_json),
                            })
                        })
                        .collect::<Vec<_>>();
                    value["rows"] = json!(rows);
                }
            }
            value
        })
        .collect();
    json!({
        "path": file.path, "old_path": file.old_path, "change_kind": change, "similarity": similarity,
        "file_kind": kind, "mime": mime,
        "derived_rule": file.derived_rule.map(derived_name),
        "collapsed_by_default": file.collapsed_by_default,
        "additions": file.additions, "deletions": file.deletions,
        "hunks": hunks, "truncated": file.truncated, "truncation_reason": file.truncation_reason,
        "image_old": file.image_old.as_ref().map(image_json), "image_new": file.image_new.as_ref().map(image_json),
        "byte_size": file.byte_size,
    })
}

fn line_json(line: &DiffLine) -> Value {
    let (kind, group_id) = match line.kind {
        DiffLineKind::Context => ("context", None),
        DiffLineKind::Added => ("added", None),
        DiffLineKind::Removed => ("removed", None),
        DiffLineKind::MovedFrom { group_id } => ("moved_from", Some(group_id)),
        DiffLineKind::MovedTo { group_id } => ("moved_to", Some(group_id)),
    };
    json!({ "kind": kind, "group_id": group_id, "old_line": line.old_line, "new_line": line.new_line, "text": line.text,
        "no_newline_at_eof": line.no_newline_at_eof })
}

fn image_json(blob: &ImageBlob) -> Value {
    json!({ "mime": blob.mime, "byte_size": blob.byte_size, "data_base64": blob.data_base64, "truncated": blob.truncated })
}

fn print_summary(review: &ReviewDiff, mirror_meta: Option<MirrorRefreshMetadata>) {
    if let Some(meta) = mirror_meta {
        match (meta.last_refreshed_at_ms, meta.refresh_age_ms) {
            (Some(last_refreshed_at_ms), Some(refresh_age_ms)) => {
                println!(
                    "Mirror last refreshed: {last_refreshed_at_ms} ms (age: {refresh_age_ms} ms)"
                );
            }
            _ => println!("Mirror last refreshed: unknown (age: unknown)"),
        }
    }
    if review.files.is_empty() && review.trunk_changes_removed {
        println!("Nothing changed since last review");
        return;
    }
    println!(
        "{} files, +{} −{}",
        review.total_files, review.total_additions, review.total_deletions
    );
    for file in &review.files {
        let path = redact_secrets(&file.path);
        match &file.change_kind {
            FileChangeKind::Renamed { from, .. } => {
                print!("Renamed {:?} -> {:?}", redact_secrets(from), path)
            }
            FileChangeKind::Copied { from, .. } => {
                print!("Copied {:?} -> {:?}", redact_secrets(from), path)
            }
            change => print!("{change:?} {path:?}"),
        }
        print!(" (+{} −{})", file.additions, file.deletions);
        if let Some(rule) = file.derived_rule {
            print!(" [collapsed: {}]", derived_name(rule));
        }
        let (from, to) =
            file.hunks
                .iter()
                .flat_map(|hunk| &hunk.lines)
                .fold((0, 0), |(from, to), line| match line.kind {
                    DiffLineKind::MovedFrom { .. } => (from + 1, to),
                    DiffLineKind::MovedTo { .. } => (from, to + 1),
                    _ => (from, to),
                });
        if from != 0 || to != 0 {
            print!(" [moved: {from} from, {to} to]");
        }
        if let Some(reason) = &file.truncation_reason {
            print!(" [truncated: {reason}]");
        }
        println!();
    }
}
