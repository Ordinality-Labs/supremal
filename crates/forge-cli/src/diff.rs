use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::derived::DerivedRuleKind;
use forge_core::diff::{
    CommentAnchor, DiffLimits, DiffLineKind, DiffMode, FileChangeKind, ReviewDiff,
};
use forge_core::review::{ReviewAccount, ReviewTarget};
use forge_git::diff::{compare_revisions, compare_since_last_review, read_derived_config};
use forge_store::SqliteStore;
use forge_store::review::{parse_comment_anchor, review_diff_json};
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup diff --repo <PATH> --base <REV> --head <REV> [--since-base <REV> --since-head <REV>] [--store <PATH>] [--target <PROVIDER:INSTANCE:ACCOUNT:REPO:CHANGE>] [--anchors <FILE>] [--mode unified|split] [--json]";

struct Options<'a> {
    repo: &'a Path,
    base: &'a str,
    head: &'a str,
    since: Option<(&'a str, &'a str)>,
    store: Option<&'a Path>,
    target: Option<ReviewTarget>,
    anchors: Option<&'a Path>,
    mode: DiffMode,
}

fn parse_target_arg(raw: &str) -> Option<ReviewTarget> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed).ok()?;
        let target = ReviewTarget {
            source: ReviewAccount {
                provider: value["provider"].as_str()?.to_owned(),
                instance: value["instance"].as_str()?.to_owned(),
                account: value["account"].as_str()?.to_owned(),
            },
            repository: value["repository"].as_str()?.to_owned(),
            change: value["change"].as_str()?.to_owned(),
        };
        return target.is_complete().then_some(target);
    }
    let mut parts = trimmed.splitn(5, ':');
    let target = ReviewTarget {
        source: ReviewAccount {
            provider: parts.next()?.to_owned(),
            instance: parts.next()?.to_owned(),
            account: parts.next()?.to_owned(),
        },
        repository: parts.next()?.to_owned(),
        change: parts.next()?.to_owned(),
    };
    target.is_complete().then_some(target)
}

impl<'a> Options<'a> {
    fn parse(args: &'a [String]) -> Option<Self> {
        let (
            mut repo,
            mut base,
            mut head,
            mut since_base,
            mut since_head,
            mut store,
            mut target,
            mut anchors,
            mut mode,
        ) = (None, None, None, None, None, None, None, None, None);
        let mut json = false;
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            let slot = match arg {
                "--json" if !json => {
                    json = true;
                    continue;
                }
                "--repo" => &mut repo,
                "--base" => &mut base,
                "--head" => &mut head,
                "--since-base" => &mut since_base,
                "--since-head" => &mut since_head,
                "--store" => &mut store,
                "--target" => &mut target,
                "--anchors" => &mut anchors,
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
        let target = match target {
            Some(raw) => Some(parse_target_arg(raw)?),
            None => None,
        };
        Some(Self {
            repo: Path::new(repo?),
            base: base?,
            head: head?,
            since: match (since_base, since_head) {
                (None, None) => None,
                (Some(base), Some(head)) => Some((base, head)),
                _ => return None,
            },
            store: store.map(Path::new),
            target,
            anchors: anchors.map(Path::new),
            mode: match mode {
                None | Some("unified") => DiffMode::Unified,
                Some("split") => DiffMode::Split,
                _ => return None,
            },
        })
    }
}

fn load_anchors_file(path: &Path) -> Result<Vec<CommentAnchor>, String> {
    let file = File::open(path).map_err(|err| format!("cannot read anchors file: {err}"))?;
    let value: Value = serde_json::from_reader(BufReader::new(file))
        .map_err(|err| format!("invalid anchors JSON: {err}"))?;
    let list = value
        .as_array()
        .ok_or_else(|| "anchors file must contain a JSON array".to_owned())?;
    list.iter()
        .map(|entry| parse_comment_anchor(entry).map_err(|err| err.to_string()))
        .collect()
}

pub fn run(args: &[String]) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    let Some(options) = Options::parse(args) else {
        return failure(json, EXIT_USAGE, USAGE);
    };
    let mut stored_since: Option<(String, String)> = options
        .since
        .map(|(old_base, old_head)| (old_base.to_owned(), old_head.to_owned()));
    let mut anchors: Vec<CommentAnchor> = Vec::new();
    if let Some(target) = &options.target {
        let store_path = options
            .store
            .map(Path::to_path_buf)
            .or_else(SqliteStore::configured_path)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
        let store = match SqliteStore::open_readonly(&store_path) {
            Ok(store) => store,
            Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
        };
        if stored_since.is_none() {
            match store.get_review_checkpoint(target) {
                Ok(Some(checkpoint)) => {
                    stored_since = Some((checkpoint.base_rev, checkpoint.head_rev));
                }
                Ok(None) => {}
                Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
            }
        }
        match store.list_review_comment_anchors(target) {
            Ok(loaded) => anchors.extend(loaded),
            Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
        }
    }
    if let Some(anchors_path) = options.anchors {
        match load_anchors_file(anchors_path) {
            Ok(loaded) => anchors.extend(loaded),
            Err(error) => return failure(json, EXIT_FAILED, &error),
        }
    }
    let limits = DiffLimits::default();
    let result = read_derived_config(options.repo, options.base).and_then(|derived| {
        match stored_since.as_ref() {
            Some((old_base, old_head)) => compare_since_last_review(
                options.repo,
                old_base,
                old_head,
                options.base,
                options.head,
                &derived,
                &limits,
                &anchors,
            ),
            None => compare_revisions(
                options.repo,
                options.base,
                options.head,
                &derived,
                &limits,
                &anchors,
            ),
        }
    });
    let review = match result {
        Ok(review) => review,
        Err(error) => return failure(json, EXIT_FAILED, &error.to_string()),
    };
    if json {
        emit_json(
            "diff",
            true,
            &review_diff_json(&review, options.mode).to_string(),
        );
    } else {
        print_summary(&review);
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

fn derived_name(rule: DerivedRuleKind) -> &'static str {
    match rule {
        DerivedRuleKind::Regenerate => "regenerate",
        DerivedRuleKind::AddDifferences => "add_differences",
    }
}

fn print_summary(review: &ReviewDiff) {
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
