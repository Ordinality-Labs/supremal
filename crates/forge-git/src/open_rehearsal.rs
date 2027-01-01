use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    GitError, NEXT_TEMP_ID, ScratchGuard, TrialMergeResult, resolve_common_dir, run_git,
    safe_git_command, validate_safe_rev,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MergeKind {
    Trunk,
    Pair,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CacheKey<'a> {
    pub kind: MergeKind,
    pub left_commit: &'a str,
    pub right_commit: &'a str,
    pub attributes: &'a str,
}

pub trait RehearsalCache {
    fn get(
        &self,
        key: CacheKey<'_>,
    ) -> Result<Option<TrialMergeResult>, Box<dyn std::error::Error>>;

    fn put(
        &mut self,
        key: CacheKey<'_>,
        result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>>;
}

#[derive(Debug)]
pub enum RehearsalError {
    Git(GitError),
    Cache(Box<dyn std::error::Error>),
}

impl fmt::Display for RehearsalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(error) => write!(f, "{error}"),
            Self::Cache(error) => write!(f, "rehearsal cache: {error}"),
        }
    }
}

impl std::error::Error for RehearsalError {}

impl From<GitError> for RehearsalError {
    fn from(error: GitError) -> Self {
        Self::Git(error)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RehearsalLimits {
    pub max_heads: usize,
    pub max_duration: Duration,
}

impl Default for RehearsalLimits {
    fn default() -> Self {
        Self {
            max_heads: 200,
            max_duration: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Default)]
pub struct Coverage {
    pub heads_total: usize,
    pub heads_checked: usize,
    /// Exact pair count among the heads known to pass stage 1.
    pub pairs_total: usize,
    pub pairs_checked: usize,
    pub hit_head_limit: bool,
    pub hit_time_limit: bool,
}

impl Coverage {
    pub fn complete(&self) -> bool {
        !self.hit_head_limit
            && !self.hit_time_limit
            && self.heads_checked == self.heads_total
            && self.pairs_checked == self.pairs_total
    }
}

#[derive(Debug)]
pub struct Comparison {
    pub left_commit: String,
    pub right_commit: String,
    pub result: TrialMergeResult,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LandingComparison {
    /// Heads with at least one direct conflict against an earlier head.
    pub direct_conflicts: usize,
    /// Heads that conflicted with the accumulated landing tree.
    pub landing_order_conflicts: usize,
    pub only_in_landing_order: usize,
    pub only_in_direct: usize,
}

#[derive(Debug, Default)]
pub struct Rehearsal {
    pub coverage: Coverage,
    pub trunk: Vec<Comparison>,
    pub pairs: Vec<Comparison>,
    pub landing_order: Option<LandingComparison>,
    /// Detected `(child_commit, parent_commit)` stack relationships among rehearsed heads.
    pub stack_parents: Vec<(String, String)>,
}

fn is_oid(value: &[u8]) -> bool {
    matches!(value.len(), 40 | 64) && value.iter().all(|b| b.is_ascii_hexdigit())
}

fn checked_output(args: &[&str], out: Output) -> Result<Vec<u8>, GitError> {
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(command_error(
            args,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

fn command_error(args: &[&str], stderr: impl Into<String>) -> GitError {
    GitError::CommandFailed {
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        stderr: stderr.into(),
    }
}

/// Return full local branch ref names and commit IDs in refname order,
/// excluding branches already merged into the supplied trunk, if any.
pub fn local_heads(repo: &Path, trunk: Option<&str>) -> Result<Vec<(String, String)>, GitError> {
    let mut args = vec!["for-each-ref", "--format=%(objectname) %(refname)"];
    if let Some(trunk) = trunk {
        if !is_oid(trunk.as_bytes()) {
            return Err(GitError::InvalidArg(
                "branch discovery requires a full trunk commit ID".into(),
            ));
        }
        args.extend(["--no-merged", trunk]);
    }
    args.push("refs/heads/");
    let out = checked_output(&args, run_git(Some(repo), &args, None, false)?)?;
    String::from_utf8_lossy(&out)
        .lines()
        .map(|line| {
            let (oid, name) = line
                .split_once(' ')
                .filter(|(oid, _)| is_oid(oid.as_bytes()))
                .ok_or_else(|| command_error(&args, "invalid local ref record"))?;
            Ok((name.to_owned(), oid.to_owned()))
        })
        .collect()
}

/// Whether two commits share history.
pub fn share_history(repo: &Path, left: &str, right: &str) -> Result<bool, GitError> {
    if !is_oid(left.as_bytes()) || !is_oid(right.as_bytes()) {
        return Err(GitError::InvalidArg(
            "merge-base requires full commit IDs".into(),
        ));
    }
    let args = ["merge-base", left, right];
    let out = run_git(Some(repo), &args, None, false)?;
    if out.status.code() == Some(1) {
        return Ok(false);
    }
    checked_output(&args, out).map(|_| true)
}

/// Resolve user revisions to full commit IDs in one process.
pub fn resolve_commits(repo: &Path, revs: &[&str]) -> Result<Vec<String>, GitError> {
    let mut input = String::new();
    for rev in revs {
        validate_safe_rev("revision", rev)?;
        if rev.contains(['\n', '\r']) {
            return Err(GitError::InvalidArg(
                "revision contains a line break".into(),
            ));
        }
        input.push_str(rev);
        input.push_str("^{commit}\n");
    }
    let args = ["cat-file", "--batch-check=%(objectname) %(objecttype)"];
    let mut child = safe_git_command(Some(repo), &args, None, false)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output();
    writer.join().expect("Git stdin writer panicked")?;
    let out = checked_output(&args, out?)?;
    let out = String::from_utf8_lossy(&out);
    if out.lines().count() != revs.len() {
        return Err(command_error(&args, "invalid revision count"));
    }
    out.lines()
        .zip(revs)
        .map(|(line, rev)| {
            line.strip_suffix(" commit")
                .filter(|oid| is_oid(oid.as_bytes()))
                .map(str::to_owned)
                .ok_or_else(|| GitError::InvalidArg(format!("cannot resolve {rev} to a commit")))
        })
        .collect()
}

/// Rehearse immutable commit IDs in the supplied order without writing to the
/// source repository. Duplicate heads are compared only once.
pub fn rehearse(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    limits: RehearsalLimits,
    mut cache: Option<&mut dyn RehearsalCache>,
    measure_landing_order: bool,
) -> Result<Rehearsal, RehearsalError> {
    let budget = Budget {
        start: Instant::now(),
        duration: limits.max_duration,
    };
    let mut seen = HashSet::new();
    let heads: Vec<_> = heads
        .iter()
        .map(String::as_str)
        .filter(|head| seen.insert(*head))
        .collect();
    if !is_oid(trunk.as_bytes()) || heads.iter().any(|head| !is_oid(head.as_bytes())) {
        return Err(GitError::InvalidArg("rehearsal requires full commit IDs".into()).into());
    }
    let mut report = Rehearsal::default();
    report.coverage.heads_total = heads.len();
    report.coverage.hit_head_limit = heads.len() > limits.max_heads;
    let selected = &heads[..heads.len().min(limits.max_heads)];
    if selected.is_empty() {
        if measure_landing_order && report.coverage.complete() {
            report.landing_order = Some(LandingComparison::default());
        }
        return Ok(report);
    }
    if budget.remaining().is_none() {
        report.coverage.hit_time_limit = true;
        return Ok(report);
    }
    let scratch = Repository::new(repo, trunk.len())?;
    let attributes = if cache.is_some() {
        scratch.attribute_key(trunk)?
    } else {
        String::new()
    };
    let stack_parent_map = scratch.detect_stack_parents(trunk, selected)?;
    let (timed_out, eligible) = if stack_parent_map.is_empty() {
        let trunk_keys = selected.iter().map(|head| CacheKey {
            kind: MergeKind::Trunk,
            left_commit: trunk,
            right_commit: head,
            attributes: &attributes,
        });
        let (results, timed_out) = compare(&scratch, trunk, trunk_keys, &budget, &mut cache)?;
        report.coverage.hit_time_limit = timed_out;
        report.coverage.heads_checked = results.len();
        let eligible: Vec<_> = results
            .iter()
            .filter(|(_, result)| result.clean)
            .map(|(key, _)| key.right_commit)
            .collect();
        report.trunk = comparisons(results);
        (timed_out, eligible)
    } else {
        let mut stack_children: HashMap<&str, Vec<&str>> = HashMap::new();
        for (&child, &parent) in &stack_parent_map {
            stack_children.entry(parent).or_default().push(child);
            report
                .stack_parents
                .push((child.to_owned(), parent.to_owned()));
        }
        report.stack_parents.sort();

        // Topologically order selected heads so stack parents are rehearsed before children,
        // preserving input order among ready heads.
        let ordered = topo_order_heads(selected, &stack_parent_map);
        let roots: Vec<&str> = ordered
            .iter()
            .copied()
            .filter(|head| !stack_parent_map.contains_key(head))
            .collect();
        let root_keys = roots.iter().map(|head| CacheKey {
            kind: MergeKind::Trunk,
            left_commit: trunk,
            right_commit: head,
            attributes: &attributes,
        });
        let (root_results, mut timed_out) =
            compare(&scratch, trunk, root_keys, &budget, &mut cache)?;
        let mut stack_tips: HashMap<&str, String> = HashMap::new();
        let mut conflict_paths_by_head: HashMap<&str, Vec<String>> = HashMap::new();
        let mut eligible = Vec::new();
        for (key, result) in root_results {
            let head = key.right_commit;
            if result.clean {
                eligible.push(head);
                if stack_children.contains_key(head)
                    && let Some(tree) = result.tree_oid.as_deref()
                {
                    let tip = scratch.commit(tree, trunk, head)?;
                    stack_tips.insert(head, tip);
                }
            } else {
                conflict_paths_by_head.insert(head, result.conflict_paths.clone());
            }
            report.trunk.push(Comparison {
                left_commit: key.left_commit.to_owned(),
                right_commit: head.to_owned(),
                result,
            });
        }

        if !timed_out {
            for &head in &ordered {
                let Some(&parent) = stack_parent_map.get(head) else {
                    continue;
                };
                if budget.remaining().is_none() {
                    timed_out = true;
                    break;
                }
                if let Some(parent_tip) = stack_tips.get(parent).cloned() {
                    let (mut merged, merge_timed_out) = scratch.merge(
                        std::iter::once((parent_tip.as_str(), head)),
                        trunk,
                        &budget,
                    )?;
                    if merge_timed_out {
                        timed_out = true;
                        break;
                    }
                    let result = merged.pop().expect("one stack merge result");
                    if result.clean {
                        eligible.push(head);
                        if stack_children.contains_key(head)
                            && let Some(tree) = result.tree_oid.as_deref()
                        {
                            let tip = scratch.commit(tree, &parent_tip, head)?;
                            stack_tips.insert(head, tip);
                        }
                    } else {
                        conflict_paths_by_head.insert(head, result.conflict_paths.clone());
                    }
                    report.trunk.push(Comparison {
                        left_commit: parent.to_owned(),
                        right_commit: head.to_owned(),
                        result,
                    });
                } else {
                    let conflict_paths = conflict_paths_by_head
                        .get(parent)
                        .cloned()
                        .unwrap_or_default();
                    conflict_paths_by_head.insert(head, conflict_paths.clone());
                    report.trunk.push(Comparison {
                        left_commit: parent.to_owned(),
                        right_commit: head.to_owned(),
                        result: TrialMergeResult {
                            clean: false,
                            tree_oid: None,
                            conflict_paths,
                        },
                    });
                }
            }
        }
        report.coverage.hit_time_limit = timed_out;
        report.coverage.heads_checked = report.trunk.len();
        (timed_out, eligible)
    };
    report.coverage.pairs_total = eligible
        .len()
        .saturating_mul(eligible.len().saturating_sub(1))
        / 2;
    if !timed_out {
        let attributes = attributes.as_str();
        let keys = eligible.iter().enumerate().flat_map(|(i, &a)| {
            eligible[i + 1..].iter().map(move |&b| {
                let (left_commit, right_commit) = if a < b { (a, b) } else { (b, a) };
                CacheKey {
                    kind: MergeKind::Pair,
                    left_commit,
                    right_commit,
                    attributes,
                }
            })
        });
        let (results, timed_out) = compare(&scratch, trunk, keys, &budget, &mut cache)?;
        report.coverage.hit_time_limit = timed_out;
        report.coverage.pairs_checked = results.len();
        report.pairs = comparisons(results);
    }
    if measure_landing_order && report.coverage.complete() {
        report.landing_order = landing_order(&scratch, trunk, &eligible, &report.pairs, &budget)?;
        report.coverage.hit_time_limit = report.landing_order.is_none();
    }
    Ok(report)
}

fn comparisons(results: Vec<(CacheKey<'_>, TrialMergeResult)>) -> Vec<Comparison> {
    results
        .into_iter()
        .map(|(key, result)| Comparison {
            left_commit: key.left_commit.to_owned(),
            right_commit: key.right_commit.to_owned(),
            result,
        })
        .collect()
}

type Results<'a> = Vec<(CacheKey<'a>, TrialMergeResult)>;

fn compare<'a>(
    repo: &Repository,
    attribute_source: &str,
    keys: impl Iterator<Item = CacheKey<'a>>,
    budget: &Budget,
    cache: &mut Option<&mut dyn RehearsalCache>,
) -> Result<(Results<'a>, bool), RehearsalError> {
    let mut missing = Vec::new();
    let mut slots = Vec::new();
    let mut expired = false;
    for key in keys {
        if budget.remaining().is_none() {
            expired = true;
            break;
        }
        let result = match cache.as_ref() {
            Some(cache) => cache.get(key).map_err(RehearsalError::Cache)?,
            None => None,
        };
        if result.is_none() {
            missing.push((slots.len(), key));
        }
        slots.push((key, result));
    }
    if !missing.is_empty() && !expired {
        let input = missing
            .iter()
            .map(|(_, key)| (key.left_commit, key.right_commit));
        let (results, timed_out) = repo.merge(input, attribute_source, budget)?;
        expired = timed_out;
        for ((slot, key), result) in missing.into_iter().zip(results) {
            if let Some(cache) = cache.as_mut() {
                cache.put(key, &result).map_err(RehearsalError::Cache)?;
            }
            slots[slot].1 = Some(result);
        }
    }
    Ok((
        slots
            .into_iter()
            .filter_map(|(key, result)| Some((key, result?)))
            .collect(),
        expired,
    ))
}

struct Budget {
    start: Instant,
    duration: Duration,
}

impl Budget {
    fn remaining(&self) -> Option<Duration> {
        self.duration
            .checked_sub(self.start.elapsed())
            .filter(|d| !d.is_zero())
    }
}

struct Repository {
    scratch: ScratchGuard,
    alternate: PathBuf,
}

impl Repository {
    fn new(source: &Path, oid_len: usize) -> Result<Self, GitError> {
        let alternate = resolve_common_dir(source)?.join("objects");
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("supremal-rehearse-{}-{id}", std::process::id()));
        create_private_dir(&path)?;
        let scratch = ScratchGuard { path, _lease: None };
        let format = if oid_len == 64 {
            "--object-format=sha256"
        } else {
            "--object-format=sha1"
        };
        let args = ["init", "--bare", "--template=", format];
        checked_output(&args, run_git(Some(&scratch.path), &args, None, false)?)?;
        Ok(Self { scratch, alternate })
    }

    fn command(&self, args: &[&str]) -> std::process::Command {
        let mut command = safe_git_command(
            Some(&self.scratch.path),
            args,
            Some((&self.scratch.path.join("objects"), &self.alternate)),
            false,
        );
        command
            .env_remove("GIT_NAMESPACE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CONFIG_COUNT")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env_remove("GIT_ATTR_SOURCE");
        command
    }

    fn merge<'a>(
        &self,
        pairs: impl Iterator<Item = (&'a str, &'a str)>,
        attribute_source: &str,
        budget: &Budget,
    ) -> Result<(Vec<TrialMergeResult>, bool), GitError> {
        const ARGS: &[&str] = &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            "--stdin",
            "-z",
        ];
        let mut input = String::new();
        let mut count = 0;
        for (left, right) in pairs {
            input.push_str(left);
            input.push(' ');
            input.push_str(right);
            input.push('\n');
            count += 1;
        }
        if budget.remaining().is_none() {
            return Ok((Vec::new(), true));
        }
        let mut child = self
            .command(ARGS)
            .env("GIT_ATTR_SOURCE", attribute_source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (mut stdin, stdout, mut stderr) = (
            child.stdin.take().expect("piped stdin"),
            child.stdout.take().expect("piped stdout"),
            child.stderr.take().expect("piped stderr"),
        );
        let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
        let errors = thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).map(|_| bytes)
        });
        let (send, receive) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                match read_result(&mut stdout) {
                    Ok(Some(result)) => {
                        if send.send(Ok(result)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let _ = send.send(Err(error));
                        break;
                    }
                }
            }
        });
        let mut results = Vec::new();
        let mut timed_out = false;
        let mut parse_error = None;
        loop {
            match budget.remaining().map(|time| receive.recv_timeout(time)) {
                Some(Ok(Ok(result))) => results.push(result),
                Some(Ok(Err(error))) => {
                    parse_error = Some(error);
                    break;
                }
                Some(Err(mpsc::RecvTimeoutError::Disconnected)) => break,
                _ => {
                    timed_out = true;
                    break;
                }
            }
        }
        drop(receive);
        if timed_out || parse_error.is_some() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let written = writer.join().expect("Git stdin writer panicked");
        let stderr = errors.join().expect("Git stderr reader panicked")?;
        reader.join().expect("Git stdout reader panicked");
        if timed_out {
            return Ok((results, true));
        }
        if !stderr.is_empty() && !status.success() {
            return Err(command_error(
                ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        if let Some(error) = parse_error {
            return Err(command_error(ARGS, error.to_string()));
        }
        if !status.success() || results.len() != count {
            return Err(command_error(
                ARGS,
                "batch ended without a result for each pair",
            ));
        }
        written?;
        Ok((results, false))
    }

    fn attribute_key(&self, commit: &str) -> Result<String, GitError> {
        let args = [
            "-c",
            "core.quotePath=true",
            "ls-tree",
            "-r",
            "--full-tree",
            commit,
        ];
        let out = checked_output(&args, self.command(&args).output()?)?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .filter(|line| {
                line.split_once('\t').is_some_and(|(_, path)| {
                    let path = path.trim_end_matches('"');
                    path == ".gitattributes" || path.ends_with("/.gitattributes")
                })
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }

    fn commit(&self, tree: &str, left: &str, right: &str) -> Result<String, GitError> {
        let args = [
            "commit-tree",
            tree,
            "-p",
            left,
            "-p",
            right,
            "-m",
            "Rehearsal",
        ];
        let out = self
            .command(&args)
            .env("GIT_AUTHOR_NAME", "Supremal")
            .env("GIT_AUTHOR_EMAIL", "rehearsal@supremal.invalid")
            .env("GIT_COMMITTER_NAME", "Supremal")
            .env("GIT_COMMITTER_EMAIL", "rehearsal@supremal.invalid")
            .output()?;
        let oid = String::from_utf8_lossy(&checked_output(&args, out)?)
            .trim()
            .to_owned();
        if !is_oid(oid.as_bytes()) {
            return Err(command_error(&args, "invalid synthetic commit ID"));
        }
        Ok(oid)
    }

    fn detect_stack_parents<'a>(
        &self,
        trunk: &str,
        selected: &[&'a str],
    ) -> Result<HashMap<&'a str, &'a str>, GitError> {
        if selected.len() < 2 {
            return Ok(HashMap::new());
        }
        let mut args: Vec<&str> = Vec::with_capacity(selected.len() + 4);
        args.push("rev-list");
        args.push("--parents");
        args.extend(selected.iter().copied());
        args.push("--not");
        args.push(trunk);
        let out = checked_output(&args, self.command(&args).output()?)?;
        let text = String::from_utf8_lossy(&out);
        let mut parents_map: HashMap<String, Vec<String>> = HashMap::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(commit) = parts.next() else {
                continue;
            };
            parents_map.insert(
                commit.to_owned(),
                parts.map(str::to_owned).collect::<Vec<_>>(),
            );
        }

        let selected_by_oid: HashMap<&str, &'a str> =
            selected.iter().copied().map(|oid| (oid, oid)).collect();
        let mut result = HashMap::new();

        for &head in selected {
            let mut queue = VecDeque::new();
            let mut visited = HashSet::new();
            if let Some(parents) = parents_map.get(head) {
                for parent in parents {
                    if visited.insert(parent.as_str()) {
                        queue.push_back(parent.as_str());
                    }
                }
            }
            let mut candidates: Vec<&'a str> = Vec::new();
            while let Some(oid) = queue.pop_front() {
                if let Some(&selected_oid) = selected_by_oid.get(oid) {
                    if selected_oid != head && !candidates.contains(&selected_oid) {
                        candidates.push(selected_oid);
                    }
                    // Do not traverse past a selected ancestor so we only keep nearest ancestors.
                    continue;
                }
                if let Some(parents) = parents_map.get(oid) {
                    for parent in parents {
                        if visited.insert(parent.as_str()) {
                            queue.push_back(parent.as_str());
                        }
                    }
                }
            }
            if candidates.len() == 1 {
                result.insert(head, candidates[0]);
            }
        }
        Ok(result)
    }
}

fn topo_order_heads<'a>(
    selected: &[&'a str],
    stack_parent_map: &HashMap<&'a str, &'a str>,
) -> Vec<&'a str> {
    let index_by_head: HashMap<&str, usize> = selected
        .iter()
        .enumerate()
        .map(|(i, &head)| (head, i))
        .collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); selected.len()];
    let mut in_degree: Vec<usize> = vec![0; selected.len()];
    for (idx, &head) in selected.iter().enumerate() {
        if let Some(&parent) = stack_parent_map.get(head)
            && let Some(&parent_idx) = index_by_head.get(parent)
        {
            children[parent_idx].push(idx);
            in_degree[idx] += 1;
        }
    }
    let mut ready: BTreeMap<usize, ()> = (0..selected.len())
        .filter(|&i| in_degree[i] == 0)
        .map(|i| (i, ()))
        .collect();
    let mut ordered = Vec::with_capacity(selected.len());
    while let Some((idx, ())) = ready.pop_first() {
        ordered.push(selected[idx]);
        for &child_idx in &children[idx] {
            in_degree[child_idx] -= 1;
            if in_degree[child_idx] == 0 {
                ready.insert(child_idx, ());
            }
        }
    }
    ordered
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

#[cfg(all(test, unix))]
#[test]
fn scratch_directory_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("supremal-dir-test-{}-{id}", std::process::id()));
    create_private_dir(&path).unwrap();
    let scratch = ScratchGuard { path, _lease: None };
    assert_eq!(
        fs::metadata(&scratch.path).unwrap().permissions().mode() & 0o077,
        0
    );
}

fn field(input: &mut impl BufRead, bytes: &mut Vec<u8>) -> std::io::Result<bool> {
    bytes.clear();
    if input.read_until(0, bytes)? == 0 {
        return Ok(false);
    }
    if bytes.pop() != Some(0) {
        return Err(std::io::Error::other("unterminated merge-tree field"));
    }
    Ok(true)
}

fn read_result(input: &mut impl BufRead) -> std::io::Result<Option<TrialMergeResult>> {
    let mut bytes = Vec::new();
    if !field(input, &mut bytes)? {
        return Ok(None);
    }
    let clean = match bytes.as_slice() {
        b"1" => true,
        b"0" => false,
        _ => return Err(std::io::Error::other("invalid merge-tree status")),
    };
    if !field(input, &mut bytes)? || !is_oid(&bytes) {
        return Err(std::io::Error::other("missing merge-tree tree ID"));
    }
    let tree_oid = Some(String::from_utf8_lossy(&bytes).into_owned());
    let mut conflict_paths = Vec::new();
    loop {
        if !field(input, &mut bytes)? {
            return Err(std::io::Error::other(
                "missing merge-tree record terminator",
            ));
        }
        if bytes.is_empty() {
            break;
        }
        conflict_paths.push(String::from_utf8_lossy(&bytes).into_owned());
    }
    conflict_paths.sort_unstable();
    conflict_paths.dedup();
    Ok(Some(TrialMergeResult {
        clean,
        tree_oid,
        conflict_paths,
    }))
}

fn landing_order(
    repo: &Repository,
    trunk: &str,
    heads: &[&str],
    pairs: &[Comparison],
    budget: &Budget,
) -> Result<Option<LandingComparison>, GitError> {
    let indices: std::collections::HashMap<_, _> = heads
        .iter()
        .enumerate()
        .map(|(i, &head)| (head, i))
        .collect();
    let mut direct = vec![false; heads.len()];
    for pair in pairs.iter().filter(|pair| !pair.result.clean) {
        let later = indices[pair.left_commit.as_str()].max(indices[pair.right_commit.as_str()]);
        direct[later] = true;
    }
    let mut counts = LandingComparison::default();
    let mut base = trunk.to_owned();
    for (&head, direct_conflict) in heads.iter().zip(direct) {
        let (mut results, timed_out) =
            repo.merge(std::iter::once((base.as_str(), head)), &base, budget)?;
        if timed_out {
            return Ok(None);
        }
        let result = results.pop().expect("one result");
        counts.direct_conflicts += usize::from(direct_conflict);
        counts.landing_order_conflicts += usize::from(!result.clean);
        counts.only_in_landing_order += usize::from(!result.clean && !direct_conflict);
        counts.only_in_direct += usize::from(result.clean && direct_conflict);
        if let Some(tree) = result.tree_oid.filter(|_| result.clean) {
            base = repo.commit(&tree, &base, head)?;
        }
        if budget.remaining().is_none() {
            return Ok(None);
        }
    }
    Ok(Some(counts))
}
