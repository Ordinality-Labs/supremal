use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Output, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{
    GitError, NEXT_TEMP_ID, ScratchGuard, TrialMergeResult, resolve_common_dir, run_git,
    safe_git_command, validate_safe_rev,
};

const MAX_MERGE_WORKERS: usize = 16;
const MIN_PAIRS_PER_WORKER: usize = 4;
const MERGE_TREE_ARGS: &[&str] = &[
    "merge-tree",
    "--write-tree",
    "--name-only",
    "--no-messages",
    "--stdin",
    "-z",
];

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

    fn get_many(
        &self,
        keys: &[CacheKey<'_>],
    ) -> Result<Vec<Option<TrialMergeResult>>, Box<dyn std::error::Error>> {
        keys.iter().map(|&key| self.get(key)).collect()
    }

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
    parse_local_heads(&args, &out)
}

fn parse_local_heads(args: &[&str], out: &[u8]) -> Result<Vec<(String, String)>, GitError> {
    String::from_utf8_lossy(out)
        .lines()
        .map(|line| {
            let (oid, name) = line
                .split_once(' ')
                .filter(|(oid, _)| is_oid(oid.as_bytes()))
                .ok_or_else(|| command_error(args, "invalid local ref record"))?;
            Ok((name.to_owned(), oid.to_owned()))
        })
        .collect()
}

/// Return full local branch ref names and commit IDs in refname order for
/// branches not yet merged into `trunk` that share at least one common ancestor
/// with `trunk`, using a constant number of git subprocesses.
pub fn local_heads_sharing_history(
    repo: &Path,
    trunk: &str,
) -> Result<Vec<(String, String)>, GitError> {
    const ROOT_CHUNK_SIZE: usize = 64;

    if !is_oid(trunk.as_bytes()) {
        return Err(GitError::InvalidArg(
            "branch discovery requires a full trunk commit ID".into(),
        ));
    }
    let root_args = ["rev-list", "--max-parents=0", trunk];
    let root_out = checked_output(&root_args, run_git(Some(repo), &root_args, None, false)?)?;
    let roots: Vec<String> = String::from_utf8_lossy(&root_out)
        .lines()
        .filter(|line| is_oid(line.as_bytes()))
        .map(str::to_owned)
        .collect();
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    if roots.len() <= ROOT_CHUNK_SIZE {
        let mut args = Vec::with_capacity(5 + roots.len() * 2);
        args.extend([
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            "--no-merged",
            trunk,
        ]);
        for root in &roots {
            args.push("--contains");
            args.push(root.as_str());
        }
        args.push("refs/heads/");
        let out = checked_output(&args, run_git(Some(repo), &args, None, false)?)?;
        return parse_local_heads(&args, &out);
    }

    let mut merged = BTreeMap::new();
    for chunk in roots.chunks(ROOT_CHUNK_SIZE) {
        let mut args = Vec::with_capacity(5 + chunk.len() * 2);
        args.extend([
            "for-each-ref",
            "--format=%(objectname) %(refname)",
            "--no-merged",
            trunk,
        ]);
        for root in chunk {
            args.push("--contains");
            args.push(root.as_str());
        }
        args.push("refs/heads/");
        let out = checked_output(&args, run_git(Some(repo), &args, None, false)?)?;
        for (name, oid) in parse_local_heads(&args, &out)? {
            merged.insert(name, oid);
        }
    }
    Ok(merged.into_iter().collect())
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
    let mut scratch: Option<Repository> = None;
    let attributes = if cache.is_some() {
        attribute_key(repo, trunk)?
    } else {
        String::new()
    };
    let trunk_keys = selected.iter().map(|head| CacheKey {
        kind: MergeKind::Trunk,
        left_commit: trunk,
        right_commit: head,
        attributes: &attributes,
    });
    let (results, timed_out) = compare(
        repo,
        trunk.len(),
        &mut scratch,
        trunk,
        trunk_keys,
        &budget,
        &mut cache,
    )?;
    report.coverage.hit_time_limit = timed_out;
    report.coverage.heads_checked = results.len();
    let eligible: Vec<_> = results
        .iter()
        .filter(|(_, result)| result.clean)
        .map(|(key, _)| key.right_commit)
        .collect();
    report.trunk = comparisons(results);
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
        let (results, timed_out) = compare(
            repo,
            trunk.len(),
            &mut scratch,
            trunk,
            keys,
            &budget,
            &mut cache,
        )?;
        report.coverage.hit_time_limit = timed_out;
        report.coverage.pairs_checked = results.len();
        report.pairs = comparisons(results);
    }
    if measure_landing_order && report.coverage.complete() {
        if eligible.is_empty() {
            report.landing_order = Some(LandingComparison::default());
        } else {
            let scratch_repo = ensure_scratch(repo, trunk.len(), &mut scratch)?;
            report.landing_order =
                landing_order(scratch_repo, trunk, &eligible, &report.pairs, &budget)?;
            report.coverage.hit_time_limit = report.landing_order.is_none();
        }
    }
    Ok(report)
}

fn ensure_scratch<'a>(
    source: &Path,
    oid_len: usize,
    scratch: &'a mut Option<Repository>,
) -> Result<&'a Repository, GitError> {
    if scratch.is_none() {
        *scratch = Some(Repository::new(source, oid_len)?);
    }
    Ok(scratch.as_ref().expect("scratch initialized"))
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
    source: &Path,
    oid_len: usize,
    scratch: &mut Option<Repository>,
    attribute_source: &str,
    keys: impl Iterator<Item = CacheKey<'a>>,
    budget: &Budget,
    cache: &mut Option<&mut dyn RehearsalCache>,
) -> Result<(Results<'a>, bool), RehearsalError> {
    let keys: Vec<CacheKey<'a>> = keys.collect();
    if keys.is_empty() {
        return Ok((Vec::new(), false));
    }
    if budget.remaining().is_none() {
        return Ok((Vec::new(), true));
    }
    let cached = match cache.as_ref() {
        Some(cache) => {
            let rows = cache.get_many(&keys).map_err(RehearsalError::Cache)?;
            if rows.len() != keys.len() {
                return Err(RehearsalError::Cache(
                    "rehearsal cache returned mismatched batch length".into(),
                ));
            }
            rows
        }
        None => vec![None; keys.len()],
    };
    let mut missing = Vec::new();
    let mut slots = Vec::with_capacity(keys.len());
    for (idx, (key, result)) in keys.into_iter().zip(cached).enumerate() {
        if result.is_none() {
            missing.push((idx, key));
        }
        slots.push((key, result));
    }
    let mut expired = false;
    if !missing.is_empty() {
        if budget.remaining().is_none() {
            expired = true;
        } else {
            let repo = ensure_scratch(source, oid_len, scratch)?;
            let input = missing
                .iter()
                .map(|(_, key)| (key.left_commit, key.right_commit));
            let (results, timed_out) = repo.merge(input, attribute_source, budget)?;
            expired = timed_out;
            for (missing_idx, result) in results {
                let (slot, key) = missing[missing_idx];
                if let Some(cache) = cache.as_mut() {
                    cache.put(key, &result).map_err(RehearsalError::Cache)?;
                }
                slots[slot].1 = Some(result);
            }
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
        self.command_with_objects(args, &self.scratch.path.join("objects"))
    }

    fn command_with_objects(&self, args: &[&str], objects_dir: &Path) -> std::process::Command {
        let mut command = safe_git_command(
            Some(&self.scratch.path),
            args,
            Some((objects_dir, &self.alternate)),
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
    ) -> Result<(Vec<(usize, TrialMergeResult)>, bool), GitError> {
        enum WorkerEvent {
            Result(usize, TrialMergeResult),
            ParseError(std::io::Error),
            Done,
        }

        struct WorkerHandles {
            child: Child,
            writer: JoinHandle<std::io::Result<()>>,
            errors: JoinHandle<std::io::Result<Vec<u8>>>,
            reader: JoinHandle<()>,
        }

        fn cleanup_workers(mut workers: Vec<WorkerHandles>, receive: mpsc::Receiver<WorkerEvent>) {
            drop(receive);
            for worker in &mut workers {
                let _ = worker.child.kill();
            }
            for mut worker in workers {
                let _ = worker.child.wait();
                let _ = worker.writer.join();
                let _ = worker.errors.join();
                let _ = worker.reader.join();
            }
        }

        let pairs: Vec<(&str, &str)> = pairs.collect();
        let count = pairs.len();
        if count == 0 {
            return Ok((Vec::new(), false));
        }
        if budget.remaining().is_none() {
            return Ok((Vec::new(), true));
        }

        let max_workers = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .clamp(1, MAX_MERGE_WORKERS);
        let worker_count = (count / MIN_PAIRS_PER_WORKER).clamp(1, max_workers);

        let mut worker_inputs = vec![String::new(); worker_count];
        let mut worker_indices = vec![Vec::new(); worker_count];
        for (idx, (left, right)) in pairs.into_iter().enumerate() {
            let bucket = idx % worker_count;
            let input = &mut worker_inputs[bucket];
            input.push_str(left);
            input.push(' ');
            input.push_str(right);
            input.push('\n');
            worker_indices[bucket].push(idx);
        }

        let (send, receive) = mpsc::channel();
        let mut workers: Vec<WorkerHandles> = Vec::with_capacity(worker_count);
        for (w, (input, indices)) in worker_inputs.into_iter().zip(worker_indices).enumerate() {
            let worker_objects = if worker_count == 1 {
                self.scratch.path.join("objects")
            } else {
                let dir = self.scratch.path.join(format!("w-{w}"));
                if let Err(err) = fs::create_dir_all(&dir) {
                    cleanup_workers(workers, receive);
                    return Err(err.into());
                }
                dir
            };
            let mut child = match self
                .command_with_objects(MERGE_TREE_ARGS, &worker_objects)
                .env("GIT_ATTR_SOURCE", attribute_source)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(child) => child,
                Err(err) => {
                    cleanup_workers(workers, receive);
                    return Err(err.into());
                }
            };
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
            let worker_send = send.clone();
            let reader = thread::spawn(move || {
                let mut stdout = BufReader::new(stdout);
                let mut next_pos = 0usize;
                loop {
                    match read_result(&mut stdout) {
                        Ok(Some(result)) => {
                            let Some(&orig_idx) = indices.get(next_pos) else {
                                let _ = worker_send.send(WorkerEvent::ParseError(
                                    std::io::Error::other("unexpected extra merge-tree result"),
                                ));
                                break;
                            };
                            next_pos += 1;
                            if worker_send
                                .send(WorkerEvent::Result(orig_idx, result))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = worker_send.send(WorkerEvent::Done);
                            break;
                        }
                        Err(error) => {
                            let _ = worker_send.send(WorkerEvent::ParseError(error));
                            break;
                        }
                    }
                }
            });
            workers.push(WorkerHandles {
                child,
                writer,
                errors,
                reader,
            });
        }
        drop(send);

        let mut slots: Vec<Option<TrialMergeResult>> = vec![None; count];
        let mut active_workers = workers.len();
        let mut timed_out = false;
        let mut parse_error = None;
        while active_workers > 0 {
            match budget.remaining().map(|time| receive.recv_timeout(time)) {
                Some(Ok(WorkerEvent::Result(idx, result))) => {
                    slots[idx] = Some(result);
                }
                Some(Ok(WorkerEvent::ParseError(error))) => {
                    parse_error = Some(error);
                    break;
                }
                Some(Ok(WorkerEvent::Done)) => {
                    active_workers -= 1;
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
            for worker in &mut workers {
                let _ = worker.child.kill();
            }
        }

        let mut statuses = Vec::with_capacity(workers.len());
        let mut stderrs = Vec::with_capacity(workers.len());
        let mut writes = Vec::with_capacity(workers.len());
        for mut worker in workers {
            statuses.push(worker.child.wait()?);
            writes.push(worker.writer.join().expect("Git stdin writer panicked"));
            stderrs.push(worker.errors.join().expect("Git stderr reader panicked")?);
            worker.reader.join().expect("Git stdout reader panicked");
        }

        let results: Vec<(usize, TrialMergeResult)> = slots
            .into_iter()
            .enumerate()
            .filter_map(|(idx, result)| Some((idx, result?)))
            .collect();

        if timed_out {
            return Ok((results, true));
        }
        for (status, stderr) in statuses.iter().zip(&stderrs) {
            if !stderr.is_empty() && !status.success() {
                return Err(command_error(
                    MERGE_TREE_ARGS,
                    String::from_utf8_lossy(stderr).into_owned(),
                ));
            }
        }
        if let Some(error) = parse_error {
            return Err(command_error(MERGE_TREE_ARGS, error.to_string()));
        }
        if statuses.iter().any(|status| !status.success()) || results.len() != count {
            return Err(command_error(
                MERGE_TREE_ARGS,
                "batch ended without a result for each pair",
            ));
        }
        for written in writes {
            written?;
        }
        Ok((results, false))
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

fn attribute_key(repo: &Path, commit: &str) -> Result<String, GitError> {
    let args = [
        "-c",
        "core.quotePath=true",
        "ls-tree",
        "-r",
        "--full-tree",
        commit,
    ];
    let mut command = safe_git_command(Some(repo), &args, None, false);
    command
        .env_remove("GIT_NAMESPACE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env_remove("GIT_ATTR_SOURCE");
    let out = checked_output(&args, command.output()?)?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .filter(|line| {
            line.split_once('\t').is_some_and(|(_, path)| {
                let path = path.trim_end_matches('"');
                is_gitattributes_path(path)
            })
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

fn is_gitattributes_path(path: &str) -> bool {
    path == ".gitattributes" || path.ends_with("/.gitattributes")
}

struct PersistentMergeWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    results: Option<mpsc::Receiver<std::io::Result<Option<TrialMergeResult>>>>,
    reader: Option<JoinHandle<()>>,
    errors: Option<JoinHandle<std::io::Result<Vec<u8>>>>,
    finished: bool,
}

impl PersistentMergeWorker {
    fn spawn(repo: &Repository, attribute_source: &str) -> Result<Self, GitError> {
        let mut child = repo
            .command(MERGE_TREE_ARGS)
            .env("GIT_ATTR_SOURCE", attribute_source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");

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
                        if send.send(Ok(Some(result))).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = send.send(Ok(None));
                        break;
                    }
                    Err(error) => {
                        let _ = send.send(Err(error));
                        break;
                    }
                }
            }
        });
        Ok(Self {
            child,
            stdin: Some(stdin),
            results: Some(receive),
            reader: Some(reader),
            errors: Some(errors),
            finished: false,
        })
    }

    fn merge_one(
        &mut self,
        left: &str,
        right: &str,
        budget: &Budget,
    ) -> Result<Option<TrialMergeResult>, GitError> {
        let Some(remaining) = budget.remaining() else {
            self.kill_and_wait();
            return Ok(None);
        };
        let write_result = {
            let stdin = self.stdin.as_mut().expect("worker stdin active");
            writeln!(stdin, "{left} {right}").and_then(|()| stdin.flush())
        };
        if let Err(err) = write_result {
            let stderr = self.kill_and_collect_stderr();
            let message = if stderr.is_empty() {
                err.to_string()
            } else {
                stderr
            };
            return Err(command_error(MERGE_TREE_ARGS, message));
        }
        let receive = self.results.as_ref().expect("worker receiver active");
        match receive.recv_timeout(remaining) {
            Ok(Ok(Some(result))) => Ok(Some(result)),
            Ok(Ok(None)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let stderr = self.kill_and_collect_stderr();
                let message = if stderr.is_empty() {
                    "merge-tree worker exited without a result".to_owned()
                } else {
                    stderr
                };
                Err(command_error(MERGE_TREE_ARGS, message))
            }
            Ok(Err(error)) => {
                let stderr = self.kill_and_collect_stderr();
                let message = if stderr.is_empty() {
                    error.to_string()
                } else {
                    stderr
                };
                Err(command_error(MERGE_TREE_ARGS, message))
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.kill_and_wait();
                Ok(None)
            }
        }
    }

    fn finish(mut self) -> Result<(), GitError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        drop(self.stdin.take());
        drop(self.results.take());
        let status = self.child.wait()?;
        let stderr = self
            .errors
            .take()
            .map(|h| h.join().expect("Git stderr reader panicked"))
            .transpose()?
            .unwrap_or_default();
        if let Some(reader) = self.reader.take() {
            reader.join().expect("Git stdout reader panicked");
        }
        if !status.success() {
            return Err(command_error(
                MERGE_TREE_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        Ok(())
    }

    fn kill_and_wait(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        drop(self.stdin.take());
        drop(self.results.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(errors) = self.errors.take() {
            let _ = errors.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    fn kill_and_collect_stderr(&mut self) -> String {
        if self.finished {
            return String::new();
        }
        self.finished = true;
        drop(self.stdin.take());
        drop(self.results.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        let stderr = self
            .errors
            .take()
            .and_then(|h| h.join().ok())
            .and_then(Result::ok)
            .unwrap_or_default();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        String::from_utf8_lossy(&stderr).into_owned()
    }
}

impl Drop for PersistentMergeWorker {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn heads_touching_gitattributes(
    repo: &Repository,
    trunk: &str,
    heads: &[&str],
) -> Result<HashSet<String>, GitError> {
    const ARGS: &[&str] = &[
        "diff-tree",
        "--stdin",
        "--name-only",
        "--no-renames",
        "-r",
        "-z",
    ];

    let mut input = String::new();
    let mut head_set = HashSet::with_capacity(heads.len());
    for &head in heads {
        head_set.insert(head);
        input.push_str(head);
        input.push(' ');
        input.push_str(trunk);
        input.push('\n');
    }
    let mut child = repo
        .command(ARGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output();
    writer.join().expect("Git stdin writer panicked")?;
    let out = checked_output(ARGS, out?)?;

    let mut touching = HashSet::new();
    let mut current_head: Option<&str> = None;
    for field in out.split(|&b| b == 0) {
        if field.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(field);
        if is_oid(field) && head_set.contains(text.as_ref()) {
            current_head = head_set.get(text.as_ref()).copied();
        } else if is_gitattributes_path(&text)
            && let Some(head) = current_head
        {
            touching.insert(head.to_owned());
        }
    }
    Ok(touching)
}

fn landing_order(
    repo: &Repository,
    trunk: &str,
    heads: &[&str],
    pairs: &[Comparison],
    budget: &Budget,
) -> Result<Option<LandingComparison>, GitError> {
    if heads.is_empty() {
        return Ok(Some(LandingComparison::default()));
    }
    if budget.remaining().is_none() {
        return Ok(None);
    }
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
    let attr_heads = heads_touching_gitattributes(repo, trunk, heads)?;
    let mut counts = LandingComparison::default();
    let mut base = trunk.to_owned();
    let mut worker: Option<PersistentMergeWorker> = None;
    for (&head, direct_conflict) in heads.iter().zip(direct) {
        if worker.is_none() {
            worker = Some(PersistentMergeWorker::spawn(repo, &base)?);
        }
        let Some(result) = worker
            .as_mut()
            .expect("persistent worker active")
            .merge_one(&base, head, budget)?
        else {
            return Ok(None);
        };
        counts.direct_conflicts += usize::from(direct_conflict);
        counts.landing_order_conflicts += usize::from(!result.clean);
        counts.only_in_landing_order += usize::from(!result.clean && !direct_conflict);
        counts.only_in_direct += usize::from(result.clean && direct_conflict);
        if let Some(tree) = result.tree_oid.filter(|_| result.clean) {
            base = repo.commit(&tree, &base, head)?;
            if attr_heads.contains(head)
                && let Some(active) = worker.take()
            {
                active.finish()?;
            }
        }
        if budget.remaining().is_none() {
            return Ok(None);
        }
    }
    if let Some(active) = worker {
        active.finish()?;
    }
    Ok(Some(counts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct TestRepo(PathBuf);

    impl TestRepo {
        fn new(label: &str) -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "supremal-open-rehearsal-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            let repo = Self(path);
            repo.git(&["init", "-b", "main"]);
            repo.git(&["config", "user.name", "Test"]);
            repo.git(&["config", "user.email", "test@example.invalid"]);
            fs::write(repo.0.join("shared.txt"), "base\n").unwrap();
            repo.git(&["add", "shared.txt"]);
            repo.git(&["commit", "-m", "base"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let out = Command::new("git")
                .current_dir(&self.0)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }

        fn branch_file(&self, name: &str, base: &str, file: &str, content: &str) -> String {
            self.git(&["checkout", "-b", name, base]);
            fs::write(self.0.join(file), content).unwrap();
            self.git(&["add", "--", file]);
            self.git(&["commit", "-m", name]);
            self.git(&["rev-parse", "HEAD"])
        }
    }

    impl Drop for TestRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn local_heads_sharing_history_handles_merged_orphan_and_multi_root_trunks() {
        let repo = TestRepo::new("ancestry");
        let r1 = repo.git(&["rev-parse", "HEAD"]);
        let b1 = repo.branch_file("b1", &r1, "b1.txt", "1\n");

        repo.git(&["checkout", "--orphan", "root2"]);
        repo.git(&["rm", "-rf", "."]);
        fs::write(repo.0.join("r2.txt"), "r2\n").unwrap();
        repo.git(&["add", "r2.txt"]);
        repo.git(&["commit", "-m", "root2"]);
        let r2 = repo.git(&["rev-parse", "HEAD"]);
        let b2 = repo.branch_file("b2", &r2, "b2.txt", "2\n");

        repo.git(&["checkout", "--orphan", "orphan"]);
        repo.git(&["rm", "-rf", "."]);
        fs::write(repo.0.join("orphan.txt"), "o\n").unwrap();
        repo.git(&["add", "orphan.txt"]);
        repo.git(&["commit", "-m", "orphan"]);

        repo.git(&["checkout", "main"]);
        repo.git(&[
            "merge",
            "--allow-unrelated-histories",
            &r2,
            "-m",
            "merge r2",
        ]);
        let trunk = repo.git(&["rev-parse", "HEAD"]);

        let discovered = local_heads_sharing_history(&repo.0, &trunk).unwrap();
        assert_eq!(
            discovered,
            vec![
                ("refs/heads/b1".to_owned(), b1),
                ("refs/heads/b2".to_owned(), b2),
            ]
        );
    }

    #[test]
    fn sharded_rehearsal_preserves_order_conflicts_landing_order_and_cleans_scratch() {
        let repo = TestRepo::new("sharded");
        let trunk = repo.git(&["rev-parse", "HEAD"]);
        let mut heads = Vec::new();
        for i in 0..16usize {
            let file = if i % 4 == 0 {
                "shared.txt".to_owned()
            } else {
                format!("file-{i}.txt")
            };
            let oid =
                repo.branch_file(&format!("h{i:02}"), &trunk, &file, &format!("change {i}\n"));
            heads.push(oid);
        }

        let before_scratch: HashSet<PathBuf> = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&format!("supremal-rehearse-{}-", std::process::id()))
                })
            })
            .collect();

        let report = rehearse(
            &repo.0,
            &trunk,
            &heads,
            RehearsalLimits::default(),
            None,
            true,
        )
        .unwrap();

        assert!(report.coverage.complete());
        assert_eq!(report.coverage.heads_checked, 16);
        assert_eq!(report.coverage.pairs_total, 16 * 15 / 2);
        assert_eq!(report.coverage.pairs_checked, 16 * 15 / 2);

        // Verify deterministic pair ordering matches nested loop order.
        let mut expected_pairs = Vec::new();
        for (i, a) in heads.iter().enumerate() {
            for b in &heads[i + 1..] {
                let (left, right) = if a < b {
                    (a.clone(), b.clone())
                } else {
                    (b.clone(), a.clone())
                };
                expected_pairs.push((left, right));
            }
        }
        let actual_pairs: Vec<_> = report
            .pairs
            .iter()
            .map(|p| (p.left_commit.clone(), p.right_commit.clone()))
            .collect();
        assert_eq!(actual_pairs, expected_pairs);

        // Heads 0, 4, 8, 12 all modify shared.txt -> C(4,2) = 6 conflicting pairs.
        let conflicts: Vec<_> = report.pairs.iter().filter(|p| !p.result.clean).collect();
        assert_eq!(conflicts.len(), 6);
        assert!(
            conflicts
                .iter()
                .all(|p| p.result.conflict_paths == ["shared.txt"])
        );

        // Landing order: 3 of the 4 shared.txt heads conflict with the first one.
        assert_eq!(
            report.landing_order,
            Some(LandingComparison {
                direct_conflicts: 3,
                landing_order_conflicts: 3,
                only_in_landing_order: 0,
                only_in_direct: 0,
            })
        );

        let after_scratch: HashSet<PathBuf> = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&format!("supremal-rehearse-{}-", std::process::id()))
                })
            })
            .collect();
        assert_eq!(after_scratch, before_scratch);
    }

    #[test]
    fn sharded_rehearsal_cancels_workers_promptly_on_timeout() {
        let repo = TestRepo::new("timeout");
        let trunk = repo.git(&["rev-parse", "HEAD"]);
        let mut heads = Vec::new();
        for i in 0..24usize {
            let oid = repo.branch_file(
                &format!("t{i:02}"),
                &trunk,
                &format!("f{i}.txt"),
                &format!("v{i}\n"),
            );
            heads.push(oid);
        }
        let started = Instant::now();
        let report = rehearse(
            &repo.0,
            &trunk,
            &heads,
            RehearsalLimits {
                max_heads: 200,
                max_duration: Duration::from_millis(1),
            },
            None,
            false,
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timed-out rehearsal should cancel promptly"
        );
        assert!(report.coverage.hit_time_limit);
        assert!(!report.coverage.complete());
        assert_eq!(report.coverage.heads_checked, report.trunk.len());
        assert_eq!(report.coverage.pairs_checked, report.pairs.len());
    }

    #[test]
    fn persistent_landing_order_respects_gitattributes_updates() {
        let repo = TestRepo::new("landing-attrs");
        let trunk = repo.git(&["rev-parse", "HEAD"]);
        let h_attr = repo.branch_file(
            "h-attr",
            &trunk,
            ".gitattributes",
            "shared.txt merge=union\n",
        );
        let h_a = repo.branch_file("h-a", &trunk, "shared.txt", "alpha\n");
        let h_b = repo.branch_file("h-b", &trunk, "shared.txt", "beta\n");

        let report = rehearse(
            &repo.0,
            &trunk,
            &[h_attr, h_a, h_b],
            RehearsalLimits::default(),
            None,
            true,
        )
        .unwrap();
        assert!(report.coverage.complete());
        // Direct pair (h_a, h_b) conflicts under trunk's attributes (no union driver),
        // but in landing order h_attr lands first, enabling merge=union for h_b!
        assert_eq!(
            report.landing_order,
            Some(LandingComparison {
                direct_conflicts: 1,
                landing_order_conflicts: 0,
                only_in_landing_order: 0,
                only_in_direct: 1,
            })
        );
    }
}
