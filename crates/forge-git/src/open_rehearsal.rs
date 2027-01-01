use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Output, Stdio};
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
            max_duration: Duration::from_secs(45),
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
            if let Some(result) = result {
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
const FAST_IMPORT_ARGS: &[&str] = &["fast-import", "--quiet", "--force", "--done"];

fn merge_worker_count(pair_count: usize, parallelism: usize) -> usize {
    if pair_count == 0 {
        return 0;
    }
    let max_for_batch = (pair_count / MIN_PAIRS_PER_WORKER).max(1);
    parallelism
        .clamp(1, MAX_MERGE_WORKERS)
        .min(pair_count)
        .min(max_for_batch)
}

fn default_parallelism() -> usize {
    thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
}

struct Repository {
    scratch: ScratchGuard,
    alternate: PathBuf,
    oid_len: usize,
}

impl Repository {
    fn new(source: &Path, oid_len: usize) -> Result<Self, GitError> {
        let alternate = resolve_common_dir(source)?.join("objects");
        Self::with_alternate(alternate, oid_len)
    }

    fn with_alternate(alternate: PathBuf, oid_len: usize) -> Result<Self, GitError> {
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
        Ok(Self {
            scratch,
            alternate,
            oid_len,
        })
    }

    fn new_worker(&self) -> Result<Self, GitError> {
        Self::with_alternate(self.alternate.clone(), self.oid_len)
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
    ) -> Result<(Vec<Option<TrialMergeResult>>, bool), GitError> {
        let pairs: Vec<_> = pairs.collect();
        let worker_count = merge_worker_count(pairs.len(), default_parallelism());
        self.merge_with_workers(&pairs, attribute_source, budget, worker_count)
    }

    fn merge_with_workers(
        &self,
        pairs: &[(&str, &str)],
        attribute_source: &str,
        budget: &Budget,
        worker_count: usize,
    ) -> Result<(Vec<Option<TrialMergeResult>>, bool), GitError> {
        let total_pairs = pairs.len();
        if total_pairs == 0 {
            return Ok((Vec::new(), false));
        }
        if budget.remaining().is_none() {
            return Ok((vec![None; total_pairs], true));
        }
        let worker_count = worker_count.clamp(1, total_pairs.min(MAX_MERGE_WORKERS));
        let mut shards: Vec<Vec<(usize, String, String)>> =
            (0..worker_count).map(|_| Vec::new()).collect();
        for (index, &(left, right)) in pairs.iter().enumerate() {
            shards[index % worker_count].push((index, left.to_owned(), right.to_owned()));
        }

        enum WorkerEvent {
            Result {
                index: usize,
                result: TrialMergeResult,
            },
            ParseError(std::io::Error),
            Done,
        }

        struct MergeWorker {
            _repo: Option<Repository>,
            child: Child,
            writer: Option<thread::JoinHandle<std::io::Result<()>>>,
            errors: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
            reader: Option<thread::JoinHandle<()>>,
        }

        impl MergeWorker {
            fn kill(&mut self) {
                let _ = self.child.kill();
            }

            fn reap(
                mut self,
            ) -> Result<(std::process::ExitStatus, std::io::Result<()>, Vec<u8>), GitError>
            {
                let status = self.child.wait()?;
                let written = self
                    .writer
                    .take()
                    .expect("writer handle")
                    .join()
                    .expect("Git stdin writer panicked");
                let stderr = self
                    .errors
                    .take()
                    .expect("stderr handle")
                    .join()
                    .expect("Git stderr reader panicked")?;
                self.reader
                    .take()
                    .expect("reader handle")
                    .join()
                    .expect("Git stdout reader panicked");
                Ok((status, written, stderr))
            }
        }

        impl Drop for MergeWorker {
            fn drop(&mut self) {
                if self.writer.is_some() || self.errors.is_some() || self.reader.is_some() {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    if let Some(handle) = self.writer.take() {
                        let _ = handle.join();
                    }
                    if let Some(handle) = self.errors.take() {
                        let _ = handle.join();
                    }
                    if let Some(handle) = self.reader.take() {
                        let _ = handle.join();
                    }
                }
            }
        }

        let (send, receive) = mpsc::channel::<WorkerEvent>();
        let mut workers: Vec<MergeWorker> = Vec::with_capacity(worker_count);
        for shard in shards {
            if budget.remaining().is_none() {
                drop(receive);
                for worker in &mut workers {
                    worker.kill();
                }
                drop(workers);
                return Ok((vec![None; total_pairs], true));
            }
            let owned_repo = if worker_count > 1 {
                Some(self.new_worker()?)
            } else {
                None
            };
            let target_repo = owned_repo.as_ref().unwrap_or(self);
            let mut child = target_repo
                .command(MERGE_TREE_ARGS)
                .env("GIT_ATTR_SOURCE", attribute_source)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let (stdin, stdout, mut stderr) = (
                child.stdin.take().expect("piped stdin"),
                child.stdout.take().expect("piped stdout"),
                child.stderr.take().expect("piped stderr"),
            );
            let indices: Vec<usize> = shard.iter().map(|(index, _, _)| *index).collect();
            let writer = thread::spawn(move || {
                let mut stdin = BufWriter::new(stdin);
                for (_, left, right) in shard {
                    stdin.write_all(left.as_bytes())?;
                    stdin.write_all(b" ")?;
                    stdin.write_all(right.as_bytes())?;
                    stdin.write_all(b"\n")?;
                }
                stdin.flush()
            });
            let errors = thread::spawn(move || {
                let mut bytes = Vec::new();
                stderr.read_to_end(&mut bytes).map(|_| bytes)
            });
            let send_worker = send.clone();
            let reader = thread::spawn(move || {
                let mut stdout = BufReader::new(stdout);
                let mut next_index = indices.into_iter();
                loop {
                    match read_result(&mut stdout) {
                        Ok(Some(result)) => {
                            let Some(index) = next_index.next() else {
                                let _ = send_worker.send(WorkerEvent::ParseError(
                                    std::io::Error::other("unexpected extra merge-tree result"),
                                ));
                                break;
                            };
                            if send_worker
                                .send(WorkerEvent::Result { index, result })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = send_worker.send(WorkerEvent::Done);
                            break;
                        }
                        Err(error) => {
                            let _ = send_worker.send(WorkerEvent::ParseError(error));
                            break;
                        }
                    }
                }
            });
            workers.push(MergeWorker {
                _repo: owned_repo,
                child,
                writer: Some(writer),
                errors: Some(errors),
                reader: Some(reader),
            });
        }
        drop(send);

        let mut results = vec![None; total_pairs];
        let mut completed = 0usize;
        let mut active_workers = workers.len();
        let mut timed_out = false;
        let mut parse_error = None;
        while active_workers > 0 {
            match budget.remaining().map(|time| receive.recv_timeout(time)) {
                Some(Ok(WorkerEvent::Result { index, result })) => {
                    if results[index].replace(result).is_none() {
                        completed += 1;
                    }
                }
                Some(Ok(WorkerEvent::Done)) => {
                    active_workers -= 1;
                }
                Some(Ok(WorkerEvent::ParseError(error))) => {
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
        if timed_out || parse_error.is_some() {
            for worker in &mut workers {
                worker.kill();
            }
            if timed_out {
                while let Ok(event) = receive.try_recv() {
                    if let WorkerEvent::Result { index, result } = event
                        && results[index].replace(result).is_none()
                    {
                        completed += 1;
                    }
                }
            }
        }
        drop(receive);

        let mut first_stderr: Option<Vec<u8>> = None;
        let mut all_success = true;
        let mut first_write_err: Option<std::io::Error> = None;
        for worker in workers {
            let (status, written, stderr) = worker.reap()?;
            if !status.success() {
                all_success = false;
                if !stderr.is_empty() && first_stderr.is_none() {
                    first_stderr = Some(stderr);
                }
            }
            if let Err(err) = written
                && first_write_err.is_none()
            {
                first_write_err = Some(err);
            }
        }
        if timed_out {
            return Ok((results, true));
        }
        if let Some(stderr) = first_stderr {
            return Err(command_error(
                MERGE_TREE_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        if let Some(error) = parse_error {
            return Err(command_error(MERGE_TREE_ARGS, error.to_string()));
        }
        if !all_success || completed != total_pairs {
            return Err(command_error(
                MERGE_TREE_ARGS,
                "batch ended without a result for each pair",
            ));
        }
        if let Some(err) = first_write_err {
            return Err(err.into());
        }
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

    fn heads_differing_in_attributes<'a>(
        &self,
        trunk: &str,
        heads: &[&'a str],
    ) -> Result<HashSet<&'a str>, GitError> {
        const ARGS: &[&str] = &[
            "diff-tree",
            "--stdin",
            "-r",
            "--no-renames",
            "--name-only",
            "-z",
            "--",
            ".gitattributes",
            "*/.gitattributes",
        ];
        if heads.is_empty() {
            return Ok(HashSet::new());
        }
        let mut input = String::with_capacity(heads.len() * (trunk.len() * 2 + 2));
        for &head in heads {
            input.push_str(head);
            input.push(' ');
            input.push_str(trunk);
            input.push('\n');
        }
        let mut child = self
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
        let head_set: HashSet<&'a str> = heads.iter().copied().collect();
        let mut differing = HashSet::new();
        for token in out.split(|&b| b == 0) {
            if is_oid(token)
                && let Ok(oid) = std::str::from_utf8(token)
                && let Some(&head) = head_set.get(oid)
            {
                differing.insert(head);
            }
        }
        Ok(differing)
    }

    fn attributes_changed_between(&self, old_base: &str, new_base: &str) -> Result<bool, GitError> {
        let args = [
            "diff-tree",
            "--quiet",
            "-r",
            "--no-renames",
            old_base,
            new_base,
            "--",
            ".gitattributes",
            "*/.gitattributes",
        ];
        let out = self.command(&args).output()?;
        match out.status.code() {
            Some(0) => Ok(false),
            Some(1) => Ok(true),
            _ => Err(command_error(
                &args,
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )),
        }
    }
}

struct PersistentMergeTree {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    receive: Option<mpsc::Receiver<std::io::Result<TrialMergeResult>>>,
    reader: Option<thread::JoinHandle<()>>,
    errors: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
}

impl PersistentMergeTree {
    fn spawn(repo: &Repository, attribute_source: &str) -> Result<Self, GitError> {
        let mut child = repo
            .command(MERGE_TREE_ARGS)
            .env("GIT_ATTR_SOURCE", attribute_source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (stdin, stdout, mut stderr) = (
            child.stdin.take().expect("piped stdin"),
            child.stdout.take().expect("piped stdout"),
            child.stderr.take().expect("piped stderr"),
        );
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
        Ok(Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            receive: Some(receive),
            reader: Some(reader),
            errors: Some(errors),
        })
    }

    fn merge_one(
        &mut self,
        left: &str,
        right: &str,
        budget: &Budget,
    ) -> Result<Option<TrialMergeResult>, GitError> {
        let Some(remaining) = budget.remaining() else {
            return Ok(None);
        };
        let stdin = self.stdin.as_mut().expect("merge-tree stdin open");
        if stdin
            .write_all(format!("{left} {right}\n").as_bytes())
            .and_then(|()| stdin.flush())
            .is_err()
        {
            return Err(self.fail_with_stderr("failed writing to merge-tree worker"));
        }
        let receive = self.receive.as_ref().expect("merge-tree receiver open");
        match receive.recv_timeout(remaining) {
            Ok(Ok(result)) => Ok(Some(result)),
            Ok(Err(error)) => Err(self.fail_with_stderr(&error.to_string())),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(self.fail_with_stderr("merge-tree worker exited unexpectedly"))
            }
        }
    }

    fn fail_with_stderr(&mut self, fallback: &str) -> GitError {
        self.stdin.take();
        self.receive.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let stderr = self
            .errors
            .take()
            .and_then(|handle| handle.join().ok())
            .and_then(Result::ok)
            .unwrap_or_default();
        if !stderr.is_empty() {
            command_error(
                MERGE_TREE_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            )
        } else {
            command_error(MERGE_TREE_ARGS, fallback)
        }
    }

    fn finish(mut self) -> Result<(), GitError> {
        self.stdin.take();
        self.receive.take();
        let status = self.child.wait()?;
        let stderr = self
            .errors
            .take()
            .expect("stderr handle")
            .join()
            .expect("Git stderr reader panicked")?;
        self.reader
            .take()
            .expect("reader handle")
            .join()
            .expect("Git stdout reader panicked");
        if !status.success() {
            return Err(command_error(
                MERGE_TREE_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        Ok(())
    }
}

impl Drop for PersistentMergeTree {
    fn drop(&mut self) {
        if self.reader.is_some() || self.errors.is_some() {
            self.stdin.take();
            self.receive.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            if let Some(errors) = self.errors.take() {
                let _ = errors.join();
            }
        }
    }
}

struct FastImportCommitter {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    receive: Option<mpsc::Receiver<std::io::Result<String>>>,
    reader: Option<thread::JoinHandle<()>>,
    errors: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
    next_mark: u64,
}

impl FastImportCommitter {
    fn spawn(repo: &Repository) -> Result<Self, GitError> {
        let mut child = repo
            .command(FAST_IMPORT_ARGS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (stdin, stdout, mut stderr) = (
            child.stdin.take().expect("piped stdin"),
            child.stdout.take().expect("piped stdout"),
            child.stderr.take().expect("piped stderr"),
        );
        let errors = thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).map(|_| bytes)
        });
        let (send, receive) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match stdout.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let oid = line.trim().to_owned();
                        if send.send(Ok(oid)).is_err() {
                            break;
                        }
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
            stdin: Some(BufWriter::new(stdin)),
            receive: Some(receive),
            reader: Some(reader),
            errors: Some(errors),
            next_mark: 1,
        })
    }

    fn commit(
        &mut self,
        tree: &str,
        left: &str,
        right: &str,
        budget: &Budget,
    ) -> Result<Option<String>, GitError> {
        let Some(remaining) = budget.remaining() else {
            return Ok(None);
        };
        let mark = self.next_mark;
        self.next_mark += 1;
        let stdin = self.stdin.as_mut().expect("fast-import stdin open");
        let write_result = (|| -> std::io::Result<()> {
            writeln!(stdin, "commit refs/supremal/landing")?;
            writeln!(stdin, "mark :{mark}")?;
            writeln!(
                stdin,
                "author Supremal <rehearsal@supremal.invalid> 0 +0000"
            )?;
            writeln!(
                stdin,
                "committer Supremal <rehearsal@supremal.invalid> 0 +0000"
            )?;
            writeln!(stdin, "data 9")?;
            writeln!(stdin, "Rehearsal")?;
            writeln!(stdin, "from {left}")?;
            if right != left {
                writeln!(stdin, "merge {right}")?;
            }
            writeln!(stdin, "deleteall")?;
            writeln!(stdin, "M 040000 {tree} \"\"")?;
            writeln!(stdin)?;
            writeln!(stdin, "checkpoint")?;
            writeln!(stdin, "get-mark :{mark}")?;
            stdin.flush()
        })();
        if write_result.is_err() {
            return Err(self.fail_with_stderr("failed writing to fast-import worker"));
        }
        let receive = self.receive.as_ref().expect("fast-import receiver open");
        match receive.recv_timeout(remaining) {
            Ok(Ok(oid)) if is_oid(oid.as_bytes()) => Ok(Some(oid)),
            Ok(Ok(_)) => Err(self.fail_with_stderr("invalid synthetic commit ID")),
            Ok(Err(error)) => Err(self.fail_with_stderr(&error.to_string())),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(self.fail_with_stderr("fast-import worker exited unexpectedly"))
            }
        }
    }

    fn fail_with_stderr(&mut self, fallback: &str) -> GitError {
        self.stdin.take();
        self.receive.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let stderr = self
            .errors
            .take()
            .and_then(|handle| handle.join().ok())
            .and_then(Result::ok)
            .unwrap_or_default();
        if !stderr.is_empty() {
            command_error(
                FAST_IMPORT_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            )
        } else {
            command_error(FAST_IMPORT_ARGS, fallback)
        }
    }

    fn finish(mut self) -> Result<(), GitError> {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = writeln!(stdin, "done");
            let _ = stdin.flush();
        }
        self.receive.take();
        let status = self.child.wait()?;
        let stderr = self
            .errors
            .take()
            .expect("stderr handle")
            .join()
            .expect("Git stderr reader panicked")?;
        self.reader
            .take()
            .expect("reader handle")
            .join()
            .expect("Git stdout reader panicked");
        if !status.success() {
            return Err(command_error(
                FAST_IMPORT_ARGS,
                String::from_utf8_lossy(&stderr).into_owned(),
            ));
        }
        Ok(())
    }
}

impl Drop for FastImportCommitter {
    fn drop(&mut self) {
        if self.reader.is_some() || self.errors.is_some() {
            self.stdin.take();
            self.receive.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            if let Some(errors) = self.errors.take() {
                let _ = errors.join();
            }
        }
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
    let heads_with_attr_diff = repo.heads_differing_in_attributes(trunk, heads)?;
    if budget.remaining().is_none() {
        return Ok(None);
    }

    let mut counts = LandingComparison::default();
    let mut base = trunk.to_owned();
    let mut base_attrs_diverged = false;
    let mut attr_source_dirty = false;
    let mut merger = Some(PersistentMergeTree::spawn(repo, &base)?);
    let mut committer = FastImportCommitter::spawn(repo)?;

    for (position, (&head, direct_conflict)) in heads.iter().zip(direct).enumerate() {
        if attr_source_dirty {
            if let Some(old_merger) = merger.take() {
                old_merger.finish()?;
            }
            if budget.remaining().is_none() {
                return Ok(None);
            }
            merger = Some(PersistentMergeTree::spawn(repo, &base)?);
            attr_source_dirty = false;
        }
        let Some(result) = merger
            .as_mut()
            .expect("persistent merge-tree active")
            .merge_one(&base, head, budget)?
        else {
            return Ok(None);
        };
        counts.direct_conflicts += usize::from(direct_conflict);
        counts.landing_order_conflicts += usize::from(!result.clean);
        counts.only_in_landing_order += usize::from(!result.clean && !direct_conflict);
        counts.only_in_direct += usize::from(result.clean && direct_conflict);
        if let Some(tree) = result.tree_oid.filter(|_| result.clean) {
            let old_base = base;
            let Some(new_base) = committer.commit(&tree, &old_base, head, budget)? else {
                return Ok(None);
            };
            base = new_base;
            let has_more_heads = position + 1 < heads.len();
            if has_more_heads
                && (base_attrs_diverged || heads_with_attr_diff.contains(head))
                && repo.attributes_changed_between(&old_base, &base)?
            {
                base_attrs_diverged = true;
                attr_source_dirty = true;
            }
        }
        if budget.remaining().is_none() {
            return Ok(None);
        }
    }
    if let Some(merger) = merger {
        merger.finish()?;
    }
    committer.finish()?;
    Ok(Some(counts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rehearsal_limits_match_design_budget() {
        let limits = RehearsalLimits::default();
        assert_eq!(limits.max_heads, 200);
        assert_eq!(limits.max_duration, Duration::from_secs(45));
    }

    #[test]
    fn merge_worker_count_clamps_for_small_and_large_batches() {
        assert_eq!(merge_worker_count(0, 8), 0);
        assert_eq!(merge_worker_count(1, 8), 1);
        assert_eq!(merge_worker_count(3, 8), 1);
        assert_eq!(merge_worker_count(4, 8), 1);
        assert_eq!(merge_worker_count(8, 8), 2);
        assert_eq!(merge_worker_count(16, 4), 4);
        assert_eq!(merge_worker_count(200, 8), 8);
        assert_eq!(merge_worker_count(19_900, 64), MAX_MERGE_WORKERS);
        assert_eq!(merge_worker_count(10, 0), 1);
    }

    #[test]
    fn parallel_merge_matches_single_worker_order_and_oids() {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("supremal-par-merge-{}-{id}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let _guard = ScratchGuard {
            path: dir.clone(),
            _lease: None,
        };
        let git = |args: &[&str]| {
            let out = run_git(Some(&dir), args, None, false).unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Test"]);
        git(&["config", "user.email", "test@example.invalid"]);
        fs::write(dir.join("shared.txt"), "base\n").unwrap();
        git(&["add", "shared.txt"]);
        git(&["commit", "-m", "base"]);
        let trunk = git(&["rev-parse", "HEAD"]);

        let mut heads = Vec::new();
        for i in 0..10 {
            git(&["checkout", "--detach", &trunk]);
            if i % 3 == 0 {
                fs::write(dir.join("shared.txt"), format!("conflict-{i}\n")).unwrap();
                git(&["add", "shared.txt"]);
            } else {
                let file = format!("unique-{i}.txt");
                fs::write(dir.join(&file), format!("content-{i}\n")).unwrap();
                git(&["add", &file]);
            }
            git(&["commit", "-m", &format!("head-{i}")]);
            heads.push(git(&["rev-parse", "HEAD"]));
        }

        let mut pairs = Vec::new();
        for (i, a) in heads.iter().enumerate() {
            for b in &heads[i + 1..] {
                pairs.push((a.as_str(), b.as_str()));
            }
        }
        assert_eq!(pairs.len(), 45);

        let repo = Repository::new(&dir, trunk.len()).unwrap();
        let budget = Budget {
            start: Instant::now(),
            duration: Duration::from_secs(30),
        };
        let (single, single_timed_out) =
            repo.merge_with_workers(&pairs, &trunk, &budget, 1).unwrap();
        let (parallel, parallel_timed_out) =
            repo.merge_with_workers(&pairs, &trunk, &budget, 4).unwrap();
        assert!(!single_timed_out);
        assert!(!parallel_timed_out);
        assert_eq!(single.len(), pairs.len());
        assert_eq!(parallel, single);
    }
}
