use std::collections::{HashMap, HashSet};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnrehearsedHeadReason {
    HeadLimitReached,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnrehearsedHead {
    pub commit: String,
    pub reason: UnrehearsedHeadReason,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadMetadata {
    pub agent: Option<String>,
    pub diff_size: usize,
}

#[derive(Debug, Default)]
pub struct Rehearsal {
    pub coverage: Coverage,
    pub trunk: Vec<Comparison>,
    pub pairs: Vec<Comparison>,
    pub unrehearsed_heads: Vec<UnrehearsedHead>,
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
    let head_limited = &heads[selected.len()..];
    let record_head_limited = |report: &mut Rehearsal| {
        report
            .unrehearsed_heads
            .extend(head_limited.iter().map(|&commit| UnrehearsedHead {
                commit: commit.to_owned(),
                reason: UnrehearsedHeadReason::HeadLimitReached,
            }));
    };
    if selected.is_empty() {
        record_head_limited(&mut report);
        if measure_landing_order && report.coverage.complete() {
            report.landing_order = Some(LandingComparison::default());
        }
        return Ok(report);
    }
    if budget.remaining().is_none() {
        report.coverage.hit_time_limit = true;
        report
            .unrehearsed_heads
            .extend(selected.iter().map(|&commit| UnrehearsedHead {
                commit: commit.to_owned(),
                reason: UnrehearsedHeadReason::Timeout,
            }));
        record_head_limited(&mut report);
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
    if timed_out {
        let checked: HashSet<&str> = report
            .trunk
            .iter()
            .map(|row| row.right_commit.as_str())
            .collect();
        report.unrehearsed_heads.extend(
            selected
                .iter()
                .filter(|&&head| !checked.contains(head))
                .map(|&commit| UnrehearsedHead {
                    commit: commit.to_owned(),
                    reason: UnrehearsedHeadReason::Timeout,
                }),
        );
    }
    record_head_limited(&mut report);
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
            repo.merge(std::iter::once((base.as_str(), head)), trunk, budget)?;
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

/// Collect commit author (`agent`) and changed-line count against `trunk` (`diff_size`)
/// for each supplied head commit within `max_duration`.
///
/// Returns `(metadata_by_commit, timed_out)`. If the time budget expires during collection,
/// any running Git process is terminated and `timed_out` is returned as `true`.
pub fn collect_head_metadata(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    max_duration: Duration,
) -> Result<(HashMap<String, HeadMetadata>, bool), GitError> {
    if heads.is_empty() {
        return Ok((HashMap::new(), false));
    }
    if !is_oid(trunk.as_bytes()) || heads.iter().any(|head| !is_oid(head.as_bytes())) {
        return Err(GitError::InvalidArg(
            "metadata collection requires full commit IDs".into(),
        ));
    }
    let budget = Budget {
        start: Instant::now(),
        duration: max_duration,
    };
    if budget.remaining().is_none() {
        return Ok((HashMap::new(), true));
    }

    let mut metadata: HashMap<String, HeadMetadata> = HashMap::with_capacity(heads.len());
    let mut stdin_buf = String::new();
    for head in heads {
        stdin_buf.push_str(head);
        stdin_buf.push('\n');
    }
    let log_args = [
        "log",
        "--no-walk=unsorted",
        "--stdin",
        "-z",
        "--format=%H%x00%an%x00%ae",
    ];
    let Some(log_out) = run_git_with_budget(repo, &log_args, Some(stdin_buf.as_bytes()), &budget)?
    else {
        return Ok((metadata, true));
    };
    let log_stdout = checked_output(&log_args, log_out)?;
    let mut fields = log_stdout.split(|&b| b == 0);
    while let (Some(oid), Some(name), Some(email)) = (fields.next(), fields.next(), fields.next()) {
        if oid.is_empty() {
            continue;
        }
        let oid = String::from_utf8_lossy(oid).into_owned();
        let name = String::from_utf8_lossy(name).trim().to_owned();
        let email = String::from_utf8_lossy(email).trim().to_owned();
        let agent = if !name.is_empty() {
            Some(name)
        } else if !email.is_empty() {
            Some(email)
        } else {
            None
        };
        metadata.entry(oid).or_default().agent = agent;
    }

    for head in heads {
        if budget.remaining().is_none() {
            return Ok((metadata, true));
        }
        let range = format!("{trunk}...{head}");
        let diff_args = ["diff", "--numstat", "-z", &range];
        let Some(diff_out) = run_git_with_budget(repo, &diff_args, None, &budget)? else {
            return Ok((metadata, true));
        };
        let diff_stdout = checked_output(&diff_args, diff_out)?;
        let diff_size = parse_numstat_z(&diff_stdout);
        metadata.entry(head.clone()).or_default().diff_size = diff_size;
    }

    Ok((metadata, false))
}

fn parse_numstat_z(bytes: &[u8]) -> usize {
    let mut total = 0usize;
    let mut iter = bytes.split(|&b| b == 0);
    while let Some(record) = iter.next() {
        if record.is_empty() {
            continue;
        }
        let mut parts = record.splitn(3, |&b| b == b'\t');
        let (Some(added), Some(deleted), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if path.is_empty() {
            let _ = iter.next();
            let _ = iter.next();
        }
        if let (Some(a), Some(d)) = (
            std::str::from_utf8(added)
                .ok()
                .and_then(|s| s.parse::<usize>().ok()),
            std::str::from_utf8(deleted)
                .ok()
                .and_then(|s| s.parse::<usize>().ok()),
        ) {
            total = total.saturating_add(a).saturating_add(d);
        }
    }
    total
}

fn run_git_with_budget(
    repo: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    budget: &Budget,
) -> Result<Option<Output>, GitError> {
    if budget.remaining().is_none() {
        return Ok(None);
    }
    let mut cmd = safe_git_command(Some(repo), args, None, false);
    cmd.stdin(if stdin_bytes.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let writer = if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let owned = bytes.to_vec();
        Some(thread::spawn(move || stdin.write_all(&owned)))
    } else {
        None
    };
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let out_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).map(|_| bytes)
        });
        let err_thread = thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.read_to_end(&mut bytes).map(|_| bytes)
        });
        let out = out_thread.join().expect("Git stdout reader panicked");
        let err = err_thread.join().expect("Git stderr reader panicked");
        let _ = tx.send((out, err));
    });

    let timed_out;
    let io_results = match budget.remaining().map(|dur| rx.recv_timeout(dur)) {
        Some(Ok(results)) => {
            timed_out = false;
            Some(results)
        }
        _ => {
            timed_out = true;
            None
        }
    };
    if timed_out {
        let _ = child.kill();
    }
    let status = child.wait()?;
    if let Some(writer) = writer {
        let write_res = writer.join().expect("Git stdin writer panicked");
        if !timed_out {
            write_res?;
        }
    }
    reader.join().expect("Git output reader panicked");
    if timed_out {
        return Ok(None);
    }
    let (stdout_res, stderr_res) = io_results.expect("output results");
    Ok(Some(Output {
        status,
        stdout: stdout_res?,
        stderr: stderr_res?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = safe_git_command(Some(dir), args, None, false)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn temp_repo() -> ScratchGuard {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "supremal-open-reh-test-{}-{id}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        let guard = ScratchGuard { path, _lease: None };
        git(&guard.path, &["init", "-b", "main"]);
        git(&guard.path, &["config", "user.name", "Trunk Author"]);
        git(
            &guard.path,
            &["config", "user.email", "trunk@example.invalid"],
        );
        fs::write(guard.path.join("base.txt"), "line1\nline2\n").unwrap();
        git(&guard.path, &["add", "base.txt"]);
        git(&guard.path, &["commit", "-m", "base"]);
        guard
    }

    #[test]
    fn rehearse_records_head_limit_and_timeout_unrehearsed_heads() {
        let repo = temp_repo();
        let trunk = git(&repo.path, &["rev-parse", "main"]);
        let mut heads = Vec::new();
        for name in ["b1", "b2", "b3", "b4"] {
            git(&repo.path, &["checkout", "-b", name, "main"]);
            fs::write(repo.path.join(format!("{name}.txt")), format!("{name}\n")).unwrap();
            git(&repo.path, &["add", "."]);
            git(&repo.path, &["commit", "-m", name]);
            heads.push(git(&repo.path, &["rev-parse", "HEAD"]));
        }

        let limited = rehearse(
            &repo.path,
            &trunk,
            &heads,
            RehearsalLimits {
                max_heads: 2,
                max_duration: Duration::from_secs(30),
            },
            None,
            false,
        )
        .unwrap();
        assert!(limited.coverage.hit_head_limit);
        assert_eq!(limited.coverage.heads_checked, 2);
        assert_eq!(
            limited.unrehearsed_heads,
            vec![
                UnrehearsedHead {
                    commit: heads[2].clone(),
                    reason: UnrehearsedHeadReason::HeadLimitReached,
                },
                UnrehearsedHead {
                    commit: heads[3].clone(),
                    reason: UnrehearsedHeadReason::HeadLimitReached,
                },
            ]
        );

        let timed_out = rehearse(
            &repo.path,
            &trunk,
            &heads,
            RehearsalLimits {
                max_heads: 2,
                max_duration: Duration::ZERO,
            },
            None,
            false,
        )
        .unwrap();
        assert!(timed_out.coverage.hit_time_limit);
        assert_eq!(timed_out.coverage.heads_checked, 0);
        assert_eq!(
            timed_out.unrehearsed_heads,
            vec![
                UnrehearsedHead {
                    commit: heads[0].clone(),
                    reason: UnrehearsedHeadReason::Timeout,
                },
                UnrehearsedHead {
                    commit: heads[1].clone(),
                    reason: UnrehearsedHeadReason::Timeout,
                },
                UnrehearsedHead {
                    commit: heads[2].clone(),
                    reason: UnrehearsedHeadReason::HeadLimitReached,
                },
                UnrehearsedHead {
                    commit: heads[3].clone(),
                    reason: UnrehearsedHeadReason::HeadLimitReached,
                },
            ]
        );
    }

    #[test]
    fn collect_head_metadata_reads_author_three_dot_diff_size_and_respects_budget() {
        let repo = temp_repo();
        git(&repo.path, &["checkout", "-b", "small", "main"]);
        git(&repo.path, &["config", "user.name", "agent-alpha"]);
        fs::write(repo.path.join("small.txt"), "one\ntwo\n").unwrap();
        git(&repo.path, &["add", "small.txt"]);
        git(&repo.path, &["commit", "-m", "small"]);
        let small = git(&repo.path, &["rev-parse", "HEAD"]);

        // Advance trunk after branch creation to confirm three-dot diff excludes trunk churn.
        git(&repo.path, &["checkout", "main"]);
        fs::write(repo.path.join("trunk_only.txt"), "a\nb\nc\nd\ne\nf\n").unwrap();
        git(&repo.path, &["add", "trunk_only.txt"]);
        git(&repo.path, &["commit", "-m", "advance trunk"]);
        let trunk = git(&repo.path, &["rev-parse", "main"]);

        let (meta, timed_out) = collect_head_metadata(
            &repo.path,
            &trunk,
            std::slice::from_ref(&small),
            Duration::from_secs(30),
        )
        .unwrap();
        assert!(!timed_out);
        assert_eq!(
            meta.get(&small),
            Some(&HeadMetadata {
                agent: Some("agent-alpha".to_owned()),
                diff_size: 2,
            })
        );

        let (empty, timed_out) = collect_head_metadata(
            &repo.path,
            &trunk,
            std::slice::from_ref(&small),
            Duration::ZERO,
        )
        .unwrap();
        assert!(timed_out);
        assert!(empty.is_empty());
    }

    #[test]
    fn parse_numstat_z_handles_text_binary_and_renames() {
        let sample =
            b"10\t2\tsrc/lib.rs\x00-\t-\tlogo.png\x003\t1\t\x00old/name.rs\x00new/name.rs\x00";
        assert_eq!(parse_numstat_z(sample), 16);
    }
}
