//! Bounded, revision-pinned reads of local Git objects. No checkout is created.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{GitError, safe_git_command, validate_safe_rev};

#[derive(Clone, Copy, Debug)]
pub struct BrowseLimits {
    pub max_bytes: usize,
    pub max_items: usize,
    pub timeout: Duration,
}

impl Default for BrowseLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            max_items: 100,
            timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub path: Vec<u8>,
    pub mode: String,
    pub kind: String,
    pub oid: String,
    pub size: Option<u64>,
}

#[derive(Debug)]
pub struct BrowsePage<T> {
    pub revision: String,
    pub items: Vec<T>,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct BlobView {
    pub revision: String,
    pub entry: TreeEntry,
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct HistoryEntry {
    pub commit: String,
    pub timestamp: i64,
    pub author: String,
    pub subject: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefKind {
    Branch,
    Tag,
}

impl RefKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Branch => "branch",
            Self::Tag => "tag",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefEntry {
    pub name: String,
    pub kind: RefKind,
    pub commit: String,
    pub is_default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchOptions<'a> {
    pub case_sensitive: bool,
    pub path_prefix: Option<&'a [u8]>,
}

impl Default for SearchOptions<'_> {
    fn default() -> Self {
        Self {
            case_sensitive: true,
            path_prefix: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    pub path: Vec<u8>,
    pub line: u64,
    pub text: String,
}

#[derive(Debug)]
pub struct BlameLine {
    pub commit: String,
    pub original_line: u64,
    pub line: u64,
    pub author: String,
    pub summary: String,
    pub text: String,
}

pub struct RepositoryReader {
    repo: PathBuf,
    revision: String,
    limits: BrowseLimits,
    started: Instant,
}

impl RepositoryReader {
    pub fn open(repo: &Path, revision: &str, limits: BrowseLimits) -> Result<Self, GitError> {
        validate_limits(limits)?;
        validate_safe_rev("revision", revision)?;
        let mut reader = Self {
            repo: std::fs::canonicalize(repo)?,
            revision: String::new(),
            limits,
            started: Instant::now(),
        };
        let rev = format!("{revision}^{{commit}}");
        let (bytes, truncated) = reader.run(
            &strings(&["rev-parse", "--verify", "--end-of-options", &rev]),
            128,
        )?;
        let oid = std::str::from_utf8(&bytes).unwrap_or_default().trim();
        if truncated || !is_oid(oid) {
            return Err(invalid("Git did not return a complete commit ID"));
        }
        reader.revision = oid.to_owned();
        reader.normalize_repo_root()?;
        Ok(reader)
    }

    /// List branches and tags in a repository, succeeding even if HEAD is unborn (empty repo).
    pub fn list_refs(repo: &Path, limits: BrowseLimits) -> Result<BrowsePage<RefEntry>, GitError> {
        validate_limits(limits)?;
        let mut reader = Self {
            repo: std::fs::canonicalize(repo)?,
            revision: String::new(),
            limits,
            started: Instant::now(),
        };
        reader.normalize_repo_root()?;
        let (bytes, cut, status) = reader.run_status(
            &strings(&[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                "HEAD^{commit}",
            ]),
            128,
        )?;
        if status == Some(0) && !cut {
            let oid = std::str::from_utf8(&bytes).unwrap_or_default().trim();
            if is_oid(oid) {
                reader.revision = oid.to_owned();
            }
        }
        reader.refs()
    }

    fn normalize_repo_root(&mut self) -> Result<(), GitError> {
        let (prefix, cut) = self.run(&strings(&["rev-parse", "--show-prefix"]), 64 * 1024)?;
        if cut {
            return Err(invalid("repository prefix exceeds the size limit"));
        }
        for _ in prefix.iter().filter(|byte| **byte == b'/') {
            if !self.repo.pop() {
                return Err(invalid("invalid repository prefix"));
            }
        }
        Ok(())
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// List branches (`refs/heads/`) and tags (`refs/tags/`) with HEAD default-branch resolution.
    pub fn refs(&self) -> Result<BrowsePage<RefEntry>, GitError> {
        let default_ref =
            match self.run_status(&strings(&["symbolic-ref", "--quiet", "HEAD"]), 4096)? {
                (bytes, false, Some(0)) => {
                    let target = std::str::from_utf8(&bytes).unwrap_or_default().trim();
                    (!target.is_empty()).then(|| target.to_owned())
                }
                _ => None,
            };
        let (bytes, cut) = self.run(
            &strings(&[
                "for-each-ref",
                "--sort=refname",
                "--format=%(refname)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)",
                "refs/heads",
                "refs/tags",
            ]),
            self.limits.max_bytes,
        )?;
        let mut entries = Vec::new();
        let mut lines = bytes.split(|b| *b == b'\n').peekable();
        while let Some(line) = lines.next() {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            if cut && lines.peek().is_none() {
                break;
            }
            let fields: Vec<_> = line.split(|b| *b == 0).collect();
            if fields.len() != 5 {
                return Err(invalid("incomplete Git ref record"));
            }
            let full_name = text(fields[0]);
            let obj_type = text(fields[1]);
            let obj_oid = text(fields[2]);
            let peeled_type = text(fields[3]);
            let peeled_oid = text(fields[4]);
            let (kind, name) = if let Some(branch) = full_name.strip_prefix("refs/heads/") {
                (RefKind::Branch, branch.to_owned())
            } else if let Some(tag) = full_name.strip_prefix("refs/tags/") {
                (RefKind::Tag, tag.to_owned())
            } else {
                continue;
            };
            let commit = if obj_type == "commit" && is_oid(&obj_oid) {
                obj_oid
            } else if peeled_type == "commit" && is_oid(&peeled_oid) {
                peeled_oid
            } else {
                continue;
            };
            let is_default =
                kind == RefKind::Branch && default_ref.as_deref() == Some(full_name.as_str());
            entries.push(RefEntry {
                name,
                kind,
                commit,
                is_default,
            });
        }
        let truncated = cut || entries.len() > self.limits.max_items;
        entries.truncate(self.limits.max_items);
        Ok(BrowsePage {
            revision: self.revision.clone(),
            items: entries,
            truncated,
        })
    }

    /// Run a bounded fixed-string search (`git grep`) against the pinned commit.
    pub fn search(
        &self,
        query: &str,
        options: SearchOptions<'_>,
    ) -> Result<BrowsePage<SearchMatch>, GitError> {
        if query.is_empty() || query.contains('\0') || query.len() > 4096 {
            return Err(invalid(
                "search query must be non-empty, at most 4096 bytes, and contain no NUL bytes",
            ));
        }
        let mut args = strings(&["grep", "-n", "-z", "-I", "--fixed-strings", "--no-textconv"]);
        if !options.case_sensitive {
            args.push(OsString::from("--ignore-case"));
        }
        args.push(OsString::from("-e"));
        args.push(OsString::from(query));
        args.push(OsString::from(&self.revision));
        args.push(OsString::from("--"));
        if let Some(prefix) = options.path_prefix
            && !prefix.is_empty()
        {
            validate_path(prefix)?;
            args.push(os_path(prefix)?);
        }
        let (bytes, cut, status) = self.run_status(&args, self.limits.max_bytes)?;
        match status {
            Some(0) => {}
            Some(1) if !cut => {
                return Ok(BrowsePage {
                    revision: self.revision.clone(),
                    items: Vec::new(),
                    truncated: false,
                });
            }
            _ if cut => {}
            _ => {
                return Err(invalid(
                    "Git could not search the requested revision or path",
                ));
            }
        }
        let mut matches = parse_grep(&bytes, &self.revision, cut, self.limits.max_items + 1)?;
        let truncated = cut || matches.len() > self.limits.max_items;
        matches.truncate(self.limits.max_items);
        Ok(BrowsePage {
            revision: self.revision.clone(),
            items: matches,
            truncated,
        })
    }

    /// Read only declarative rules at this pinned commit; never run a generator.
    pub fn derived_paths(&self) -> Result<Vec<Vec<u8>>, GitError> {
        let Some(entry) = self.find_entry(b".supremal.json")? else {
            return Ok(Vec::new());
        };
        if entry.kind != "blob" {
            return Err(invalid("derived configuration is not a file"));
        }
        let (bytes, cut) = self.run(&strings(&["cat-file", "blob", &entry.oid]), 64 * 1024)?;
        if cut {
            return Err(invalid("derived configuration exceeds the size limit"));
        }
        let config = crate::derived::parse_diff_rules(&bytes)
            .map_err(|_| invalid("invalid derived file configuration"))?;
        Ok(config
            .files
            .into_iter()
            .map(|rule| rule.path.into_bytes())
            .collect())
    }

    pub fn tree(&self, path: &[u8]) -> Result<BrowsePage<TreeEntry>, GitError> {
        let tree = if path.is_empty() {
            self.revision.clone()
        } else {
            let entry = self.entry(path)?;
            if entry.kind != "tree" {
                return Err(invalid("requested path is not a directory"));
            }
            entry.oid
        };
        let (bytes, cut) = self.run(
            &strings(&["ls-tree", "--full-tree", "-z", "--long", &tree]),
            self.limits.max_bytes,
        )?;
        let mut entries = parse_tree(&bytes, cut)?;
        for entry in &mut entries {
            if !path.is_empty() {
                entry.path = [path, b"/", entry.path.as_slice()].concat();
            }
        }
        let truncated = cut || entries.len() > self.limits.max_items;
        entries.truncate(self.limits.max_items);
        Ok(BrowsePage {
            revision: self.revision.clone(),
            items: entries,
            truncated,
        })
    }

    pub fn file(&self, path: &[u8]) -> Result<BlobView, GitError> {
        let entry = self.entry(path)?;
        if entry.kind != "blob" {
            return Err(invalid("requested path is not a file or symlink"));
        }
        let (bytes, truncated) = self.run(
            &strings(&["cat-file", "blob", &entry.oid]),
            self.limits.max_bytes,
        )?;
        Ok(BlobView {
            revision: self.revision.clone(),
            entry,
            bytes,
            truncated,
        })
    }

    pub fn history(&self, path: Option<&[u8]>) -> Result<BrowsePage<HistoryEntry>, GitError> {
        self.history_from(path, 0)
    }

    pub fn history_from(
        &self,
        path: Option<&[u8]>,
        skip: usize,
    ) -> Result<BrowsePage<HistoryEntry>, GitError> {
        // Git's --skip can omit the rename event that --follow needs. Walk
        // through preceding records, then page the resulting pinned history.
        let count = self
            .limits
            .max_items
            .checked_add(skip)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("history offset is too large"))?;
        let limit = format!("-n{count}");
        let mut args = strings(&[
            "log",
            "--no-patch",
            "--no-show-signature",
            "-z",
            "--format=%H%x00%ct%x00%an%x00%s",
            &limit,
            &self.revision,
            "--",
        ]);
        if let Some(path) = path {
            validate_path(path)?;
            args.insert(1, OsString::from("--follow"));
            args.push(os_path(path)?);
        }
        let (bytes, cut) = self.run(&args, self.limits.max_bytes)?;
        let mut fields: Vec<_> = bytes.split(|b| *b == 0).collect();
        // Drop the terminator's empty tail, or an unterminated partial field.
        fields.pop();
        if !cut
            && ((!bytes.is_empty() && !bytes.ends_with(&[0])) || !fields.len().is_multiple_of(4))
        {
            return Err(invalid("incomplete Git history record"));
        }
        let mut entries = Vec::new();
        for (index, fields) in fields.as_chunks::<4>().0.iter().enumerate() {
            let commit = text(fields[0]);
            if !is_oid(&commit) {
                return Err(invalid("invalid Git history record"));
            }
            if index < skip {
                continue;
            }
            entries.push(HistoryEntry {
                commit,
                timestamp: text(fields[1])
                    .parse()
                    .map_err(|_| invalid("invalid Git history time"))?,
                author: text(fields[2]),
                subject: text(fields[3]),
            });
        }
        let truncated = cut || entries.len() > self.limits.max_items;
        entries.truncate(self.limits.max_items);
        Ok(BrowsePage {
            revision: self.revision.clone(),
            items: entries,
            truncated,
        })
    }

    pub fn blame(&self, path: &[u8], start: u64) -> Result<BrowsePage<BlameLine>, GitError> {
        validate_path(path)?;
        if start == 0 {
            return Err(invalid("blame line numbers start at one"));
        }
        // Git rejects -L 1,+N on an empty file. It is nevertheless a complete
        // blame result; inspect the pinned tree, never the working copy.
        let entry = self.entry(path)?;
        if entry.kind == "blob" && entry.size == Some(0) && start == 1 {
            return Ok(BrowsePage {
                revision: self.revision.clone(),
                items: Vec::new(),
                truncated: false,
            });
        }
        let range = format!("{start},+{}", self.limits.max_items + 1);
        let mut args = strings(&[
            "blame",
            "--root",
            "--line-porcelain",
            "--no-textconv",
            "--ignore-revs-file",
            "",
            "-L",
            &range,
            &self.revision,
            "--",
        ]);
        args.push(os_path(path)?);
        let (bytes, cut) = self.run(&args, self.limits.max_bytes)?;
        let mut header = None;
        let (mut author, mut summary) = (String::new(), String::new());
        let mut lines = Vec::new();
        let mut split = bytes.split(|b| *b == b'\n').peekable();
        while let Some(line) = split.next() {
            if cut && split.peek().is_none() {
                break;
            }
            if let Some(content) = line.strip_prefix(b"\t") {
                let (commit, original_line, line) = header
                    .take()
                    .ok_or_else(|| invalid("invalid Git blame record"))?;
                lines.push(BlameLine {
                    commit,
                    original_line,
                    line,
                    author: author.clone(),
                    summary: summary.clone(),
                    text: text(content),
                });
            } else if let Some(value) = line.strip_prefix(b"author ") {
                author = text(value);
            } else if let Some(value) = line.strip_prefix(b"summary ") {
                summary = text(value);
            } else {
                let fields: Vec<_> = line.split(|b| *b == b' ').collect();
                if fields.len() >= 3 && is_oid(&text(fields[0])) {
                    header = Some((
                        text(fields[0]),
                        text(fields[1])
                            .parse()
                            .map_err(|_| invalid("invalid blame line"))?,
                        text(fields[2])
                            .parse()
                            .map_err(|_| invalid("invalid blame line"))?,
                    ));
                    author.clear();
                    summary.clear();
                }
            }
        }
        let truncated = cut || lines.len() > self.limits.max_items;
        lines.truncate(self.limits.max_items);
        self.commit_metadata(&mut lines)?;
        Ok(BrowsePage {
            revision: self.revision.clone(),
            items: lines,
            truncated,
        })
    }

    // Blame applies the working copy's .mailmap even with an explicit commit.
    // Read display metadata from the actual commits instead, independent of
    // dirty mailmaps and local mailmap configuration. Small argument batches
    // also fit Windows process command-line limits.
    fn commit_metadata(&self, lines: &mut [BlameLine]) -> Result<(), GitError> {
        let commits: Vec<_> = lines
            .iter()
            .map(|line| line.commit.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut metadata = BTreeMap::new();
        let mut remaining = self.limits.max_bytes;
        for chunk in commits.chunks(50) {
            if remaining == 0 {
                return Err(invalid("blame commit metadata exceeds the size limit"));
            }
            let mut args = strings(&[
                "log",
                "--no-walk=unsorted",
                "--no-patch",
                "--no-show-signature",
                "-z",
                "--format=%H%x00%an%x00%s",
            ]);
            args.extend(chunk.iter().map(OsString::from));
            args.push(OsString::from("--"));
            let (bytes, cut) = self.run(&args, remaining)?;
            remaining -= bytes.len();
            let mut fields: Vec<_> = bytes.split(|b| *b == 0).collect();
            fields.pop();
            if cut || !bytes.ends_with(&[0]) || fields.len() != chunk.len() * 3 {
                return Err(invalid("incomplete blame commit metadata"));
            }
            for fields in fields.as_chunks::<3>().0 {
                let oid = text(fields[0]);
                if !chunk.contains(&oid.as_str())
                    || metadata
                        .insert(oid, (text(fields[1]), text(fields[2])))
                        .is_some()
                {
                    return Err(invalid("invalid blame commit metadata"));
                }
            }
        }
        for line in lines {
            let (author, summary) = metadata
                .get(&line.commit)
                .ok_or_else(|| invalid("missing blame commit metadata"))?;
            line.author.clone_from(author);
            line.summary.clone_from(summary);
        }
        Ok(())
    }

    fn entry(&self, path: &[u8]) -> Result<TreeEntry, GitError> {
        self.find_entry(path)?
            .ok_or_else(|| invalid("path not found in the pinned revision"))
    }

    fn find_entry(&self, path: &[u8]) -> Result<Option<TreeEntry>, GitError> {
        validate_path(path)?;
        let mut args = strings(&[
            "ls-tree",
            "--full-tree",
            "-z",
            "--long",
            &self.revision,
            "--",
        ]);
        args.push(os_path(path)?);
        let (bytes, cut) = self.run(&args, 64 * 1024)?;
        if cut {
            return Err(invalid("repository path entry exceeds the size limit"));
        }
        Ok(parse_tree(&bytes, false)?
            .into_iter()
            .find(|entry| entry.path == path))
    }

    fn run(&self, args: &[OsString], cap: usize) -> Result<(Vec<u8>, bool), GitError> {
        let (bytes, truncated, status) = self.run_status(args, cap)?;
        if status != Some(0) && !truncated {
            return Err(invalid("Git could not read the requested revision or path"));
        }
        Ok((bytes, truncated))
    }

    fn run_status(
        &self,
        args: &[OsString],
        cap: usize,
    ) -> Result<(Vec<u8>, bool, Option<i32>), GitError> {
        let remaining = || self.limits.timeout.saturating_sub(self.started.elapsed());
        if remaining().is_zero() {
            return Err(timeout().into());
        }
        let mut command = safe_git_command(Some(&self.repo), &[], None, false);
        command
            .args([
                "--no-pager",
                "--literal-pathspecs",
                "-c",
                "log.showSignature=false",
            ])
            .args(args)
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", crate::null_device())
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        capture_status(command, cap, self.started, self.limits.timeout)
    }
}

fn validate_limits(limits: BrowseLimits) -> Result<(), GitError> {
    if limits.max_bytes == 0
        || limits.max_bytes > 16 * 1024 * 1024
        || limits.max_items == 0
        || limits.max_items > 1000
        || limits.timeout.is_zero()
        || limits.timeout > Duration::from_secs(30)
    {
        return Err(invalid("invalid repository browsing limits"));
    }
    Ok(())
}

#[cfg(all(test, unix))]
fn capture(
    command: std::process::Command,
    cap: usize,
    started: Instant,
    budget: Duration,
) -> Result<(Vec<u8>, bool), GitError> {
    let (bytes, truncated, status) = capture_status(command, cap, started, budget)?;
    if status != Some(0) && !truncated {
        return Err(invalid("Git could not read the requested revision or path"));
    }
    Ok((bytes, truncated))
}

fn capture_status(
    mut command: std::process::Command,
    cap: usize,
    started: Instant,
    budget: Duration,
) -> Result<(Vec<u8>, bool, Option<i32>), GitError> {
    let remaining = || budget.saturating_sub(started.elapsed());
    if remaining().is_zero() {
        return Err(timeout().into());
    }
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    let reader = thread::Builder::new()
        .name("sup-browse-output".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(cap as u64 + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.send(result);
        });
    if let Err(error) = reader {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }
    let mut captured = None;
    loop {
        if captured.is_none()
            && let Ok(result) = rx.try_recv()
        {
            let mut bytes = match result {
                Ok(bytes) => bytes,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            };
            if bytes.len() > cap {
                let _ = child.kill();
                let _ = child.wait();
                bytes.truncate(cap);
                return Ok((bytes, true, None));
            }
            captured = Some(bytes);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut bytes = match captured {
                    Some(bytes) => bytes,
                    None => rx.recv_timeout(remaining()).map_err(|_| timeout())??,
                };
                let truncated = bytes.len() > cap;
                bytes.truncate(cap);
                return Ok((bytes, truncated, status.code()));
            }
            Ok(None) if !remaining().is_zero() => {
                thread::park_timeout(remaining().min(Duration::from_millis(2)))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result.err().unwrap_or_else(timeout).into());
            }
        }
    }
}

fn parse_grep(
    bytes: &[u8],
    revision: &str,
    truncated: bool,
    limit: usize,
) -> Result<Vec<SearchMatch>, GitError> {
    let prefix = format!("{revision}:");
    let prefix = prefix.as_bytes();
    let mut matches = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() && matches.len() < limit {
        let Some(after_prefix) = rest.strip_prefix(prefix) else {
            if truncated {
                break;
            }
            return Err(invalid("invalid Git grep record"));
        };
        let Some(nul1) = after_prefix.iter().position(|b| *b == 0) else {
            if truncated {
                break;
            }
            return Err(invalid("invalid Git grep path"));
        };
        let path = after_prefix[..nul1].to_vec();
        let after_path = &after_prefix[nul1 + 1..];
        let Some(nul2) = after_path.iter().position(|b| *b == 0) else {
            if truncated {
                break;
            }
            return Err(invalid("invalid Git grep line number"));
        };
        let line_str = std::str::from_utf8(&after_path[..nul2])
            .map_err(|_| invalid("invalid Git grep line number"))?;
        let line: u64 = line_str
            .parse()
            .map_err(|_| invalid("invalid Git grep line number"))?;
        let after_line = &after_path[nul2 + 1..];
        let Some(nl) = after_line.iter().position(|b| *b == b'\n') else {
            if truncated {
                break;
            }
            return Err(invalid("incomplete Git grep match line"));
        };
        let content = after_line[..nl]
            .strip_suffix(b"\r")
            .unwrap_or(&after_line[..nl]);
        matches.push(SearchMatch {
            path,
            line,
            text: text(content),
        });
        rest = &after_line[nl + 1..];
    }
    Ok(matches)
}

fn parse_tree(bytes: &[u8], truncated: bool) -> Result<Vec<TreeEntry>, GitError> {
    let mut result = Vec::new();
    let mut records = bytes.split(|b| *b == 0).peekable();
    while let Some(record) = records.next() {
        if record.is_empty() {
            continue;
        }
        if truncated && records.peek().is_none() {
            break;
        }
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| invalid("invalid Git tree entry"))?;
        let header =
            std::str::from_utf8(&record[..tab]).map_err(|_| invalid("invalid Git tree header"))?;
        let fields: Vec<_> = header.split_ascii_whitespace().collect();
        if fields.len() != 4 || !is_oid(fields[2]) {
            return Err(invalid("invalid Git tree header"));
        }
        result.push(TreeEntry {
            mode: fields[0].into(),
            kind: fields[1].into(),
            oid: fields[2].into(),
            size: if fields[3] == "-" {
                None
            } else {
                Some(
                    fields[3]
                        .parse()
                        .map_err(|_| invalid("invalid Git blob size"))?,
                )
            },
            path: record[tab + 1..].to_vec(),
        });
    }
    Ok(result)
}

fn validate_path(path: &[u8]) -> Result<(), GitError> {
    if path.is_empty()
        || path.contains(&0)
        || path
            .split(|b| *b == b'/')
            .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return Err(invalid(
            "expected a relative Git path without empty or traversal components",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn os_path(path: &[u8]) -> Result<OsString, GitError> {
    use std::os::unix::ffi::OsStringExt;
    Ok(OsString::from_vec(path.to_vec()))
}

#[cfg(not(unix))]
fn os_path(path: &[u8]) -> Result<OsString, GitError> {
    std::str::from_utf8(path)
        .map(OsString::from)
        .map_err(|_| invalid("this platform cannot pass a non-UTF-8 path to Git"))
}

fn is_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn strings(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
fn invalid(message: &str) -> GitError {
    GitError::InvalidArg(message.into())
}
fn timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "repository browsing time limit exceeded",
    )
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn parse_grep_strips_crlf_line_endings() {
        let rev = "0123456789abcdef0123456789abcdef01234567";
        let raw = format!("{rev}:src/main.rs\042\0hello needle\r\n");
        let matches = parse_grep(raw.as_bytes(), rev, false, 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, b"src/main.rs");
        assert_eq!(matches[0].line, 42);
        assert_eq!(matches[0].text, "hello needle");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    }

    #[test]
    fn capture_bounds_output_and_reaps_a_timed_out_child() {
        let (bytes, cut) = capture(
            shell("printf '%02000d' 0"),
            128,
            Instant::now(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(bytes.len(), 128);
        assert!(cut);
        let result = capture(
            shell("exec /bin/sleep 5"),
            128,
            Instant::now(),
            Duration::from_millis(40),
        );
        assert!(
            matches!(result, Err(GitError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
        let (bytes, cut) = capture(
            shell("printf abc"),
            128,
            Instant::now(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(bytes, b"abc");
        assert!(!cut);
    }
}
