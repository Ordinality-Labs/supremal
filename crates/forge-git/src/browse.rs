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

const DERIVED_CONFIG_PATH: &[u8] = b".supremal.json";

pub type DerivedPathsResult = Result<Vec<Vec<u8>>, GitError>;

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
        if limits.max_bytes == 0
            || limits.max_bytes > 16 * 1024 * 1024
            || limits.max_items == 0
            || limits.max_items > 1000
            || limits.timeout.is_zero()
            || limits.timeout > Duration::from_secs(30)
        {
            return Err(invalid("invalid repository browsing limits"));
        }
        validate_safe_rev("revision", revision)?;
        let mut reader = Self {
            repo: std::fs::canonicalize(repo)?,
            revision: String::new(),
            limits,
            started: Instant::now(),
        };
        let rev = format!("{revision}^{{commit}}");
        let (bytes, truncated) = reader.run(
            &strings(&[
                "rev-parse",
                "--show-prefix",
                "--verify",
                "--end-of-options",
                &rev,
            ]),
            64 * 1024 + 128,
        )?;
        if truncated {
            return Err(invalid("repository prefix exceeds the size limit"));
        }
        let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        let Some(split) = body.iter().rposition(|byte| *byte == b'\n') else {
            return Err(invalid("Git did not return a complete commit ID"));
        };
        let prefix = &body[..split];
        let oid = std::str::from_utf8(&body[split + 1..])
            .unwrap_or_default()
            .trim();
        if !is_oid(oid) {
            return Err(invalid("Git did not return a complete commit ID"));
        }
        reader.revision = oid.to_owned();
        for _ in prefix.iter().filter(|byte| **byte == b'/') {
            if !reader.repo.pop() {
                return Err(invalid("invalid repository prefix"));
            }
        }
        Ok(reader)
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Read only declarative rules at this pinned commit; never run a generator.
    pub fn derived_paths(&self) -> Result<Vec<Vec<u8>>, GitError> {
        let entry = self.find_entry(DERIVED_CONFIG_PATH)?;
        self.read_derived_paths(entry.as_ref())
    }

    /// Reuse an already-fetched root tree page to resolve derived paths without an extra `ls-tree`.
    pub fn derived_paths_for_tree(
        &self,
        path: &[u8],
        page: &BrowsePage<TreeEntry>,
    ) -> Result<Vec<Vec<u8>>, GitError> {
        if path.is_empty() {
            if let Some(entry) = page
                .items
                .iter()
                .find(|entry| entry.path == DERIVED_CONFIG_PATH)
            {
                return self.read_derived_paths(Some(entry));
            }
            if !page.truncated {
                return Ok(Vec::new());
            }
        }
        self.derived_paths()
    }

    fn read_derived_paths(&self, entry: Option<&TreeEntry>) -> Result<Vec<Vec<u8>>, GitError> {
        let Some(entry) = entry else {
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
        self.read_blob(entry)
    }

    /// Read a file and resolve `.supremal.json` in a single `ls-tree` lookup.
    pub fn file_with_derived_paths(
        &self,
        path: &[u8],
    ) -> Result<(BlobView, DerivedPathsResult), GitError> {
        let config_is_ancestor = path.starts_with(b".supremal.json/");
        let entries = if path == DERIVED_CONFIG_PATH || config_is_ancestor {
            self.find_entries(&[path])?
        } else {
            self.find_entries(&[path, DERIVED_CONFIG_PATH])?
        };
        let entry = entries
            .iter()
            .find(|entry| entry.path == path)
            .cloned()
            .ok_or_else(|| invalid("path not found in the pinned revision"))?;
        let blob = self.read_blob(entry)?;
        let derived = if config_is_ancestor {
            Err(invalid("derived configuration is not a file"))
        } else {
            let config_entry = entries
                .iter()
                .find(|entry| entry.path == DERIVED_CONFIG_PATH);
            self.read_derived_paths(config_entry)
        };
        Ok((blob, derived))
    }

    fn read_blob(&self, entry: TreeEntry) -> Result<BlobView, GitError> {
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
        // Git's --skip can omit the rename event that --follow needs. Delegate
        // skipping to Git when unfiltered, and walk preceding records in Rust
        // when --follow is active.
        let (count, rust_skip, git_skip) = if path.is_some() {
            let count = self
                .limits
                .max_items
                .checked_add(skip)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| invalid("history offset is too large"))?;
            (count, skip, None)
        } else {
            let skip_i32 =
                i32::try_from(skip).map_err(|_| invalid("history offset is too large"))?;
            let count = self
                .limits
                .max_items
                .checked_add(1)
                .ok_or_else(|| invalid("history offset is too large"))?;
            (
                count,
                0,
                (skip_i32 > 0).then(|| format!("--skip={skip_i32}")),
            )
        };
        let limit = format!("-n{count}");
        let mut args = strings(&[
            "log",
            "--no-patch",
            "--no-show-signature",
            "-z",
            "--format=%H%x00%ct%x00%an%x00%s",
            &limit,
        ]);
        if let Some(skip_arg) = &git_skip {
            args.push(OsString::from(skip_arg));
        }
        args.push(OsString::from(&self.revision));
        args.push(OsString::from("--"));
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
            if index < rust_skip {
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
        let (bytes, cut) = match self.run(&args, self.limits.max_bytes) {
            Ok(output) => output,
            Err(error) if start == 1 && matches!(error, GitError::InvalidArg(_)) => {
                // Git rejects -L 1,+N on an empty file. Only pay for an ls-tree
                // lookup on this error path to distinguish an empty blob.
                if let Ok(entry) = self.entry(path)
                    && entry.kind == "blob"
                    && entry.size == Some(0)
                {
                    return Ok(BrowsePage {
                        revision: self.revision.clone(),
                        items: Vec::new(),
                        truncated: false,
                    });
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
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
        Ok(self
            .find_entries(&[path])?
            .into_iter()
            .find(|entry| entry.path == path))
    }

    fn find_entries(&self, paths: &[&[u8]]) -> Result<Vec<TreeEntry>, GitError> {
        let mut args = strings(&[
            "ls-tree",
            "--full-tree",
            "-z",
            "--long",
            &self.revision,
            "--",
        ]);
        for path in paths {
            validate_path(path)?;
            args.push(os_path(path)?);
        }
        let (bytes, cut) = self.run(&args, 64 * 1024)?;
        if cut {
            return Err(invalid("repository path entry exceeds the size limit"));
        }
        parse_tree(&bytes, false)
    }

    fn run(&self, args: &[OsString], cap: usize) -> Result<(Vec<u8>, bool), GitError> {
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
        capture(command, cap, self.started, self.limits.timeout)
    }
}

fn capture(
    mut command: std::process::Command,
    cap: usize,
    started: Instant,
    budget: Duration,
) -> Result<(Vec<u8>, bool), GitError> {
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
    let mut bytes = match rx.recv_timeout(remaining()) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(timeout().into());
        }
    };
    if bytes.len() > cap {
        let _ = child.kill();
        let _ = child.wait();
        bytes.truncate(cap);
        return Ok((bytes, true));
    }
    let mut delay = Duration::from_micros(50);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let left = remaining();
                if left.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(timeout().into());
                }
                thread::park_timeout(left.min(delay));
                delay = (delay * 2).min(Duration::from_millis(2));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }
    };
    if !status.success() {
        return Err(invalid("Git could not read the requested revision or path"));
    }
    Ok((bytes, false))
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
        let closed_stdout = capture(
            shell("exec >/dev/null; exec /bin/sleep 5"),
            128,
            Instant::now(),
            Duration::from_millis(40),
        );
        assert!(
            matches!(closed_stdout, Err(GitError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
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
