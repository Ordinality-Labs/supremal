//! Preview merges that need derived-file rules. No refs are updated.

mod config;
mod format;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use forge_core::derived::{InvalidBudget, LooserCap, add_differences, check_looseness};

use crate::{
    GitError, ManagedMirror, NEXT_TEMP_ID, ScratchGuard, null_device, safe_git_command,
    validate_safe_rev,
};

use self::config::{CONFIG_PATH, Config, RuleTools, is_config_path};
pub use self::format::CapKey;
use self::format::{Format, Table};

pub(crate) fn parse_diff_rules(bytes: &[u8]) -> Result<forge_core::derived::DerivedFileConfig> {
    Config::parse(bytes)
        .map(|config| config.files)
        .map_err(DerivedMergeError::InvalidConfig)
}

pub const DEFAULT_TOOL_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_TOOL_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedToolLimits {
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for DerivedToolLimits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TOOL_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_TOOL_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DerivedPatch {
    pub trunk: String,
    pub paths: Vec<String>,
    /// A Git unified diff from the pinned trunk to the checked candidate.
    pub patch: Vec<u8>,
}

#[derive(Debug)]
pub enum DerivedMergeError {
    Git(GitError),
    InvalidConfig(String),
    InvalidTable {
        path: String,
        detail: String,
    },
    InvalidBudget {
        path: String,
        error: InvalidBudget<CapKey>,
    },
    UnconfiguredConflict {
        path: String,
    },
    UnsupportedConflict {
        detail: String,
    },
    UnsafeCandidate {
        detail: String,
    },
    GeneratorFailed {
        path: String,
        detail: String,
    },
    CheckFailed {
        path: String,
        detail: String,
    },
    TimedOut {
        path: String,
        duration: Duration,
    },
    Refused {
        path: String,
        violations: Vec<LooserCap<CapKey>>,
    },
}

impl std::fmt::Display for DerivedMergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Git(error) => error.fmt(f),
            Self::InvalidConfig(detail) => write!(f, "invalid derived configuration: {detail}"),
            Self::InvalidTable { path, detail } => {
                write!(f, "invalid numeric table at {path}: {detail}")
            }
            Self::InvalidBudget { path, error } => {
                write!(f, "invalid cap budget at {path}: {error:?}")
            }
            Self::UnconfiguredConflict { path } => {
                write!(f, "no derived rule for conflict at {path}")
            }
            Self::UnsupportedConflict { detail } => write!(f, "cannot resolve conflict: {detail}"),
            Self::UnsafeCandidate { detail } => write!(f, "unsafe derived candidate: {detail}"),
            Self::GeneratorFailed { path, detail } => {
                write!(f, "generator failed for {path}: {detail}")
            }
            Self::CheckFailed { path, detail } => write!(f, "check failed for {path}: {detail}"),
            Self::TimedOut { path, duration } => {
                write!(f, "derived tool timed out for {path} after {duration:?}")
            }
            Self::Refused { path, violations } => {
                write!(
                    f,
                    "proposed resolution for {path} needs a decision: caps exceed the budget: {violations:?}"
                )
            }
        }
    }
}

impl std::error::Error for DerivedMergeError {}

impl From<GitError> for DerivedMergeError {
    fn from(error: GitError) -> Self {
        Self::Git(error)
    }
}

impl From<std::io::Error> for DerivedMergeError {
    fn from(error: std::io::Error) -> Self {
        GitError::from(error).into()
    }
}

type Result<T> = std::result::Result<T, DerivedMergeError>;

impl ManagedMirror {
    /// Trial-merge heads in order, then build and check the affected derived files.
    /// Each independent head's delta is measured from its unique merge base
    /// with trunk. Heads already contained by another head are counted once.
    /// The caller must supply a trusted trunk ref or commit. Configuration and
    /// tools come exclusively from that pinned commit. Configured tools must
    /// treat the candidate directory as data and leave it unchanged.
    ///
    /// Returns `None` when no derived file needs a rule or the checked
    /// candidate is identical to trunk.
    pub fn resolve_derived_files(
        &self,
        trusted_trunk: &str,
        heads: &[&str],
    ) -> Result<Option<DerivedPatch>> {
        self.resolve_derived_candidate(trusted_trunk, heads, false, DerivedToolLimits::default())
    }

    pub fn resolve_derived_files_with_limits(
        &self,
        trusted_trunk: &str,
        heads: &[&str],
        limits: DerivedToolLimits,
    ) -> Result<Option<DerivedPatch>> {
        self.resolve_derived_candidate(trusted_trunk, heads, false, limits)
    }

    pub(crate) fn resolve_derived_candidate(
        &self,
        trusted_trunk: &str,
        heads: &[&str],
        keep_empty_patch: bool,
        limits: DerivedToolLimits,
    ) -> Result<Option<DerivedPatch>> {
        if heads.is_empty() {
            return Ok(None);
        }
        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = self
            .scratch_dir
            .join(format!("derived-{}-{id}", std::process::id()));
        fs::create_dir(&path)?;
        let scratch = ScratchGuard {
            path,
            _lease: Some(lease),
        };
        let git = CandidateGit {
            mirror: &self.mirror_dir,
            objects: &scratch.path,
            alternate: self.mirror_dir.join("objects"),
        };
        let trunk = git.commit_oid(trusted_trunk)?;
        let config = match git.blob(&trunk, CONFIG_PATH)? {
            Some(blob) => {
                Config::parse(&git.read_blob(&blob)?).map_err(DerivedMergeError::InvalidConfig)?
            }
            None => Config::default(),
        };
        let mut seen = BTreeSet::new();
        let mut tips = Vec::new();
        for &head in heads {
            let head = git.commit_oid(head)?;
            if seen.insert(head.clone()) {
                tips.push(head);
            }
        }
        let mut changes = Vec::new();
        for head in git.independent_heads(&tips)? {
            let bases = git.text(&["merge-base", "--all", &trunk, head])?;
            let mut bases = bases.lines();
            match (bases.next(), bases.next()) {
                (Some(base), None) if base != head => {
                    changes.push((base.to_owned(), head.to_owned()))
                }
                (Some(_), None) => {}
                _ => {
                    return Err(unsupported(
                        "expected a unique merge base with trusted trunk",
                    ));
                }
            }
        }
        if changes.is_empty() {
            return Ok(None);
        }

        let mut affected = BTreeSet::new();
        let mut previous = trunk.clone();
        let mut tree = String::new();
        for (index, (_, head)) in changes.iter().enumerate() {
            let merge = git.merge(&previous, head, &config)?;
            affected.extend(merge.conflicts);
            tree = merge.tree;
            if index + 1 < changes.len() {
                previous = git.text(&[
                    "-c",
                    "user.name=Supremal",
                    "-c",
                    "user.email=supremal@localhost",
                    "-c",
                    "commit.gpgSign=false",
                    "commit-tree",
                    &tree,
                    "-p",
                    &previous,
                    "-p",
                    head,
                    "-m",
                    "Disposable derived candidate",
                ])?;
            }
        }

        let changed_tree = config.tools.values().any(|tools| tools.generator.is_some())
            && tree != git.text(&["rev-parse", &format!("{trunk}^{{tree}}")])?;
        let mut files = Vec::new();
        for rule in &config.files.files {
            let path = &rule.path;
            let tools = &config.tools[path];
            let mut blobs = BTreeMap::new();
            for rev in
                std::iter::once(&trunk).chain(changes.iter().flat_map(|(base, head)| [base, head]))
            {
                if let std::collections::btree_map::Entry::Vacant(entry) = blobs.entry(rev) {
                    entry.insert(git.blob(rev, path)?);
                }
            }
            let snapshots = changes
                .iter()
                .map(|(base, head)| (blobs[base].as_deref(), blobs[head].as_deref()))
                .collect::<Vec<_>>();
            if !(affected.contains(path)
                || snapshots.iter().any(|(base, head)| base != head)
                || changed_tree && tools.generator.is_some())
            {
                continue;
            }
            let mut tables = BTreeMap::new();
            for blob in blobs.values().map(Option::as_deref) {
                if let std::collections::btree_map::Entry::Vacant(entry) = tables.entry(blob) {
                    entry.insert(git.table(path, blob, tools.format)?);
                }
            }
            let original = &blobs[&trunk];
            let refs: Vec<_> = snapshots
                .iter()
                .map(|(base, head)| (&tables[base], &tables[head]))
                .collect();
            let budget =
                add_differences(&tables[&original.as_deref()], &refs).map_err(|error| {
                    DerivedMergeError::InvalidBudget {
                        path: path.clone(),
                        error,
                    }
                })?;
            files.push(Resolution {
                path,
                tools,
                original: original.clone(),
                budget,
                mode: match git.regular_file(&tree, path)? {
                    Some((mode, _)) => mode,
                    None => git
                        .regular_file(&trunk, path)?
                        .map_or("100644", |(mode, _)| mode),
                },
            });
        }
        if files.is_empty() {
            return Ok(None);
        }
        files.sort_by_key(|file| file.path);

        let protected = config.protected_paths();
        git.require_data_tree(&tree, &protected)?;

        let candidate = self.create_worktree(&trunk)?;
        let trusted = self.create_worktree(&trunk)?;
        git.checked_index(&["read-tree", &tree])?;

        for file in &files {
            let initial = if file.tools.generator.is_some() {
                file.original.clone()
            } else {
                Some(git.hash_blob(&file.render()?)?)
            };
            git.set_file(file.path, file.mode, initial.as_deref())?;
        }
        tree = git.proposed_tree()?;
        git.require_data_tree(&tree, &protected)?;
        git.checkout(candidate.path(), &tree)?;

        for file in &files {
            if let Some(generator) = &file.tools.generator {
                let data = git
                    .run_tool(
                        generator,
                        &trunk,
                        trusted.path(),
                        candidate.path(),
                        file.path,
                        limits,
                    )
                    .map_err(|err| match err {
                        ToolFailure::TimedOut(duration) => DerivedMergeError::TimedOut {
                            path: file.path.to_owned(),
                            duration,
                        },
                        ToolFailure::Failed(detail) => DerivedMergeError::GeneratorFailed {
                            path: file.path.to_owned(),
                            detail,
                        },
                    })?;
                let proposed = parse_table(file.path, file.tools.format, &data)?;
                file.compare(&proposed)?;
                git.require_unchanged(candidate.path(), &tree)?;
                let blob = git.hash_blob(&data)?;
                git.set_file(file.path, file.mode, Some(&blob))?;
                tree = git.proposed_tree()?;
                git.checkout(candidate.path(), &tree)?;
            }
        }
        for file in &files {
            let path = candidate.path().join(file.path);
            let proposed = parse_table(file.path, file.tools.format, &fs::read(path)?)?;
            file.compare(&proposed)?;
            git.run_tool(
                &file.tools.check,
                &trunk,
                trusted.path(),
                candidate.path(),
                file.path,
                limits,
            )
            .map_err(|err| match err {
                ToolFailure::TimedOut(duration) => DerivedMergeError::TimedOut {
                    path: file.path.to_owned(),
                    duration,
                },
                ToolFailure::Failed(detail) => DerivedMergeError::CheckFailed {
                    path: file.path.to_owned(),
                    detail,
                },
            })?;
            git.require_unchanged(candidate.path(), &tree)?;
        }

        let patch = git.checked(
            None,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-renames",
                "--binary",
                "--full-index",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                &trunk,
                &tree,
                "--",
            ],
        )?;
        if patch.is_empty() && !keep_empty_patch {
            return Ok(None);
        }
        Ok(Some(DerivedPatch {
            trunk,
            paths: files.iter().map(|file| file.path.to_owned()).collect(),
            patch,
        }))
    }
}

struct Resolution<'a> {
    path: &'a str,
    tools: &'a RuleTools,
    original: Option<String>,
    budget: Table,
    mode: &'static str,
}

impl Resolution<'_> {
    fn render(&self) -> Result<Vec<u8>> {
        self.tools
            .format
            .render(&self.budget)
            .map_err(|detail| DerivedMergeError::InvalidTable {
                path: self.path.to_owned(),
                detail,
            })
    }

    fn compare(&self, proposed: &Table) -> Result<()> {
        check_looseness(&self.budget, proposed).map_err(|violations| DerivedMergeError::Refused {
            path: self.path.to_owned(),
            violations,
        })
    }
}

struct Merge {
    tree: String,
    conflicts: Vec<String>,
}

struct CandidateGit<'a> {
    mirror: &'a Path,
    objects: &'a Path,
    alternate: PathBuf,
}

impl CandidateGit<'_> {
    fn command(&self, cwd: Option<&Path>, args: &[&str]) -> Command {
        let mut command = safe_git_command(
            Some(cwd.unwrap_or(self.mirror)),
            args,
            Some((self.objects, &self.alternate)),
            false,
        );
        command
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_LITERAL_PATHSPECS", "1");
        command
    }

    fn checked(&self, cwd: Option<&Path>, args: &[&str]) -> Result<Vec<u8>> {
        checked_output(self.command(cwd, args).output()?, args)
    }

    fn text(&self, args: &[&str]) -> Result<String> {
        Ok(text(&self.checked(None, args)?)?.trim().to_owned())
    }

    fn independent_heads<'a>(&self, heads: &'a [String]) -> Result<Vec<&'a str>> {
        if heads.len() < 2 {
            return Ok(heads.iter().map(String::as_str).collect());
        }
        let mut args = vec!["merge-base", "--independent"];
        args.extend(heads.iter().map(String::as_str));
        let independent = self.text(&args)?;
        let independent: BTreeSet<_> = independent.lines().collect();
        Ok(heads
            .iter()
            .map(String::as_str)
            .filter(|head| independent.contains(head))
            .collect())
    }

    fn commit_oid(&self, rev: &str) -> Result<String> {
        validate_safe_rev("commit", rev)?;
        self.text(&[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ])
    }

    fn merge(&self, previous: &str, head: &str, config: &Config) -> Result<Merge> {
        let args = [
            "merge-tree",
            "--write-tree",
            "--name-only",
            "-z",
            previous,
            head,
        ];
        let output = self.command(None, &args).output()?;
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(git_failure(&args, &output));
        }
        let mut parts = output.stdout.split(|byte| *byte == 0);
        let tree = text(
            parts
                .next()
                .ok_or_else(|| unsupported("missing merged tree"))?,
        )?
        .to_owned();
        let mut conflicts = Vec::new();
        if !output.status.success() {
            let mut terminated = false;
            for part in parts.by_ref() {
                if part.is_empty() {
                    terminated = true;
                    break;
                }
                let path = text(part)?;
                if config.files.rule_for(path).is_none() {
                    return Err(DerivedMergeError::UnconfiguredConflict {
                        path: path.to_owned(),
                    });
                }
                conflicts.push(path.to_owned());
            }
            if !terminated || conflicts.is_empty() {
                return Err(unsupported(
                    "merge did not report a resolvable file conflict",
                ));
            }
            while let Some(count) = parts.next().filter(|part| !part.is_empty()) {
                let count: usize = text(count)?
                    .parse()
                    .map_err(|_| unsupported("invalid Git conflict record"))?;
                let mut paths = Vec::new();
                for _ in 0..count {
                    paths.push(text(
                        parts
                            .next()
                            .ok_or_else(|| unsupported("missing conflict path"))?,
                    )?);
                }
                let kind = text(
                    parts
                        .next()
                        .ok_or_else(|| unsupported("missing conflict type"))?,
                )?;
                parts
                    .next()
                    .ok_or_else(|| unsupported("missing conflict message"))?;
                if kind.starts_with("CONFLICT") {
                    for path in &paths {
                        if config.files.rule_for(path).is_none() {
                            return Err(DerivedMergeError::UnconfiguredConflict {
                                path: (*path).to_owned(),
                            });
                        }
                    }
                    if !matches!(kind, "CONFLICT (contents)" | "CONFLICT (content)") {
                        return Err(unsupported(format!("{kind}: {}", paths.join(", "))));
                    }
                }
            }
        }
        Ok(Merge { tree, conflicts })
    }

    fn blob(&self, rev: &str, path: &str) -> Result<Option<String>> {
        Ok(self.regular_file(rev, path)?.map(|(_, oid)| oid))
    }

    fn regular_file(&self, rev: &str, path: &str) -> Result<Option<(&'static str, String)>> {
        let out = self.checked(None, &["ls-tree", "--full-tree", "-z", rev, "--", path])?;
        if out.is_empty() {
            return Ok(None);
        }
        let (mode, oid, _) = tree_entry(out.strip_suffix(&[0]).unwrap_or(&out))?;
        let mode = match mode {
            "100644" => "100644",
            "100755" => "100755",
            _ => {
                return Err(unsafe_candidate(format!(
                    "{path} is not a regular file at {rev}"
                )));
            }
        };
        Ok(Some((mode, oid.to_owned())))
    }

    fn read_blob(&self, oid: &str) -> Result<Vec<u8>> {
        self.checked(None, &["cat-file", "blob", oid])
    }

    fn table(&self, path: &str, oid: Option<&str>, format: Format) -> Result<Table> {
        match oid {
            Some(oid) => parse_table(path, format, &self.read_blob(oid)?),
            None if format == Format::Table => Ok(Table::new()),
            None => Err(DerivedMergeError::InvalidTable {
                path: path.to_owned(),
                detail: "missing file-size ratchet baseline".into(),
            }),
        }
    }

    fn hash_blob(&self, bytes: &[u8]) -> Result<String> {
        let args = ["hash-object", "-w", "--stdin"];
        let mut process = self
            .command(None, &args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        process
            .stdin
            .take()
            .ok_or_else(|| unsafe_candidate("missing Git stdin"))?
            .write_all(bytes)?;
        Ok(text(&checked_output(process.wait_with_output()?, &args)?)?
            .trim()
            .to_owned())
    }

    fn require_data_tree(&self, tree: &str, protected: &BTreeSet<&str>) -> Result<()> {
        let mut protected_entries = BTreeSet::new();
        for &path in protected {
            protected_entries.insert(path);
            for (index, _) in path.match_indices('/') {
                protected_entries.insert(&path[..index]);
            }
        }
        let listing = self.checked(None, &["ls-tree", "-r", "-z", tree])?;
        let mut spellings = BTreeMap::new();
        for entry in listing
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
        {
            let (mode, _, path) = tree_entry(entry)?;
            if !is_config_path(path) {
                return Err(unsafe_candidate(format!("cannot check unsafe path {path}")));
            }
            let allowed_mode = match mode {
                "100644" | "100755" => true,
                "120000" | "160000" => !protected_entries.contains(path),
                _ => false,
            };
            if !allowed_mode {
                return Err(unsafe_candidate(format!(
                    "cannot check non-regular path {path}"
                )));
            }
            if cfg!(windows) {
                for end in path
                    .match_indices('/')
                    .map(|(index, _)| index)
                    .chain([path.len()])
                {
                    let name = &path[..end];
                    if let Some(prior) = spellings.insert(name.to_lowercase(), name)
                        && prior != name
                    {
                        return Err(unsafe_candidate(format!(
                            "case-colliding paths: {prior}, {name}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn checkout(&self, cwd: &Path, tree: &str) -> Result<()> {
        self.checked(Some(cwd), &["read-tree", "--reset", "-u", tree])?;
        Ok(())
    }

    fn checked_index(&self, args: &[&str]) -> Result<Vec<u8>> {
        checked_output(
            self.command(None, args)
                .env("GIT_INDEX_FILE", self.objects.join("candidate-index"))
                .output()?,
            args,
        )
    }

    fn set_file(&self, path: &str, mode: &str, oid: Option<&str>) -> Result<()> {
        match oid {
            Some(oid) => {
                self.checked_index(&["update-index", "--add", "--cacheinfo", mode, oid, path])?
            }
            None => self.checked_index(&["update-index", "--force-remove", "--", path])?,
        };
        Ok(())
    }

    fn proposed_tree(&self) -> Result<String> {
        Ok(text(&self.checked_index(&["write-tree"])?)?
            .trim()
            .to_owned())
    }

    fn write_tree(&self, cwd: &Path) -> Result<String> {
        Ok(text(&self.checked(Some(cwd), &["write-tree"])?)?
            .trim()
            .to_owned())
    }

    fn require_unchanged(&self, cwd: &Path, tree: &str) -> Result<()> {
        if self.write_tree(cwd)? != tree
            || !self
                .checked(Some(cwd), &["diff-files", "--name-only", "-z", "--"])?
                .is_empty()
            || !self
                .checked(Some(cwd), &["ls-files", "--others", "-z", "--"])?
                .is_empty()
        {
            return Err(unsafe_candidate("a derived tool modified the candidate"));
        }
        Ok(())
    }

    fn run_tool(
        &self,
        argv: &[String],
        trunk: &str,
        tool: &Path,
        tree: &Path,
        path: &str,
        limits: DerivedToolLimits,
    ) -> std::result::Result<Vec<u8>, ToolFailure> {
        let program = if let Some(relative) = argv[0].strip_prefix("{tool}/") {
            self.blob(trunk, relative)
                .map_err(|err| ToolFailure::Failed(err.to_string()))?
                .ok_or_else(|| {
                    ToolFailure::Failed(format!("tool not found in trusted trunk: {relative}"))
                })?;
            tool.join(relative)
        } else {
            host_program(&argv[0]).ok_or_else(|| {
                ToolFailure::Failed(format!("tool not found on PATH: {}", argv[0]))
            })?
        };
        let mut args = Vec::new();
        for arg in &argv[1..] {
            if let Some(relative) = arg.strip_prefix("{tool}/") {
                if !is_config_path(relative) {
                    return Err(ToolFailure::Failed(format!(
                        "invalid tool path: {relative}"
                    )));
                }
                self.blob(trunk, relative)
                    .map_err(|err| ToolFailure::Failed(err.to_string()))?
                    .ok_or_else(|| {
                        ToolFailure::Failed(format!("tool not found in trusted trunk: {relative}"))
                    })?;
                args.push(tool.join(relative).into_os_string());
            } else {
                let expanded = arg
                    .replace("{tool}", &tool.to_string_lossy())
                    .replace("{tree}", &tree.to_string_lossy())
                    .replace("{path}", path)
                    .replace("{trunk}", trunk);
                args.push(OsString::from(expanded));
            }
        }
        let mut command = Command::new(program);
        command
            .current_dir(tool)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in [
            "PATH",
            "SYSTEMROOT",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "LANG",
            "LC_ALL",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("GIT_OBJECT_DIRECTORY", self.objects)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &self.alternate)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_device())
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0");

        let mut child = command
            .spawn()
            .map_err(|err| ToolFailure::Failed(err.to_string()))?;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let max_bytes = limits.max_output_bytes;
        let (stdout_tx, stdout_rx) = mpsc::channel();
        let (stderr_tx, stderr_rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let result = match stdout_pipe {
                Some(pipe) => pipe
                    .take(max_bytes as u64 + 1)
                    .read_to_end(&mut buf)
                    .map(|_| buf),
                None => Ok(buf),
            };
            let _ = stdout_tx.send(result);
        });
        thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe {
                let _ = pipe.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            }
            let _ = stderr_tx.send(buf);
        });

        let deadline = Instant::now() + limits.timeout;
        let (_wait_tx, wait_rx) = mpsc::channel::<()>();
        let mut captured_stdout = None;
        let status = loop {
            if captured_stdout.is_none()
                && let Ok(result) = stdout_rx.try_recv()
            {
                let bytes = match result {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(ToolFailure::Failed(err.to_string()));
                    }
                };
                if bytes.len() > max_bytes {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ToolFailure::Failed(format!(
                        "tool output exceeded {max_bytes} byte limit"
                    )));
                }
                captured_stdout = Some(bytes);
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        // Do not block on stdout/stderr reader threads if a grandchild
                        // process kept an inherited pipe open past the timeout.
                        return Err(ToolFailure::TimedOut(limits.timeout));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let step = remaining.min(Duration::from_millis(10));
                    let _ = wait_rx.recv_timeout(step);
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ToolFailure::Failed(err.to_string()));
                }
            }
        };

        let stdout = match captured_stdout {
            Some(bytes) => bytes,
            None => {
                let drain = deadline.saturating_duration_since(Instant::now());
                match stdout_rx.recv_timeout(drain) {
                    Ok(Ok(bytes)) => {
                        if bytes.len() > max_bytes {
                            return Err(ToolFailure::Failed(format!(
                                "tool output exceeded {max_bytes} byte limit"
                            )));
                        }
                        bytes
                    }
                    Ok(Err(err)) => return Err(ToolFailure::Failed(err.to_string())),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(ToolFailure::TimedOut(limits.timeout));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
                }
            }
        };
        let drain_stderr = deadline.saturating_duration_since(Instant::now());
        let stderr = match stderr_rx.recv_timeout(drain_stderr) {
            Ok(bytes) => bytes,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(ToolFailure::TimedOut(limits.timeout));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
        };

        if !status.success() {
            return Err(ToolFailure::Failed(format!(
                "{status}: {}",
                String::from_utf8_lossy(&stderr).trim()
            )));
        }
        Ok(stdout)
    }
}

enum ToolFailure {
    TimedOut(Duration),
    Failed(String),
}

pub(crate) fn host_program(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let program = if cfg!(windows) && !program.to_ascii_lowercase().ends_with(".exe") {
        format!("{program}.exe")
    } else {
        program.to_owned()
    };
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&program))
        .find(|file| file.is_file())
}

fn tree_entry(entry: &[u8]) -> Result<(&str, &str, &str)> {
    let (metadata, path) = text(entry)?
        .split_once('\t')
        .ok_or_else(|| unsafe_candidate("invalid Git tree entry"))?;
    let mut fields = metadata.split(' ');
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some(mode), Some(_), Some(oid), None) => Ok((mode, oid, path)),
        _ => Err(unsafe_candidate("invalid Git tree metadata")),
    }
}

fn parse_table(path: &str, format: Format, bytes: &[u8]) -> Result<Table> {
    format
        .parse(bytes)
        .map_err(|detail| DerivedMergeError::InvalidTable {
            path: path.to_owned(),
            detail,
        })
}

fn text(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|err| unsafe_candidate(err.to_string()))
}

fn checked_output(output: Output, args: &[&str]) -> Result<Vec<u8>> {
    if !output.status.success() {
        return Err(git_failure(args, &output));
    }
    Ok(output.stdout)
}

fn git_failure(args: &[&str], output: &Output) -> DerivedMergeError {
    GitError::CommandFailed {
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
    .into()
}

fn unsafe_candidate(detail: impl Into<String>) -> DerivedMergeError {
    DerivedMergeError::UnsafeCandidate {
        detail: detail.into(),
    }
}

fn unsupported(detail: impl Into<String>) -> DerivedMergeError {
    DerivedMergeError::UnsupportedConflict {
        detail: detail.into(),
    }
}
