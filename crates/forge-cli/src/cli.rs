use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use forge_store::StorageConfig;
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

#[derive(Args, Debug, Clone, Default)]
pub struct GlobalArgs {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Path to the SQLite store database
    #[arg(
        long,
        global = true,
        visible_alias = "db",
        env = "SUP_STORE_PATH",
        value_name = "PATH"
    )]
    pub store: Option<PathBuf>,

    /// Path to the Supremal data directory
    #[arg(long, global = true, env = "SUP_DATA_DIR", value_name = "DIR")]
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct GlobalContext {
    pub json: bool,
    pub explicit_store: Option<PathBuf>,
    pub env_store: Option<PathBuf>,
    pub explicit_data_dir: Option<PathBuf>,
    pub env_data_dir: Option<PathBuf>,
}

impl GlobalContext {
    pub fn from_parsed(args: &GlobalArgs, matches: &ArgMatches) -> Self {
        let store = args
            .store
            .clone()
            .filter(|path| !path.as_os_str().is_empty());
        let data_dir = args
            .data_dir
            .clone()
            .filter(|path| !path.as_os_str().is_empty());

        let (explicit_store, env_store) = match matches.value_source("store") {
            Some(ValueSource::CommandLine) => (store, None),
            Some(ValueSource::EnvVariable) => (None, store),
            _ => (None, None),
        };
        let (explicit_data_dir, env_data_dir) = match matches.value_source("data_dir") {
            Some(ValueSource::CommandLine) => (data_dir, None),
            Some(ValueSource::EnvVariable) => (None, data_dir),
            _ => (None, None),
        };

        Self {
            json: args.json,
            explicit_store,
            env_store,
            explicit_data_dir,
            env_data_dir,
        }
    }

    /// Unified SQLite store path:
    /// 1. explicit `--store` / `--db`
    /// 2. `SUP_STORE_PATH`
    /// 3. `<data_dir>/supremal.db` when `--data-dir` or `SUP_DATA_DIR` is set
    /// 4. `.supremal/supremal.db`
    pub fn store_path(&self) -> PathBuf {
        self.explicit_store
            .clone()
            .or_else(|| self.env_store.clone())
            .or_else(|| {
                self.explicit_data_dir
                    .as_ref()
                    .or(self.env_data_dir.as_ref())
                    .map(|dir| dir.join("supremal.db"))
            })
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
    }

    /// Explicit store path if passed via CLI flag or `SUP_STORE_PATH`.
    pub fn configured_store(&self) -> Option<&Path> {
        self.explicit_store.as_deref().or(self.env_store.as_deref())
    }

    /// Explicit store path only when passed on the command line (`--store` / `--db`).
    pub fn explicit_store(&self) -> Option<&Path> {
        self.explicit_store.as_deref()
    }

    /// Unified data directory:
    /// 1. explicit `--data-dir`
    /// 2. `SUP_DATA_DIR`
    /// 3. parent directory of `--store` / `SUP_STORE_PATH`
    /// 4. `.supremal`
    pub fn data_dir(&self) -> PathBuf {
        if let Some(dir) = self
            .explicit_data_dir
            .as_ref()
            .or(self.env_data_dir.as_ref())
        {
            return dir.clone();
        }
        StorageConfig::data_root(self.configured_store())
    }

    /// Explicit data directory only when passed on the command line (`--data-dir`).
    pub fn explicit_data_dir(&self) -> Option<&Path> {
        self.explicit_data_dir.as_deref()
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "sup",
    bin_name = "sup",
    about = "Supremal local forge and landing-queue CLI",
    disable_version_flag = true,
    subcommand_negates_reqs = false
)]
pub struct Cli {
    /// Print version information
    #[arg(long)]
    pub version: bool,

    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Manage direct OAuth sign-ins and credentials
    Auth(AuthArgs),

    /// Browse repository trees, files, history, and blame
    Browse(BrowseArgs),

    /// Manage spend and compute budgets, credits, and job reservations
    Budget(BudgetArgs),

    /// Classify check failures and identify flaky tests
    Classify(ClassifyArgs),

    /// Clean or record connector test fixtures
    Fixture(FixtureArgs),

    /// Manage incoming and outgoing Git repository mirrors
    Mirror(MirrorArgs),

    /// Manage local GitHub CLI profiles and cached repository bindings
    Profile(ProfileArgs),

    /// Stop all local automation and record queue pauses
    Stop(StopArgs),

    /// Interactively resume local automation
    Resume,

    /// Explain check result applicability and cross-tree reuse policies
    Result(ResultArgs),

    /// Manage locally hosted repositories
    Repo(RepoArgs),

    /// Prepare or execute isolated reproduction of a recorded job failure
    Reproduce(ReproduceArgs),

    /// Inspect review inbox items and manage local review drafts
    Reviews(ReviewsArgs),

    /// Simulate runner routing over recorded CI events
    #[command(name = "route-sim")]
    RouteSim(RouteSimArgs),

    /// Manage runners, job leases, logs, results, and reporting
    Runner(RunnerArgs),

    /// Start the local Supremal API or Git HTTP server
    Serve(ServeArgs),

    /// Reserve delegated work with a claim
    Claim(ClaimCreateArgs),

    /// List active claims
    Claims,

    /// Delegate work to an agent
    Delegate(DelegateArgs),

    /// Renew an active claim owned by you
    Heartbeat(HeartbeatArgs),

    /// Release an active claim owned by you
    Release(ReleaseArgs),

    /// Replace the owner of an active claim (human only)
    Takeover(TakeoverArgs),

    /// Serve claims over MCP stdio transport
    Mcp(McpArgs),

    /// Build a bounded review or incident packet
    Packet(PacketArgs),

    /// Compute structured unified or split diffs between Git revisions
    Diff(DiffArgs),

    /// Export local store, files, and Git data into a portable bundle
    Export(ExportArgs),

    /// Verify or restore an exported bundle
    Restore(RestoreArgs),

    /// Configure, run, verify, and inspect local backups
    Backup(BackupArgs),

    /// Prepare a branch refresh rehearsal against trunk
    Refresh(RefreshArgs),

    /// Start or inspect the local Supremal web UI
    Ui(UiArgs),

    /// Initialize local Supremal state
    Init,

    /// Show trunk health and host gate status
    Trunk(TrunkArgs),

    /// Show next recommended actions or rehearse specific heads
    Next(NextArgs),

    /// Explain the status of a change or replay recorded events
    Why(WhyArgs),

    /// Show open trunk incidents
    Incident,

    /// Run local diagnostics on store, pause state, and backups
    Doctor,

    /// Rehearse changes from a snapshot or directly against a Git repository
    Rehearse(RehearseArgs),

    /// Generate advisory landing-order suggestions
    Suggest(SuggestArgs),

    /// Generate landing and waiting-time reports
    Report(ReportArgs),

    /// Generate shell completion scripts for bash, zsh, or fish
    Completions(CompletionsArgs),
}

// --- completions ---

#[derive(Args, Debug)]
pub struct CompletionsArgs {
    /// Target shell to generate completions for
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

pub fn run_completions(args: &CompletionsArgs) -> ExitCode {
    let shell = match args.shell {
        CompletionShell::Bash => Shell::Bash,
        CompletionShell::Zsh => Shell::Zsh,
        CompletionShell::Fish => Shell::Fish,
    };
    let mut cmd = Cli::command();
    clap_complete::generate(shell, &mut cmd, "sup", &mut io::stdout());
    ExitCode::from(EXIT_OK)
}

// --- auth ---

#[derive(Args, Debug)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommand,
}

#[derive(Subcommand, Debug)]
pub enum AuthCommand {
    /// Sign in to a Git host via OAuth
    Login {
        /// Host provider (github, gitlab, or forgejo)
        #[arg(long, value_name = "PROVIDER")]
        provider: String,

        /// OAuth application client ID
        #[arg(long, value_name = "ID")]
        client_id: String,

        /// Host HTTPS URL (required for forgejo)
        #[arg(long, value_name = "HTTPS_URL")]
        instance: Option<String>,
    },

    /// Show sign-in status for stored credentials
    Status {
        /// Specific credential reference ID to check
        #[arg(long, value_name = "ID", allow_hyphen_values = true)]
        id: Option<String>,
    },

    /// Sign out locally for a stored credential reference
    Logout {
        /// Credential reference ID to sign out
        #[arg(long, value_name = "ID", allow_hyphen_values = true)]
        id: String,
    },
}

// --- browse ---

#[derive(Args, Debug)]
pub struct BrowseArgs {
    #[command(subcommand)]
    pub command: BrowseCommand,
}

#[derive(Subcommand, Debug)]
pub enum BrowseCommand {
    /// List directory entries in a repository tree
    Tree {
        /// Path to the Git repository
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,

        /// Revision to browse
        #[arg(long, default_value = "HEAD", value_name = "REV")]
        rev: String,

        /// Subtree path inside the repository
        #[arg(long, conflicts_with = "path_hex", value_name = "PATH")]
        path: Option<String>,

        /// Hex-encoded subtree path for non-UTF-8 paths
        #[arg(long, conflicts_with = "path", value_name = "HEX")]
        path_hex: Option<String>,

        /// Maximum entries to return (1..=1000)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,

        /// Maximum bytes to read (1..=16777216)
        #[arg(long, value_name = "N")]
        max_bytes: Option<usize>,
    },

    /// Read a file from a repository revision
    File {
        /// Path to the Git repository
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,

        /// Revision to browse
        #[arg(long, default_value = "HEAD", value_name = "REV")]
        rev: String,

        /// File path inside the repository
        #[arg(
            long,
            conflicts_with = "path_hex",
            required_unless_present = "path_hex",
            value_name = "PATH"
        )]
        path: Option<String>,

        /// Hex-encoded file path for non-UTF-8 paths
        #[arg(
            long,
            conflicts_with = "path",
            required_unless_present = "path",
            value_name = "HEX"
        )]
        path_hex: Option<String>,

        /// Maximum bytes to read (1..=16777216)
        #[arg(long, value_name = "N")]
        max_bytes: Option<usize>,

        /// Write raw file bytes directly to stdout
        #[arg(long, conflicts_with = "json")]
        raw: bool,
    },

    /// Show commit history for a repository or path
    History {
        /// Path to the Git repository
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,

        /// Revision to browse
        #[arg(long, default_value = "HEAD", value_name = "REV")]
        rev: String,

        /// Path to filter history by
        #[arg(long, conflicts_with = "path_hex", value_name = "PATH")]
        path: Option<String>,

        /// Hex-encoded path to filter history by
        #[arg(long, conflicts_with = "path", value_name = "HEX")]
        path_hex: Option<String>,

        /// Maximum commits to return (1..=1000)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,

        /// Maximum bytes to read (1..=16777216)
        #[arg(long, value_name = "N")]
        max_bytes: Option<usize>,

        /// Number of commits to skip
        #[arg(long, value_name = "N")]
        skip: Option<usize>,
    },

    /// Show line-by-line blame annotations for a file
    Blame {
        /// Path to the Git repository
        #[arg(long, value_name = "PATH")]
        repo: PathBuf,

        /// Revision to browse
        #[arg(long, default_value = "HEAD", value_name = "REV")]
        rev: String,

        /// File path inside the repository
        #[arg(
            long,
            conflicts_with = "path_hex",
            required_unless_present = "path_hex",
            value_name = "PATH"
        )]
        path: Option<String>,

        /// Hex-encoded file path for non-UTF-8 paths
        #[arg(
            long,
            conflicts_with = "path",
            required_unless_present = "path",
            value_name = "HEX"
        )]
        path_hex: Option<String>,

        /// Maximum lines to return (1..=1000)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,

        /// Maximum bytes to read (1..=16777216)
        #[arg(long, value_name = "N")]
        max_bytes: Option<usize>,

        /// 1-based starting line number
        #[arg(long, value_name = "N")]
        start_line: Option<u64>,
    },
}

// --- budget ---

#[derive(Args, Debug)]
pub struct BudgetArgs {
    #[command(subcommand)]
    pub command: BudgetCommand,
}

#[derive(Subcommand, Debug)]
pub enum BudgetCommand {
    /// Set a budget limit for a scope and period
    Set {
        /// Period: 'daily' or YYYY-MM-DD (default: all-time)
        #[arg(long, value_name = "PERIOD")]
        day: Option<String>,

        /// Repository scope
        #[arg(long, value_name = "REPO")]
        repository: Option<String>,

        /// Provider scope
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,

        /// Agent scope
        #[arg(long, value_name = "AGENT")]
        agent: Option<String>,

        /// Money limit in USD micros
        #[arg(long, value_name = "USD_MICROS")]
        money: Option<u64>,

        /// Compute limit in minutes
        #[arg(long, value_name = "MINUTES")]
        minutes: Option<u64>,
    },

    /// List configured budgets and usage
    List {
        /// UTC day in YYYY-MM-DD format
        #[arg(long, value_name = "YYYY-MM-DD")]
        day: Option<String>,
    },

    /// Inspect or set account credit balance
    Credit {
        /// Provider name
        #[arg(long, value_name = "PROVIDER")]
        provider: String,

        /// Account identifier
        #[arg(long, value_name = "ACCOUNT")]
        account: String,

        /// Credit balance in USD micros
        #[arg(long, requires = "expires_at_ms", value_name = "USD_MICROS")]
        balance: Option<u64>,

        /// Credit expiry timestamp in Unix milliseconds
        #[arg(long, requires = "balance", value_name = "UNIX_MS")]
        expires_at_ms: Option<i64>,

        /// Already-billed job IDs associated with this credit
        #[arg(long, requires = "balance", value_name = "JOB")]
        billed_job: Vec<String>,
    },

    /// Reserve budget for a job
    Reserve {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,

        /// Repository name
        #[arg(long, value_name = "REPO")]
        repository: String,

        /// Provider name
        #[arg(long, value_name = "PROVIDER")]
        provider: String,

        /// Account identifier
        #[arg(long, value_name = "ACCOUNT")]
        account: String,

        /// Agent identifier
        #[arg(long, value_name = "AGENT")]
        agent: String,

        /// Estimated list cost in USD micros
        #[arg(long, value_name = "USD_MICROS")]
        money: Option<u64>,

        /// Estimated compute minutes
        #[arg(long, value_name = "MINUTES")]
        minutes: Option<u64>,

        /// Quota compute minutes
        #[arg(long, value_name = "MINUTES")]
        quota_minutes: Option<u64>,
    },

    /// Inspect budget status for a job
    Status {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,
    },

    /// Approve a pending job reservation
    Approve {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,

        /// Approved money limit in USD micros
        #[arg(long, value_name = "USD_MICROS")]
        money: Option<u64>,

        /// Approved compute limit in minutes
        #[arg(long, value_name = "MINUTES")]
        minutes: Option<u64>,
    },

    /// Deny a pending job reservation
    Deny {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,
    },

    /// Cancel a reserved job
    Cancel {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,
    },

    /// Settle actual cost for a completed job
    Settle {
        /// Job ID
        #[arg(long, value_name = "JOB")]
        id: String,

        /// Actual list cost in USD micros
        #[arg(long, value_name = "USD_MICROS")]
        money: u64,

        /// Actual compute minutes
        #[arg(long, value_name = "MINUTES")]
        minutes: u64,

        /// Actual net cost in USD micros
        #[arg(long, value_name = "USD_MICROS")]
        net_money: u64,
    },
}

// --- classify ---

#[derive(Args, Debug)]
pub struct ClassifyArgs {
    /// Path to check attempts JSON file (or '-' for stdin)
    #[arg(long, value_name = "FILE", allow_hyphen_values = true)]
    pub input: String,
}

// --- fixture ---

#[derive(Args, Debug)]
pub struct FixtureArgs {
    #[command(subcommand)]
    pub command: FixtureCommand,
}

#[derive(Subcommand, Debug)]
pub enum FixtureCommand {
    /// Clean and normalize a raw fixture JSON file
    Clean {
        /// Path to the raw fixture JSON file
        input: String,

        /// Destination file path (defaults to stdout)
        #[arg(long, value_name = "PATH")]
        output: Option<String>,
    },

    /// Record a live connector fixture
    Record(FixtureRecordArgs),
}

#[derive(Args, Debug)]
pub struct FixtureRecordArgs {
    #[command(subcommand)]
    pub command: FixtureRecordCommand,
}

#[derive(Subcommand, Debug)]
pub enum FixtureRecordCommand {
    /// Record a GitHub repository fixture using a local profile
    Github {
        /// Repository in owner/repo format
        repository: String,

        /// Profile name to authenticate with
        #[arg(long, value_name = "NAME")]
        profile: String,

        /// Destination file path (defaults to stdout)
        #[arg(long, value_name = "PATH")]
        output: Option<String>,
    },

    /// Record a Mergify merge-queue fixture (requires SUP_MERGIFY_READ_KEY)
    Mergify {
        /// Repository in owner/repo format
        repository: String,

        /// Destination file path (defaults to stdout)
        #[arg(long, value_name = "PATH")]
        output: Option<String>,
    },
}

// --- mirror ---

#[derive(Args, Debug)]
pub struct MirrorArgs {
    #[command(subcommand)]
    pub command: MirrorCommand,
}

#[derive(Subcommand, Debug)]
pub enum MirrorCommand {
    /// Add a configured repository mirror
    Add {
        /// Repository identifier
        #[arg(long, value_name = "ID")]
        repo: String,

        /// Mirror direction (incoming or outgoing)
        #[arg(long, value_parser = ["incoming", "outgoing"], value_name = "DIRECTION")]
        direction: String,

        /// Remote repository address
        #[arg(long, value_name = "ADDRESS")]
        remote: String,

        /// Local bare repository path
        #[arg(long, value_name = "BARE_PATH")]
        path: Option<String>,

        /// Number of days to retain overwritten refs
        #[arg(long, value_name = "N")]
        retention_days: Option<String>,
    },

    /// Synchronize a configured repository mirror
    Sync {
        /// Repository identifier
        #[arg(long, value_name = "ID")]
        repo: String,
    },

    /// Show mirror status for one or all repositories
    Status {
        /// Optional repository identifier
        #[arg(long, value_name = "ID")]
        repo: Option<String>,
    },

    /// Check whether pushing to a mirrored repository is allowed
    #[command(name = "push-check")]
    PushCheck {
        /// Repository identifier
        #[arg(long, value_name = "ID")]
        repo: String,
    },

    /// Prune expired retention refs for a mirror
    #[command(name = "prune-retained")]
    PruneRetained {
        /// Repository identifier
        #[arg(long, value_name = "ID")]
        repo: String,

        /// Current timestamp in Unix milliseconds
        #[arg(long, value_name = "MS")]
        now_ms: Option<String>,
    },
}

// --- profile ---

#[derive(Args, Debug)]
pub struct ProfileArgs {
    /// Profile name
    pub name: String,

    #[command(subcommand)]
    pub action: ProfileAction,
}

#[derive(Subcommand, Debug)]
pub enum ProfileAction {
    /// Print the gh config directory for an account
    #[command(name = "gh-config")]
    GhConfig {
        /// Account in provider:instance:permanent-user-id form
        account: String,
    },

    /// Connect an account to this profile
    Connect {
        /// Account in provider:instance:permanent-user-id form
        account: String,

        /// Expected GitHub login name
        #[arg(long, value_name = "LOGIN")]
        gh_user: Option<String>,
    },

    /// Disconnect an account from this profile
    Disconnect {
        /// Account in provider:instance:permanent-user-id form
        account: String,
    },

    /// Bind a repository to a specific account in this profile
    Bind {
        /// Repository in owner/repo format
        repository: String,

        /// Account in provider:instance:permanent-user-id form
        account: String,
    },

    /// Fetch and cache repository metadata
    Fetch {
        /// GitHub host name
        host: String,

        /// Repository in owner/repo format
        repository: String,
    },

    /// Open cached repository metadata
    Open {
        /// GitHub host name
        host: String,

        /// Repository in owner/repo format
        repository: String,
    },

    /// Search cached repositories
    Search {
        /// Search query text
        text: String,
    },

    /// Suggest cached repositories matching text
    Suggest {
        /// Search query text
        text: String,
    },
}

// --- stop ---

#[derive(Args, Debug)]
pub struct StopArgs {
    /// Operator reason for stopping automation
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,
}

// --- result ---

#[derive(Args, Debug)]
pub struct ResultArgs {
    #[command(subcommand)]
    pub command: ResultCommand,
}

#[derive(Subcommand, Debug)]
pub enum ResultCommand {
    /// Explain whether a recorded check result applies to a candidate
    Explain {
        /// Input JSON file describing result and candidate
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
    },

    /// Save a check input declaration after verifying history
    #[command(name = "declare-inputs")]
    DeclareInputs {
        /// Input JSON file describing declaration and history
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
    },

    /// Inspect or configure cross-tree result reuse policy for a check
    #[command(name = "reuse-policy")]
    ReusePolicy {
        /// Check name
        #[arg(long, value_name = "NAME")]
        check: String,

        /// Enable cross-tree reuse
        #[arg(long, conflicts_with = "disable")]
        enable: bool,

        /// Disable cross-tree reuse
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
    },

    /// Show recorded cross-tree result reuse entries
    #[command(name = "reuse-log")]
    ReuseLog {
        /// Optional check name filter
        #[arg(long, value_name = "NAME")]
        check: Option<String>,
    },
}

// --- repo ---

#[derive(Args, Debug)]
pub struct RepoArgs {
    #[command(subcommand)]
    pub command: RepoCommand,
}

#[derive(Subcommand, Debug)]
pub enum RepoCommand {
    /// Create a hosted repository
    Create {
        /// Repository in owner/name format
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,

        /// Make repository public
        #[arg(long, conflicts_with = "private")]
        public: bool,

        /// Make repository private
        #[arg(long, conflicts_with = "public")]
        private: bool,

        /// Repository description
        #[arg(long, value_name = "TEXT", allow_hyphen_values = true)]
        description: Option<String>,

        /// Maximum repository count quota
        #[arg(long, value_name = "N")]
        max_repos: Option<usize>,

        /// Maximum repository size quota in bytes
        #[arg(long, value_name = "N")]
        max_size_bytes: Option<u64>,
    },

    /// List hosted repositories
    List {
        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,

        /// Include soft-deleted repositories
        #[arg(long)]
        include_deleted: bool,
    },

    /// Show details of a hosted repository
    Show {
        /// Repository in owner/name format
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,
    },

    /// Rename a hosted repository
    Rename {
        /// Current repository in owner/name format
        target: String,

        /// New repository name
        new_name: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,
    },

    /// Archive a hosted repository
    Archive {
        /// Repository in owner/name format
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,
    },

    /// Unarchive a hosted repository
    Unarchive {
        /// Repository in owner/name format
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,
    },

    /// Soft-delete a hosted repository
    Delete {
        /// Repository in owner/name format
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,
    },

    /// Restore a soft-deleted hosted repository
    Restore {
        /// Repository ID or owner/name
        target: String,

        /// Actor name
        #[arg(long, value_name = "NAME")]
        actor: Option<String>,

        /// Optional new repository name on restore
        #[arg(long = "as", value_name = "NEW_NAME")]
        as_name: Option<String>,
    },
}

// --- reproduce ---

#[derive(Args, Debug)]
pub struct ReproduceArgs {
    /// Recorded job identifier
    pub job: String,

    /// Path to recorded job JSON file
    #[arg(long, value_name = "FILE")]
    pub input: String,

    /// Path to local Git repository
    #[arg(long, value_name = "PATH")]
    pub repo: String,

    /// Local sandbox container image
    #[arg(long, value_name = "IMAGE")]
    pub image: String,

    /// Execute the reproduction inside the isolated sandbox
    #[arg(long = "run")]
    pub execute: bool,
}

// --- reviews ---

#[derive(Args, Debug)]
pub struct ReviewsArgs {
    #[command(subcommand)]
    pub command: Option<ReviewsCommand>,
}

#[derive(Subcommand, Debug)]
pub enum ReviewsCommand {
    /// Manage local review drafts
    Draft(ReviewsDraftArgs),
}

#[derive(Args, Debug)]
pub struct ReviewsDraftArgs {
    #[command(subcommand)]
    pub command: ReviewsDraftCommand,
}

#[derive(Subcommand, Debug)]
pub enum ReviewsDraftCommand {
    /// List saved review drafts
    List,

    /// Save a local review draft
    Save {
        /// Draft identifier
        #[arg(long, value_name = "ID")]
        id: String,

        /// Host provider
        #[arg(long, value_name = "PROVIDER")]
        provider: String,

        /// Host instance
        #[arg(long, value_name = "HOST")]
        instance: String,

        /// Account login
        #[arg(long, value_name = "LOGIN")]
        account: String,

        /// Repository name
        #[arg(long, value_name = "REPO")]
        repository: String,

        /// Change identifier
        #[arg(long, value_name = "CHANGE")]
        change: String,

        /// Target revision
        #[arg(long, value_name = "REV")]
        revision: String,

        /// Review draft body text
        #[arg(long, value_name = "TEXT", allow_hyphen_values = true)]
        body: String,
    },

    /// Check whether a draft matches the current target revision
    Check {
        /// Draft identifier
        #[arg(long, value_name = "ID")]
        id: String,

        /// Current target revision
        #[arg(long, value_name = "CURRENT_REV")]
        revision: String,
    },

    /// Delete a saved review draft
    Delete {
        /// Draft identifier
        #[arg(long, value_name = "ID")]
        id: String,
    },
}

// --- route-sim ---

#[derive(Args, Debug)]
pub struct RouteSimArgs {
    /// Path to recorded events JSONL (or .jsonl.gz)
    #[arg(long, value_name = "PATH")]
    pub events: Option<PathBuf>,
}

// --- runner ---

#[derive(Args, Debug)]
pub struct RunnerArgs {
    #[command(subcommand)]
    pub command: RunnerCommand,
}

#[derive(Subcommand, Debug)]
pub enum RunnerCommand {
    /// Register a new runner
    Register {
        /// Runner identifier
        id: String,
        /// Trust class (untrusted, trusted, or protected)
        trust: String,
        /// Target OS platform
        platform: String,
        /// Target CPU architecture
        arch: String,
        /// Installed tools
        tools: Vec<String>,
    },

    /// Approve a pending runner
    Approve {
        /// Runner identifier
        id: String,
    },

    /// Drain an active runner
    Drain {
        /// Runner identifier
        id: String,
    },

    /// Revoke a runner
    Revoke {
        /// Runner identifier
        id: String,
    },

    /// List registered runners
    List,

    /// Enqueue a runner job from JSON specification files
    Enqueue {
        /// Path to trunk job specification JSON
        trunk_job_json: String,
        /// Optional path to change override JSON
        change_json: Option<String>,
    },

    /// Lease an eligible job for a runner
    Lease {
        /// Runner identifier
        runner: String,
        /// Lease duration in milliseconds
        duration_ms: String,
    },

    /// Renew an active job lease
    Renew {
        /// Runner identifier
        runner: String,
        /// Job identifier
        job: String,
        /// Lease fence token
        fence: String,
        /// Extension duration in milliseconds
        duration_ms: String,
    },

    /// Append a log chunk for a leased job
    Log {
        /// Runner identifier
        runner: String,
        /// Job identifier
        job: String,
        /// Lease fence token
        fence: String,
        /// Stream name (stdout or stderr)
        stream: String,
        /// Log text payload
        text: String,
    },

    /// Submit a job result and optional artifact files
    Result {
        /// Runner identifier
        runner: String,
        /// Job identifier
        job: String,
        /// Lease fence token
        fence: String,
        /// Job outcome
        outcome: String,
        /// Artifact file paths
        artifact_files: Vec<String>,
    },

    /// Show runner job status
    Status {
        /// Optional job identifier
        job: Option<String>,
    },

    /// Publish a runner check result to a Git host
    Report {
        /// Path to reporting target JSON
        target_json: String,
        /// Path to runner result JSON
        result_json: String,
    },
}

// --- serve ---

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Socket address to bind
    #[arg(long, default_value = "127.0.0.1:0", value_name = "ADDR")]
    pub bind: String,

    /// Actor name for action-enabled API server
    #[arg(
        long,
        requires = "account",
        conflicts_with = "git",
        value_name = "NAME"
    )]
    pub actor: Option<String>,

    /// Account in PROVIDER:HOST:USER-ID format for action-enabled API server
    #[arg(
        long,
        requires = "actor",
        conflicts_with = "git",
        value_name = "PROVIDER:HOST:USER-ID"
    )]
    pub account: Option<String>,

    /// Serve Git smart HTTP transport instead of the Supremal API
    #[arg(long, requires = "repos_dir")]
    pub git: bool,

    /// Root directory of bare Git repositories (Git mode)
    #[arg(long, requires = "git", value_name = "PATH")]
    pub repos_dir: Option<String>,

    /// Path to TLS certificate PEM file (Git mode)
    #[arg(long, requires = "git", requires = "tls_key", value_name = "PATH")]
    pub tls_cert: Option<String>,

    /// Path to TLS private key PEM file (Git mode)
    #[arg(long, requires = "git", requires = "tls_cert", value_name = "PATH")]
    pub tls_key: Option<String>,

    /// Path to JSONL access log file (Git mode)
    #[arg(long, requires = "git", value_name = "PATH")]
    pub access_log: Option<String>,

    /// Path to Git HTTP token file (Git mode)
    #[arg(long, requires = "git", value_name = "PATH")]
    pub token_file: Option<String>,

    /// Maximum concurrent transfers per user (Git mode)
    #[arg(long, requires = "git", value_name = "N")]
    pub max_concurrent_per_user: Option<usize>,

    /// Maximum transfer duration in seconds (Git mode)
    #[arg(long, requires = "git", value_name = "N")]
    pub transfer_timeout_secs: Option<u64>,

    /// Maximum transfer memory in MiB (Git mode)
    #[arg(long, requires = "git", value_name = "N")]
    pub max_memory_mb: Option<u64>,
}

// --- claims ---

#[derive(Args, Debug)]
pub struct ClaimCreateArgs {
    /// Agent actor name
    #[arg(long, value_name = "NAME")]
    pub actor: String,

    /// Work scope
    #[arg(long, value_name = "SCOPE")]
    pub scope: String,

    /// Repository name
    #[arg(long, value_name = "REPO")]
    pub repository: String,

    /// Target change or resource
    #[arg(long, value_name = "TARGET")]
    pub target: String,

    /// Delegation identifier
    #[arg(long, value_name = "ID")]
    pub delegation_id: String,

    /// Claim time-to-live in milliseconds
    #[arg(long, value_name = "MS")]
    pub ttl_ms: i64,
}

#[derive(Args, Debug)]
pub struct DelegateArgs {
    /// Human actor name
    #[arg(long, value_name = "NAME")]
    pub human: String,

    /// Work scope
    #[arg(long, value_name = "SCOPE")]
    pub scope: String,

    /// Repository name
    #[arg(long, value_name = "REPO")]
    pub repository: String,

    /// Target change or resource
    #[arg(long, value_name = "TARGET")]
    pub target: String,

    /// Delegation identifier
    #[arg(long, value_name = "ID")]
    pub delegation_id: String,

    /// Delegatee agent name
    #[arg(long, value_name = "AGENT")]
    pub agent: String,

    /// Delegation time-to-live in milliseconds
    #[arg(long, value_name = "MS")]
    pub ttl_ms: i64,

    /// Maximum claim attempts allowed
    #[arg(long, value_name = "N")]
    pub max_attempts: i64,
}

#[derive(Args, Debug)]
pub struct HeartbeatArgs {
    /// Agent actor name
    #[arg(
        long,
        conflicts_with = "human",
        required_unless_present = "human",
        value_name = "NAME"
    )]
    pub actor: Option<String>,

    /// Human actor name
    #[arg(
        long,
        conflicts_with = "actor",
        required_unless_present = "actor",
        value_name = "NAME"
    )]
    pub human: Option<String>,

    /// Claim identifier
    #[arg(long, value_name = "ID")]
    pub claim_id: i64,

    /// New time-to-live in milliseconds
    #[arg(long, value_name = "MS")]
    pub ttl_ms: i64,
}

#[derive(Args, Debug)]
pub struct ReleaseArgs {
    /// Agent actor name
    #[arg(
        long,
        conflicts_with = "human",
        required_unless_present = "human",
        value_name = "NAME"
    )]
    pub actor: Option<String>,

    /// Human actor name
    #[arg(
        long,
        conflicts_with = "actor",
        required_unless_present = "actor",
        value_name = "NAME"
    )]
    pub human: Option<String>,

    /// Claim identifier
    #[arg(long, value_name = "ID")]
    pub claim_id: i64,
}

#[derive(Args, Debug)]
pub struct TakeoverArgs {
    /// Human actor name
    #[arg(long, value_name = "NAME")]
    pub human: String,

    /// Claim identifier
    #[arg(long, value_name = "ID")]
    pub claim_id: i64,

    /// New time-to-live in milliseconds
    #[arg(long, value_name = "MS")]
    pub ttl_ms: i64,
}

#[derive(Args, Debug)]
pub struct McpArgs {
    /// Agent actor name
    #[arg(
        long,
        conflicts_with = "human",
        required_unless_present = "human",
        value_name = "NAME"
    )]
    pub actor: Option<String>,

    /// Human actor name
    #[arg(
        long,
        conflicts_with = "actor",
        required_unless_present = "actor",
        value_name = "NAME"
    )]
    pub human: Option<String>,

    /// Optional recorded events replay path for why queries
    #[arg(long, value_name = "PATH")]
    pub events: Option<PathBuf>,
}

// --- packet ---

#[derive(Args, Debug)]
pub struct PacketArgs {
    /// Change or incident identifier
    pub target: String,

    /// Path to input JSON file
    #[arg(long, value_name = "FILE")]
    pub input: Option<String>,

    /// Maximum log bytes to include
    #[arg(long, value_name = "N")]
    pub max_log_bytes: Option<usize>,
}

// --- diff ---

#[derive(Args, Debug)]
pub struct DiffArgs {
    /// Path to the Git repository
    #[arg(long, value_name = "PATH")]
    pub repo: PathBuf,

    /// Base revision
    #[arg(long, value_name = "REV")]
    pub base: String,

    /// Head revision
    #[arg(long, value_name = "REV")]
    pub head: String,

    /// Previous base revision for range-diff since last review
    #[arg(long, requires = "since_head", value_name = "REV")]
    pub since_base: Option<String>,

    /// Previous head revision for range-diff since last review
    #[arg(long, requires = "since_base", value_name = "REV")]
    pub since_head: Option<String>,

    /// Output layout mode
    #[arg(long, value_parser = ["unified", "split"], default_value = "unified", value_name = "MODE")]
    pub mode: String,
}

// --- export / restore / backup ---

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// Destination directory for the export bundle
    #[arg(short = 'o', long, value_name = "DIR")]
    pub output: PathBuf,
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    /// Path to the export bundle directory
    #[arg(long, conflicts_with = "bundle_pos", value_name = "DIR")]
    pub bundle: Option<PathBuf>,

    /// Path to the export bundle directory (positional)
    #[arg(value_name = "BUNDLE")]
    pub bundle_pos: Option<PathBuf>,

    /// Target directory to restore into
    #[arg(long, value_name = "DIR")]
    pub target: Option<PathBuf>,

    /// Verify bundle integrity without restoring
    #[arg(long)]
    pub verify_only: bool,
}

#[derive(Args, Debug)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub command: BackupCommand,
}

#[derive(Subcommand, Debug)]
pub enum BackupCommand {
    /// Configure an automated backup schedule
    Schedule {
        /// Backup interval (e.g. 6h, 1d)
        #[arg(long, value_name = "DUR")]
        interval: String,

        /// Destination directory for backups
        #[arg(long, value_name = "DIR")]
        destination: PathBuf,

        /// Number of backups to retain
        #[arg(long, value_name = "N")]
        retain: Option<String>,
    },

    /// Execute a backup now
    Run {
        /// Override destination directory
        #[arg(long, value_name = "DIR")]
        destination: Option<PathBuf>,

        /// Run even if the scheduled interval has not elapsed
        #[arg(long)]
        force: bool,
    },

    /// Test restoring a backup bundle into a temporary location
    #[command(name = "test-restore")]
    TestRestore {
        /// Specific backup bundle directory to test
        #[arg(long, value_name = "DIR")]
        bundle: Option<PathBuf>,
    },

    /// Show backup schedule and latest restore status
    Status,
}

// --- refresh ---

#[derive(Args, Debug)]
pub struct RefreshArgs {
    /// Path to the Git repository
    pub repo: String,

    /// Data directory for the managed mirror
    #[arg(value_name = "DATA_DIR")]
    pub mirror_data_dir: String,

    /// Trunk revision
    pub trunk: String,

    /// Head revision
    pub head: String,

    /// Landing proximity (near or waiting)
    #[arg(value_parser = ["near", "waiting"])]
    pub proximity: String,

    /// Incident state (no-incident or incident-open)
    #[arg(value_parser = ["no-incident", "incident-open"])]
    pub incident: String,
}

// --- ui ---

#[derive(Args, Debug)]
pub struct UiArgs {
    /// Local TCP port to listen on (0 for ephemeral)
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Path to view snapshot JSON file
    #[arg(long, value_name = "FILE")]
    pub input: Option<String>,
}

// --- trunk ---

#[derive(Args, Debug)]
pub struct TrunkArgs {
    /// Fail with non-zero exit code when trunk has this state (supported: broken)
    #[arg(long, value_name = "STATE")]
    pub fail_on: Option<String>,

    #[arg(long, hide = true)]
    pub limit: Option<String>,
}

// --- next ---

#[derive(Args, Debug)]
pub struct NextArgs {
    /// Maximum number of items to show
    #[arg(long, value_name = "N")]
    pub limit: Option<String>,

    /// Path to the Git repository (rehearsal mode)
    #[arg(long, value_name = "PATH")]
    pub repo: Option<PathBuf>,

    /// Trunk revision (rehearsal mode)
    #[arg(long, value_name = "REV")]
    pub trunk: Option<String>,

    /// Candidate head revision(s) to rehearse (repeatable)
    #[arg(long = "head", value_name = "REV")]
    pub heads: Vec<String>,

    /// Maximum candidate heads to rehearse
    #[arg(long, value_name = "N")]
    pub max_heads: Option<usize>,

    /// Maximum rehearsal duration in seconds
    #[arg(long, value_name = "SECS")]
    pub timeout_secs: Option<u64>,

    #[arg(long, hide = true)]
    pub fail_on: Option<String>,
}

// --- why ---

#[derive(Args, Debug)]
pub struct WhyArgs {
    /// Change identifier
    pub changes: Vec<String>,

    /// Path to recorded events replay file
    #[arg(long, value_name = "PATH")]
    pub events: Option<String>,

    /// Write HTML explanation to PATH (or '-' for stdout)
    #[arg(long, value_name = "PATH", allow_hyphen_values = true)]
    pub html: Option<String>,
}

// --- rehearse ---

#[derive(Args, Debug)]
pub struct RehearseArgs {
    /// Path to rehearsal snapshot JSON file
    #[arg(
        long,
        conflicts_with_all = ["repo", "trunk", "heads", "max_heads", "timeout_secs", "landing_order"],
        value_name = "FILE"
    )]
    pub input: Option<String>,

    /// Path to the Git repository (local Git rehearsal mode)
    #[arg(long, value_name = "PATH")]
    pub repo: Option<PathBuf>,

    /// Trunk revision (local Git rehearsal mode)
    #[arg(long, value_name = "REV")]
    pub trunk: Option<String>,

    /// Candidate head revision(s) to rehearse (repeatable)
    #[arg(long = "head", value_name = "REV")]
    pub heads: Vec<String>,

    /// Maximum candidate heads to rehearse
    #[arg(long, value_name = "N")]
    pub max_heads: Option<usize>,

    /// Maximum rehearsal duration in seconds
    #[arg(long, value_name = "SECS")]
    pub timeout_secs: Option<u64>,

    /// Evaluate sequential landing-order conflicts
    #[arg(long)]
    pub landing_order: bool,
}

// --- suggest ---

#[derive(Args, Debug)]
pub struct SuggestArgs {
    #[command(subcommand)]
    pub command: SuggestCommand,
}

#[derive(Subcommand, Debug)]
pub enum SuggestCommand {
    /// Suggest an advisory landing order from a rehearsal snapshot
    Order {
        /// Path to rehearsal snapshot JSON file
        #[arg(long, value_name = "FILE")]
        input: Option<String>,
    },
}

// --- report ---

#[derive(Args, Debug)]
pub struct ReportArgs {
    #[command(subcommand)]
    pub command: ReportCommand,
}

#[derive(Subcommand, Debug)]
pub enum ReportCommand {
    /// Report landing throughput and waiting-time breakdown
    Landing,
}

/// Parse CLI arguments with unified help/error handling, exit code 64 mapping,
/// secret redaction, and JSON error envelope routing.
pub fn parse(raw_args: &[String]) -> Result<(Cli, GlobalContext), ExitCode> {
    if raw_args.is_empty() {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        println!();
        return Err(ExitCode::from(EXIT_OK));
    }

    let mut argv = Vec::with_capacity(raw_args.len() + 1);
    argv.push("sup".to_owned());
    argv.extend(raw_args.iter().cloned());

    let matches = match Cli::command().try_get_matches_from(&argv) {
        Ok(matches) => matches,
        Err(err) => return Err(handle_clap_error(err, raw_args)),
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => return Err(handle_clap_error(err, raw_args)),
    };
    let global = GlobalContext::from_parsed(&cli.global, &matches);
    Ok((cli, global))
}

fn handle_clap_error(err: clap::Error, raw_args: &[String]) -> ExitCode {
    if err.kind() == ErrorKind::DisplayHelp {
        print!("{err}");
        return ExitCode::from(EXIT_OK);
    }

    let mut rendered = redact_secrets(&err.to_string());
    let json_flag = has_json_flag(raw_args);
    let top_cmd = detect_top_command(raw_args);
    let usage_line = subcommand_usage(raw_args);

    if let Some(usage) = usage_line.as_deref()
        && !rendered.contains(usage)
        && (!rendered.contains("Usage: ") || top_cmd == Some("suggest"))
    {
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        rendered.push_str(usage);
        rendered.push('\n');
    }

    if json_flag
        && let Some(cmd) = top_cmd
        && (emits_json_on_usage_error(cmd)
            || (cmd == "rehearse" && !raw_args.iter().any(|a| a == "--input")))
    {
        if cmd == "next" {
            emit_json(
                "next",
                false,
                &json!({
                    "items": [],
                    "total": 0,
                    "shown": 0,
                    "partial": true,
                    "error": rendered.trim_end(),
                })
                .to_string(),
            );
            return ExitCode::from(EXIT_USAGE);
        }
        let error_text = if cmd == "runner" {
            let prefix = usage_line
                .as_deref()
                .or_else(|| rendered.lines().find(|line| line.starts_with("Usage: ")))
                .unwrap_or("Usage: sup runner <command> [--store PATH] [--json]");
            format!("{prefix}\n{rendered}")
        } else {
            rendered
        };
        emit_json(cmd, false, &json!({ "error": error_text }).to_string());
        return ExitCode::from(EXIT_USAGE);
    }

    eprint!("{rendered}");
    if !rendered.ends_with('\n') {
        eprintln!();
    }
    ExitCode::from(EXIT_USAGE)
}

fn subcommand_usage(raw_args: &[String]) -> Option<String> {
    let mut cmd = Cli::command();
    cmd.build();
    let mut path = vec!["sup".to_owned()];
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "--store" | "--db" | "--data-dir") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if let Some(sub) = cmd.find_subcommand(arg).cloned() {
            path.push(arg.to_owned());
            cmd = sub;
            i += 1;
            continue;
        }
        break;
    }
    if path.len() == 1 {
        return None;
    }
    if path.as_slice() == ["sup", "suggest"] {
        return Some("Usage: sup suggest order [--input FILE] [--json]".to_owned());
    }
    let rendered = cmd.bin_name(path.join(" ")).render_usage().to_string();
    Some(rendered)
}

fn has_json_flag(raw_args: &[String]) -> bool {
    raw_args
        .iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--json")
}

fn detect_top_command(raw_args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            return None;
        }
        if arg == "--json" || arg == "--version" {
            i += 1;
            continue;
        }
        if matches!(arg, "--store" | "--db" | "--data-dir") {
            i += 2;
            continue;
        }
        if arg.starts_with("--store=") || arg.starts_with("--db=") || arg.starts_with("--data-dir=")
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        return Some(arg);
    }
    None
}

fn emits_json_on_usage_error(cmd: &str) -> bool {
    matches!(
        cmd,
        "budget"
            | "claim"
            | "claims"
            | "delegate"
            | "heartbeat"
            | "release"
            | "takeover"
            | "diff"
            | "mirror"
            | "result"
            | "reviews"
            | "runner"
            | "next"
    )
}
