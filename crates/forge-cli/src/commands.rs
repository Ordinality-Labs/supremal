use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Category {
    Setup,
    TrunkAndQueue,
    IncidentsAndChecks,
    Repositories,
    AgentsAndRunners,
    ServerAndData,
}

impl Category {
    pub const ALL: &[Self] = &[
        Self::Setup,
        Self::TrunkAndQueue,
        Self::IncidentsAndChecks,
        Self::Repositories,
        Self::AgentsAndRunners,
        Self::ServerAndData,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Setup => "Setup & Diagnostics",
            Self::TrunkAndQueue => "Trunk, Queue & Planning",
            Self::IncidentsAndChecks => "Incidents, Checks & Reproduction",
            Self::Repositories => "Repositories & Mirrors",
            Self::AgentsAndRunners => "Agents, Claims & Runners",
            Self::ServerAndData => "Server, UI & Data Operations",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CommandSpec {
    pub name: &'static str,
    pub category: Category,
    pub summary: &'static str,
    pub usage: &'static str,
}

pub const COMMANDS: &[CommandSpec] = &[
    // Setup & Diagnostics
    CommandSpec {
        name: "init",
        category: Category::Setup,
        summary: "Initialize local Supremal workspace and SQLite store",
        usage: "Usage: sup init [--json]",
    },
    CommandSpec {
        name: "doctor",
        category: Category::Setup,
        summary: "Check local configuration, storage, backup, and pause state",
        usage: "Usage: sup doctor [--json]",
    },
    CommandSpec {
        name: "auth",
        category: Category::Setup,
        summary: "Manage direct provider sign-ins (GitHub, GitLab, Forgejo)",
        usage: concat!(
            "Usage: sup auth login --provider github|gitlab|forgejo --client-id ID [--instance HTTPS_URL] [--store PATH]\n",
            "       sup auth status [--id ID] [--store PATH]\n",
            "       sup auth logout --id ID [--store PATH]",
        ),
    },
    CommandSpec {
        name: "profile",
        category: Category::Setup,
        summary: "Manage isolated account profiles and repository bindings",
        usage: concat!(
            "Usage: sup profile <name> <gh-config|disconnect> <account> [--json]\n",
            "       sup profile <name> connect <account> [--gh-user <login>] [--json]\n",
            "       sup profile <name> bind <repository> <account> [--json]\n",
            "       sup profile <name> <fetch|open> <host> <repository> [--json]\n",
            "       sup profile <name> <search|suggest> <text> [--json]",
        ),
    },
    // Trunk, Queue & Planning
    CommandSpec {
        name: "trunk",
        category: Category::TrunkAndQueue,
        summary: "Show trunk health and host gate status",
        usage: "Usage: sup trunk [--fail-on broken] [--json]",
    },
    CommandSpec {
        name: "next",
        category: Category::TrunkAndQueue,
        summary: "Recommend next actions for open changes",
        usage: concat!(
            "Usage: sup next [--limit N] [--json]\n",
            "       sup next --head REV [--head REV...] [--repo PATH] [--trunk REV] [--db PATH] [--max-heads N] [--timeout-secs N] [--limit N] [--json]",
        ),
    },
    CommandSpec {
        name: "why",
        category: Category::TrunkAndQueue,
        summary: "Explain why a change is blocked or waiting",
        usage: "Usage: sup why <change> [--json] [--events <path>] [--html <path>]",
    },
    CommandSpec {
        name: "rehearse",
        category: Category::TrunkAndQueue,
        summary: "Rehearse merges, conflicts, and landing order",
        usage: concat!(
            "Usage: sup rehearse [--input FILE] [--json]\n",
            "       sup rehearse [--repo PATH] [--trunk REV] [--head REV...] [--db PATH] [--max-heads N] [--timeout-secs N] [--landing-order] [--json]",
        ),
    },
    CommandSpec {
        name: "suggest",
        category: Category::TrunkAndQueue,
        summary: "Suggest deterministic landing order for open changes",
        usage: "Usage: sup suggest order [--input FILE] [--json]",
    },
    CommandSpec {
        name: "diff",
        category: Category::TrunkAndQueue,
        summary: "Render unified or split diffs between revisions",
        usage: "Usage: sup diff --repo <PATH> --base <REV> --head <REV> [--since-base <REV> --since-head <REV>] [--mode unified|split] [--json]",
    },
    CommandSpec {
        name: "reviews",
        category: Category::TrunkAndQueue,
        summary: "Inspect review queue and manage local review drafts",
        usage: concat!(
            "Usage: sup reviews [--store PATH] [--json]\n",
            "       sup reviews draft list|save|check|delete [--store PATH] [--json]\n",
            "       save: --id ID --provider PROVIDER --instance HOST --account LOGIN --repository REPO --change CHANGE --revision REV --body TEXT\n",
            "       check: --id ID --revision CURRENT_REV; delete: --id ID",
        ),
    },
    CommandSpec {
        name: "report",
        category: Category::TrunkAndQueue,
        summary: "Generate landing and wait-time reports",
        usage: "Usage: sup report landing [--json]",
    },
    CommandSpec {
        name: "route-sim",
        category: Category::TrunkAndQueue,
        summary: "Simulate event routing from a recorded log",
        usage: "Usage: sup route-sim [--events <path>] [--json]",
    },
    CommandSpec {
        name: "refresh",
        category: Category::TrunkAndQueue,
        summary: "Refresh local repository state and incident snapshots",
        usage: "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>",
    },
    // Incidents, Checks & Reproduction
    CommandSpec {
        name: "incident",
        category: Category::IncidentsAndChecks,
        summary: "List open trunk and CI incidents",
        usage: "Usage: sup incident [--json]",
    },
    CommandSpec {
        name: "packet",
        category: Category::IncidentsAndChecks,
        summary: "Build a redacted diagnostic packet for a change or incident",
        usage: "Usage: sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]",
    },
    CommandSpec {
        name: "classify",
        category: Category::IncidentsAndChecks,
        summary: "Classify check failures from a recorded input file",
        usage: "Usage: sup classify --input FILE [--json]",
    },
    CommandSpec {
        name: "result",
        category: Category::IncidentsAndChecks,
        summary: "Explain CI results, declare check inputs, and manage reuse policy",
        usage: concat!(
            "Usage: sup result explain --input FILE [--store PATH] [--json]\n",
            "       sup result declare-inputs --input FILE [--store PATH] [--json]\n",
            "       sup result reuse-policy --check NAME [--enable | --disable] [--store PATH] [--json]\n",
            "       sup result reuse-log [--check NAME] [--store PATH] [--json]",
        ),
    },
    CommandSpec {
        name: "reproduce",
        category: Category::IncidentsAndChecks,
        summary: "Reproduce a recorded failed job in an isolated container",
        usage: "Usage: sup reproduce JOB --input FILE --repo PATH --image IMAGE [--run] [--json]",
    },
    CommandSpec {
        name: "fixture",
        category: Category::IncidentsAndChecks,
        summary: "Clean and redact recorded event fixtures",
        usage: "Usage: sup fixture clean <input> [--output <path>]",
    },
    // Repositories & Mirrors
    CommandSpec {
        name: "repo",
        category: Category::Repositories,
        summary: "Create and manage hosted repositories",
        usage: "Usage: sup repo <create|list|show|rename|archive|unarchive|delete|restore> [--actor NAME] [--store PATH] [--json]",
    },
    CommandSpec {
        name: "browse",
        category: Category::Repositories,
        summary: "Browse local repository trees, files, history, and blame",
        usage: "Usage: sup browse <tree|file|history|blame> --repo PATH [--rev REV] [--path PATH | --path-hex HEX] [--limit N] [--max-bytes N] [--start-line N | --skip N] [--json | --raw]",
    },
    CommandSpec {
        name: "mirror",
        category: Category::Repositories,
        summary: "Manage one-way repository mirrors and retained commits",
        usage: concat!(
            "Usage: sup mirror <command> [--db PATH] [--json]\n",
            "  add --repo ID --direction incoming|outgoing --remote ADDRESS [--path BARE_PATH] [--retention-days N]\n",
            "  sync --repo ID\n",
            "  status [--repo ID]\n",
            "  push-check --repo ID\n",
            "  prune-retained --repo ID [--now-ms MS]",
        ),
    },
    // Agents, Claims & Runners
    CommandSpec {
        name: "claim",
        category: Category::AgentsAndRunners,
        summary: "Acquire a scoped work claim for an agent",
        usage: "Usage: sup claim --actor NAME --scope SCOPE --repository REPO --target TARGET --delegation-id ID --ttl-ms MS [--store PATH] [--json]",
    },
    CommandSpec {
        name: "claims",
        category: Category::AgentsAndRunners,
        summary: "List active work claims",
        usage: "Usage: sup claims [--store PATH] [--json]",
    },
    CommandSpec {
        name: "delegate",
        category: Category::AgentsAndRunners,
        summary: "Delegate a scoped claim to an agent as a human",
        usage: "Usage: sup delegate --human NAME --scope SCOPE --repository REPO --target TARGET --delegation-id ID --agent AGENT --ttl-ms MS --max-attempts N [--store PATH] [--json]",
    },
    CommandSpec {
        name: "heartbeat",
        category: Category::AgentsAndRunners,
        summary: "Extend an active claim lease",
        usage: "Usage: sup heartbeat (--actor NAME | --human NAME) --claim-id ID --ttl-ms MS [--store PATH] [--json]",
    },
    CommandSpec {
        name: "release",
        category: Category::AgentsAndRunners,
        summary: "Release an active claim",
        usage: "Usage: sup release (--actor NAME | --human NAME) --claim-id ID [--store PATH] [--json]",
    },
    CommandSpec {
        name: "takeover",
        category: Category::AgentsAndRunners,
        summary: "Take over an active claim as a human",
        usage: "Usage: sup takeover --human NAME --claim-id ID --ttl-ms MS [--store PATH] [--json]",
    },
    CommandSpec {
        name: "mcp",
        category: Category::AgentsAndRunners,
        summary: "Serve the claim and replay MCP session over stdio",
        usage: "Usage: sup mcp (--actor NAME | --human NAME) [--store PATH] [--events FILE]",
    },
    CommandSpec {
        name: "runner",
        category: Category::AgentsAndRunners,
        summary: "Register, schedule, and inspect job runners",
        usage: concat!(
            "Usage: sup runner <command> [--store PATH] [--json]\n",
            "  register ID TRUST PLATFORM ARCH [TOOL...]\n",
            "  approve ID | drain ID | revoke ID | list\n",
            "  enqueue TRUNK_JOB_JSON [CHANGE_JSON]\n",
            "  lease RUNNER DURATION_MS\n",
            "  renew RUNNER JOB FENCE DURATION_MS\n",
            "  log RUNNER JOB FENCE stdout|stderr TEXT\n",
            "  result RUNNER JOB FENCE OUTCOME [ARTIFACT_FILE...]\n",
            "  status [JOB]\n",
            "  report TARGET_JSON RESULT_JSON",
        ),
    },
    CommandSpec {
        name: "budget",
        category: Category::AgentsAndRunners,
        summary: "Manage spending budgets, credits, and job reservations",
        usage: concat!(
            "Usage: sup budget <command> [--store PATH] [--json]\n",
            "  set [--day daily|YYYY-MM-DD] [--repository REPO] [--provider PROVIDER] [--agent AGENT]\n",
            "      [--money USD_MICROS] [--minutes MINUTES]\n",
            "  list [--day YYYY-MM-DD]\n",
            "  credit --provider PROVIDER --account ACCOUNT\n",
            "      [--balance USD_MICROS --expires-at-ms UNIX_MS [--billed-job JOB]...]\n",
            "  reserve --id JOB --repository REPO --provider PROVIDER --account ACCOUNT --agent AGENT\n",
            "      [--money USD_MICROS] [--minutes MINUTES] [--quota-minutes MINUTES]\n",
            "  status|deny|cancel --id JOB\n",
            "  approve --id JOB [--money USD_MICROS] [--minutes MINUTES]\n",
            "  settle --id JOB --money USD_MICROS --minutes MINUTES --net-money USD_MICROS",
        ),
    },
    CommandSpec {
        name: "stop",
        category: Category::AgentsAndRunners,
        summary: "Emergency-stop automation and revoke active grants and claims",
        usage: "Usage: sup stop [--json] [--reason <text>]",
    },
    CommandSpec {
        name: "resume",
        category: Category::AgentsAndRunners,
        summary: "Resume automation after an emergency stop",
        usage: "Usage: sup resume (requires interactive confirmation)",
    },
    // Server, UI & Data Operations
    CommandSpec {
        name: "serve",
        category: Category::ServerAndData,
        summary: "Serve the Supremal HTTP API or Git over HTTP(S)",
        usage: concat!(
            "Usage: sup serve [--bind 127.0.0.1:0] [--db PATH] [--actor NAME --account PROVIDER:HOST:USER-ID] [--json]\n",
            "       sup serve --git --repos-dir PATH [--bind ADDR] [--tls-cert PATH --tls-key PATH] [--access-log PATH] [--token-file PATH] [--max-concurrent-per-user N] [--transfer-timeout-secs N] [--max-memory-mb N] [--json]",
        ),
    },
    CommandSpec {
        name: "ui",
        category: Category::ServerAndData,
        summary: "Launch the local Supremal web UI",
        usage: "Usage: sup ui [--port PORT] [--input FILE] [--store PATH] [--json]",
    },
    CommandSpec {
        name: "export",
        category: Category::ServerAndData,
        summary: "Export local data and database into a portable bundle",
        usage: "Usage: sup export --output <dir> [--data-dir <dir>] [--db <path>] [--json]",
    },
    CommandSpec {
        name: "restore",
        category: Category::ServerAndData,
        summary: "Restore or verify an exported Supremal bundle",
        usage: "Usage: sup restore --bundle <dir> (--target <dir> | --verify-only) [--json]",
    },
    CommandSpec {
        name: "backup",
        category: Category::ServerAndData,
        summary: "Schedule, run, test-restore, or inspect backups",
        usage: concat!(
            "Usage: sup backup schedule --interval <dur> --destination <dir> [--retain <n>] [--data-dir <dir>] [--json]\n",
            "       sup backup run [--data-dir <dir>] [--db <path>] [--destination <dir>] [--force] [--json]\n",
            "       sup backup test-restore [--bundle <dir>] [--data-dir <dir>] [--json]\n",
            "       sup backup status [--data-dir <dir>] [--json]",
        ),
    },
];

pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

pub fn wants_help(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| arg == "--help" || arg == "-h")
}

pub fn format_overview(bin: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Usage: {bin} <command> [options]");
    let _ = writeln!(out, "       {bin} help <command>");
    let _ = writeln!(out, "       {bin} --version [--json]");
    let _ = writeln!(out);
    let _ = writeln!(out, "Global options:");
    let _ = writeln!(out, "  -h, --help         Show this help overview");
    let _ = writeln!(out, "  --version [--json] Print CLI version");

    let width = COMMANDS
        .iter()
        .map(|spec| spec.name.len())
        .max()
        .unwrap_or(0);

    for &category in Category::ALL {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}:", category.label());
        for spec in COMMANDS.iter().filter(|spec| spec.category == category) {
            let _ = writeln!(out, "  {:width$}  {}", spec.name, spec.summary);
        }
    }

    let _ = writeln!(out);
    let _ = write!(
        out,
        "Run '{bin} <command> --help' or '{bin} help <command>' for command-specific usage."
    );
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn registry_has_unique_valid_entries() {
        let mut seen = HashSet::new();
        for spec in COMMANDS {
            assert!(!spec.name.is_empty());
            assert!(!spec.summary.is_empty());
            assert!(
                spec.usage.starts_with("Usage: sup "),
                "command {} usage should start with 'Usage: sup '",
                spec.name
            );
            assert!(
                spec.usage.contains(&format!("sup {}", spec.name)),
                "command {} usage should reference its command name",
                spec.name
            );
            assert!(
                seen.insert(spec.name),
                "duplicate command entry: {}",
                spec.name
            );
        }
    }

    #[test]
    fn wants_help_respects_double_dash_separator() {
        let to_vec = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(wants_help(&to_vec(&["--help"])));
        assert!(wants_help(&to_vec(&["-h"])));
        assert!(wants_help(&to_vec(&["set", "--help"])));
        assert!(wants_help(&to_vec(&["--help", "--", "arg"])));
        assert!(!wants_help(&to_vec(&["--", "--help"])));
        assert!(!wants_help(&to_vec(&["log", "--", "-h"])));
        assert!(!wants_help(&to_vec(&["--json"])));
    }
}
