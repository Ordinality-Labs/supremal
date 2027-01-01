//! Declarative command registry and structured help output for `sup`.

use crate::bootstrap::write_stdout_line;

pub struct CommandSpec {
    pub name: &'static str,
    pub group: &'static str,
    pub summary: &'static str,
    pub usage: &'static str,
    pub details: &'static str,
}

const GROUPS: &[&str] = &[
    "Setup & Status",
    "Rehearsal & Review",
    "Claims & Coordination",
    "Budgets & Runners",
    "Repositories & Mirrors",
    "Services & Accounts",
];

pub const COMMANDS: &[CommandSpec] = &[
    // Setup & Status
    CommandSpec {
        name: "init",
        group: "Setup & Status",
        summary: "Initialize local SQLite store and starter .supremal.json",
        usage: "sup init [--store PATH] [--json]",
        details: "Creates the SQLite store (resolved from --store, SUP_STORE_PATH, or .supremal/supremal.db) and writes a minimal .supremal.json at the Git repository root when absent. Existing files are never overwritten.",
    },
    CommandSpec {
        name: "doctor",
        group: "Setup & Status",
        summary: "Check local store, repository config, storage roles, and backups",
        usage: "sup doctor [--store PATH] [--json]",
        details: "Inspects store initialization, .supremal.json presence, queue pause warnings, storage configuration, and backup restore status.",
    },
    CommandSpec {
        name: "trunk",
        group: "Setup & Status",
        summary: "Show trunk health and host gate status",
        usage: "sup trunk [--fail-on broken] [--json]",
        details: "Reports current trunk health and exits 1 when --fail-on broken is set and trunk is broken.",
    },
    CommandSpec {
        name: "next",
        group: "Setup & Status",
        summary: "Show next steps for open changes or local queue guidance",
        usage: "sup next [--limit N] [--head REV ...] [--repo PATH] [--store PATH] [--json]",
        details: "Without --head, lists open change next steps. With --head, evaluates local queue order in Git.",
    },
    CommandSpec {
        name: "why",
        group: "Setup & Status",
        summary: "Explain why a change is waiting, blocked, or failing",
        usage: "sup why <change> [--events PATH] [--html PATH] [--json]",
        details: "Explains a change from a local JSONL or gzip-compressed JSONL event replay (--events) or current state.",
    },
    CommandSpec {
        name: "incident",
        group: "Setup & Status",
        summary: "List open trunk or batch incidents",
        usage: "sup incident [--json]",
        details: "Displays currently open incidents.",
    },
    CommandSpec {
        name: "report",
        group: "Setup & Status",
        summary: "Print landing and wait-time reports",
        usage: "sup report landing [--json]",
        details: "Reports landing counts and waiting breakdown with explicit caveats and data limits.",
    },
    // Rehearsal & Review
    CommandSpec {
        name: "rehearse",
        group: "Rehearsal & Review",
        summary: "Trial-merge open branch heads against trunk and each other",
        usage: "sup rehearse [--repo PATH] [--trunk REV] [--head REV ...] [--include-remotes] [--remote NAME] [--store PATH] [--landing-order] [--max-heads N] [--timeout-secs N] [--input FILE] [--json]",
        details: "By default discovers unmerged local branches in refs/heads/. Pass --include-remotes (and optionally --remote NAME) to include remote-tracking branches. Legacy --db is accepted as an alias for --store.",
    },
    CommandSpec {
        name: "suggest",
        group: "Rehearsal & Review",
        summary: "Suggest a landing order from a rehearsal snapshot",
        usage: "sup suggest order [--input FILE] [--json]",
        details: "Provides read-only landing order advice from a local rehearsal snapshot.",
    },
    CommandSpec {
        name: "diff",
        group: "Rehearsal & Review",
        summary: "Compare revisions with derived-file and since-last-review awareness",
        usage: "sup diff --repo PATH --base REV --head REV [--since-base REV --since-head REV] [--mode unified|split] [--json]",
        details: "Computes unified or split diffs between Git revisions, honoring .supremal.json derived file rules.",
    },
    CommandSpec {
        name: "packet",
        group: "Rehearsal & Review",
        summary: "Build a bounded, redacted repair packet for a change or incident",
        usage: "sup packet <change|incident:ID> [--input FILE] [--max-log-bytes N] [--json]",
        details: "Returns read-only repair guidance with redacted logs and bounded context.",
    },
    CommandSpec {
        name: "refresh",
        group: "Rehearsal & Review",
        summary: "Prepare a read-only branch refresh decision with derived-file checks",
        usage: "sup refresh <REPO> <DATA_DIR> <TRUNK> <HEAD> <near|waiting> <no-incident|incident-open>",
        details: "Positional arguments: repository path, data directory, trunk revision, head revision, queue proximity (near|waiting), and incident state (no-incident|incident-open).",
    },
    CommandSpec {
        name: "classify",
        group: "Rehearsal & Review",
        summary: "Classify check failures and detect flaky tests",
        usage: "sup classify --input FILE [--json]",
        details: "Distinguishes code/test failures, infrastructure failures, quota exhaustion, and flaky tests. Use --input - for stdin.",
    },
    CommandSpec {
        name: "reproduce",
        group: "Rehearsal & Review",
        summary: "Prepare or run a recorded CI failure locally in a container",
        usage: "sup reproduce <JOB> --input FILE --repo PATH --image IMAGE [--run] [--json]",
        details: "Prepares the recorded tree and environment differences; add --run to execute inside a fresh container.",
    },
    CommandSpec {
        name: "reviews",
        group: "Rehearsal & Review",
        summary: "Manage local review queue items and drafts",
        usage: "sup reviews <command> [--store PATH] [--json]",
        details: "Inspects and updates review queue items stored in the local SQLite database.",
    },
    CommandSpec {
        name: "route-sim",
        group: "Rehearsal & Review",
        summary: "Simulate check and job routing decisions",
        usage: "sup route-sim <args>",
        details: "Evaluates job routing policy decisions locally.",
    },
    // Claims & Coordination
    CommandSpec {
        name: "claim",
        group: "Claims & Coordination",
        summary: "Acquire a work claim for a change or incident",
        usage: "sup claim --actor NAME --delegation-id ID --scope SCOPE --repository REPO --target TARGET --ttl-ms MS [--store PATH] [--json]",
        details: "Coordinates work across agents and humans in the shared SQLite store.",
    },
    CommandSpec {
        name: "claims",
        group: "Claims & Coordination",
        summary: "List active claims in the local store",
        usage: "sup claims [--store PATH] [--json]",
        details: "Shows active claims without modifying state.",
    },
    CommandSpec {
        name: "delegate",
        group: "Claims & Coordination",
        summary: "Grant a scoped delegation to an agent",
        usage: "sup delegate --human NAME --agent NAME --delegation-id ID --scope SCOPE --repository REPO --target TARGET --ttl-ms MS --max-attempts N [--store PATH] [--json]",
        details: "Authorizes an agent to claim bounded repair attempts.",
    },
    CommandSpec {
        name: "heartbeat",
        group: "Claims & Coordination",
        summary: "Extend an active claim lease",
        usage: "sup heartbeat (--actor NAME | --human NAME) --claim-id ID --ttl-ms MS [--store PATH] [--json]",
        details: "Renews an active claim without consuming an extra attempt.",
    },
    CommandSpec {
        name: "release",
        group: "Claims & Coordination",
        summary: "Release an active claim",
        usage: "sup release (--actor NAME | --human NAME) --claim-id ID [--store PATH] [--json]",
        details: "Releases an active claim before expiry.",
    },
    CommandSpec {
        name: "takeover",
        group: "Claims & Coordination",
        summary: "Take over an active claim as a human operator",
        usage: "sup takeover --human NAME --claim-id ID --ttl-ms MS [--store PATH] [--json]",
        details: "Transfers an active claim to a human operator.",
    },
    CommandSpec {
        name: "mcp",
        group: "Claims & Coordination",
        summary: "Serve claim and why tools over MCP stdio",
        usage: "sup mcp (--actor NAME | --human NAME) [--events PATH] [--store PATH]",
        details: "Runs an MCP JSON-RPC stdio server bound to the specified actor or human identity.",
    },
    CommandSpec {
        name: "stop",
        group: "Claims & Coordination",
        summary: "Emergency stop for all local automation",
        usage: "sup stop [--reason TEXT] [--store PATH] [--json]",
        details: "Revokes active grants/claims and records an emergency stop in the local SQLite store.",
    },
    CommandSpec {
        name: "resume",
        group: "Claims & Coordination",
        summary: "Interactively re-enable local automation after a stop",
        usage: "sup resume [--store PATH]",
        details: "Requires interactive confirmation on a terminal; previously revoked grants and claims are not restored.",
    },
    // Budgets & Runners
    CommandSpec {
        name: "budget",
        group: "Budgets & Runners",
        summary: "Set limits, record credits, and reserve/settle job budgets",
        usage: "sup budget <set|list|credit|reserve|status|approve|deny|cancel|settle> [--store PATH] [--json]",
        details: "Local spending admission ledger in integer USD microdollars and minutes.",
    },
    CommandSpec {
        name: "result",
        group: "Budgets & Runners",
        summary: "Explain CI result applicability and manage reuse policies",
        usage: "sup result <explain|declare-inputs|reuse-policy|reuse-log> [--store PATH] [--json]",
        details: "Evaluates whether recorded CI results apply to candidate trees and tracks reuse logs.",
    },
    CommandSpec {
        name: "runner",
        group: "Budgets & Runners",
        summary: "Register runners, lease jobs, and report runner outcomes",
        usage: "sup runner <register|approve|drain|revoke|list|enqueue|lease|renew|log|result|status|report> [--store PATH] [--json]",
        details: "Manages local runner lifecycle, job leases, and result reporting.",
    },
    // Repositories & Mirrors
    CommandSpec {
        name: "repo",
        group: "Repositories & Mirrors",
        summary: "Manage tracked repositories in the local store",
        usage: "sup repo <command> [--store PATH] [--json]",
        details: "Creates and inspects repository records in the local SQLite store.",
    },
    CommandSpec {
        name: "browse",
        group: "Repositories & Mirrors",
        summary: "Browse committed Git trees, files, history, and blame",
        usage: "sup browse <tree|file|history|blame> --repo PATH --rev REV [--json]",
        details: "Performs bounded, read-only object reads without modifying any checkout.",
    },
    CommandSpec {
        name: "mirror",
        group: "Repositories & Mirrors",
        summary: "Manage isolated bare Git mirrors",
        usage: "sup mirror <command> [--store PATH] [--json]",
        details: "Configures and synchronizes managed bare Git mirrors.",
    },
    CommandSpec {
        name: "fixture",
        group: "Repositories & Mirrors",
        summary: "Record and clean offline event fixtures",
        usage: "sup fixture <clean|record> <args>",
        details: "Cleans or records GitHub/Mergify event fixtures for offline replay.",
    },
    // Services & Accounts
    CommandSpec {
        name: "serve",
        group: "Services & Accounts",
        summary: "Run the local Supremal HTTP API or Git HTTP server",
        usage: "sup serve [--bind ADDR] [--store PATH] [--actor NAME --account NAME] [--json] | sup serve --git --repos-dir PATH ...",
        details: "Starts the local loopback API server (legacy --db is accepted as an alias for --store) or serves bare Git repositories with --git.",
    },
    CommandSpec {
        name: "ui",
        group: "Services & Accounts",
        summary: "Launch the local Supremal web UI",
        usage: "sup ui [--port PORT] [--input FILE] [--store PATH] [--json]",
        details: "Serves the local web interface backed by the SQLite store or snapshot input.",
    },
    CommandSpec {
        name: "auth",
        group: "Services & Accounts",
        summary: "Sign in directly with OAuth and manage credentials",
        usage: "sup auth <login|status|logout> [--store PATH] ...",
        details: "Manages direct OAuth sign-ins for GitHub, GitLab, and Forgejo using the OS credential store.",
    },
    CommandSpec {
        name: "profile",
        group: "Services & Accounts",
        summary: "Isolate remote accounts and repository caches per profile",
        usage: "sup profile <NAME> <connect|bind|fetch|open|search|suggest|disconnect|gh-config> ...",
        details: "Keeps separate account credentials and caches under SUP_DATA_DIR (default .supremal).",
    },
    CommandSpec {
        name: "export",
        group: "Services & Accounts",
        summary: "Export local Supremal data into a portable bundle",
        usage: "sup export --output DIR [--data-dir DIR] [--store PATH] [--json]",
        details: "Exports database records, files, and git metadata without secrets. Legacy --db is accepted as an alias for --store.",
    },
    CommandSpec {
        name: "restore",
        group: "Services & Accounts",
        summary: "Verify or restore a Supremal export bundle",
        usage: "sup restore --bundle DIR (--target DIR | --verify-only) [--json]",
        details: "Validates bundle checksums and restores data into a target directory.",
    },
    CommandSpec {
        name: "backup",
        group: "Services & Accounts",
        summary: "Schedule, run, inspect, and test-restore local backups",
        usage: "sup backup <schedule|run|test-restore|status> [--data-dir DIR] [--store PATH] [--json]",
        details: "Manages recurring local backups and restore verification.",
    },
];

pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

pub fn print_top_level_help(bin_name: &str) {
    write_stdout_line(&format!(
        "Supremal ({bin_name}) — local-first software forge"
    ));
    write_stdout_line("");
    write_stdout_line("Usage:");
    write_stdout_line(&format!("  {bin_name} <command> [options]"));
    write_stdout_line(&format!("  {bin_name} --version [--json]"));
    write_stdout_line(&format!("  {bin_name} --help | -h | help [command]"));
    write_stdout_line("");
    write_stdout_line("Store resolution:");
    write_stdout_line(
        "  Store-backed commands check --store (or legacy --db), then SUP_STORE_PATH, then .supremal/supremal.db.",
    );

    for group in GROUPS {
        write_stdout_line("");
        write_stdout_line(&format!("{group}:"));
        for cmd in COMMANDS.iter().filter(|cmd| cmd.group == *group) {
            write_stdout_line(&format!("  {:<12} {}", cmd.name, cmd.summary));
        }
    }

    write_stdout_line("");
    write_stdout_line(&format!(
        "Run `{bin_name} <command> --help` for command-specific usage."
    ));
}

pub fn print_command_help(spec: &CommandSpec) {
    write_stdout_line(&format!("{} — {}", spec.name, spec.summary));
    write_stdout_line("");
    write_stdout_line("Usage:");
    write_stdout_line(&format!("  {}", spec.usage));
    if !spec.details.is_empty() {
        write_stdout_line("");
        write_stdout_line(spec.details);
    }
}
