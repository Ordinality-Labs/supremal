# MCP setup for agents (ORD-17)

Supremal exposes a **read-only** stdio MCP server by default with five tools:

- `forge_trunk` — trunk health (`working`, `broken`, or `unknown`) and host gate status.
- `forge_next` — next step for open changes.
- `forge_why` — why one change has not landed.
- `forge_packet` (v1) — bounded packet with untrusted repository/PR/log text isolated.
- `forge_rehearse` — advisory conflict-graph landing order, derived-file rules, and combining suggestions.

In default read-only mode, `sup mcp` requires no identity flags, does not open or create a SQLite database, and exposes no claim or mutation tools.

## Configuration

Add the following stdio server entry to your agent's MCP config (e.g., Claude Code, Codex, or Antigravity):

```json
{
  "mcpServers": {
    "supremal": {
      "command": "sup",
      "args": ["mcp"]
    }
  }
}
```

To replay recorded events for `forge_trunk`, `forge_next`, and `forge_why` while staying in read-only mode, pass `--events <path>`:

```json
{
  "mcpServers": {
    "supremal": {
      "command": "sup",
      "args": ["mcp", "--events", "/path/to/events.jsonl"]
    }
  }
}
```

## Data sources for `forge_trunk` and `forge_next`

- When `--events <path>` is loaded, `forge_trunk` reads the latest trunk (`main`) event from `WhyReplay` and `forge_next` evaluates open (unlanded) changes from `WhyReplay`.
- In actor-bound mode (`--actor` or `--human`), `forge_trunk` and `forge_next` also read derived views (`view_verdicts`, `view_checks`, `view_incidents`, `view_changes`, and `view_landings`) from the opened SQLite store when replay data does not already supply trunk state or additional open changes.
- `forge_trunk` and `forge_next` return `ok: true` with `"reason": "no_observations"` only when neither replay data nor store records contain observations. When observations exist without trunk verdicts or without open changes, they report `"no_trunk_observations"` or `"no_open_changes"` instead.
- `forge_why` requires a non-blank `change` string and returns `isError: true` with `"reason_code": "invalid_arguments"` when `change` is missing or blank.

## Actor-bound claim mode (opt-in)

To enable claim tools (`forge_claim`, `forge_heartbeat`, `forge_release`, `forge_claims`, and `forge_takeover`), explicitly bind a session identity with `--actor <name>` (agent) or `--human <name>` (human). Actor-bound mode opens the SQLite claim store (default `.supremal/supremal.db`, or `--store <path>`) and also accepts `--events <path>`:

```json
{
  "mcpServers": {
    "supremal": {
      "command": "sup",
      "args": ["mcp", "--actor", "agent-1", "--store", ".supremal/supremal.db"]
    }
  }
}
```

## Startup errors

- Invalid flag combinations (such as passing `--store <path>` without `--actor` or `--human`, or omitting a required flag value) exit with code `64` and print a structured JSON error to stderr containing `reason_code: "invalid_arguments"`, `message`, and a usage `hint`.
- Unreadable or invalid `--events` files, inaccessible or incompatible `--store` databases, and stdio I/O errors exit with code `74` and print a structured JSON error to stderr containing `reason_code: "store_error"`, the failing `path` (when applicable), the sanitized `cause`, and a `hint`.
- All startup error paths, causes, and messages are scrubbed through `redact_secrets` before output.

## Security notes

- All text originating from repositories, PR bodies, branch names, or job logs is wrapped with `"trust": "untrusted"` and `"source": "..."` inside `untrusted_context`.
- Output text is bounded (`MAX_TEXT_BYTES = 4096`) and sets `"truncated": true` whenever content is cut.
- Every tool returns the same `ordinality.forge.v1` envelope as the CLI.
