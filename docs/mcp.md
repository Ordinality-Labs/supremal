# MCP setup for agents (ORD-17)

Supremal exposes a **read-only** stdio MCP server by default with five tools:

- `forge_trunk` — trunk health (`working`, `broken`, or `unknown`) and host gate status.
- `forge_next` — next step for open changes.
- `forge_why` — why one change has not landed.
- `forge_packet` (v1) — bounded packet with untrusted repository/PR/log text isolated.
- `forge_rehearse` — advisory, deterministic conflict-graph landing order, derived-file rule pointers, and same-agent combining suggestions with untrusted IDs and paths isolated.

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

To replay recorded events for `forge_why` while staying in read-only mode, pass `--events <path>`:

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

Passing `--store <path>` without `--actor` or `--human` is rejected with exit code 64.

## Security notes

- All text originating from repositories, PR bodies, branch names, or job logs is wrapped with `"trust": "untrusted"` and `"source": "..."` inside `untrusted_context`.
- Output text is bounded (`MAX_TEXT_BYTES = 4096`) and sets `"truncated": true` whenever content is cut.
- Every tool returns the same `ordinality.forge.v1` envelope as the CLI.
