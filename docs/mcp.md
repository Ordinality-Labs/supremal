# MCP setup for agents (ORD-17)

Supremal exposes a **read-only** stdio MCP server with five tools:

- `forge_trunk` — trunk health (`working`, `broken`, or `unknown`) and host gate status.
- `forge_next` — next step for open changes.
- `forge_why` — why one change has not landed.
- `forge_packet` (v1) — bounded packet with untrusted repository/PR/log text isolated.
- `forge_rehearse` — deterministic conflict-graph landing order, derived-file rule pointers, and same-agent combining suggestions with untrusted IDs and paths isolated.

No tool in F1 can modify a host, push branches, or claim work.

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

## Security notes

- All text originating from repositories, PR bodies, branch names, or job logs is wrapped with `"trust": "untrusted"` and `"source": "..."` inside `untrusted_context`.
- Output text is bounded (`MAX_TEXT_BYTES = 4096`) and sets `"truncated": true` whenever content is cut.
- Every tool returns the same `ordinality.forge.v1` envelope as the CLI.
