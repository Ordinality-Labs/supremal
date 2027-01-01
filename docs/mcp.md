# MCP setup for agents (ORD-17)

Supremal exposes a stdio MCP server. By default (`sup mcp`), it runs in **read-only** mode with five tools:

- `forge_trunk` — trunk health (`working`, `broken`, or `unknown`) and host gate status.
- `forge_next` — next step for open changes.
- `forge_why` — why one change has not landed (uses host-configured `--events PATH` replay when supplied).
- `forge_packet` (v1) — bounded repair packet with untrusted repository/PR/log text isolated.
- `forge_rehearse` — read-only A0 conflict-graph landing order, derived-file rules, and combine advice.

No tool in read-only mode can modify a host, push branches, or claim work.

## Claim session tools

Launch `sup mcp --actor <name>` (agent) or `sup mcp --human <name>` (human operator) to bind a session identity at startup and expose claim coordination tools alongside the read-only tools:

- `forge_claim` — reserve delegated work (`scope`, `repository`, `target`, `delegation_id`, `ttl_ms`).
- `forge_heartbeat` — renew an active claim owned by the session actor (`claim_id`, `ttl_ms`).
- `forge_release` — release an active claim owned by the session actor (`claim_id`).
- `forge_claims` — list active claims.
- `forge_takeover` — replace the owner of an active claim (`claim_id`, `ttl_ms`; human sessions only).

Actor identity and role are bound by the host at launch and cannot be supplied via MCP tool arguments.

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

## Response and error envelope (`ordinality.forge.v1`)

Every tool returns the same `ordinality.forge.v1` JSON envelope as the CLI.

On failure, `tools/call` sets `"isError": true` and returns a valid `ordinality.forge.v1` JSON envelope with `"ok": false`:

```json
{
  "schema": "ordinality.forge.v1",
  "command": "claim",
  "ok": false,
  "data": {
    "reason_code": "incident_attempt_limit",
    "cause": "This incident has reached the maximum automatic repair attempts.",
    "source": "claim_policy",
    "observed_at_ms": 1735689600000,
    "next_step": "Escalate to a human operator for a decision before attempting another repair.",
    "decision_required": true
  }
}
```

Every refusal `data` object includes:

- `reason_code` — stable machine-readable refusal identifier (for example, `tool_disallowed`, `unknown_tool`, `invalid_packet_input`, `revision_replaced`, `sensitive_reproduction_data`, `schema_too_new`, `writer_locked`, or a claim refusal code).
- `cause` — human-readable, secret-redacted description of the refusal.
- `source` — originating subsystem (`mcp_server`, `packet_validator`, `claim_validator`, `claim_policy`, or `forge_store`).
- `observed_at_ms` — Unix timestamp in milliseconds (`i64`) when the refusal was produced.
- `next_step` — one concrete actionable step to resolve or escalate the refusal.

Tool-specific diagnostic fields are preserved alongside these fields when applicable (such as `decision_required` on claim refusals, `requested`/`current` on `revision_replaced`, `found_schema_version`/`supported_schema_version` on `schema_too_new`, and `lock_path` on `writer_locked`).

## JSON-RPC protocol errors (`error.data`)

Protocol-level JSON-RPC 2.0 errors (`-32601` method not found and `-32700` parse error) include a structured `error.data` object carrying the same diagnostic fields (`reason_code`, `cause`, `source`, `observed_at_ms`, and `next_step`). For `-32700`, `cause` preserves the underlying JSON parser error detail.

## Security notes

- All text originating from repositories, PR bodies, branch names, or job logs is wrapped with `"trust": "untrusted"` and `"source": "..."` inside `untrusted_context`.
- Output text is bounded (`MAX_TEXT_BYTES = 4096`) and sets `"truncated": true` whenever content is cut.
- Every tool returns the same `ordinality.forge.v1` envelope as the CLI.
