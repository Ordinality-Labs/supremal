//! Local forge server, shared read-side query facade, read-only stdio MCP server, and background service state.

pub mod mcp;
pub mod query;
pub mod service;

pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, dispatch_tool_with_store, handle_jsonrpc_line, handle_jsonrpc_line_with_store,
    serve_stdio, serve_stdio_with_store, untrusted_json,
};
pub use query::{
    ChangeDecision, DEFAULT_MAX_AGE_MS, NextQueryResult, QueryError, QueryOptions, WhyQueryResult,
    actor_str, next_step_str, query_next, query_why, unknown_missing_or_stale,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};
