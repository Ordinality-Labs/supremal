//! Local forge server, stdio MCP, and background service state.

pub mod api;
pub mod claims;
pub mod git_http;
pub mod hosted_repo;
pub mod mcp;
pub mod packet;
pub mod service;
pub mod views;
pub mod web;
pub mod why;

pub use forge_store::untrusted::{
    extract_untrusted_str, untrusted_opt, untrusted_value, untrusted_value_with_limit,
};
pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, handle_jsonrpc_line, serve_stdio, untrusted_json,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};
