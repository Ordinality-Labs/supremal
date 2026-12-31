//! Local forge server, stdio MCP, and background service state.

pub mod api;
pub mod claims;
pub mod git_http;
pub mod mcp;
pub mod packet;
pub mod service;
pub mod views;
pub mod web;
pub mod why;

pub use mcp::{
    BoundedText, ChangeDecisionItem, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, McpContext,
    READ_ONLY_TOOLS, SCHEMA, bound_text, dispatch_tool, dispatch_tool_with_context,
    handle_jsonrpc_line, handle_jsonrpc_line_with_context, serve_stdio, untrusted_json,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};
