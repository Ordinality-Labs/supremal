//! Local Supremal server: read-only stdio MCP, claim sessions, loopback HTTP `/api/v1`,
//! embedded Preact web UI assets, embedded static views, and background service state.

pub mod api;
pub mod assets;
pub mod claims;
pub mod git_http;
pub mod http;
pub mod mcp;
pub mod packet;
pub mod service;
pub mod views;
pub mod web;
pub mod why;

pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, handle_jsonrpc_line, serve_stdio, untrusted_json,
};
pub use service::{
    CatchUpPlan, HOST_SYNC_BUDGET_MS, IDLE_MEMORY_BUDGET_BYTES, MAX_CONSECUTIVE_SLOW_RUNS,
    Notification, NotificationGate, NotifyKind, RegressionVerdict, ServiceCheckpoint,
    check_perf_regression,
};
