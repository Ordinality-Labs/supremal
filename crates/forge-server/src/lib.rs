//! Local forge server and read-only stdio MCP server.

pub mod mcp;

pub use mcp::{
    BoundedText, ChangeDecisionItem, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, McpContext,
    READ_ONLY_TOOLS, SCHEMA, bound_text, dispatch_tool, dispatch_tool_with_context,
    handle_jsonrpc_line, handle_jsonrpc_line_with_context, serve_stdio, untrusted_json,
};
