//! Local forge server and read-only stdio MCP server.

pub mod mcp;

pub use mcp::{
    BoundedText, MAX_TEXT_BYTES, MCP_PROTOCOL_VERSION, READ_ONLY_TOOLS, SCHEMA, bound_text,
    dispatch_tool, handle_jsonrpc_line, serve_stdio, untrusted_json,
};
