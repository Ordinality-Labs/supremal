//! Shared `ordinality.forge.v1` JSON response envelope (Design §17, §18).
//!
//! Both `forge-cli` and `forge-server` (MCP) format responses through [`Envelope`]
//! so CLI and MCP outputs never diverge.

use core::fmt;

use crate::freshness::Freshness;

/// Current pre-release JSON envelope schema identifier.
pub const SCHEMA: &str = "ordinality.forge.v1";

/// Top-level `ordinality.forge.v1` JSON response envelope with five required keys:
/// `schema`, `command`, `ok`, `freshness`, and `data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub command: &'a str,
    pub ok: bool,
    pub freshness: Freshness,
    pub data_json: &'a str,
}

impl<'a> Envelope<'a> {
    pub const fn new(command: &'a str, ok: bool, freshness: Freshness, data_json: &'a str) -> Self {
        Self {
            command,
            ok,
            freshness,
            data_json,
        }
    }
}

impl fmt::Display for Envelope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            r#"{{"schema":"{SCHEMA}","command":"{}","ok":{},"freshness":{},"data":{}}}"#,
            self.command, self.ok, self.freshness, self.data_json,
        )
    }
}
