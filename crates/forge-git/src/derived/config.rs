use std::collections::BTreeMap;

use forge_core::config::{
    DerivedFileFormat, DerivedFileOutput, format_validation_errors, is_safe_repo_path,
};
use forge_core::derived::DerivedFileConfig;

use super::format::Format;

pub(super) const CONFIG_PATH: &str = crate::config::CONFIG_PATH;

#[derive(Default)]
pub(super) struct Config {
    pub(super) files: DerivedFileConfig,
    pub(super) tools: BTreeMap<String, RuleTools>,
}

pub(super) struct RuleTools {
    pub(super) format: Format,
    pub(super) output: DerivedFileOutput,
    pub(super) check: Vec<String>,
    pub(super) generator: Option<Vec<String>>,
}

impl Config {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let parsed = crate::config::parse_config(bytes)
            .map_err(|errors| format_validation_errors(&errors))?;
        let files = parsed.derived_file_config();
        let mut tools = BTreeMap::new();
        for entry in parsed.derived_files {
            let format = match entry.format {
                DerivedFileFormat::Table => Format::Table,
                DerivedFileFormat::FileSizeRatchet => Format::FileSizeRatchet,
                DerivedFileFormat::Opaque => Format::Opaque,
            };
            tools.insert(
                entry.path,
                RuleTools {
                    format,
                    output: entry.output,
                    check: entry.check,
                    generator: entry.generate,
                },
            );
        }
        Ok(Self { files, tools })
    }
}

pub(super) fn is_config_path(path: &str) -> bool {
    is_safe_repo_path(path)
}
