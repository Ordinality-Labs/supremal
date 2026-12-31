//! Isolated trunk check evaluation and repair candidate orchestration (Design §4, §20).
//!
//! Parses `[[trunk_check]]` definitions exclusively from the last trusted trunk
//! commit, runs `{tool}` (trusted trunk worktree) against `{tree}` (plain,
//! read-only exported files) with stripped credentials and resource limits,
//! maps worker outcomes into `forge_core::trunk::EvaluationRun` -> `judge_check`,
//! and orchestrates newest-first repair search capped at `MAX_REPAIR_CANDIDATES`
//! via `forge_core::culprit::find_repair`.

pub mod config;
pub mod repair;
pub mod worker;

use std::fmt;

use forge_git::GitError;

pub use config::{
    DEFAULT_CONFIG_PATHS, DEFAULT_TIMEOUT, TrunkCheckConfig, load_trunk_checks_from_commit,
    parse_duration, parse_trunk_checks_toml,
};
pub use repair::{
    CandidateEvaluation, OpenChange, RepairOutcomeSummary, RepairSearchReport,
    TrunkCheckEvaluation, TrunkEvaluationReport, evaluate_trunk_checks, find_repair_for_check,
};
pub use worker::{
    DEFAULT_MEMORY_LIMIT_BYTES, EvalPolicy, SandboxBackend, WorkerOutcome, execute_check_isolated,
    judge_worker_outcome,
};

/// Errors returned by `forge-eval` configuration parsing or Git orchestration.
#[derive(Debug)]
pub enum EvalError {
    /// Failed to parse `[[trunk_check]]` TOML configuration.
    Config(String),
    /// Underlying Git mirror, worktree, or scratch-export error.
    Git(GitError),
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "invalid trunk_check configuration: {msg}"),
            Self::Git(err) => write!(f, "git evaluation error: {err}"),
        }
    }
}

impl std::error::Error for EvalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Git(err) => Some(err),
            Self::Config(_) => None,
        }
    }
}

impl From<GitError> for EvalError {
    fn from(err: GitError) -> Self {
        Self::Git(err)
    }
}
