//! Read-only static GitHub Actions workflow parser, branch ruleset parser, and
//! historical skipped check-run correlator.
//!
//! Workflow YAML files and host check metadata are treated strictly as untrusted
//! data. This module never executes workflow `run:` blocks or mutates host state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

use serde_json::Value;

use crate::model::CheckEntry;

/// Maximum workflow YAML file size parsed by the static analyzer (4 MiB).
pub const MAX_WORKFLOW_BYTES: usize = 4 * 1024 * 1024;

/// Failure conclusions treated as explicit check failures.
const FAILURE_CONCLUSIONS: [&str; 4] =
    ["FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE"];

/// GitHub Actions workflow trigger kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerKind {
    Push,
    PullRequest,
    MergeGroup,
    WorkflowCall,
    WorkflowDispatch,
    Schedule,
    Other(String),
}

impl TriggerKind {
    fn parse(raw: &str) -> Self {
        match raw {
            "push" => Self::Push,
            "pull_request" | "pull_request_target" => Self::PullRequest,
            "merge_group" => Self::MergeGroup,
            "workflow_call" => Self::WorkflowCall,
            "workflow_dispatch" => Self::WorkflowDispatch,
            "schedule" => Self::Schedule,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// Declarative trigger configuration extracted from a workflow's `on:` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowTrigger {
    pub kind: TriggerKind,
    pub branches: Vec<String>,
    pub branches_ignore: Vec<String>,
    pub paths: Vec<String>,
    pub paths_ignore: Vec<String>,
}

impl WorkflowTrigger {
    fn new(kind: TriggerKind) -> Self {
        Self {
            kind,
            branches: Vec::new(),
            branches_ignore: Vec::new(),
            paths: Vec::new(),
            paths_ignore: Vec::new(),
        }
    }

    /// Returns true if this trigger applies to `branch` (e.g. `"main"`).
    pub fn matches_branch(&self, branch: &str) -> bool {
        if self
            .branches_ignore
            .iter()
            .any(|pattern| branch_pattern_matches(pattern, branch))
        {
            return false;
        }
        if self.branches.is_empty() {
            return true;
        }
        self.branches
            .iter()
            .any(|pattern| branch_pattern_matches(pattern, branch))
    }
}

/// Job definition extracted statically from a workflow's `jobs:` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJob {
    pub id: String,
    pub name: Option<String>,
    pub needs: Vec<String>,
    pub if_condition: Option<String>,
    pub outputs: Vec<String>,
    pub uses_reusable: Option<String>,
}

impl ParsedJob {
    /// Display name reported by GitHub Checks (`name:` if present, otherwise job ID).
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }

    /// Returns true when the job has a job-level `if:` condition that can skip it
    /// (excluding unconditional guards like `always()`, `success()`, or `true`).
    pub fn has_skippable_condition(&self) -> bool {
        let Some(cond) = self.if_condition.as_deref() else {
            return false;
        };
        let normalized = strip_expression_wrapper(cond).trim();
        if normalized.is_empty() {
            return false;
        }
        let lower = normalized.to_ascii_lowercase();
        !matches!(
            lower.as_str(),
            "always()" | "success()" | "true" | "!cancelled()"
        )
    }

    /// Returns true when the job's `if:` condition explicitly overrides
    /// default upstream `needs` skip propagation (such as `always()` or `!cancelled()`).
    pub fn overrides_upstream_skip(&self) -> bool {
        let Some(cond) = self.if_condition.as_deref() else {
            return false;
        };
        let lower = strip_expression_wrapper(cond).trim().to_ascii_lowercase();
        lower.contains("always()") || lower == "!cancelled()"
    }

    /// Extract upstream job IDs referenced via `needs.<job>.outputs.*` in `if:`.
    pub fn referenced_gate_jobs(&self) -> Vec<String> {
        let Some(cond) = self.if_condition.as_deref() else {
            return Vec::new();
        };
        let mut jobs = BTreeSet::new();
        let mut rest = cond;
        while let Some(idx) = rest.find("needs.") {
            let after = &rest[idx + "needs.".len()..];
            let job_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if job_len > 0 {
                let job = &after[..job_len];
                if after[job_len..].starts_with(".outputs.") {
                    jobs.insert(job.to_owned());
                }
            }
            rest = &after[job_len..];
        }
        jobs.into_iter().collect()
    }
}

/// An inherited skip condition propagated from an upstream `needs` dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedSkipCondition {
    pub upstream_job_id: String,
    pub condition: String,
}

/// Static representation of one GitHub Actions workflow file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWorkflow {
    pub file: String,
    pub name: Option<String>,
    pub triggers: Vec<WorkflowTrigger>,
    pub jobs: Vec<ParsedJob>,
    pub modified_at_ms: Option<i64>,
}

impl ParsedWorkflow {
    /// Returns true if this workflow triggers on pushes to `trunk_branch`.
    pub fn runs_on_trunk_push(&self, trunk_branch: &str) -> bool {
        self.triggers
            .iter()
            .any(|t| t.kind == TriggerKind::Push && t.matches_branch(trunk_branch))
    }

    /// Returns true if this workflow triggers on landing batches (`pull_request` or `merge_group`).
    pub fn runs_on_landing_batch(&self, trunk_branch: &str) -> bool {
        self.triggers.iter().any(|t| {
            matches!(t.kind, TriggerKind::PullRequest | TriggerKind::MergeGroup)
                && t.matches_branch(trunk_branch)
        })
    }

    /// Collect `(paths, paths_ignore)` filters from trunk `push` triggers.
    pub fn push_path_filters(&self, trunk_branch: &str) -> (Vec<String>, Vec<String>) {
        let mut paths = Vec::new();
        let mut paths_ignore = Vec::new();
        for trigger in &self.triggers {
            if trigger.kind == TriggerKind::Push && trigger.matches_branch(trunk_branch) {
                paths.extend(trigger.paths.iter().cloned());
                paths_ignore.extend(trigger.paths_ignore.iter().cloned());
            }
        }
        (paths, paths_ignore)
    }

    /// Collect `(paths, paths_ignore)` filters from `pull_request` / `merge_group` triggers.
    pub fn batch_path_filters(&self, trunk_branch: &str) -> (Vec<String>, Vec<String>) {
        let mut paths = Vec::new();
        let mut paths_ignore = Vec::new();
        for trigger in &self.triggers {
            if matches!(
                trigger.kind,
                TriggerKind::PullRequest | TriggerKind::MergeGroup
            ) && trigger.matches_branch(trunk_branch)
            {
                paths.extend(trigger.paths.iter().cloned());
                paths_ignore.extend(trigger.paths_ignore.iter().cloned());
            }
        }
        (paths, paths_ignore)
    }

    /// Job IDs that act purely as upstream gate/scope producers (declare `outputs:`
    /// referenced by other jobs' `needs.<id>.outputs.*` and have no skip condition).
    pub fn pure_gate_job_ids(&self) -> BTreeSet<String> {
        let mut referenced = BTreeSet::new();
        for job in &self.jobs {
            for gate in job.referenced_gate_jobs() {
                referenced.insert(gate);
            }
        }
        self.jobs
            .iter()
            .filter(|job| {
                !job.outputs.is_empty()
                    && !job.has_skippable_condition()
                    && referenced.contains(&job.id)
            })
            .map(|job| job.id.clone())
            .collect()
    }

    /// Transitively collect skippable `if:` conditions from upstream `needs`
    /// dependencies of `job_id`, with cycle protection.
    ///
    /// Returns an empty list if `job_id` is unknown, has no `needs`, or
    /// explicitly overrides upstream skip propagation (e.g. `if: always()`).
    pub fn inherited_skip_conditions(&self, job_id: &str) -> Vec<InheritedSkipCondition> {
        let jobs_by_id: BTreeMap<&str, &ParsedJob> =
            self.jobs.iter().map(|job| (job.id.as_str(), job)).collect();
        let Some(start_job) = jobs_by_id.get(job_id) else {
            return Vec::new();
        };
        if start_job.overrides_upstream_skip() {
            return Vec::new();
        }

        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(start_job.id.as_str());

        let mut stack: Vec<&str> = start_job.needs.iter().map(String::as_str).collect();
        let mut inherited = Vec::new();
        let mut seen_conditions: BTreeSet<(String, String)> = BTreeSet::new();

        while let Some(upstream_id) = stack.pop() {
            if !visited.insert(upstream_id) {
                continue;
            }
            let Some(upstream) = jobs_by_id.get(upstream_id) else {
                continue;
            };
            if upstream.has_skippable_condition()
                && let Some(cond) = &upstream.if_condition
            {
                let key = (upstream.id.clone(), cond.clone());
                if seen_conditions.insert(key) {
                    inherited.push(InheritedSkipCondition {
                        upstream_job_id: upstream.id.clone(),
                        condition: cond.clone(),
                    });
                }
            }
            // Stop propagating further upstream past a job that overrides
            // upstream skips (e.g. `if: always()`).
            if !upstream.overrides_upstream_skip() {
                for next_need in &upstream.needs {
                    stack.push(next_need.as_str());
                }
            }
        }

        inherited.sort_by(|a, b| {
            a.upstream_job_id
                .cmp(&b.upstream_job_id)
                .then_with(|| a.condition.cmp(&b.condition))
        });
        inherited
    }
}

/// Scan `<repo_root>/.github/workflows` for `.yml` and `.yaml` files and parse
/// them statically without executing any scripts.
pub fn scan_workflows_dir(repo_root: &Path) -> io::Result<Vec<ParsedWorkflow>> {
    let workflows_dir = repo_root.join(".github").join("workflows");
    if !workflows_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<_> = fs::read_dir(&workflows_dir)?
        .filter_map(Result::ok)
        .filter(|entry| {
            let path = entry.path();
            path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("yml" | "yaml")
                )
        })
        .collect();
    entries.sort_by_key(|entry| entry.file_name());

    let mut workflows = Vec::new();
    for entry in entries {
        let path = entry.path();
        let metadata = match entry.metadata() {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if metadata.len() as usize > MAX_WORKFLOW_BYTES {
            continue;
        }
        let modified_at_ms = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .and_then(|dur| i64::try_from(dur.as_millis()).ok());
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let rel_name = format!(".github/workflows/{}", entry.file_name().to_string_lossy());
        workflows.push(parse_workflow_yaml(&rel_name, &content, modified_at_ms));
    }
    Ok(workflows)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopSection {
    None,
    On,
    Jobs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriggerListField {
    Branches,
    BranchesIgnore,
    Paths,
    PathsIgnore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobSubSection {
    None,
    Needs,
    Outputs,
    Steps,
    Ignored,
}

/// Statically parse a GitHub Actions workflow YAML document.
///
/// Treats all content as untrusted data and ignores `steps:` / `run:` bodies.
pub fn parse_workflow_yaml(
    file_name: &str,
    content: &str,
    modified_at_ms: Option<i64>,
) -> ParsedWorkflow {
    let mut workflow = ParsedWorkflow {
        file: file_name.to_owned(),
        name: None,
        triggers: Vec::new(),
        jobs: Vec::new(),
        modified_at_ms,
    };

    let mut section = TopSection::None;
    let mut trigger_indent: Option<usize> = None;
    let mut trigger_list_field: Option<(usize, TriggerListField)> = None;

    let mut job_indent: Option<usize> = None;
    let mut job_prop_indent: Option<usize> = None;
    let mut job_sub = JobSubSection::None;
    let mut job_sub_indent: usize = 0;

    // Track multiline block scalar for job-level `if: |` or `if: >-`.
    let mut multiline_if_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed_start = line.trim_start_matches(' ');
        let indent = line.len() - trimmed_start.len();

        // Skip blank lines and comment-only lines (unless inside a multiline `if:`).
        if trimmed_start.is_empty() {
            continue;
        }
        if let Some(base_indent) = multiline_if_indent {
            if indent > base_indent {
                if let Some(job) = workflow.jobs.last_mut() {
                    let piece = trimmed_start.trim();
                    if !piece.is_empty() {
                        match job.if_condition.as_mut() {
                            Some(existing) if !existing.is_empty() => {
                                existing.push(' ');
                                existing.push_str(piece);
                            }
                            Some(existing) => existing.push_str(piece),
                            None => job.if_condition = Some(piece.to_owned()),
                        }
                    }
                }
                continue;
            }
            multiline_if_indent = None;
        }

        if trimmed_start.starts_with('#') {
            continue;
        }

        // Top-level keys (indent == 0).
        if indent == 0 {
            trigger_indent = None;
            trigger_list_field = None;
            job_indent = None;
            job_prop_indent = None;
            job_sub = JobSubSection::None;

            if let Some((key, val)) = split_key_value(trimmed_start) {
                match key {
                    "name" => {
                        section = TopSection::None;
                        let val = unquote_yaml_scalar(strip_inline_comment(val));
                        if !val.is_empty() {
                            workflow.name = Some(val);
                        }
                    }
                    "on" | "'on'" | "\"on\"" => {
                        section = TopSection::On;
                        let clean = strip_inline_comment(val).trim();
                        if !clean.is_empty() {
                            for item in parse_inline_list_or_scalar(clean) {
                                workflow
                                    .triggers
                                    .push(WorkflowTrigger::new(TriggerKind::parse(&item)));
                            }
                        }
                    }
                    "jobs" => {
                        section = TopSection::Jobs;
                    }
                    _ => {
                        section = TopSection::None;
                    }
                }
            } else {
                section = TopSection::None;
            }
            continue;
        }

        match section {
            TopSection::None => {}
            TopSection::On => {
                // `on:` can be a block list of trigger names (`  - push`).
                if trigger_indent.is_none() && trimmed_start.starts_with("- ") {
                    let item = unquote_yaml_scalar(strip_inline_comment(
                        trimmed_start.trim_start_matches("- ").trim(),
                    ));
                    if !item.is_empty() {
                        workflow
                            .triggers
                            .push(WorkflowTrigger::new(TriggerKind::parse(&item)));
                    }
                    continue;
                }

                // First mapping key under `on:` establishes trigger_indent.
                if trigger_indent.is_none() {
                    if split_key_value(trimmed_start).is_some() {
                        trigger_indent = Some(indent);
                    } else {
                        continue;
                    }
                }

                let t_indent = trigger_indent.unwrap();
                if indent == t_indent {
                    trigger_list_field = None;
                    if let Some((key, _val)) = split_key_value(trimmed_start) {
                        let key = unquote_yaml_scalar(key);
                        workflow
                            .triggers
                            .push(WorkflowTrigger::new(TriggerKind::parse(&key)));
                    }
                    continue;
                }

                // Inside a trigger block (`push:`, `pull_request:`, etc.).
                if let Some((field_indent, field)) = trigger_list_field {
                    if indent > field_indent
                        || (indent == field_indent && trimmed_start.starts_with("- "))
                    {
                        if let Some(rest) = trimmed_start.strip_prefix("- ") {
                            let item = unquote_yaml_scalar(strip_inline_comment(rest.trim()));
                            if !item.is_empty()
                                && let Some(trigger) = workflow.triggers.last_mut()
                            {
                                push_trigger_field(trigger, field, item);
                            }
                        }
                        continue;
                    }
                    trigger_list_field = None;
                }

                if indent > t_indent
                    && let Some((key, val)) = split_key_value(trimmed_start)
                {
                    let field = match key {
                        "branches" => Some(TriggerListField::Branches),
                        "branches-ignore" => Some(TriggerListField::BranchesIgnore),
                        "paths" => Some(TriggerListField::Paths),
                        "paths-ignore" => Some(TriggerListField::PathsIgnore),
                        _ => None,
                    };
                    if let Some(field) = field {
                        let clean = strip_inline_comment(val).trim();
                        if clean.is_empty() {
                            trigger_list_field = Some((indent, field));
                        } else if let Some(trigger) = workflow.triggers.last_mut() {
                            for item in parse_inline_list_or_scalar(clean) {
                                push_trigger_field(trigger, field, item);
                            }
                        }
                    }
                }
            }
            TopSection::Jobs => {
                // First key under `jobs:` establishes job_indent.
                if job_indent.is_none() {
                    if split_key_value(trimmed_start).is_some() {
                        job_indent = Some(indent);
                    } else {
                        continue;
                    }
                }

                let j_indent = job_indent.unwrap();
                if indent == j_indent {
                    job_prop_indent = None;
                    job_sub = JobSubSection::None;
                    if let Some((key, _val)) = split_key_value(trimmed_start) {
                        let id = unquote_yaml_scalar(key);
                        if !id.is_empty() {
                            workflow.jobs.push(ParsedJob {
                                id,
                                name: None,
                                needs: Vec::new(),
                                if_condition: None,
                                outputs: Vec::new(),
                                uses_reusable: None,
                            });
                        }
                    }
                    continue;
                }

                if indent < j_indent {
                    continue;
                }

                // Inside a job definition.
                if job_prop_indent.is_none() {
                    job_prop_indent = Some(indent);
                }
                let p_indent = job_prop_indent.unwrap();

                // Ignore anything inside `steps:` or other nested sections deeper than job_sub_indent.
                if job_sub != JobSubSection::None && indent > job_sub_indent {
                    match job_sub {
                        JobSubSection::Steps | JobSubSection::Ignored => continue,
                        JobSubSection::Needs => {
                            if let Some(rest) = trimmed_start.strip_prefix("- ") {
                                let item = unquote_yaml_scalar(strip_inline_comment(rest.trim()));
                                if !item.is_empty()
                                    && let Some(job) = workflow.jobs.last_mut()
                                {
                                    job.needs.push(item);
                                }
                            }
                            continue;
                        }
                        JobSubSection::Outputs => {
                            if let Some((out_key, _)) = split_key_value(trimmed_start) {
                                let out_key = unquote_yaml_scalar(out_key);
                                if !out_key.is_empty()
                                    && let Some(job) = workflow.jobs.last_mut()
                                {
                                    job.outputs.push(out_key);
                                }
                            }
                            continue;
                        }
                        JobSubSection::None => {}
                    }
                } else if indent == job_sub_indent && job_sub == JobSubSection::Needs {
                    if let Some(rest) = trimmed_start.strip_prefix("- ") {
                        let item = unquote_yaml_scalar(strip_inline_comment(rest.trim()));
                        if !item.is_empty()
                            && let Some(job) = workflow.jobs.last_mut()
                        {
                            job.needs.push(item);
                        }
                        continue;
                    }
                    job_sub = JobSubSection::None;
                } else {
                    job_sub = JobSubSection::None;
                }

                if indent == p_indent
                    && let Some((key, val)) = split_key_value(trimmed_start)
                    && let Some(job) = workflow.jobs.last_mut()
                {
                    match key {
                        "name" => {
                            let name = unquote_yaml_scalar(strip_inline_comment(val));
                            if !name.is_empty() {
                                job.name = Some(name);
                            }
                        }
                        "if" => {
                            let clean = strip_inline_comment(val).trim();
                            if matches!(clean, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
                                job.if_condition = Some(String::new());
                                multiline_if_indent = Some(indent);
                            } else {
                                let cond = unquote_yaml_scalar(clean);
                                if !cond.is_empty() {
                                    job.if_condition = Some(cond);
                                }
                            }
                        }
                        "needs" => {
                            let clean = strip_inline_comment(val).trim();
                            if clean.is_empty() {
                                job_sub = JobSubSection::Needs;
                                job_sub_indent = indent;
                            } else {
                                job.needs.extend(parse_inline_list_or_scalar(clean));
                            }
                        }
                        "outputs" => {
                            job_sub = JobSubSection::Outputs;
                            job_sub_indent = indent;
                        }
                        "uses" => {
                            let uses = unquote_yaml_scalar(strip_inline_comment(val));
                            if !uses.is_empty() {
                                job.uses_reusable = Some(uses);
                            }
                        }
                        "steps" => {
                            job_sub = JobSubSection::Steps;
                            job_sub_indent = indent;
                        }
                        _ => {
                            if val.trim().is_empty() {
                                job_sub = JobSubSection::Ignored;
                                job_sub_indent = indent;
                            }
                        }
                    }
                }
            }
        }
    }

    workflow
}

fn push_trigger_field(trigger: &mut WorkflowTrigger, field: TriggerListField, value: String) {
    match field {
        TriggerListField::Branches => trigger.branches.push(value),
        TriggerListField::BranchesIgnore => trigger.branches_ignore.push(value),
        TriggerListField::Paths => trigger.paths.push(value),
        TriggerListField::PathsIgnore => trigger.paths_ignore.push(value),
    }
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let next_is_boundary =
                    idx + 1 == bytes.len() || matches!(bytes[idx + 1], b' ' | b'\t');
                if next_is_boundary {
                    let key = line[..idx].trim();
                    let val = line[idx + 1..].trim();
                    if !key.is_empty() {
                        return Some((key, val));
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_inline_comment(input: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = input.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t')) =>
            {
                return input[..idx].trim_end();
            }
            _ => {}
        }
    }
    input.trim()
}

fn unquote_yaml_scalar(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        return trimmed[1..trimmed.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\");
    }
    trimmed.to_owned()
}

fn parse_inline_list_or_scalar(input: &str) -> Vec<String> {
    let trimmed = input.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut out = Vec::new();
        let mut current = String::new();
        let mut in_single = false;
        let mut in_double = false;
        for ch in inner.chars() {
            match ch {
                '\'' if !in_double => {
                    in_single = !in_single;
                    current.push(ch);
                }
                '"' if !in_single => {
                    in_double = !in_double;
                    current.push(ch);
                }
                ',' if !in_single && !in_double => {
                    let item = unquote_yaml_scalar(&current);
                    if !item.is_empty() {
                        out.push(item);
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
        let item = unquote_yaml_scalar(&current);
        if !item.is_empty() {
            out.push(item);
        }
        out
    } else {
        let scalar = unquote_yaml_scalar(trimmed);
        if scalar.is_empty() {
            Vec::new()
        } else {
            vec![scalar]
        }
    }
}

fn strip_expression_wrapper(cond: &str) -> &str {
    let trimmed = cond.trim();
    if let Some(inner) = trimmed
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
    {
        inner.trim()
    } else {
        trimmed
    }
}

fn branch_pattern_matches(pattern: &str, branch: &str) -> bool {
    if pattern == "*" || pattern == "**" || pattern == branch {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        return branch == prefix || branch.starts_with(&format!("{prefix}/"));
    }
    glob_matches(pattern, branch)
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn ruleset_ref_pattern_matches(pattern: &str, trunk_branch: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed == "~DEFAULT_BRANCH" || trimmed == "~ALL" {
        return true;
    }
    let bare_branch = trunk_branch
        .strip_prefix("refs/heads/")
        .unwrap_or(trunk_branch);
    let branch_pattern = if let Some(rest) = trimmed.strip_prefix("refs/heads/") {
        rest
    } else if trimmed.starts_with("refs/") {
        // Non-branch ref pattern (e.g. `refs/tags/*`).
        return false;
    } else {
        trimmed
    };
    branch_pattern_matches(branch_pattern, bare_branch)
}

/// A single required status check from a branch protection rule or ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredStatusCheck {
    pub context: String,
    pub integration_id: Option<u64>,
}

/// Read-only summary of a branch ruleset or protection rule requiring checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchRulesetSummary {
    pub id: u64,
    pub name: String,
    pub enforcement: String,
    pub target_branches: Vec<String>,
    pub excluded_branches: Vec<String>,
    pub required_checks: Vec<RequiredStatusCheck>,
}

impl BranchRulesetSummary {
    /// Returns true if this ruleset applies to `trunk_branch`.
    ///
    /// Rulesets from pre-scoped endpoints (e.g. `/rules/branches/{branch}` or
    /// `/branches/{branch}/protection/required_status_checks`) leave
    /// `target_branches` empty and apply unless explicitly excluded.
    pub fn applies_to_branch(&self, trunk_branch: &str) -> bool {
        if self
            .excluded_branches
            .iter()
            .any(|pattern| ruleset_ref_pattern_matches(pattern, trunk_branch))
        {
            return false;
        }
        if self.target_branches.is_empty() {
            return true;
        }
        self.target_branches
            .iter()
            .any(|pattern| ruleset_ref_pattern_matches(pattern, trunk_branch))
    }
}

/// Parse GitHub REST branch ruleset / branch-rule / required-status-check JSON
/// into normalized [`BranchRulesetSummary`] records.
///
/// Supports:
/// - `GET /repos/{owner}/{repo}/rules/branches/{branch}` (array of rule objects)
/// - `GET /repos/{owner}/{repo}/rulesets` (array of ruleset objects with nested `rules`)
/// - `GET /repos/{owner}/{repo}/branches/{branch}/protection/required_status_checks`
pub fn parse_branch_rulesets_json(value: &Value) -> Result<Vec<BranchRulesetSummary>, String> {
    if let Some(items) = value.as_array() {
        let mut summaries = Vec::new();
        for item in items {
            // Case 1: `/rules/branches/{branch}` element (`type: "required_status_checks"`).
            if item.get("type").and_then(Value::as_str) == Some("required_status_checks") {
                let checks = extract_required_checks(&item["parameters"]["required_status_checks"]);
                let id = item.get("ruleset_id").and_then(Value::as_u64).unwrap_or(0);
                let name = item
                    .get("ruleset_source")
                    .and_then(Value::as_str)
                    .unwrap_or("branch_rule")
                    .to_owned();
                summaries.push(BranchRulesetSummary {
                    id,
                    name,
                    enforcement: "active".to_owned(),
                    target_branches: Vec::new(),
                    excluded_branches: Vec::new(),
                    required_checks: checks,
                });
                continue;
            }

            // Case 2: `/rulesets` element with `rules: [...]`.
            if let Some(rules) = item.get("rules").and_then(Value::as_array) {
                let mut checks = Vec::new();
                for rule in rules {
                    if rule.get("type").and_then(Value::as_str) == Some("required_status_checks") {
                        checks.extend(extract_required_checks(
                            &rule["parameters"]["required_status_checks"],
                        ));
                    }
                }
                let target_branches = item["conditions"]["ref_name"]["include"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let excluded_branches = item["conditions"]["ref_name"]["exclude"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                summaries.push(BranchRulesetSummary {
                    id: item.get("id").and_then(Value::as_u64).unwrap_or(0),
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("ruleset")
                        .to_owned(),
                    enforcement: item
                        .get("enforcement")
                        .and_then(Value::as_str)
                        .unwrap_or("active")
                        .to_owned(),
                    target_branches,
                    excluded_branches,
                    required_checks: checks,
                });
            }
        }
        return Ok(summaries);
    }

    // Case 3: `/branches/{branch}/protection/required_status_checks` object.
    if value.is_object() && (value.get("contexts").is_some() || value.get("checks").is_some()) {
        let mut checks = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(arr) = value.get("checks").and_then(Value::as_array) {
            for item in arr {
                if let Some(ctx) = item.get("context").and_then(Value::as_str)
                    && seen.insert(ctx.to_owned())
                {
                    checks.push(RequiredStatusCheck {
                        context: ctx.to_owned(),
                        integration_id: item.get("app_id").and_then(Value::as_u64),
                    });
                }
            }
        }
        if let Some(arr) = value.get("contexts").and_then(Value::as_array) {
            for item in arr {
                if let Some(ctx) = item.as_str()
                    && seen.insert(ctx.to_owned())
                {
                    checks.push(RequiredStatusCheck {
                        context: ctx.to_owned(),
                        integration_id: None,
                    });
                }
            }
        }
        return Ok(vec![BranchRulesetSummary {
            id: 0,
            name: "branch_protection".to_owned(),
            enforcement: "active".to_owned(),
            target_branches: Vec::new(),
            excluded_branches: Vec::new(),
            required_checks: checks,
        }]);
    }

    Err("expected branch ruleset array or required_status_checks object".to_owned())
}

fn extract_required_checks(value: &Value) -> Vec<RequiredStatusCheck> {
    value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let context = entry.get("context").and_then(Value::as_str)?.to_owned();
                    let integration_id = entry.get("integration_id").and_then(Value::as_u64);
                    Some(RequiredStatusCheck {
                        context,
                        integration_id,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Collect all required status check context names from active/evaluating rulesets
/// that apply to `trunk_branch`.
pub fn required_check_names(
    rulesets: &[BranchRulesetSummary],
    trunk_branch: &str,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for ruleset in rulesets {
        if ruleset.enforcement.eq_ignore_ascii_case("disabled") {
            continue;
        }
        if !ruleset.applies_to_branch(trunk_branch) {
            continue;
        }
        for check in &ruleset.required_checks {
            names.insert(check.context.clone());
        }
    }
    names
}

/// Whether a historical check-run observation came from a trunk commit or a merge-queue batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationScope {
    TrunkCommit,
    MergeQueueBatch,
}

/// Historical check runs and changed paths observed for one trunk commit or batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalRunObservation {
    pub commit_sha: String,
    pub scope: ObservationScope,
    pub batch_id: Option<String>,
    pub observed_at_ms: i64,
    pub changed_paths: Vec<String>,
    pub checks: Vec<CheckEntry>,
}

/// Aggregated historical skip and outcome statistics for a single check.
///
/// Strictly enforces Rule 1: skipped, neutral, cancelled, or absent checks are
/// counted in `not_evaluated_runs` and NEVER in `passed_runs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSkipHistory {
    pub check_name: String,
    pub total_runs: usize,
    pub skipped_runs: usize,
    pub failed_runs: usize,
    pub not_evaluated_runs: usize,
    pub passed_runs: usize,
    pub skipped_in_batch: bool,
    pub skipped_on_trunk: bool,
    pub failed_on_trunk: bool,
    pub observed_skipped_paths: Vec<String>,
    pub latest_observed_at_ms: Option<i64>,
}

impl CheckSkipHistory {
    /// Human-readable skip rate string (e.g. `"18/20 (90%)"`).
    pub fn skip_rate_label(&self) -> String {
        if self.total_runs == 0 {
            return "0/0 (0%)".to_owned();
        }
        let pct = (self.skipped_runs * 100) / self.total_runs;
        format!("{}/{} ({pct}%)", self.skipped_runs, self.total_runs)
    }
}

/// Correlate historical `SKIPPED` check runs across trunk commits and merge-queue
/// batches with the changed paths of those commits or batches.
///
/// Per Rule 1, a `SKIPPED`, `NEUTRAL`, `CANCELLED`, or absent conclusion is
/// never counted as a passing run.
pub fn correlate_historical_skips(
    observations: &[HistoricalRunObservation],
) -> BTreeMap<String, CheckSkipHistory> {
    let mut map: BTreeMap<String, CheckSkipHistory> = BTreeMap::new();
    let mut path_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for obs in observations {
        for check in &obs.checks {
            if check.name.starts_with("Mergify") {
                continue;
            }
            let entry = map
                .entry(check.name.clone())
                .or_insert_with(|| CheckSkipHistory {
                    check_name: check.name.clone(),
                    total_runs: 0,
                    skipped_runs: 0,
                    failed_runs: 0,
                    not_evaluated_runs: 0,
                    passed_runs: 0,
                    skipped_in_batch: false,
                    skipped_on_trunk: false,
                    failed_on_trunk: false,
                    observed_skipped_paths: Vec::new(),
                    latest_observed_at_ms: None,
                });
            entry.total_runs += 1;
            entry.latest_observed_at_ms = Some(
                entry
                    .latest_observed_at_ms
                    .map_or(obs.observed_at_ms, |prev| prev.max(obs.observed_at_ms)),
            );

            let conclusion = check.conclusion.as_deref().map(str::to_ascii_uppercase);
            match conclusion.as_deref() {
                Some("SUCCESS") => {
                    entry.passed_runs += 1;
                }
                Some("SKIPPED") => {
                    entry.skipped_runs += 1;
                    entry.not_evaluated_runs += 1;
                    match obs.scope {
                        ObservationScope::MergeQueueBatch => entry.skipped_in_batch = true,
                        ObservationScope::TrunkCommit => entry.skipped_on_trunk = true,
                    }
                    let paths = path_sets.entry(check.name.clone()).or_default();
                    for path in &obs.changed_paths {
                        paths.insert(path.clone());
                    }
                }
                Some(c) if FAILURE_CONCLUSIONS.contains(&c) => {
                    entry.failed_runs += 1;
                    if obs.scope == ObservationScope::TrunkCommit {
                        entry.failed_on_trunk = true;
                    }
                }
                // NEUTRAL, CANCELLED, None (absent/pending), or unknown:
                // Rule 1: missing/neutral/cancelled evidence is NEVER a pass.
                _ => {
                    entry.not_evaluated_runs += 1;
                }
            }
        }
    }

    for (name, paths) in path_sets {
        if let Some(entry) = map.get_mut(&name) {
            entry.observed_skipped_paths = paths.into_iter().collect();
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_supremal_spannercg_workflow_paths_and_gate_conditions() {
        let yaml = include_str!("../../../.github/workflows/spannercg-scip-index.yml");
        let parsed = parse_workflow_yaml(
            ".github/workflows/spannercg-scip-index.yml",
            yaml,
            Some(1_700_000_000_000),
        );
        assert_eq!(parsed.name.as_deref(), Some("SpannerCG SCIP Index"));
        assert!(parsed.runs_on_trunk_push("main"));
        assert!(!parsed.runs_on_landing_batch("main"));

        let (paths, paths_ignore) = parsed.push_path_filters("main");
        assert!(paths.contains(&"Cargo.toml".to_owned()));
        assert!(paths.contains(&"crates/**".to_owned()));
        assert!(paths.contains(&"scripts/**".to_owned()));
        assert!(paths_ignore.is_empty());

        let job_ids: Vec<_> = parsed.jobs.iter().map(|j| j.id.as_str()).collect();
        assert_eq!(
            job_ids,
            vec!["gate", "index_rust", "index_python", "publish"]
        );
        assert_eq!(
            parsed.pure_gate_job_ids(),
            BTreeSet::from(["gate".to_owned()])
        );

        for id in ["index_rust", "index_python", "publish"] {
            let job = parsed.jobs.iter().find(|j| j.id == id).unwrap();
            assert!(job.has_skippable_condition(), "{id} should be skippable");
            assert_eq!(job.referenced_gate_jobs(), vec!["gate".to_owned()]);
        }
    }

    #[test]
    fn ci_workflow_always_gate_is_not_treated_as_skippable() {
        let yaml = include_str!("../../../.github/workflows/ci.yml");
        let parsed = parse_workflow_yaml(".github/workflows/ci.yml", yaml, None);
        assert!(parsed.runs_on_trunk_push("main"));
        assert!(parsed.runs_on_landing_batch("main"));
        let (paths, paths_ignore) = parsed.push_path_filters("main");
        assert!(paths.is_empty());
        assert!(paths_ignore.is_empty());
        for job in &parsed.jobs {
            assert!(
                !job.has_skippable_condition(),
                "ci.yml job {} should not be flagged as skippable",
                job.id
            );
        }
    }

    #[test]
    fn ignores_step_if_and_shell_scripts_inside_run_blocks() {
        let yaml = r#"
name: Untrusted Script Test
on:
  push:
    branches: [main]
jobs:
  safe_check:
    runs-on: ubuntu-latest
    steps:
      - name: Run shell script containing fake YAML
        if: steps.foo.outputs.bar == 'true'
        run: |
          if: needs.fake.outputs.enabled == 'true'
          fake_job:
            if: false
"#;
        let parsed = parse_workflow_yaml(".github/workflows/safe.yml", yaml, None);
        assert_eq!(parsed.jobs.len(), 1);
        assert_eq!(parsed.jobs[0].id, "safe_check");
        assert!(!parsed.jobs[0].has_skippable_condition());
    }

    #[test]
    fn parses_branch_rulesets_and_required_status_checks() {
        let rules_response = json!([
            {
                "type": "required_status_checks",
                "ruleset_id": 42,
                "ruleset_source": "main-protection",
                "parameters": {
                    "required_status_checks": [
                        { "context": "merge-gate", "integration_id": 15368 },
                        { "context": "file-size-ratchet" }
                    ]
                }
            }
        ]);
        let summaries = parse_branch_rulesets_json(&rules_response).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            required_check_names(&summaries, "main"),
            BTreeSet::from(["merge-gate".to_owned(), "file-size-ratchet".to_owned()])
        );

        let legacy_protection = json!({
            "contexts": ["check (linux static)"],
            "checks": [{ "context": "file-size-ratchet", "app_id": 15368 }]
        });
        let legacy = parse_branch_rulesets_json(&legacy_protection).unwrap();
        assert_eq!(
            required_check_names(&legacy, "main"),
            BTreeSet::from([
                "check (linux static)".to_owned(),
                "file-size-ratchet".to_owned()
            ])
        );
    }

    #[test]
    fn parses_ruleset_exclusions_and_filters_required_checks_by_trunk_branch() {
        let rulesets_response = json!([
            {
                "id": 1,
                "name": "default-branch",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {
                        "include": ["~DEFAULT_BRANCH"],
                        "exclude": []
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "default-check" }]
                    }
                }]
            },
            {
                "id": 2,
                "name": "all-except-main",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {
                        "include": ["~ALL"],
                        "exclude": ["refs/heads/main"]
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "non-main-check" }]
                    }
                }]
            },
            {
                "id": 3,
                "name": "release-only",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {
                        "include": ["refs/heads/release/*"],
                        "exclude": ["refs/heads/release/legacy-*"]
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "release-check" }]
                    }
                }]
            },
            {
                "id": 4,
                "name": "all-branches",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {
                        "include": ["~ALL"],
                        "exclude": ["refs/heads/experimental/*"]
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "global-check" }]
                    }
                }]
            },
            {
                "id": 5,
                "name": "tags-only",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {
                        "include": ["refs/tags/*"],
                        "exclude": []
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "tag-check" }]
                    }
                }]
            },
            {
                "id": 6,
                "name": "disabled-main",
                "enforcement": "disabled",
                "conditions": {
                    "ref_name": {
                        "include": ["refs/heads/main"],
                        "exclude": []
                    }
                },
                "rules": [{
                    "type": "required_status_checks",
                    "parameters": {
                        "required_status_checks": [{ "context": "disabled-check" }]
                    }
                }]
            }
        ]);

        let summaries = parse_branch_rulesets_json(&rulesets_response).unwrap();
        assert_eq!(summaries.len(), 6);
        assert_eq!(
            summaries[1].excluded_branches,
            vec!["refs/heads/main".to_owned()]
        );
        assert_eq!(
            summaries[2].excluded_branches,
            vec!["refs/heads/release/legacy-*".to_owned()]
        );

        assert_eq!(
            required_check_names(&summaries, "main"),
            BTreeSet::from(["default-check".to_owned(), "global-check".to_owned()])
        );
        assert_eq!(
            required_check_names(&summaries, "release/2027"),
            BTreeSet::from([
                "default-check".to_owned(),
                "global-check".to_owned(),
                "non-main-check".to_owned(),
                "release-check".to_owned(),
            ])
        );
        assert_eq!(
            required_check_names(&summaries, "release/legacy-1"),
            BTreeSet::from([
                "default-check".to_owned(),
                "global-check".to_owned(),
                "non-main-check".to_owned(),
            ])
        );
    }

    #[test]
    fn propagates_needs_conditions_transitively_with_overrides_and_cycle_protection() {
        let yaml = r#"
name: Chained CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  upstream:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - run: echo "upstream"
  middle:
    needs: [upstream]
    runs-on: ubuntu-latest
    steps:
      - run: echo "middle"
  downstream:
    needs: middle
    runs-on: ubuntu-latest
    steps:
      - run: echo "downstream"
  always_gate:
    needs: [downstream]
    if: ${{ always() }}
    runs-on: ubuntu-latest
    steps:
      - run: echo "always"
  after_always:
    needs: [always_gate]
    runs-on: ubuntu-latest
    steps:
      - run: echo "after always"
  cycle_a:
    needs: [cycle_b, missing_job]
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    steps:
      - run: echo "a"
  cycle_b:
    needs: [cycle_a]
    runs-on: ubuntu-latest
    steps:
      - run: echo "b"
  self_cycle:
    needs: [self_cycle]
    runs-on: ubuntu-latest
    steps:
      - run: echo "self"
"#;
        let parsed = parse_workflow_yaml(".github/workflows/chained.yml", yaml, None);

        let expected = vec![InheritedSkipCondition {
            upstream_job_id: "upstream".to_owned(),
            condition: "github.event_name == 'push'".to_owned(),
        }];
        assert_eq!(parsed.inherited_skip_conditions("middle"), expected);
        assert_eq!(parsed.inherited_skip_conditions("downstream"), expected);
        assert!(parsed.inherited_skip_conditions("always_gate").is_empty());
        assert!(parsed.inherited_skip_conditions("after_always").is_empty());

        // Cyclic and missing references terminate safely without panicking.
        assert_eq!(
            parsed.inherited_skip_conditions("cycle_b"),
            vec![InheritedSkipCondition {
                upstream_job_id: "cycle_a".to_owned(),
                condition: "github.ref == 'refs/heads/main'".to_owned(),
            }]
        );
        assert!(parsed.inherited_skip_conditions("cycle_a").is_empty());
        assert!(parsed.inherited_skip_conditions("self_cycle").is_empty());
        assert!(parsed.inherited_skip_conditions("nonexistent").is_empty());
    }

    #[test]
    fn historical_skip_correlation_never_counts_skipped_neutral_or_absent_as_pass() {
        let check = |name: &str, conclusion: Option<&str>| CheckEntry {
            name: name.to_owned(),
            title: None,
            status: Some("COMPLETED".to_owned()),
            conclusion: conclusion.map(str::to_owned),
            started_at: None,
            completed_at: None,
        };
        let observations = vec![
            HistoricalRunObservation {
                commit_sha: "aaa111".to_owned(),
                scope: ObservationScope::TrunkCommit,
                batch_id: None,
                observed_at_ms: 1000,
                changed_paths: vec!["docs/README.md".to_owned()],
                checks: vec![
                    check("index_rust", Some("SKIPPED")),
                    check("lint", Some("NEUTRAL")),
                    check("unit", Some("CANCELLED")),
                    check("pending_check", None),
                ],
            },
            HistoricalRunObservation {
                commit_sha: "bbb222".to_owned(),
                scope: ObservationScope::MergeQueueBatch,
                batch_id: Some("batch-77".to_owned()),
                observed_at_ms: 2000,
                changed_paths: vec!["docs/guide.md".to_owned()],
                checks: vec![
                    check("index_rust", Some("SKIPPED")),
                    check("lint", Some("SUCCESS")),
                ],
            },
        ];

        let correlated = correlate_historical_skips(&observations);
        let index_rust = &correlated["index_rust"];
        assert_eq!(index_rust.total_runs, 2);
        assert_eq!(index_rust.skipped_runs, 2);
        assert_eq!(index_rust.not_evaluated_runs, 2);
        assert_eq!(index_rust.passed_runs, 0);
        assert!(index_rust.skipped_on_trunk);
        assert!(index_rust.skipped_in_batch);
        assert_eq!(
            index_rust.observed_skipped_paths,
            vec!["docs/README.md".to_owned(), "docs/guide.md".to_owned()]
        );
        assert_eq!(index_rust.skip_rate_label(), "2/2 (100%)");

        // Rule 1: NEUTRAL, CANCELLED, and None never count as passed.
        assert_eq!(correlated["lint"].passed_runs, 1);
        assert_eq!(correlated["lint"].not_evaluated_runs, 1);
        assert_eq!(correlated["unit"].passed_runs, 0);
        assert_eq!(correlated["unit"].not_evaluated_runs, 1);
        assert_eq!(correlated["pending_check"].passed_runs, 0);
        assert_eq!(correlated["pending_check"].not_evaluated_runs, 1);
    }
}
