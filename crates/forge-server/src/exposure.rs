//! Hybrid static workflow and historical skip exposure analyzer.
//!
//! Combines local GitHub Actions workflow parsing, read-only branch ruleset
//! required checks, and historical `SKIPPED` check-run correlation. Every
//! emitted exposure entry passes through [`forge_core::culprit::is_check_exposed`]
//! and feeds both `sup trunk` and [`TrunkView`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use forge_connect::exposure::{
    BranchRulesetSummary, CheckSkipHistory, HistoricalRunObservation, ParsedWorkflow,
    correlate_historical_skips, required_check_names, scan_workflows_dir,
};
use forge_connect::model::FetchOutcome;
use forge_core::config::{RepositoryConfig, format_validation_errors, is_safe_branch_name};
use forge_core::culprit::{CheckSkipRule, is_check_exposed};
use forge_git::config::{CONFIG_PATH, MAX_CONFIG_BYTES, detect_local_trunk_branch, parse_config};

use crate::web::{DataStatus, ExposureView, TrunkView};

/// Default trunk branch analyzed when none is specified.
pub const DEFAULT_TRUNK_BRANCH: &str = "main";

/// Inputs for hybrid trunk check exposure analysis.
#[derive(Debug, Clone)]
pub struct ExposureAnalysisInput {
    pub repository: Option<String>,
    pub account: Option<String>,
    pub trunk_branch: String,
    pub workflows: Vec<ParsedWorkflow>,
    pub local_required_checks: Vec<String>,
    pub rulesets: Option<FetchOutcome<Vec<BranchRulesetSummary>>>,
    pub historical_checks: Option<FetchOutcome<Vec<HistoricalRunObservation>>>,
}

impl ExposureAnalysisInput {
    /// Construct an offline analysis input from locally parsed workflow files.
    pub fn offline(
        repository: Option<String>,
        trunk_branch: impl Into<String>,
        workflows: Vec<ParsedWorkflow>,
    ) -> Self {
        Self::offline_with_required_checks(repository, trunk_branch, workflows, Vec::new())
    }

    /// Construct an offline analysis input with locally configured required checks
    /// from `.supremal.json` (`policy.required_checks`).
    pub fn offline_with_required_checks(
        repository: Option<String>,
        trunk_branch: impl Into<String>,
        workflows: Vec<ParsedWorkflow>,
        local_required_checks: Vec<String>,
    ) -> Self {
        Self {
            repository,
            account: None,
            trunk_branch: trunk_branch.into(),
            workflows,
            local_required_checks,
            rulesets: None,
            historical_checks: None,
        }
    }
}

/// Discover the nearest repository root starting at `start` by walking upward
/// for `.github/workflows`, `.git`, or `.supremal.json`.
pub fn discover_repo_root(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if dir.join(".github").join("workflows").is_dir()
            || dir.join(".git").exists()
            || dir.join(CONFIG_PATH).exists()
        {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

/// Derive a repository label from a local repository root path.
pub fn local_repo_label(repo_root: &Path) -> Option<String> {
    repo_root
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

fn load_local_repo_config(repo_root: &Path) -> io::Result<Option<RepositoryConfig>> {
    let config_path = repo_root.join(CONFIG_PATH);
    let metadata = match fs::symlink_metadata(&config_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot read {CONFIG_PATH}: {err}"),
            ));
        }
    };
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{CONFIG_PATH} is not a regular file"),
        ));
    }
    if metadata.len() > MAX_CONFIG_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{CONFIG_PATH} exceeds maximum size of {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    let file = File::open(&config_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cannot read {CONFIG_PATH}: {err}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot read {CONFIG_PATH}: {err}"),
            )
        })?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{CONFIG_PATH} exceeds maximum size of {MAX_CONFIG_BYTES} bytes"),
        ));
    }
    parse_config(&bytes).map(Some).map_err(|errors| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid {CONFIG_PATH}: {}",
                format_validation_errors(&errors)
            ),
        )
    })
}

/// Analyze a local repository clone offline without any network or host account.
///
/// Always parses local `.github/workflows/*.yml` and `*.yaml` files, loads
/// `.supremal.json` when present, detects the local trunk branch, and explicitly
/// records `rulesets` and `historical_checks` in `missing_sources`.
pub fn analyze_repo_offline(repo_root: &Path) -> io::Result<TrunkView> {
    analyze_repo_offline_with_branch(repo_root, None)
}

/// Analyze a local repository clone offline with an optional explicit trunk branch
/// override.
///
/// Resolves the effective trunk branch in precedence order:
/// 1. `branch_override` (e.g. CLI `--branch`)
/// 2. `policy.trunk_branch` from `.supremal.json`
/// 3. Local Git default branch (`origin/HEAD`, then current `HEAD`)
/// 4. [`DEFAULT_TRUNK_BRANCH`] (`main`)
pub fn analyze_repo_offline_with_branch(
    repo_root: &Path,
    branch_override: Option<&str>,
) -> io::Result<TrunkView> {
    if let Some(branch) = branch_override
        && !is_safe_branch_name(branch)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid branch name: {branch}"),
        ));
    }
    let config = load_local_repo_config(repo_root)?;
    let trunk_branch = branch_override
        .map(str::to_owned)
        .or_else(|| {
            config
                .as_ref()
                .and_then(|cfg| cfg.policy.trunk_branch.clone())
        })
        .or_else(|| detect_local_trunk_branch(repo_root))
        .unwrap_or_else(|| DEFAULT_TRUNK_BRANCH.to_owned());
    let local_required_checks = config
        .map(|cfg| cfg.policy.required_checks)
        .unwrap_or_default();
    let workflows = scan_workflows_dir(repo_root)?;
    let input = ExposureAnalysisInput::offline_with_required_checks(
        local_repo_label(repo_root),
        trunk_branch,
        workflows,
        local_required_checks,
    );
    Ok(analyze_exposure(&input))
}

/// Evaluate static workflow filters, branch rulesets, and historical skip
/// observations to produce a [`TrunkView`] whose `exposure` list is gated by
/// [`forge_core::culprit::is_check_exposed`].
pub fn analyze_exposure(input: &ExposureAnalysisInput) -> TrunkView {
    let mut missing_sources = Vec::new();
    let mut partial_or_missing = false;

    let (rulesets, has_rulesets) = match &input.rulesets {
        Some(FetchOutcome::Complete { value, .. }) => (value.as_slice(), true),
        Some(FetchOutcome::Empty { .. }) => (&[][..], true),
        Some(FetchOutcome::Partial { value, .. } | FetchOutcome::Stale { value, .. }) => {
            missing_sources.push("rulesets".to_owned());
            partial_or_missing = true;
            (value.as_slice(), !value.is_empty())
        }
        Some(
            FetchOutcome::Denied { .. }
            | FetchOutcome::Deleted { .. }
            | FetchOutcome::RateLimited { .. },
        )
        | None => {
            missing_sources.push("rulesets".to_owned());
            partial_or_missing = true;
            (&[][..], false)
        }
    };

    let (history_obs, has_history) = match &input.historical_checks {
        Some(FetchOutcome::Complete { value, .. }) => (value.as_slice(), true),
        Some(FetchOutcome::Empty { .. }) => (&[][..], true),
        Some(FetchOutcome::Partial { value, .. } | FetchOutcome::Stale { value, .. }) => {
            missing_sources.push("historical_checks".to_owned());
            partial_or_missing = true;
            (value.as_slice(), !value.is_empty())
        }
        Some(
            FetchOutcome::Denied { .. }
            | FetchOutcome::Deleted { .. }
            | FetchOutcome::RateLimited { .. },
        )
        | None => {
            missing_sources.push("historical_checks".to_owned());
            partial_or_missing = true;
            (&[][..], false)
        }
    };

    let ruleset_required_checks = required_check_names(rulesets);
    let local_required_checks: BTreeSet<&str> = input
        .local_required_checks
        .iter()
        .map(String::as_str)
        .collect();
    let history_map = correlate_historical_skips(history_obs);
    let mut matched_history_keys: BTreeSet<String> = BTreeSet::new();
    let mut exposures: BTreeMap<String, ExposureView> = BTreeMap::new();

    for workflow in &input.workflows {
        let runs_on_trunk = workflow.runs_on_trunk_push(&input.trunk_branch);
        let runs_on_batch = workflow.runs_on_landing_batch(&input.trunk_branch);
        let (push_paths, push_paths_ignore) = workflow.push_path_filters(&input.trunk_branch);
        let (batch_paths, batch_paths_ignore) = workflow.batch_path_filters(&input.trunk_branch);
        let pure_gates = workflow.pure_gate_job_ids();

        for job in &workflow.jobs {
            let check_name = job.display_name().to_owned();
            let history = lookup_history(&history_map, &check_name, &job.id);
            let is_ruleset_required = ruleset_required_checks.contains(&check_name)
                || ruleset_required_checks.contains(&job.id);
            let is_local_required = local_required_checks.contains(check_name.as_str())
                || local_required_checks.contains(job.id.as_str());
            let is_required = is_ruleset_required || is_local_required;

            // Skip pure upstream gate/scope producer jobs unless required or historically skipped.
            if pure_gates.contains(&job.id)
                && !is_required
                && history.is_none_or(|(_, h)| h.skipped_runs == 0 && !h.failed_on_trunk)
            {
                continue;
            }

            if let Some((hist_key, _)) = history {
                matched_history_keys.insert(hist_key.to_owned());
            }

            let mut static_paths = Vec::new();
            let mut static_seen = BTreeSet::new();
            let mut push_static = |pattern: String| {
                if static_seen.insert(pattern.clone()) {
                    static_paths.push(pattern);
                }
            };

            let has_push_paths = !push_paths.is_empty();
            let has_push_ignore = !push_paths_ignore.is_empty();
            let has_batch_paths = !batch_paths.is_empty();
            let has_batch_ignore = !batch_paths_ignore.is_empty();

            for path in &push_paths {
                push_static(path.clone());
            }
            for path in &push_paths_ignore {
                push_static(path.clone());
            }
            for path in &batch_paths {
                push_static(path.clone());
            }
            for path in &batch_paths_ignore {
                push_static(path.clone());
            }

            let has_if_gate = job.has_skippable_condition();
            if has_if_gate && let Some(cond) = &job.if_condition {
                push_static(format!("if: {cond}"));
            }

            let observed_skipped_paths = history
                .map(|(_, h)| h.observed_skipped_paths.clone())
                .unwrap_or_default();

            let mut skipped_paths = Vec::new();
            let mut all_seen = BTreeSet::new();
            for p in static_paths.iter().chain(observed_skipped_paths.iter()) {
                if all_seen.insert(p.clone()) {
                    skipped_paths.push(p.clone());
                }
            }

            let hist_skipped = history.is_some_and(|(_, h)| h.skipped_runs > 0);
            let hist_failed_on_trunk = history.is_some_and(|(_, h)| h.failed_on_trunk);

            let can_fail_on_trunk = runs_on_trunk
                || is_required
                || hist_failed_on_trunk
                || history.is_some_and(|(_, h)| h.skipped_on_trunk);

            let has_declarative_filter =
                has_push_paths || has_push_ignore || has_batch_paths || has_batch_ignore;
            let skippable_by_batch = has_declarative_filter
                || has_if_gate
                || hist_skipped
                || (runs_on_trunk && !runs_on_batch && !skipped_paths.is_empty());

            let skip_refs: Vec<&str> = skipped_paths.iter().map(String::as_str).collect();
            let rule = CheckSkipRule {
                check_name: &check_name,
                skippable_by_batch,
                can_fail_on_trunk,
                skip_paths: &skip_refs,
            };
            if !is_check_exposed(&rule) {
                continue;
            }

            let mut sources = Vec::new();
            if !static_paths.is_empty() {
                sources.push("static_workflow");
            }
            if has_rulesets && is_ruleset_required {
                sources.push("rulesets");
            }
            if is_local_required {
                sources.push("local_config");
            }
            if has_history && hist_skipped {
                sources.push("historical_skips");
            }
            let source = sources.join("+");

            let mut reason_parts = Vec::new();
            if has_push_paths || has_batch_paths {
                reason_parts.push(format!("workflow {} paths filter", workflow.file));
            }
            if has_push_ignore || has_batch_ignore {
                reason_parts.push(format!("workflow {} paths-ignore filter", workflow.file));
            }
            if has_if_gate && let Some(cond) = &job.if_condition {
                reason_parts.push(format!("job condition ({cond}) in {}", workflow.file));
            }
            if is_ruleset_required {
                reason_parts.push("required by branch ruleset".to_owned());
            }
            if is_local_required {
                reason_parts.push("required by local .supremal.json policy".to_owned());
            }
            if let Some((_, hist)) = history
                && hist.skipped_runs > 0
            {
                reason_parts.push(format!(
                    "observed SKIPPED in {} historical runs",
                    hist.skip_rate_label()
                ));
            }
            let reason = if reason_parts.is_empty() {
                format!(
                    "Check can be skipped by landing batches ({})",
                    workflow.file
                )
            } else {
                format!(
                    "Landing batches can skip trunk check via {}",
                    reason_parts.join("; ")
                )
            };

            let age = history
                .and_then(|(_, h)| h.latest_observed_at_ms)
                .or(workflow.modified_at_ms);

            let (observed_skips, observed_runs, skip_rate) = match history {
                Some((_, hist)) if hist.total_runs > 0 => (
                    Some(hist.skipped_runs),
                    Some(hist.total_runs),
                    Some(hist.skip_rate_label()),
                ),
                _ => (None, None, None),
            };

            exposures.insert(
                check_name.clone(),
                ExposureView {
                    check: check_name,
                    account: input.account.clone(),
                    repository: input.repository.clone(),
                    skipped_paths,
                    static_paths,
                    observed_skipped_paths,
                    reason,
                    source: Some(source),
                    age,
                    observed_skips,
                    observed_runs,
                    skip_rate,
                },
            );
        }
    }

    // Surface checks observed as SKIPPED in history (e.g. dynamic checks like
    // `file-size-ratchet` whose check-run name differs from workflow job IDs).
    for (check_name, hist) in &history_map {
        if matched_history_keys.contains(check_name) || exposures.contains_key(check_name) {
            continue;
        }
        if hist.skipped_runs == 0 {
            continue;
        }
        let is_ruleset_required = ruleset_required_checks.contains(check_name);
        let is_local_required = local_required_checks.contains(check_name.as_str());
        let is_required = is_ruleset_required || is_local_required;
        let can_fail_on_trunk = is_required || hist.failed_on_trunk || hist.skipped_on_trunk;
        let skippable_by_batch = hist.skipped_in_batch || hist.skipped_runs > 0;
        let skip_refs: Vec<&str> = hist
            .observed_skipped_paths
            .iter()
            .map(String::as_str)
            .collect();
        let rule = CheckSkipRule {
            check_name,
            skippable_by_batch,
            can_fail_on_trunk,
            skip_paths: &skip_refs,
        };
        if !is_check_exposed(&rule) {
            continue;
        }

        let mut sources = Vec::new();
        if has_rulesets && is_ruleset_required {
            sources.push("rulesets");
        }
        if is_local_required {
            sources.push("local_config");
        }
        sources.push("historical_skips");

        let mut reason = format!(
            "Observed SKIPPED in {} historical runs",
            hist.skip_rate_label()
        );
        if is_ruleset_required {
            reason.push_str("; required by branch ruleset");
        }
        if is_local_required {
            reason.push_str("; required by local .supremal.json policy");
        }

        exposures.insert(
            check_name.clone(),
            ExposureView {
                check: check_name.clone(),
                account: input.account.clone(),
                repository: input.repository.clone(),
                skipped_paths: hist.observed_skipped_paths.clone(),
                static_paths: Vec::new(),
                observed_skipped_paths: hist.observed_skipped_paths.clone(),
                reason,
                source: Some(sources.join("+")),
                age: hist.latest_observed_at_ms,
                observed_skips: Some(hist.skipped_runs),
                observed_runs: Some(hist.total_runs),
                skip_rate: Some(hist.skip_rate_label()),
            },
        );
    }

    let data_status = if partial_or_missing {
        DataStatus::Partial
    } else {
        DataStatus::Ready
    };

    TrunkView {
        data_status,
        missing_sources,
        checks: Vec::new(),
        breakages: Vec::new(),
        exposure: exposures.into_values().collect(),
    }
}

fn lookup_history<'a>(
    history_map: &'a BTreeMap<String, CheckSkipHistory>,
    display_name: &str,
    job_id: &str,
) -> Option<(&'a str, &'a CheckSkipHistory)> {
    history_map
        .get_key_value(display_name)
        .or_else(|| history_map.get_key_value(job_id))
        .map(|(k, v)| (k.as_str(), v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_connect::exposure::{ObservationScope, RequiredStatusCheck, parse_workflow_yaml};
    use forge_connect::model::CheckEntry;

    fn make_check(name: &str, conclusion: Option<&str>) -> CheckEntry {
        CheckEntry {
            name: name.to_owned(),
            title: None,
            status: Some("COMPLETED".to_owned()),
            conclusion: conclusion.map(str::to_owned),
            started_at: None,
            completed_at: None,
        }
    }

    #[test]
    fn supremal_offline_flags_spannercg_jobs_and_lists_missing_host_sources() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let view = analyze_repo_offline(&repo_root).unwrap();

        assert_eq!(view.data_status, DataStatus::Partial);
        assert_eq!(
            view.missing_sources,
            vec!["rulesets".to_owned(), "historical_checks".to_owned()]
        );

        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["index_python", "index_rust", "publish"]);

        for entry in &view.exposure {
            assert_eq!(entry.source.as_deref(), Some("static_workflow"));
            assert!(entry.static_paths.contains(&"Cargo.toml".to_owned()));
            assert!(entry.static_paths.contains(&"crates/**".to_owned()));
            assert!(
                entry
                    .static_paths
                    .iter()
                    .any(|p| p.contains("needs.gate.outputs.enabled")),
                "{} should record gate condition",
                entry.check
            );
            assert!(entry.observed_skipped_paths.is_empty());
            assert!(entry.age.is_some());
        }
    }

    #[test]
    fn supremal_hybrid_combines_static_paths_and_historical_skipped_runs() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workflows = scan_workflows_dir(&repo_root).unwrap();

        let mut observations = Vec::new();
        for i in 0..20 {
            let conclusion = if i < 18 {
                Some("SKIPPED")
            } else {
                Some("SUCCESS")
            };
            observations.push(HistoricalRunObservation {
                commit_sha: format!("commit-{i:02}"),
                scope: ObservationScope::TrunkCommit,
                batch_id: None,
                observed_at_ms: 1_798_600_000_000 + i * 1_000,
                changed_paths: vec!["docs/requirements.md".to_owned()],
                checks: vec![
                    make_check("index_rust", conclusion),
                    make_check("index_python", conclusion),
                    make_check("publish", conclusion),
                ],
            });
        }

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows,
            local_required_checks: Vec::new(),
            rulesets: Some(FetchOutcome::Complete {
                value: vec![],
                fetched_at_ms: 1_798_650_000_000,
            }),
            historical_checks: Some(FetchOutcome::Complete {
                value: observations,
                fetched_at_ms: 1_798_650_000_000,
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Ready);
        assert!(view.missing_sources.is_empty());
        assert_eq!(view.exposure.len(), 3);

        for entry in &view.exposure {
            assert_eq!(
                entry.source.as_deref(),
                Some("static_workflow+historical_skips")
            );
            assert!(entry.static_paths.contains(&"crates/**".to_owned()));
            assert_eq!(
                entry.observed_skipped_paths,
                vec!["docs/requirements.md".to_owned()]
            );
            assert_eq!(entry.observed_skips, Some(18));
            assert_eq!(entry.observed_runs, Some(20));
            assert_eq!(entry.skip_rate.as_deref(), Some("18/20 (90%)"));
            assert_eq!(entry.age, Some(1_798_600_019_000));
        }
    }

    #[test]
    fn ordinality_fixture_flags_scope_gated_jobs_and_file_size_ratchet() {
        let ordinality_check_yml = r#"
name: check
on:
  push:
    branches: [main]
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
jobs:
  scope:
    name: check (scope)
    runs-on: ubuntu-latest
    outputs:
      skip: ${{ steps.gate.outputs.skip }}
      linux_rust: ${{ steps.scope.outputs.linux_rust }}
      linux_rust_static: ${{ steps.scope.outputs.linux_rust_static }}
      static_scripts: ${{ steps.scope.outputs.static_scripts }}
      docs_static: ${{ steps.scope.outputs.docs_static }}
    steps:
      - run: echo "scope"
  linux_static:
    name: check (linux static)
    needs: [scope]
    if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true' || needs.scope.outputs.static_scripts == 'true')
    runs-on: ubuntu-latest
    steps:
      - run: python3 scripts/check-file-size-ratchet.py
  docs_static:
    name: check (docs static)
    needs: [scope]
    if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.docs_static == 'true'
    runs-on: ubuntu-latest
    steps:
      - run: echo "docs"
  merge_gate:
    name: merge-gate
    if: ${{ always() }}
    runs-on: ubuntu-latest
    steps:
      - run: echo "gate"
"#;
        let parsed = parse_workflow_yaml(
            ".github/workflows/check.yml",
            ordinality_check_yml,
            Some(1_798_640_000_000),
        );
        let rulesets = vec![BranchRulesetSummary {
            id: 1,
            name: "main".to_owned(),
            enforcement: "active".to_owned(),
            target_branches: vec!["refs/heads/main".to_owned()],
            required_checks: vec![
                RequiredStatusCheck {
                    context: "check (linux static)".to_owned(),
                    integration_id: Some(15368),
                },
                RequiredStatusCheck {
                    context: "file-size-ratchet".to_owned(),
                    integration_id: Some(15368),
                },
            ],
        }];
        let history = vec![
            HistoricalRunObservation {
                commit_sha: "abc1234".to_owned(),
                scope: ObservationScope::MergeQueueBatch,
                batch_id: Some("batch-4631".to_owned()),
                observed_at_ms: 1_798_646_400_000,
                changed_paths: vec!["docs/prototypes/tokens.css".to_owned()],
                checks: vec![
                    make_check("check (linux static)", Some("SKIPPED")),
                    make_check("file-size-ratchet", Some("SKIPPED")),
                ],
            },
            HistoricalRunObservation {
                commit_sha: "def5678".to_owned(),
                scope: ObservationScope::TrunkCommit,
                batch_id: None,
                observed_at_ms: 1_798_646_500_000,
                changed_paths: vec!["docs/prototypes/tokens.css".to_owned()],
                checks: vec![make_check("file-size-ratchet", Some("FAILURE"))],
            },
        ];

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/ordinality".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows: vec![parsed],
            local_required_checks: Vec::new(),
            rulesets: Some(FetchOutcome::Complete {
                value: rulesets,
                fetched_at_ms: 1_798_646_600_000,
            }),
            historical_checks: Some(FetchOutcome::Complete {
                value: history,
                fetched_at_ms: 1_798_646_600_000,
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Ready);
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert!(names.contains(&"check (linux static)"));
        assert!(names.contains(&"check (docs static)"));
        assert!(names.contains(&"file-size-ratchet"));
        assert!(!names.contains(&"merge-gate"));
        assert!(!names.contains(&"check (scope)"));

        let ratchet = view
            .exposure
            .iter()
            .find(|e| e.check == "file-size-ratchet")
            .unwrap();
        assert_eq!(ratchet.source.as_deref(), Some("rulesets+historical_skips"));
        assert_eq!(
            ratchet.observed_skipped_paths,
            vec!["docs/prototypes/tokens.css".to_owned()]
        );
        assert_eq!(ratchet.skip_rate.as_deref(), Some("1/2 (50%)"));

        let linux_static = view
            .exposure
            .iter()
            .find(|e| e.check == "check (linux static)")
            .unwrap();
        assert_eq!(
            linux_static.source.as_deref(),
            Some("static_workflow+rulesets+historical_skips")
        );
        assert!(
            linux_static
                .static_paths
                .iter()
                .any(|p| p.contains("needs.scope.outputs."))
        );
        assert_eq!(
            linux_static.observed_skipped_paths,
            vec!["docs/prototypes/tokens.css".to_owned()]
        );
    }

    #[test]
    fn rate_limited_or_partial_host_fetches_report_partial_and_keep_static_risks() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workflows = scan_workflows_dir(&repo_root).unwrap();

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows,
            local_required_checks: Vec::new(),
            rulesets: Some(FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: Some("2027-01-01T12:00:00Z".to_owned()),
                message: "GitHub API rate limit exceeded".to_owned(),
                fetched_at_ms: 1_798_650_000_000,
            }),
            historical_checks: Some(FetchOutcome::Partial {
                value: vec![HistoricalRunObservation {
                    commit_sha: "abc".to_owned(),
                    scope: ObservationScope::TrunkCommit,
                    batch_id: None,
                    observed_at_ms: 1_798_649_000_000,
                    changed_paths: vec!["README.md".to_owned()],
                    checks: vec![make_check("index_rust", Some("SKIPPED"))],
                }],
                reason: "rate limit reached on page 2".to_owned(),
                fetched_at_ms: 1_798_650_000_000,
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Partial);
        assert_eq!(
            view.missing_sources,
            vec!["rulesets".to_owned(), "historical_checks".to_owned()]
        );
        // All 3 static risks from spannercg-scip-index.yml are preserved!
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["index_python", "index_rust", "publish"]);
        // Partial historical observation is also incorporated for index_rust.
        let index_rust = view
            .exposure
            .iter()
            .find(|e| e.check == "index_rust")
            .unwrap();
        assert_eq!(
            index_rust.observed_skipped_paths,
            vec!["README.md".to_owned()]
        );
    }

    fn write_workflow(repo_root: &Path, filename: &str, content: &str) {
        let workflows_dir = repo_root.join(".github").join("workflows");
        fs::create_dir_all(&workflows_dir).unwrap();
        fs::write(workflows_dir.join(filename), content).unwrap();
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn offline_uses_supremal_config_trunk_branch_and_required_checks() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path();

        fs::write(
            repo_root.join(CONFIG_PATH),
            r#"{
  "schema_version": 1,
  "policy": {
    "trunk_branch": "trunk",
    "required_checks": ["trunk_lint", "pr_only_gate"]
  }
}"#,
        )
        .unwrap();

        write_workflow(
            repo_root,
            "trunk.yml",
            r#"
name: Trunk CI
on:
  push:
    branches: [trunk]
    paths: ["src/**"]
jobs:
  trunk_lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
"#,
        );
        write_workflow(
            repo_root,
            "main-only.yml",
            r#"
name: Main CI
on:
  push:
    branches: [main]
    paths: ["src/**"]
jobs:
  main_only_check:
    runs-on: ubuntu-latest
    steps:
      - run: echo main
"#,
        );
        write_workflow(
            repo_root,
            "pr-only.yml",
            r#"
name: PR CI
on:
  pull_request:
    branches: [trunk]
    paths: ["docs/**"]
jobs:
  pr_only_gate:
    runs-on: ubuntu-latest
    steps:
      - run: echo pr
"#,
        );

        let view = analyze_repo_offline(repo_root).unwrap();
        assert_eq!(view.data_status, DataStatus::Partial);
        assert_eq!(
            view.missing_sources,
            vec!["rulesets".to_owned(), "historical_checks".to_owned()]
        );

        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["pr_only_gate", "trunk_lint"]);

        for entry in &view.exposure {
            assert_eq!(
                entry.source.as_deref(),
                Some("static_workflow+local_config")
            );
            assert!(
                entry
                    .reason
                    .contains("required by local .supremal.json policy"),
                "unexpected reason for {}: {}",
                entry.check,
                entry.reason
            );
            assert!(
                !entry.reason.contains("required by branch ruleset"),
                "offline run must not claim branch ruleset for {}",
                entry.check
            );
        }
    }

    #[test]
    fn offline_detects_git_master_and_origin_head_and_respects_precedence() {
        let temp = tempfile::tempdir().unwrap();
        let repo_root = temp.path();

        git_in(repo_root, &["init", "-b", "master"]);

        for (branch, job) in [
            ("master", "master_check"),
            ("release/v1", "release_check"),
            ("trunk", "trunk_check"),
            ("custom", "custom_check"),
        ] {
            write_workflow(
                repo_root,
                &format!("{job}.yml"),
                &format!(
                    "name: {job}\non:\n  push:\n    branches: [{branch}]\n    paths: ['src/**']\njobs:\n  {job}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo {job}\n"
                ),
            );
        }

        // 1. No .supremal.json, no origin/HEAD -> detects HEAD (master).
        let view = analyze_repo_offline(repo_root).unwrap();
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["master_check"]);

        // 2. origin/HEAD takes precedence over current HEAD.
        git_in(
            repo_root,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/release/v1",
            ],
        );
        let view = analyze_repo_offline(repo_root).unwrap();
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["release_check"]);

        // 3. .supremal.json policy.trunk_branch takes precedence over origin/HEAD and HEAD.
        fs::write(
            repo_root.join(CONFIG_PATH),
            r#"{"schema_version": 1, "policy": {"trunk_branch": "trunk"}}"#,
        )
        .unwrap();
        let view = analyze_repo_offline(repo_root).unwrap();
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["trunk_check"]);

        // 4. Explicit --branch override takes precedence over everything.
        let view = analyze_repo_offline_with_branch(repo_root, Some("custom")).unwrap();
        let names: Vec<_> = view.exposure.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(names, vec!["custom_check"]);

        // 5. Invalid branch override is rejected.
        let err = analyze_repo_offline_with_branch(repo_root, Some("-bad")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn offline_rejects_malformed_non_regular_and_oversized_supremal_config() {
        // Malformed JSON
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join(CONFIG_PATH), "{not valid json").unwrap();
        let err = analyze_repo_offline(temp.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("invalid .supremal.json"));

        // Schema validation error (unknown key + invalid trunk_branch)
        fs::write(
            temp.path().join(CONFIG_PATH),
            r#"{"policy": {"trunk_branch": "-bad"}}"#,
        )
        .unwrap();
        let err = analyze_repo_offline(temp.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("policy.trunk_branch"));

        // Oversized config (> MAX_CONFIG_BYTES)
        let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
        fs::write(temp.path().join(CONFIG_PATH), oversized).unwrap();
        let err = analyze_repo_offline(temp.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds maximum size"));

        // Directory instead of regular file
        fs::remove_file(temp.path().join(CONFIG_PATH)).unwrap();
        fs::create_dir(temp.path().join(CONFIG_PATH)).unwrap();
        let err = analyze_repo_offline(temp.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("not a regular file"));

        // Symlink instead of regular file
        #[cfg(unix)]
        {
            fs::remove_dir(temp.path().join(CONFIG_PATH)).unwrap();
            let target = temp.path().join("real.json");
            fs::write(&target, "{}").unwrap();
            std::os::unix::fs::symlink(&target, temp.path().join(CONFIG_PATH)).unwrap();
            let err = analyze_repo_offline(temp.path()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("not a regular file"));
        }
    }

    #[test]
    fn hybrid_unions_local_required_checks_with_host_rulesets() {
        let workflow = parse_workflow_yaml(
            ".github/workflows/ci.yml",
            r#"
name: CI
on:
  pull_request:
    paths: ["src/**"]
jobs:
  ruleset_only:
    runs-on: ubuntu-latest
    steps:
      - run: echo r
  local_only:
    runs-on: ubuntu-latest
    steps:
      - run: echo l
  both_required:
    runs-on: ubuntu-latest
    steps:
      - run: echo b
"#,
            Some(1_798_640_000_000),
        );

        let rulesets = vec![BranchRulesetSummary {
            id: 1,
            name: "main".to_owned(),
            enforcement: "active".to_owned(),
            target_branches: vec!["refs/heads/main".to_owned()],
            required_checks: vec![
                RequiredStatusCheck {
                    context: "ruleset_only".to_owned(),
                    integration_id: None,
                },
                RequiredStatusCheck {
                    context: "both_required".to_owned(),
                    integration_id: None,
                },
            ],
        }];

        let input = ExposureAnalysisInput {
            repository: Some("org/repo".to_owned()),
            account: None,
            trunk_branch: "main".to_owned(),
            workflows: vec![workflow],
            local_required_checks: vec!["local_only".to_owned(), "both_required".to_owned()],
            rulesets: Some(FetchOutcome::Complete {
                value: rulesets,
                fetched_at_ms: 1_798_650_000_000,
            }),
            historical_checks: Some(FetchOutcome::Empty {
                fetched_at_ms: 1_798_650_000_000,
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Ready);

        let find = |name: &str| {
            view.exposure
                .iter()
                .find(|e| e.check == name)
                .unwrap_or_else(|| panic!("missing exposure for {name}"))
        };

        let ruleset_only = find("ruleset_only");
        assert_eq!(
            ruleset_only.source.as_deref(),
            Some("static_workflow+rulesets")
        );
        assert!(ruleset_only.reason.contains("required by branch ruleset"));
        assert!(!ruleset_only.reason.contains(".supremal.json"));

        let local_only = find("local_only");
        assert_eq!(
            local_only.source.as_deref(),
            Some("static_workflow+local_config")
        );
        assert!(
            local_only
                .reason
                .contains("required by local .supremal.json policy")
        );
        assert!(!local_only.reason.contains("required by branch ruleset"));

        let both = find("both_required");
        assert_eq!(
            both.source.as_deref(),
            Some("static_workflow+rulesets+local_config")
        );
        assert!(both.reason.contains("required by branch ruleset"));
        assert!(
            both.reason
                .contains("required by local .supremal.json policy")
        );
    }
}
