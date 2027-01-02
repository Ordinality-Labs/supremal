//! Hybrid static workflow and historical skip exposure analyzer.
//!
//! Combines local GitHub Actions workflow parsing, read-only branch ruleset
//! required checks, and historical `SKIPPED` check-run correlation. Every
//! emitted exposure entry passes through [`forge_core::culprit::is_check_exposed`]
//! and feeds both `sup trunk` and [`TrunkView`].

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use forge_connect::exposure::{
    BranchRulesetSummary, CheckSkipHistory, HistoricalRunObservation, ParsedWorkflow,
    correlate_historical_skips, required_check_names, scan_workflows_dir,
};
use forge_connect::model::FetchOutcome;
use forge_core::culprit::{CheckSkipRule, is_check_exposed};

use crate::web::{DataStatus, ExposureView, StaleSource, TrunkView};

/// Default trunk branch analyzed when none is specified.
pub const DEFAULT_TRUNK_BRANCH: &str = "main";

/// Inputs for hybrid trunk check exposure analysis.
#[derive(Debug, Clone)]
pub struct ExposureAnalysisInput {
    pub repository: Option<String>,
    pub account: Option<String>,
    pub trunk_branch: String,
    pub workflows: Vec<ParsedWorkflow>,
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
        Self {
            repository,
            account: None,
            trunk_branch: trunk_branch.into(),
            workflows,
            rulesets: None,
            historical_checks: None,
        }
    }
}

/// Discover the nearest repository root starting at `start` by walking upward
/// for `.github/workflows` or `.git`.
pub fn discover_repo_root(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if dir.join(".github").join("workflows").is_dir() || dir.join(".git").exists() {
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

/// Analyze a local repository clone offline without any network or host account.
///
/// Always parses local `.github/workflows/*.yml` and `*.yaml` files and
/// explicitly records `rulesets` and `historical_checks` in `missing_sources`.
pub fn analyze_repo_offline(repo_root: &Path) -> io::Result<TrunkView> {
    let workflows = scan_workflows_dir(repo_root)?;
    let input = ExposureAnalysisInput::offline(
        local_repo_label(repo_root),
        DEFAULT_TRUNK_BRANCH,
        workflows,
    );
    Ok(analyze_exposure(&input))
}

/// Evaluate static workflow filters, branch rulesets, and historical skip
/// observations to produce a [`TrunkView`] whose `exposure` list is gated by
/// [`forge_core::culprit::is_check_exposed`].
pub fn analyze_exposure(input: &ExposureAnalysisInput) -> TrunkView {
    let mut missing_sources = Vec::new();
    let mut stale_sources = Vec::new();
    let mut partial_or_missing = false;

    let (rulesets, has_rulesets) = match &input.rulesets {
        Some(FetchOutcome::Complete { value, .. }) => (value.as_slice(), true),
        Some(FetchOutcome::Empty { .. }) => (&[][..], true),
        Some(FetchOutcome::Stale {
            value,
            age_ms,
            reason,
        }) => {
            stale_sources.push(StaleSource {
                source: "rulesets".to_owned(),
                age_ms: *age_ms,
                reason: reason.clone(),
            });
            (value.as_slice(), !value.is_empty())
        }
        Some(FetchOutcome::Partial { value, .. }) => {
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
        Some(FetchOutcome::Stale {
            value,
            age_ms,
            reason,
        }) => {
            stale_sources.push(StaleSource {
                source: "historical_checks".to_owned(),
                age_ms: *age_ms,
                reason: reason.clone(),
            });
            (value.as_slice(), !value.is_empty())
        }
        Some(FetchOutcome::Partial { value, .. }) => {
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

    let required_checks = required_check_names(rulesets);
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
            let is_required =
                required_checks.contains(&check_name) || required_checks.contains(&job.id);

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
            if has_rulesets && is_required {
                sources.push("rulesets");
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
            if is_required {
                reason_parts.push("required by branch ruleset".to_owned());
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
        let is_required = required_checks.contains(check_name);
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
        if has_rulesets && is_required {
            sources.push("rulesets");
        }
        sources.push("historical_skips");

        let mut reason = format!(
            "Observed SKIPPED in {} historical runs",
            hist.skip_rate_label()
        );
        if is_required {
            reason.push_str("; required by branch ruleset");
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
    } else if !stale_sources.is_empty() {
        DataStatus::Offline
    } else {
        DataStatus::Ready
    };

    TrunkView {
        data_status,
        missing_sources,
        stale_sources,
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

    #[test]
    fn stale_host_fetches_report_offline_and_preserve_age_and_reason() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workflows = scan_workflows_dir(&repo_root).unwrap();

        let cached_rulesets = vec![BranchRulesetSummary {
            id: 7,
            name: "main".to_owned(),
            enforcement: "active".to_owned(),
            target_branches: vec!["refs/heads/main".to_owned()],
            required_checks: vec![RequiredStatusCheck {
                context: "index_rust".to_owned(),
                integration_id: Some(15368),
            }],
        }];
        let cached_history = vec![HistoricalRunObservation {
            commit_sha: "abc1234".to_owned(),
            scope: ObservationScope::TrunkCommit,
            batch_id: None,
            observed_at_ms: 1_798_649_000_000,
            changed_paths: vec!["README.md".to_owned()],
            checks: vec![make_check("index_rust", Some("SKIPPED"))],
        }];

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows: workflows.clone(),
            rulesets: Some(FetchOutcome::Stale {
                value: cached_rulesets,
                age_ms: 120_000,
                reason: "serving cached rulesets while host is unreachable".to_owned(),
            }),
            historical_checks: Some(FetchOutcome::Stale {
                value: cached_history.clone(),
                age_ms: 300_000,
                reason: "serving cached check history after network timeout".to_owned(),
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Offline);
        assert!(view.missing_sources.is_empty());
        assert_eq!(
            view.stale_sources,
            vec![
                StaleSource {
                    source: "rulesets".to_owned(),
                    age_ms: 120_000,
                    reason: "serving cached rulesets while host is unreachable".to_owned(),
                },
                StaleSource {
                    source: "historical_checks".to_owned(),
                    age_ms: 300_000,
                    reason: "serving cached check history after network timeout".to_owned(),
                },
            ]
        );

        let index_rust = view
            .exposure
            .iter()
            .find(|e| e.check == "index_rust")
            .unwrap();
        assert_eq!(
            index_rust.source.as_deref(),
            Some("static_workflow+rulesets+historical_skips")
        );
        assert_eq!(
            index_rust.observed_skipped_paths,
            vec!["README.md".to_owned()]
        );

        // One fresh source and one stale source still maps to Offline (not Partial).
        let single_stale = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows,
            rulesets: Some(FetchOutcome::Complete {
                value: vec![],
                fetched_at_ms: 1_798_650_000_000,
            }),
            historical_checks: Some(FetchOutcome::Stale {
                value: cached_history,
                age_ms: 45_000,
                reason: "cached history".to_owned(),
            }),
        };
        let single_view = analyze_exposure(&single_stale);
        assert_eq!(single_view.data_status, DataStatus::Offline);
        assert!(single_view.missing_sources.is_empty());
        assert_eq!(
            single_view.stale_sources,
            vec![StaleSource {
                source: "historical_checks".to_owned(),
                age_ms: 45_000,
                reason: "cached history".to_owned(),
            }]
        );
    }

    #[test]
    fn mixed_stale_and_degraded_fetches_report_partial_with_separate_sources() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workflows = scan_workflows_dir(&repo_root).unwrap();

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows,
            rulesets: Some(FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: Some("2027-01-01T12:00:00Z".to_owned()),
                message: "GitHub API rate limit exceeded".to_owned(),
                fetched_at_ms: 1_798_650_000_000,
            }),
            historical_checks: Some(FetchOutcome::Stale {
                value: vec![HistoricalRunObservation {
                    commit_sha: "abc".to_owned(),
                    scope: ObservationScope::TrunkCommit,
                    batch_id: None,
                    observed_at_ms: 1_798_649_000_000,
                    changed_paths: vec!["README.md".to_owned()],
                    checks: vec![make_check("index_rust", Some("SKIPPED"))],
                }],
                age_ms: 90_000,
                reason: "using cached history during rate limit".to_owned(),
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Partial);
        assert_eq!(view.missing_sources, vec!["rulesets".to_owned()]);
        assert_eq!(
            view.stale_sources,
            vec![StaleSource {
                source: "historical_checks".to_owned(),
                age_ms: 90_000,
                reason: "using cached history during rate limit".to_owned(),
            }]
        );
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

    #[test]
    fn stale_source_reason_redacts_secrets_in_trunk_view_and_envelope() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let workflows = scan_workflows_dir(&repo_root).unwrap();
        let token = concat!("ghp_", "staleSourceExposureFixture0123456789");

        let input = ExposureAnalysisInput {
            repository: Some("Ordinality-Labs/supremal".to_owned()),
            account: Some("github:github.com:1".to_owned()),
            trunk_branch: "main".to_owned(),
            workflows,
            rulesets: Some(FetchOutcome::Stale {
                value: vec![],
                age_ms: 60_000,
                reason: format!("refresh failed with Authorization: Bearer {token}"),
            }),
            historical_checks: Some(FetchOutcome::Complete {
                value: vec![],
                fetched_at_ms: 1_798_650_000_000,
            }),
        };

        let view = analyze_exposure(&input);
        assert_eq!(view.data_status, DataStatus::Offline);

        let rendered = view.to_json();
        assert!(!rendered.to_string().contains(token));
        assert_eq!(rendered["data_status"], "offline");
        assert_eq!(rendered["stale_sources"][0]["source"], "rulesets");
        assert_eq!(rendered["stale_sources"][0]["age_ms"], 60_000);
        assert!(
            rendered["stale_sources"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );

        let envelope = crate::views::trunk_from_view(&view);
        assert!(!envelope.to_string().contains(token));
        assert_eq!(envelope["data"]["data_status"], "offline");
        assert_eq!(envelope["data"]["stale_sources"], rendered["stale_sources"]);
    }
}
