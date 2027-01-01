//! CI result binding, declared inputs, and replay (Design §12).

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::check_class::CheckClass;
use crate::trunk::CheckVerdict;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputKind {
    Path,
    Lockfile,
    ToolVersion,
}

impl InputKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Lockfile => "lockfile",
            Self::ToolVersion => "tool-version",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InputKey {
    pub kind: InputKind,
    pub name: String,
}

pub type InputFingerprints = BTreeMap<InputKey, String>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CandidateSpec {
    pub tree: Option<String>,
    pub base_commit: Option<String>,
    pub check_name: Option<String>,
    pub workflow_digest: Option<String>,
    pub environment: Option<String>,
    pub reporter: Option<String>,
    pub reporter_trusted: bool,
    pub inputs: InputFingerprints,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultBinding {
    pub id: String,
    pub scope: CandidateSpec,
    pub verdict: CheckVerdict,
}

pub type HistoricalRun = ResultBinding;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingField {
    Tree,
    BaseCommit,
    CheckName,
    WorkflowDigest,
    Environment,
    Reporter,
}

impl BindingField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::BaseCommit => "base commit",
            Self::CheckName => "check name",
            Self::WorkflowDigest => "workflow digest",
            Self::Environment => "environment",
            Self::Reporter => "reporter",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceField {
    Binding(BindingField),
    Input(InputKey),
}

impl fmt::Display for EvidenceField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Binding(field) => f.write_str(field.as_str()),
            Self::Input(key) => write!(f, "{} {:?}", key.kind.as_str(), key.name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleReason {
    pub field: EvidenceField,
    pub recorded: String,
    pub candidate: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownReason {
    Missing {
        field: EvidenceField,
        recorded: bool,
        candidate: bool,
    },
    UntrustedReporter,
    NoVerdict,
    MissingResultId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applicability {
    Applies {
        verdict: CheckVerdict,
        reused_across_trees: bool,
    },
    Stale {
        reasons: Vec<StaleReason>,
    },
    CannotTell {
        reasons: Vec<UnknownReason>,
    },
}

impl Applicability {
    pub const fn satisfies_rule(&self) -> bool {
        matches!(
            self,
            Self::Applies {
                verdict: CheckVerdict::Pass,
                ..
            }
        )
    }

    pub fn explain(&self) -> String {
        match self {
            Self::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees,
            } => String::from(if *reused_across_trees {
                "Applies (reused across trees with identical declared inputs)"
            } else {
                "Applies"
            }),
            Self::Applies {
                verdict: CheckVerdict::Fail,
                ..
            } => String::from("Applies (failing verdict; does not satisfy rule)"),
            Self::Applies {
                verdict: CheckVerdict::NotEvaluated,
                ..
            } => String::from("Applies (not evaluated; does not satisfy rule)"),
            Self::Stale { reasons } => {
                let mut explanation = String::from("Stale:");
                for reason in reasons {
                    let _ = write!(
                        explanation,
                        "\n- {} changed ({:?} -> {:?})",
                        reason.field, reason.recorded, reason.candidate
                    );
                }
                explanation
            }
            Self::CannotTell { reasons } => {
                let mut explanation = String::from("Cannot tell:");
                for reason in reasons {
                    match reason {
                        UnknownReason::Missing {
                            field,
                            recorded,
                            candidate,
                        } => {
                            let side = match (recorded, candidate) {
                                (true, true) => "result and candidate",
                                (true, false) => "result",
                                _ => "candidate",
                            };
                            let _ = write!(explanation, "\n- {field} missing from {side}");
                        }
                        UnknownReason::UntrustedReporter => {
                            explanation.push_str("\n- reporter is not trusted");
                        }
                        UnknownReason::NoVerdict => {
                            explanation.push_str("\n- result was not evaluated");
                        }
                        UnknownReason::MissingResultId => {
                            explanation
                                .push_str("\n- result ID needed for the reuse log is missing");
                        }
                    }
                }
                explanation
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckInputDeclaration {
    pub check_name: String,
    pub class: CheckClass,
    pub paths: Vec<String>,
    pub lockfiles: Vec<String>,
    pub tool_versions: Vec<String>,
}

impl CheckInputDeclaration {
    pub fn inputs(&self) -> impl Iterator<Item = InputKey> + '_ {
        [
            (InputKind::Path, &self.paths),
            (InputKind::Lockfile, &self.lockfiles),
            (InputKind::ToolVersion, &self.tool_versions),
        ]
        .into_iter()
        .flat_map(|(kind, names)| {
            names.iter().map(move |name| InputKey {
                kind,
                name: name.clone(),
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEvidence {
    pub id: String,
    pub tree: Option<String>,
    pub verdict: CheckVerdict,
}

impl From<&HistoricalRun> for RunEvidence {
    fn from(run: &HistoricalRun) -> Self {
        Self {
            id: run.id.clone(),
            tree: run.scope.tree.clone(),
            verdict: run.verdict,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationContradiction {
    pub first: RunEvidence,
    pub second: RunEvidence,
}

impl fmt::Display for DeclarationContradiction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "identical declared inputs had different verdicts: run {:?} (tree {:?}) {:?}, run {:?} (tree {:?}) {:?}",
            self.first.id,
            self.first.tree.as_deref().unwrap_or("unknown"),
            self.first.verdict,
            self.second.id,
            self.second.tree.as_deref().unwrap_or("unknown"),
            self.second.verdict
        )
    }
}

/// Proof that the declaration was checked against the supplied history.
#[derive(Debug)]
pub struct VerifiedDeclaration<'a> {
    declaration: &'a CheckInputDeclaration,
    verified_workflows: BTreeSet<&'a str>,
}

impl VerifiedDeclaration<'_> {
    pub fn has_verified_workflows(&self) -> bool {
        !self.verified_workflows.is_empty()
    }

    fn covers_workflow(&self, digest: Option<&String>) -> bool {
        known(digest).is_some_and(|digest| self.verified_workflows.contains(digest))
    }
}

pub fn verify_declaration_against_history<'a>(
    declaration: &'a CheckInputDeclaration,
    history: &'a [HistoricalRun],
) -> Result<VerifiedDeclaration<'a>, DeclarationContradiction> {
    let keys: Vec<_> = declaration.inputs().collect();
    let mut seen = BTreeMap::<(&str, &str, &str, &str, Vec<&str>), &HistoricalRun>::new();
    let mut passing_trees = BTreeMap::<&str, BTreeSet<&str>>::new();
    for run in history {
        if !run.scope.reporter_trusted
            || run.verdict == CheckVerdict::NotEvaluated
            || run.scope.check_name.as_deref() != Some(&declaration.check_name)
        {
            continue;
        }
        let Some(tree) = known(run.scope.tree.as_ref()) else {
            continue;
        };
        let Some(workflow) = known(run.scope.workflow_digest.as_ref()) else {
            continue;
        };
        let Some(environment) = known(run.scope.environment.as_ref()) else {
            continue;
        };
        let Some(base_commit) = known(run.scope.base_commit.as_ref()) else {
            continue;
        };
        let Some(reporter) = known(run.scope.reporter.as_ref()) else {
            continue;
        };
        let Some(values) = keys
            .iter()
            .map(|key| known(run.scope.inputs.get(key)))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        match seen.entry((workflow, environment, base_commit, reporter, values)) {
            alloc::collections::btree_map::Entry::Occupied(first) => {
                if first.get().verdict != run.verdict {
                    return Err(DeclarationContradiction {
                        first: (*first.get()).into(),
                        second: run.into(),
                    });
                }
            }
            alloc::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(run);
            }
        }
        if run.verdict == CheckVerdict::Pass {
            passing_trees.entry(workflow).or_default().insert(tree);
        }
    }
    let verified_workflows = passing_trees
        .into_iter()
        .filter_map(|(workflow, trees)| (trees.len() >= 2).then_some(workflow))
        .collect();
    Ok(VerifiedDeclaration {
        declaration,
        verified_workflows,
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReusePolicy {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReuseLogEntry {
    pub check_name: String,
    pub source_result_id: String,
    pub verdict: CheckVerdict,
    pub source_tree: String,
    pub target_tree: String,
    pub base_commit: String,
    pub workflow_digest: String,
    pub environment: String,
    pub reporter: String,
    pub matched_inputs: InputFingerprints,
    pub recorded_at_ms: Option<i64>,
}

/// A cross-tree result cannot be returned as applicable unless its audit entry is recorded.
pub fn compare_result<E>(
    result: &ResultBinding,
    candidate: &CandidateSpec,
    declaration: Option<&VerifiedDeclaration<'_>>,
    policy: ReusePolicy,
    append_log: impl FnOnce(&ReuseLogEntry) -> Result<(), E>,
) -> Result<Applicability, E> {
    let (applicability, audit) = compare(
        result,
        candidate,
        declaration.map(|proof| proof.declaration),
        ReusePolicy {
            enabled: policy.enabled
                && declaration
                    .is_some_and(|proof| proof.covers_workflow(candidate.workflow_digest.as_ref())),
        },
    );
    if let Some(entry) = audit {
        append_log(&entry)?;
    }
    Ok(applicability)
}

fn known(value: Option<&String>) -> Option<&str> {
    value
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
}

fn compare(
    result: &ResultBinding,
    candidate: &CandidateSpec,
    declaration: Option<&CheckInputDeclaration>,
    policy: ReusePolicy,
) -> (Applicability, Option<ReuseLogEntry>) {
    let recorded = &result.scope;
    let mut unknown = Vec::new();
    let mut stale = Vec::new();
    for (field, before, after) in [
        (BindingField::Tree, &recorded.tree, &candidate.tree),
        (
            BindingField::BaseCommit,
            &recorded.base_commit,
            &candidate.base_commit,
        ),
        (
            BindingField::CheckName,
            &recorded.check_name,
            &candidate.check_name,
        ),
        (
            BindingField::WorkflowDigest,
            &recorded.workflow_digest,
            &candidate.workflow_digest,
        ),
        (
            BindingField::Environment,
            &recorded.environment,
            &candidate.environment,
        ),
        (
            BindingField::Reporter,
            &recorded.reporter,
            &candidate.reporter,
        ),
    ] {
        compare_field(
            EvidenceField::Binding(field),
            known(before.as_ref()),
            known(after.as_ref()),
            &mut stale,
            &mut unknown,
        );
    }
    if !recorded.reporter_trusted || !candidate.reporter_trusted {
        unknown.push(UnknownReason::UntrustedReporter);
    }
    if result.verdict == CheckVerdict::NotEvaluated {
        unknown.push(UnknownReason::NoVerdict);
    }

    let cross_tree = stale
        .first()
        .is_some_and(|reason| reason.field == EvidenceField::Binding(BindingField::Tree));
    let declaration = declaration.filter(|declaration| {
        recorded.check_name.as_ref() == Some(&declaration.check_name)
            && candidate.check_name.as_ref() == Some(&declaration.check_name)
    });
    let inputs: Vec<_> = declaration
        .into_iter()
        .flat_map(CheckInputDeclaration::inputs)
        .collect();
    let may_reuse = policy.enabled
        && result.verdict == CheckVerdict::Pass
        && declaration.is_some_and(|decl| decl.class == CheckClass::Composable)
        && !inputs.is_empty()
        && cross_tree
        && stale.len() == 1;

    for key in &inputs {
        let before = known(recorded.inputs.get(key));
        let after = known(candidate.inputs.get(key));
        if may_reuse || (before.is_some() && after.is_some()) {
            compare_field(
                EvidenceField::Input(key.clone()),
                before,
                after,
                &mut stale,
                &mut unknown,
            );
        }
    }
    if may_reuse && result.id.trim().is_empty() {
        unknown.push(UnknownReason::MissingResultId);
    }
    if !unknown.is_empty() {
        return (Applicability::CannotTell { reasons: unknown }, None);
    }
    if may_reuse {
        let tree = stale.remove(0);
        if stale.is_empty() {
            let declaration = declaration.expect("reuse requires a declaration");
            let matched_inputs = inputs
                .into_iter()
                .map(|key| {
                    let fingerprint = recorded.inputs[&key].clone();
                    (key, fingerprint)
                })
                .collect();
            return (
                Applicability::Applies {
                    verdict: result.verdict,
                    reused_across_trees: true,
                },
                Some(ReuseLogEntry {
                    check_name: declaration.check_name.clone(),
                    source_result_id: result.id.clone(),
                    verdict: result.verdict,
                    source_tree: tree.recorded,
                    target_tree: tree.candidate,
                    base_commit: recorded
                        .base_commit
                        .clone()
                        .expect("reuse requires base_commit"),
                    workflow_digest: recorded
                        .workflow_digest
                        .clone()
                        .expect("reuse requires workflow_digest"),
                    environment: recorded
                        .environment
                        .clone()
                        .expect("reuse requires environment"),
                    reporter: recorded.reporter.clone().expect("reuse requires reporter"),
                    matched_inputs,
                    recorded_at_ms: None,
                }),
            );
        }
    }
    if stale.is_empty() {
        (
            Applicability::Applies {
                verdict: result.verdict,
                reused_across_trees: false,
            },
            None,
        )
    } else {
        (Applicability::Stale { reasons: stale }, None)
    }
}

fn compare_field(
    field: EvidenceField,
    recorded: Option<&str>,
    candidate: Option<&str>,
    stale: &mut Vec<StaleReason>,
    unknown: &mut Vec<UnknownReason>,
) {
    match (recorded, candidate) {
        (Some(before), Some(after)) if before != after => stale.push(StaleReason {
            field,
            recorded: String::from(before),
            candidate: String::from(after),
        }),
        (Some(_), Some(_)) => {}
        _ => unknown.push(UnknownReason::Missing {
            field,
            recorded: recorded.is_none(),
            candidate: candidate.is_none(),
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenFailure {
    pub failure: RunEvidence,
    pub reused_pass: ReuseLogEntry,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayReport {
    pub reused_passes: Vec<ReuseLogEntry>,
    pub hidden_failures: Vec<HiddenFailure>,
}

/// Test a proposed declaration without first rejecting contradictions, so a
/// failure the proposal would hide remains visible. Only earlier real passes
/// can be sources; a reuse is never itself another source.
pub fn replay_recorded_results(
    runs: &[HistoricalRun],
    declaration: &CheckInputDeclaration,
    policy: ReusePolicy,
) -> ReplayReport {
    let mut report = ReplayReport::default();
    if !policy.enabled || declaration.class != CheckClass::Composable {
        return report;
    }
    let mut passes: Vec<&HistoricalRun> = Vec::new();
    for run in runs {
        if run.scope.check_name.as_ref() != Some(&declaration.check_name)
            || run.verdict == CheckVerdict::NotEvaluated
        {
            continue;
        }
        if let Some(entry) = passes
            .iter()
            .rev()
            .find_map(|pass| compare(pass, &run.scope, Some(declaration), policy).1)
        {
            if run.verdict == CheckVerdict::Fail {
                report.hidden_failures.push(HiddenFailure {
                    failure: run.into(),
                    reused_pass: entry.clone(),
                });
            }
            report.reused_passes.push(entry);
        }
        if run.verdict == CheckVerdict::Pass {
            passes.push(run);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    const ENABLED: ReusePolicy = ReusePolicy { enabled: true };

    fn key(kind: InputKind, name: &str) -> InputKey {
        InputKey {
            kind,
            name: name.into(),
        }
    }

    fn declaration() -> CheckInputDeclaration {
        CheckInputDeclaration {
            check_name: "lint".into(),
            class: CheckClass::Composable,
            paths: vec!["src/lib.rs".into()],
            lockfiles: vec!["Cargo.lock".into()],
            tool_versions: vec!["rustc".into()],
        }
    }

    fn run(tree: &str, verdict: CheckVerdict) -> ResultBinding {
        ResultBinding {
            id: format!("run-{tree}"),
            scope: CandidateSpec {
                tree: Some(tree.into()),
                base_commit: Some("base".into()),
                check_name: Some("lint".into()),
                workflow_digest: Some("digest".into()),
                environment: Some("linux".into()),
                reporter: Some("runner".into()),
                reporter_trusted: true,
                inputs: declaration()
                    .inputs()
                    .map(|key| (key, "original".into()))
                    .collect(),
            },
            verdict,
        }
    }

    #[test]
    fn exact_binding_applies_and_each_changed_binding_field_is_named() {
        let result = run("a", CheckVerdict::Pass);
        let check = |candidate: &CandidateSpec| {
            compare_result(&result, candidate, None, ENABLED, |_| -> Result<(), ()> {
                panic!("exact or stale results must not be logged")
            })
            .unwrap()
        };
        assert_eq!(
            check(&result.scope),
            Applicability::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees: false,
            }
        );
        assert!(check(&result.scope).satisfies_rule());

        let mut candidate = result.scope.clone();
        for (field, value) in [
            (BindingField::Tree, &mut candidate.tree),
            (BindingField::BaseCommit, &mut candidate.base_commit),
            (BindingField::CheckName, &mut candidate.check_name),
            (BindingField::WorkflowDigest, &mut candidate.workflow_digest),
            (BindingField::Environment, &mut candidate.environment),
            (BindingField::Reporter, &mut candidate.reporter),
        ] {
            *value = Some(field.as_str().into());
        }
        let stale = check(&candidate);
        assert!(!stale.satisfies_rule());
        let Applicability::Stale { reasons } = &stale else {
            panic!("{stale:?}")
        };
        assert_eq!(reasons.len(), 6);
        for reason in reasons {
            assert!(
                stale
                    .explain()
                    .contains(&format!("{} changed", reason.field))
            );
            assert_ne!(reason.recorded, reason.candidate);
        }
    }

    #[test]
    fn unknown_or_untrusted_binding_cannot_satisfy_a_rule() {
        let result = run("a", CheckVerdict::NotEvaluated);
        let candidate = CandidateSpec::default();
        let outcome =
            compare_result(&result, &candidate, None, ENABLED, |_| Ok::<_, ()>(())).unwrap();
        assert!(!outcome.satisfies_rule());
        let Applicability::CannotTell { reasons } = &outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(reasons.len(), 8);
        assert!(outcome.explain().contains("tree missing from candidate"));
        assert!(outcome.explain().contains("reporter is not trusted"));
        assert!(outcome.explain().contains("result was not evaluated"));
    }

    #[test]
    fn enabled_verified_composable_reuse_requires_known_identical_inputs_and_an_audit() {
        let result = run("a", CheckVerdict::Pass);
        let second_pass = run("p2", CheckVerdict::Pass);
        let history = [result.clone(), second_pass];
        let mut candidate = run("b", CheckVerdict::Pass).scope;
        let decl = declaration();
        let proof = verify_declaration_against_history(&decl, &history).unwrap();
        let decide = |candidate: &CandidateSpec,
                      proof: Option<&VerifiedDeclaration<'_>>,
                      policy,
                      log: &mut Vec<ReuseLogEntry>| {
            compare_result(&result, candidate, proof, policy, |entry| {
                log.push(entry.clone());
                Ok::<_, ()>(())
            })
            .unwrap()
        };
        let mut log = Vec::new();
        assert!(matches!(
            decide(&candidate, Some(&proof), ReusePolicy::default(), &mut log),
            Applicability::Stale { .. }
        ));
        assert!(matches!(
            decide(&candidate, None, ENABLED, &mut log),
            Applicability::Stale { .. }
        ));
        let empty = verify_declaration_against_history(&decl, &[]).unwrap();
        assert!(matches!(
            decide(&candidate, Some(&empty), ENABLED, &mut log),
            Applicability::Stale { .. }
        ));
        for class in [
            CheckClass::Local,
            CheckClass::WholeTree,
            CheckClass::External,
        ] {
            let decl = CheckInputDeclaration {
                class,
                ..decl.clone()
            };
            let proof = verify_declaration_against_history(&decl, &history).unwrap();
            assert!(matches!(
                decide(&candidate, Some(&proof), ENABLED, &mut log),
                Applicability::Stale { .. }
            ));
        }
        candidate.base_commit = Some("changed-base".into());
        assert!(
            decide(&candidate, Some(&proof), ENABLED, &mut log)
                .explain()
                .contains("base commit changed")
        );
        candidate.base_commit = result.scope.base_commit.clone();
        assert!(log.is_empty());
        assert_eq!(
            decide(&candidate, Some(&proof), ENABLED, &mut log),
            Applicability::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees: true,
            }
        );
        assert_eq!(
            log,
            vec![ReuseLogEntry {
                check_name: "lint".into(),
                source_result_id: "run-a".into(),
                verdict: CheckVerdict::Pass,
                source_tree: "a".into(),
                target_tree: "b".into(),
                base_commit: "base".into(),
                workflow_digest: "digest".into(),
                environment: "linux".into(),
                reporter: "runner".into(),
                matched_inputs: result.scope.inputs.clone(),
                recorded_at_ms: None,
            }]
        );
        assert_eq!(
            compare_result(&result, &candidate, Some(&proof), ENABLED, |_| Err(
                "audit unavailable"
            )),
            Err("audit unavailable")
        );
        for (kind, name) in [
            (InputKind::Path, "src/lib.rs"),
            (InputKind::Lockfile, "Cargo.lock"),
            (InputKind::ToolVersion, "rustc"),
        ] {
            let key = key(kind, name);
            candidate.inputs.insert(key.clone(), "new".into());
            assert_eq!(
                decide(&candidate, Some(&proof), ENABLED, &mut log),
                Applicability::Stale {
                    reasons: vec![StaleReason {
                        field: EvidenceField::Input(key.clone()),
                        recorded: "original".into(),
                        candidate: "new".into(),
                    }]
                }
            );
            candidate.inputs.remove(&key);
            assert_eq!(
                decide(&candidate, Some(&proof), ENABLED, &mut log),
                Applicability::CannotTell {
                    reasons: vec![UnknownReason::Missing {
                        field: EvidenceField::Input(key.clone()),
                        recorded: false,
                        candidate: true,
                    }]
                }
            );
            candidate.inputs.insert(key, "original".into());
        }
        assert_eq!(log.len(), 1);
    }

    #[test]
    fn reuse_requires_historical_evidence_for_the_matching_workflow() {
        let decl = declaration();
        let old = run("old", CheckVerdict::Fail);
        let mut result = run("a", CheckVerdict::Pass);
        result.scope.workflow_digest = Some("new-digest".into());
        let mut second = run("a2", CheckVerdict::Pass);
        second.scope.workflow_digest = Some("new-digest".into());
        let mut candidate = result.scope.clone();
        candidate.tree = Some("b".into());

        let old_proof =
            verify_declaration_against_history(&decl, core::slice::from_ref(&old)).unwrap();
        assert!(!old_proof.has_verified_workflows());
        assert!(matches!(
            compare_result(
                &result,
                &candidate,
                Some(&old_proof),
                ENABLED,
                |_| -> Result<(), ()> { panic!("an unverified workflow must not be reused") }
            )
            .unwrap(),
            Applicability::Stale { .. }
        ));

        let single_tree_history = [old.clone(), result.clone()];
        let single_tree_proof =
            verify_declaration_against_history(&decl, &single_tree_history).unwrap();
        assert!(!single_tree_proof.has_verified_workflows());
        assert!(matches!(
            compare_result(
                &result,
                &candidate,
                Some(&single_tree_proof),
                ENABLED,
                |_| -> Result<(), ()> { panic!("a single tree must not authorize reuse") }
            )
            .unwrap(),
            Applicability::Stale { .. }
        ));

        let history = [old, result.clone(), second];
        let proof = verify_declaration_against_history(&decl, &history).unwrap();
        assert!(proof.has_verified_workflows());
        assert_eq!(
            compare_result(&result, &candidate, Some(&proof), ENABLED, |_| Ok::<_, ()>(
                ()
            ))
            .unwrap(),
            Applicability::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees: true,
            }
        );
    }

    #[test]
    fn untrusted_history_neither_authorizes_reuse_nor_contradicts_a_declaration() {
        let decl = declaration();
        let result = run("a", CheckVerdict::Pass);
        let second = run("a2", CheckVerdict::Pass);
        let candidate = run("b", CheckVerdict::Pass).scope;
        let mut untrusted = run("untrusted", CheckVerdict::Fail);
        untrusted.scope.reporter_trusted = false;

        let proof =
            verify_declaration_against_history(&decl, core::slice::from_ref(&untrusted)).unwrap();
        assert!(matches!(
            compare_result(
                &result,
                &candidate,
                Some(&proof),
                ENABLED,
                |_| -> Result<(), ()> { panic!("untrusted history must not authorize reuse") }
            )
            .unwrap(),
            Applicability::Stale { .. }
        ));

        let history = [result.clone(), second, untrusted];
        let proof = verify_declaration_against_history(&decl, &history).unwrap();
        assert_eq!(
            compare_result(&result, &candidate, Some(&proof), ENABLED, |_| Ok::<_, ()>(
                ()
            ))
            .unwrap(),
            Applicability::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees: true,
            }
        );
    }

    #[test]
    fn failing_verdict_never_satisfies_rule_or_reuses_across_trees() {
        let decl = declaration();
        let pass_a = run("a", CheckVerdict::Pass);
        let pass_b = run("b", CheckVerdict::Pass);
        let history = [pass_a, pass_b];
        let proof = verify_declaration_against_history(&decl, &history).unwrap();

        let failing = run("a", CheckVerdict::Fail);
        let exact = compare_result(
            &failing,
            &failing.scope,
            Some(&proof),
            ENABLED,
            |_| -> Result<(), ()> { panic!("exact failing verdict must not be logged") },
        )
        .unwrap();
        assert_eq!(
            exact,
            Applicability::Applies {
                verdict: CheckVerdict::Fail,
                reused_across_trees: false,
            }
        );
        assert!(!exact.satisfies_rule());
        assert!(exact.explain().contains("failing verdict"));

        let candidate = run("c", CheckVerdict::Pass).scope;
        let cross_tree = compare_result(
            &failing,
            &candidate,
            Some(&proof),
            ENABLED,
            |_| -> Result<(), ()> { panic!("failing verdict must not reuse across trees") },
        )
        .unwrap();
        assert!(!cross_tree.satisfies_rule());
        assert!(matches!(cross_tree, Applicability::Stale { .. }));
    }

    #[test]
    fn history_keys_by_full_binding_context_and_requires_two_distinct_passing_trees() {
        let decl = declaration();
        let linux_pass_a = run("a", CheckVerdict::Pass);
        let mut linux_pass_a_dup = run("a", CheckVerdict::Pass);
        linux_pass_a_dup.id = "run-a-2".into();
        let mut macos_fail_b = run("b", CheckVerdict::Fail);
        macos_fail_b.scope.environment = Some("macos".into());
        let mut other_base_fail_c = run("c", CheckVerdict::Fail);
        other_base_fail_c.scope.base_commit = Some("other-base".into());
        let mut other_reporter_fail_d = run("d", CheckVerdict::Fail);
        other_reporter_fail_d.scope.reporter = Some("other-runner".into());
        let mut empty_tree_pass = run("e", CheckVerdict::Pass);
        empty_tree_pass.scope.tree = Some("   ".into());

        // Different environment/base/reporter with identical declared inputs must not contradict.
        // Duplicate tree "a" and blank tree "   " do not count as a second distinct passing tree.
        let single_tree_history = [
            linux_pass_a.clone(),
            linux_pass_a_dup,
            macos_fail_b.clone(),
            other_base_fail_c,
            other_reporter_fail_d,
            empty_tree_pass,
        ];
        let proof = verify_declaration_against_history(&decl, &single_tree_history).unwrap();
        assert!(!proof.has_verified_workflows());

        // Adding a second distinct passing tree authorizes the workflow while keeping cross-env
        // failures non-contradictory.
        let linux_pass_e = run("e", CheckVerdict::Pass);
        let two_tree_history = [linux_pass_a, linux_pass_e, macos_fail_b];
        let proof = verify_declaration_against_history(&decl, &two_tree_history).unwrap();
        assert!(proof.has_verified_workflows());
    }

    #[test]
    fn replay_exposes_the_same_concrete_failure_that_invalidates_the_declaration() {
        let declaration = declaration();
        let pass = run("a", CheckVerdict::Pass);
        let other_pass = run("b", CheckVerdict::Pass);
        let mut fail = run("c", CheckVerdict::Fail);
        let lockfile = key(InputKind::Lockfile, "Cargo.lock");
        fail.scope.inputs.insert(lockfile, "new".into());
        let history = [pass, other_pass, fail];
        assert!(verify_declaration_against_history(&declaration, &history).is_ok());
        let safe = replay_recorded_results(&history, &declaration, ENABLED);
        assert_eq!(safe.reused_passes.len(), 1);
        assert!(safe.hidden_failures.is_empty());
        assert_eq!(
            replay_recorded_results(&history, &declaration, ReusePolicy::default()),
            ReplayReport::default()
        );
        assert_eq!(
            replay_recorded_results(&[], &declaration, ENABLED),
            ReplayReport::default()
        );

        let incomplete = CheckInputDeclaration {
            lockfiles: Vec::new(),
            ..declaration
        };
        let failure = verify_declaration_against_history(&incomplete, &history).unwrap_err();
        assert_eq!(failure.first, (&history[0]).into());
        assert_eq!(failure.second, (&history[2]).into());
        let unsafe_replay = replay_recorded_results(&history, &incomplete, ENABLED);
        assert_eq!(unsafe_replay.hidden_failures.len(), 1);
        let hidden = &unsafe_replay.hidden_failures[0];
        assert_eq!(hidden.failure, failure.second);
        assert_eq!(hidden.reused_pass.source_result_id, "run-b");
        assert_eq!(hidden.reused_pass.target_tree, "c");
    }
}
