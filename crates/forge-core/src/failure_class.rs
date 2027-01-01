//! Classification of recorded check attempts, independent of batch attribution.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::ci_evidence::{BoundCiResult, ReporterTrust};
use crate::incident::{FailureSignature, parse_failure_signature};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Passed,
    Failed,
    Infrastructure,
    Quota,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    Code,
    Flaky,
    Infrastructure,
    Quota,
    Unknown,
}

impl FailureClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Flaky => "flaky",
            Self::Infrastructure => "infrastructure",
            Self::Quota => "quota",
            Self::Unknown => "unknown",
        }
    }
}

/// Comparable reruns must have every field known and equal, including the
/// check name on the attempt. Supply this only for a trusted report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope<'a> {
    pub tree: &'a str,
    pub base: &'a str,
    pub workflow: &'a str,
    pub environment: &'a str,
    pub reporter: &'a str,
}

impl Scope<'_> {
    fn is_known(self) -> bool {
        [
            self.tree,
            self.base,
            self.workflow,
            self.environment,
            self.reporter,
        ]
        .iter()
        .all(|field| !field.trim().is_empty())
    }
}

fn bound_scope(result: &BoundCiResult) -> Option<Scope<'_>> {
    if result.reporter_trust != ReporterTrust::Trusted {
        return None;
    }
    let b = &result.binding;
    let scope = Scope {
        tree: b.tree.as_deref()?,
        base: b.base.as_deref()?,
        workflow: b.workflow_digest.as_deref()?,
        environment: b.environment.as_deref()?,
        reporter: b.reporter.as_deref()?,
    };
    scope.is_known().then_some(scope)
}

#[derive(Debug)]
pub struct ClassifiedFailure<'a> {
    pub attempt: &'a str,
    pub check: &'a str,
    pub class: FailureClass,
    pub signature: Option<FailureSignature<'a>>,
    pub diagnostic: Option<&'a str>,
    pub matching_passes: usize,
    pub matching_failures: usize,
}

impl ClassifiedFailure<'_> {
    pub const fn suggest_rerun(&self) -> bool {
        matches!(self.class, FailureClass::Infrastructure) && self.matching_failures < 2
    }
}

#[derive(Debug)]
pub struct FlakyTest<'a> {
    pub check: &'a str,
    pub test: String,
    pub failed_attempts: usize,
    pub passed_attempts: usize,
    pub delayed_landings: usize,
}

#[derive(Debug, Default)]
pub struct Report<'a> {
    pub failures: Vec<ClassifiedFailure<'a>>,
    pub flaky_tests: Vec<FlakyTest<'a>>,
}

struct Evidence<'a> {
    class: FailureClass,
    signature: Option<FailureSignature<'a>>,
    diagnostic: Option<&'a str>,
    test: bool,
}

type SignatureKey<'a> = (&'a str, &'a str, &'a str);

fn signature_key<'a>(signature: &'a FailureSignature<'_>) -> SignatureKey<'a> {
    (signature.check, signature.kind, &signature.subject)
}

impl Evidence<'_> {
    fn repeat_key(&self) -> Option<SignatureKey<'_>> {
        self.signature.as_ref().map(signature_key).or_else(|| {
            (self.class == FailureClass::Infrastructure).then_some(("", "infrastructure", ""))
        })
    }
}

fn provider_class(diagnostic: &str) -> Option<FailureClass> {
    let normalized = diagnostic.to_ascii_lowercase();
    if [
        "quota exceeded",
        "rate limit exceeded",
        "usage limit exceeded",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
    {
        Some(FailureClass::Quota)
    } else if [
        "no space left on device",
        "connection timed out",
        "connection reset",
        "connection refused",
        "could not resolve host",
        "runner lost",
        "lost communication with the runner",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
    {
        Some(FailureClass::Infrastructure)
    } else {
        None
    }
}

fn evidence<'a>(attempt: &'a BoundCiResult) -> Vec<Evidence<'a>> {
    if attempt.exit_reason == ExitReason::Passed {
        return Vec::new();
    }
    let check = attempt.binding.check.as_deref().unwrap_or("");
    let explicit = match attempt.exit_reason {
        ExitReason::Infrastructure => Some(FailureClass::Infrastructure),
        ExitReason::Quota => Some(FailureClass::Quota),
        _ => None,
    };
    let mut entries = Vec::new();
    let mut fallback = None;
    let mut provider = None;
    for diagnostic in attempt.diagnostics.iter().map(|line| line.trim()) {
        if diagnostic.is_empty() {
            continue;
        }
        let signature = parse_failure_signature(check, diagnostic);
        let test = !signature.subject.is_empty()
            && matches!(signature.kind, "nextest-fail" | "unittest-fail");
        if test
            || matches!(
                signature.kind,
                "over-baseline" | "cap-too-high" | "compile-error" | "clippy"
            )
        {
            entries.push(Evidence {
                class: FailureClass::Code,
                signature: Some(signature),
                diagnostic: Some(diagnostic),
                test,
            });
            continue;
        }
        for line in diagnostic.lines().map(str::trim) {
            let Some(class) = provider_class(line) else {
                continue;
            };
            if provider.as_ref().is_none_or(|current: &Evidence<'_>| {
                (explicit == Some(class) || class == FailureClass::Quota)
                    && Some(current.class) != explicit
                    && current.class != class
            }) {
                provider = Some(Evidence {
                    class,
                    signature: Some(parse_failure_signature(check, line)),
                    diagnostic: Some(diagnostic),
                    test: false,
                });
            }
        }
        if fallback.is_none() {
            fallback = Some((signature, diagnostic));
        }
    }
    if let Some(class) = explicit.or(provider.as_ref().map(|item| item.class)) {
        // Do not use a test assertion as the identity of an explicitly reported
        // provider failure when its own diagnostic is missing.
        let marker = provider.filter(|item| item.class == class);
        return alloc::vec![marker.unwrap_or(Evidence {
            class,
            signature: None,
            diagnostic: None,
            test: false,
        })];
    }
    entries.sort_by(|a, b| {
        a.signature
            .as_ref()
            .map(signature_key)
            .cmp(&b.signature.as_ref().map(signature_key))
    });
    entries.dedup_by(|a, b| a.signature == b.signature);
    if entries.is_empty() {
        let (signature, diagnostic) = fallback.unzip();
        entries.push(Evidence {
            class: FailureClass::Unknown,
            signature,
            diagnostic,
            test: false,
        });
    }
    entries
}

#[derive(Default)]
struct TestCounts<'a> {
    flaky: bool,
    failed: BTreeSet<&'a str>,
    passed: BTreeSet<&'a str>,
    delayed: BTreeSet<&'a str>,
}

/// Classify a snapshot of bound CI attempts. Ordering within the snapshot cannot turn a
/// repeated failure into a flake. Missing or untrusted comparison metadata never matches.
pub fn classify<'a>(attempts: &'a [BoundCiResult]) -> Report<'a> {
    let parsed: Vec<_> = attempts.iter().map(evidence).collect();
    let mut failure_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut pass_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut tests = BTreeMap::<_, TestCounts<'_>>::new();

    for (attempt, evidence) in attempts.iter().zip(&parsed) {
        let check = attempt.binding.check.as_deref().unwrap_or("");
        let id = attempt.id.as_str();
        let scope = bound_scope(attempt);
        for test in attempt.passed_tests.iter().map(String::as_str) {
            tests.entry((check, test)).or_default().passed.insert(id);
            if let Some(scope) = scope {
                pass_history
                    .entry((scope, check, test))
                    .or_default()
                    .insert(id);
            }
        }
        for item in evidence {
            if let (Some(scope), Some(key)) = (scope, item.repeat_key()) {
                failure_history
                    .entry((scope, check, item.class.as_str(), key))
                    .or_default()
                    .insert(id);
            }
            if let Some(signature) = item.signature.as_ref().filter(|_| item.test) {
                let counts = tests.entry((check, &signature.subject)).or_default();
                counts.failed.insert(id);
                counts
                    .delayed
                    .extend(attempt.delayed_landings.iter().map(String::as_str));
            }
        }
    }

    let mut report = Report::default();
    for (attempt, evidence) in attempts.iter().zip(&parsed) {
        let check = attempt.binding.check.as_deref().unwrap_or("");
        let id = attempt.id.as_str();
        let scope = bound_scope(attempt);
        for item in evidence {
            let mut class = item.class;
            let mut matching_passes = 0;
            let mut matching_failures = 1;
            if let (Some(scope), Some(key)) = (scope, item.repeat_key()) {
                matching_failures = failure_history[&(scope, check, class.as_str(), key)].len();
                if item.test {
                    let test = key.2;
                    if let Some(passes) = pass_history.get(&(scope, check, test)) {
                        matching_passes = passes.len() - usize::from(passes.contains(id));
                    }
                    if matching_failures == 1 && matching_passes > 0 {
                        class = FailureClass::Flaky;
                        tests.entry((check, test)).or_default().flaky = true;
                    }
                }
            }
            report.failures.push(ClassifiedFailure {
                attempt: id,
                check,
                class,
                signature: item.signature.clone(),
                diagnostic: item.diagnostic,
                matching_passes,
                matching_failures,
            });
        }
    }
    for ((check, test), counts) in tests {
        if counts.flaky {
            report.flaky_tests.push(FlakyTest {
                check,
                test: test.into(),
                failed_attempts: counts.failed.len(),
                passed_attempts: counts.passed.difference(&counts.failed).count(),
                delayed_landings: counts.delayed.len(),
            });
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_evidence::CheckBinding;

    const SCOPE: Scope<'static> = Scope {
        tree: "tree",
        base: "base",
        workflow: "workflow-digest",
        environment: "windows",
        reporter: "trusted",
    };
    const TEST: &str = "widget::integration test::renders";
    const FAIL: &str = "FAIL [ 0.201s] (1/2) widget::integration test::renders";

    fn with_scope(mut result: BoundCiResult, scope: Option<Scope<'_>>) -> BoundCiResult {
        match scope {
            Some(s) => {
                result.binding.tree = Some(s.tree.into());
                result.binding.base = Some(s.base.into());
                result.binding.workflow_digest = Some(s.workflow.into());
                result.binding.environment = Some(s.environment.into());
                result.binding.reporter = Some(s.reporter.into());
                result.reporter_trust = ReporterTrust::Trusted;
            }
            None => {
                result.binding.tree = None;
                result.binding.base = None;
                result.binding.workflow_digest = None;
                result.binding.environment = None;
                result.binding.reporter = None;
                result.reporter_trust = ReporterTrust::Unknown;
            }
        }
        result
    }

    fn attempt(
        id: &'static str,
        exit_reason: ExitReason,
        diagnostics: &'static [&'static str],
    ) -> BoundCiResult {
        with_scope(
            BoundCiResult {
                id: id.into(),
                binding: CheckBinding {
                    check: Some("windows".into()),
                    commit: Some("commit".into()),
                    ..CheckBinding::default()
                },
                exit_reason,
                diagnostics: diagnostics.iter().map(|s| (*s).into()).collect(),
                ..BoundCiResult::default()
            },
            Some(SCOPE),
        )
    }

    #[test]
    fn classifies_exit_reasons_and_diagnostics_without_guessing() {
        let attempts = [
            attempt("runner", ExitReason::Infrastructure, &[FAIL]),
            attempt(
                "logs",
                ExitReason::Failed,
                &["error[E0425]: missing value", "No space left on device"],
            ),
            attempt("quota", ExitReason::Quota, &["runner lost"]),
            attempt("limits", ExitReason::Failed, &["Rate limit exceeded"]),
            attempt("code", ExitReason::Failed, &["error[E0425]: missing value"]),
            attempt("empty", ExitReason::Unknown, &[" "]),
            attempt("opaque", ExitReason::Failed, &["unexpected termination"]),
            attempt(
                "summary",
                ExitReason::Failed,
                &["FAILED: static guardrail unit tests"],
            ),
            attempt("pass", ExitReason::Passed, &[FAIL]),
        ];
        let report = classify(&attempts);
        let classes: Vec<_> = report
            .failures
            .iter()
            .map(|failure| failure.class)
            .collect();
        assert_eq!(
            classes,
            [
                FailureClass::Infrastructure,
                FailureClass::Infrastructure,
                FailureClass::Quota,
                FailureClass::Quota,
                FailureClass::Code,
                FailureClass::Unknown,
                FailureClass::Unknown,
                FailureClass::Unknown,
            ]
        );
        assert!(report.failures[0].suggest_rerun());
        assert!(report.failures[1].suggest_rerun());
        assert!(
            report.failures[2..]
                .iter()
                .all(|failure| !failure.suggest_rerun())
        );
        assert!(report.failures[5].signature.is_none());
        assert!(report.flaky_tests.is_empty());
        assert!(classify(&[]).failures.is_empty());
    }

    #[test]
    fn recognizes_unittest_subtests_with_clipped_parameters() {
        const SUBJECT: &str = "test_paths (scripts.TestCases.test_paths) (path='crates/example";
        const CLIPPED: &str =
            "FAIL: test_paths (scripts.TestCases.test_paths) (path='crates/example";
        let attempts = [
            attempt("alone", ExitReason::Failed, &[CLIPPED]),
            attempt(
                "mixed",
                ExitReason::Failed,
                &[CLIPPED, "error[E0425]: missing value"],
            ),
            attempt(
                "incomplete-test-case",
                ExitReason::Failed,
                &["FAIL: test_paths (scripts.TestCases"],
            ),
        ];
        let report = classify(&attempts);
        assert_eq!(report.failures.len(), 4);
        for id in ["alone", "mixed"] {
            let failure = report
                .failures
                .iter()
                .find(|failure| {
                    failure.attempt == id
                        && failure
                            .signature
                            .as_ref()
                            .is_some_and(|signature| signature.subject == SUBJECT)
                })
                .unwrap();
            assert_eq!(failure.class, FailureClass::Code);
        }
        assert_eq!(report.failures[3].class, FailureClass::Unknown);
    }

    #[test]
    fn infrastructure_repeat_signatures_use_the_cause_line() {
        let attempts = [
            attempt(
                "first",
                ExitReason::Failed,
                &["Setup failed\n  No space left on device"],
            ),
            attempt(
                "different-cause",
                ExitReason::Failed,
                &["Setup failed\n  Could not resolve host"],
            ),
            attempt(
                "repeat",
                ExitReason::Failed,
                &["Restoring cache failed\n  No space left on device"],
            ),
        ];
        let report = classify(&attempts);
        assert_eq!(report.failures.len(), 3);
        for (failure, (subject, count)) in report.failures.iter().zip([
            ("No space left on device", 2),
            ("Could not resolve host", 1),
            ("No space left on device", 2),
        ]) {
            assert_eq!(failure.class, FailureClass::Infrastructure);
            assert_eq!(failure.signature.as_ref().unwrap().subject, subject);
            assert_eq!(failure.matching_failures, count);
            assert_eq!(failure.suggest_rerun(), count == 1);
        }
    }

    #[test]
    fn recognizes_rust_syntax_and_visibility_ratchet_without_other_diagnostics() {
        let attempts = [
            attempt(
                "syntax",
                ExitReason::Failed,
                &["error: expected identifier, found keyword `fn`"],
            ),
            attempt(
                "delimiter",
                ExitReason::Failed,
                &["error: mismatched closing delimiter: `}`"],
            ),
            attempt(
                "visibility",
                ExitReason::Failed,
                &[
                    "ERROR: pqvcs-cli-core: 72 unreferenced `pub` item(s) exceeds baseline cap of 71 (+1; narrow new internal items to `pub(crate)`).",
                ],
            ),
            attempt(
                "opaque",
                ExitReason::Failed,
                &["error: could not compile `pqvcs-cli` due to 1 previous error"],
            ),
        ];
        let report = classify(&attempts);
        assert_eq!(report.failures.len(), 4);
        for failure in &report.failures[..3] {
            assert_eq!(failure.class, FailureClass::Code);
        }
        let signature = report.failures[2].signature.as_ref().unwrap();
        assert_eq!(signature.check, "visibility-ratchet");
        assert_eq!(signature.subject, "pqvcs-cli-core");
        assert_eq!(report.failures[3].class, FailureClass::Unknown);
    }

    #[test]
    fn only_an_explicit_test_pass_in_a_matching_scope_is_flaky() {
        let failed = || attempt("failure", ExitReason::Failed, &[FAIL, FAIL]);
        let passed = || {
            let mut a = attempt("pass", ExitReason::Passed, &[]);
            a.passed_tests = alloc::vec![TEST.into()];
            a
        };
        let nonmatches = [
            attempt("silent", ExitReason::Passed, &[]),
            with_scope(passed(), None),
            {
                let mut a = passed();
                a.id = "failure".into();
                a
            },
            with_scope(
                passed(),
                Some(Scope {
                    tree: "different-tree",
                    ..SCOPE
                }),
            ),
            with_scope(
                passed(),
                Some(Scope {
                    base: "different-base",
                    ..SCOPE
                }),
            ),
            with_scope(
                passed(),
                Some(Scope {
                    workflow: "different-workflow",
                    ..SCOPE
                }),
            ),
            with_scope(
                passed(),
                Some(Scope {
                    environment: "linux",
                    ..SCOPE
                }),
            ),
            with_scope(
                passed(),
                Some(Scope {
                    reporter: "other-reporter",
                    ..SCOPE
                }),
            ),
            {
                let mut a = passed();
                a.binding.check = Some("other-check".into());
                a
            },
            {
                let mut a = passed();
                a.passed_tests = alloc::vec!["other-test".into()];
                a
            },
            {
                let mut a = passed();
                a.reporter_trust = ReporterTrust::Untrusted;
                a
            },
        ];
        for pass in nonmatches {
            let pair = [failed(), pass];
            let report = classify(&pair);
            assert_eq!(report.failures.len(), 1);
            assert_eq!(report.failures[0].class, FailureClass::Code);
            assert!(report.flaky_tests.is_empty());
        }
        let scope = Some(Scope { tree: "", ..SCOPE });
        let pair = [with_scope(failed(), scope), with_scope(passed(), scope)];
        let report = classify(&pair);
        assert_eq!(report.failures[0].class, FailureClass::Code);

        let pair = [passed(), failed()];
        let report = classify(&pair);
        assert_eq!(report.failures[0].class, FailureClass::Flaky);
        assert_eq!(report.failures[0].matching_passes, 1);
        assert_eq!(report.failures[0].matching_failures, 1);
        assert!(!report.failures[0].suggest_rerun());
    }

    #[test]
    fn repeated_failure_overrides_a_pass_and_repeated_runner_loss_has_no_rerun() {
        let mut pass = attempt("pass", ExitReason::Passed, &[]);
        pass.passed_tests = alloc::vec![TEST.into()];
        let attempts = [
            attempt("fail", ExitReason::Failed, &[FAIL]),
            pass,
            attempt(
                "repeat",
                ExitReason::Failed,
                &["FAIL [ 1.987s] (2/2) widget::integration test::renders"],
            ),
            attempt(
                "lost",
                ExitReason::Failed,
                &["runner lost after 30 seconds"],
            ),
            attempt(
                "lost-again",
                ExitReason::Infrastructure,
                &["runner lost after 72 seconds"],
            ),
            attempt("opaque-loss", ExitReason::Infrastructure, &[]),
            attempt("opaque-loss-again", ExitReason::Infrastructure, &[]),
        ];
        let report = classify(&attempts);
        assert!(report.flaky_tests.is_empty());
        assert_eq!(report.failures.len(), 6);
        for failure in &report.failures[..2] {
            assert_eq!(failure.class, FailureClass::Code);
            assert_eq!(failure.matching_failures, 2);
            assert_eq!(failure.matching_passes, 1);
        }
        for failure in &report.failures[2..] {
            assert_eq!(failure.class, FailureClass::Infrastructure);
            assert_eq!(failure.matching_failures, 2);
        }
        assert!(
            report
                .failures
                .iter()
                .all(|failure| !failure.suggest_rerun())
        );
    }

    #[test]
    fn counts_attempts_and_distinct_landings_for_observed_flaky_tests() {
        let mut fail = attempt("fail", ExitReason::Failed, &[FAIL, FAIL]);
        fail.delayed_landings = alloc::vec!["42".into(), "43".into(), "42".into()];
        let mut pass = attempt("pass", ExitReason::Passed, &[]);
        pass.passed_tests = alloc::vec![TEST.into(), TEST.into()];
        let mut later = with_scope(
            attempt("later", ExitReason::Failed, &[FAIL]),
            Some(Scope {
                tree: "new-tree",
                ..SCOPE
            }),
        );
        later.delayed_landings = alloc::vec!["43".into(), "44".into()];
        let attempts = [
            fail,
            pass,
            later,
            attempt("unobserved-test", ExitReason::Passed, &[]),
        ];
        let report = classify(&attempts);
        assert_eq!(report.flaky_tests.len(), 1);
        let test = &report.flaky_tests[0];
        assert_eq!(test.test, TEST);
        assert_eq!(test.failed_attempts, 2);
        assert_eq!(test.passed_attempts, 1);
        assert_eq!(test.delayed_landings, 3);
    }
}
