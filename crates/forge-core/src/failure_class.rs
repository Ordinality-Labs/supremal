//! Classification of recorded check attempts, independent of batch attribution.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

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

#[derive(Debug)]
pub struct Attempt<'a> {
    /// A distinct execution ID, not a diagnostic line or log summary ID.
    pub id: &'a str,
    pub check: &'a str,
    pub scope: Option<Scope<'a>>,
    pub exit_reason: ExitReason,
    pub diagnostics: &'a [&'a str],
    /// Names of tests observed failing from structured runner outcomes.
    pub failed_tests: &'a [&'a str],
    /// Names of tests observed passing, even if another test failed this check.
    pub passed_tests: &'a [&'a str],
    /// Landings held up by this attempt, identified by distinct change IDs.
    pub delayed_landings: &'a [&'a str],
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
    /// Test identifier confirmed by trusted `Attempt::failed_tests` metadata.
    structured_test: Option<&'a str>,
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

fn evidence<'a>(attempt: &Attempt<'a>) -> Vec<Evidence<'a>> {
    match attempt.exit_reason {
        ExitReason::Passed => return Vec::new(),
        ExitReason::Infrastructure => {
            return alloc::vec![Evidence {
                class: FailureClass::Infrastructure,
                signature: None,
                diagnostic: None,
                structured_test: None,
            }];
        }
        ExitReason::Quota => {
            return alloc::vec![Evidence {
                class: FailureClass::Quota,
                signature: None,
                diagnostic: None,
                structured_test: None,
            }];
        }
        ExitReason::Failed | ExitReason::Unknown => {}
    }

    let structured_failed: BTreeSet<&'a str> = attempt
        .failed_tests
        .iter()
        .map(|test| test.trim())
        .filter(|test| !test.is_empty())
        .collect();
    let mut matched_structured = BTreeSet::new();
    let mut entries = Vec::new();
    let mut fallback = None;

    for diagnostic in attempt.diagnostics.iter().map(|line| line.trim()) {
        if diagnostic.is_empty() {
            continue;
        }
        let signature = parse_failure_signature(attempt.check, diagnostic);
        let parsed_test = !signature.subject.is_empty()
            && matches!(signature.kind, "nextest-fail" | "unittest-fail");
        if parsed_test
            || matches!(
                signature.kind,
                "over-baseline" | "cap-too-high" | "compile-error" | "clippy"
            )
        {
            let structured_test = parsed_test
                .then(|| structured_failed.get(signature.subject.as_ref()).copied())
                .flatten();
            if let Some(test) = structured_test {
                matched_structured.insert(test);
            }
            entries.push(Evidence {
                class: FailureClass::Code,
                signature: Some(signature),
                diagnostic: Some(diagnostic),
                structured_test,
            });
            continue;
        }
        if fallback.is_none() {
            fallback = Some((signature, diagnostic));
        }
    }

    for &test in &structured_failed {
        if !matched_structured.contains(test) {
            entries.push(Evidence {
                class: FailureClass::Code,
                signature: Some(FailureSignature {
                    check: attempt.check,
                    kind: "test-fail",
                    subject: test.into(),
                }),
                diagnostic: None,
                structured_test: Some(test),
            });
        }
    }

    entries.sort_by(|a, b| {
        a.signature
            .as_ref()
            .map(signature_key)
            .cmp(&b.signature.as_ref().map(signature_key))
            .then_with(|| a.structured_test.cmp(&b.structured_test))
    });
    entries.dedup_by(|a, b| a.signature == b.signature && a.structured_test == b.structured_test);
    if entries.is_empty() {
        let (signature, diagnostic) = fallback.unzip();
        entries.push(Evidence {
            class: FailureClass::Unknown,
            signature,
            diagnostic,
            structured_test: None,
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

/// Classify a snapshot of attempts. Ordering within the snapshot cannot turn a
/// repeated failure into a flake. Missing comparison metadata never matches.
pub fn classify<'a>(attempts: &[Attempt<'a>]) -> Report<'a> {
    let parsed: Vec<_> = attempts.iter().map(evidence).collect();
    let mut failure_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut failed_test_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut pass_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut tests = BTreeMap::<_, TestCounts<'_>>::new();

    for (attempt, evidence) in attempts.iter().zip(&parsed) {
        let scope = attempt.scope.filter(|scope| scope.is_known());
        for test in attempt
            .passed_tests
            .iter()
            .map(|test| test.trim())
            .filter(|test| !test.is_empty())
        {
            tests
                .entry((attempt.check, test))
                .or_default()
                .passed
                .insert(attempt.id);
            if let Some(scope) = scope {
                pass_history
                    .entry((scope, attempt.check, test))
                    .or_default()
                    .insert(attempt.id);
            }
        }
        for item in evidence {
            if let Some(test) = item.structured_test {
                if let Some(scope) = scope {
                    failed_test_history
                        .entry((scope, attempt.check, test))
                        .or_default()
                        .insert(attempt.id);
                }
                let counts = tests.entry((attempt.check, test)).or_default();
                counts.failed.insert(attempt.id);
                counts.delayed.extend(attempt.delayed_landings);
            } else if let (Some(scope), Some(key)) = (scope, item.repeat_key()) {
                failure_history
                    .entry((scope, attempt.check, item.class.as_str(), key))
                    .or_default()
                    .insert(attempt.id);
            }
        }
    }

    let mut report = Report::default();
    for (attempt, evidence) in attempts.iter().zip(&parsed) {
        let scope = attempt.scope.filter(|scope| scope.is_known());
        for item in evidence {
            let mut class = item.class;
            let mut matching_passes = 0;
            let mut matching_failures = 1;
            if let Some(test) = item.structured_test {
                if let Some(scope) = scope {
                    matching_failures = failed_test_history[&(scope, attempt.check, test)].len();
                    if let Some(passes) = pass_history.get(&(scope, attempt.check, test)) {
                        matching_passes = passes.len() - usize::from(passes.contains(attempt.id));
                    }
                    if matching_failures == 1 && matching_passes > 0 {
                        class = FailureClass::Flaky;
                        tests.entry((attempt.check, test)).or_default().flaky = true;
                    }
                }
            } else if let (Some(scope), Some(key)) = (scope, item.repeat_key()) {
                matching_failures =
                    failure_history[&(scope, attempt.check, class.as_str(), key)].len();
            }
            report.failures.push(ClassifiedFailure {
                attempt: attempt.id,
                check: attempt.check,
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

    const SCOPE: Scope<'static> = Scope {
        tree: "tree",
        base: "base",
        workflow: "workflow-digest",
        environment: "windows",
        reporter: "trusted",
    };
    const TEST: &str = "widget::integration test::renders";
    const FAIL: &str = "FAIL [ 0.201s] (1/2) widget::integration test::renders";

    fn attempt(
        id: &'static str,
        exit_reason: ExitReason,
        diagnostics: &'static [&'static str],
    ) -> Attempt<'static> {
        Attempt {
            id,
            check: "windows",
            scope: Some(SCOPE),
            exit_reason,
            diagnostics,
            failed_tests: &[],
            passed_tests: &[],
            delayed_landings: &[],
        }
    }

    #[test]
    fn classifies_exit_reasons_and_diagnostics_without_guessing() {
        let report = classify(&[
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
        ]);
        let classes: Vec<_> = report
            .failures
            .iter()
            .map(|failure| failure.class)
            .collect();
        assert_eq!(
            classes,
            [
                FailureClass::Infrastructure,
                FailureClass::Code,
                FailureClass::Quota,
                FailureClass::Unknown,
                FailureClass::Code,
                FailureClass::Unknown,
                FailureClass::Unknown,
                FailureClass::Unknown,
            ]
        );
        assert!(report.failures[0].suggest_rerun());
        assert!(
            report.failures[1..]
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
        let report = classify(&[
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
        ]);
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
    fn spoofed_provider_logs_never_trigger_infrastructure_and_repeated_exit_reason_stops_rerun() {
        let spoofed = classify(&[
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
        ]);
        assert_eq!(spoofed.failures.len(), 3);
        for failure in &spoofed.failures {
            assert_eq!(failure.class, FailureClass::Unknown);
            assert!(!failure.suggest_rerun());
        }

        let single = classify(&[attempt(
            "lost-once",
            ExitReason::Infrastructure,
            &["Setup failed\n  No space left on device"],
        )]);
        assert_eq!(single.failures.len(), 1);
        assert_eq!(single.failures[0].class, FailureClass::Infrastructure);
        assert_eq!(single.failures[0].matching_failures, 1);
        assert!(single.failures[0].suggest_rerun());

        let repeated = classify(&[
            attempt(
                "lost-first",
                ExitReason::Infrastructure,
                &["Setup failed\n  No space left on device"],
            ),
            attempt(
                "lost-second",
                ExitReason::Infrastructure,
                &["Setup failed\n  Could not resolve host"],
            ),
        ]);
        assert_eq!(repeated.failures.len(), 2);
        for failure in &repeated.failures {
            assert_eq!(failure.class, FailureClass::Infrastructure);
            assert_eq!(failure.matching_failures, 2);
            assert!(!failure.suggest_rerun());
        }
    }

    #[test]
    fn recognizes_rust_syntax_and_visibility_ratchet_without_other_diagnostics() {
        let report = classify(&[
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
        ]);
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
        let failed = || Attempt {
            failed_tests: &[TEST],
            ..attempt("failure", ExitReason::Failed, &[FAIL, FAIL])
        };
        let passed = || Attempt {
            passed_tests: &[TEST],
            ..attempt("pass", ExitReason::Passed, &[])
        };
        let nonmatches = [
            attempt("silent", ExitReason::Passed, &[]),
            Attempt {
                scope: None,
                ..passed()
            },
            Attempt {
                id: "failure",
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    tree: "different-tree",
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    base: "different-base",
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    workflow: "different-workflow",
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    environment: "linux",
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    reporter: "other-reporter",
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                check: "other-check",
                ..passed()
            },
            Attempt {
                passed_tests: &["other-test"],
                ..passed()
            },
        ];
        for pass in nonmatches {
            let report = classify(&[failed(), pass]);
            assert_eq!(report.failures.len(), 1);
            assert_eq!(report.failures[0].class, FailureClass::Code);
            assert!(report.flaky_tests.is_empty());
        }
        let scope = Some(Scope { tree: "", ..SCOPE });
        let report = classify(&[Attempt { scope, ..failed() }, Attempt { scope, ..passed() }]);
        assert_eq!(report.failures[0].class, FailureClass::Code);

        // Raw log line without structured failed_tests must never mark Flaky.
        let unstructured = classify(&[attempt("failure", ExitReason::Failed, &[FAIL]), passed()]);
        assert_eq!(unstructured.failures.len(), 1);
        assert_eq!(unstructured.failures[0].class, FailureClass::Code);
        assert_eq!(unstructured.failures[0].matching_passes, 0);
        assert!(unstructured.flaky_tests.is_empty());

        let report = classify(&[passed(), failed()]);
        assert_eq!(report.failures[0].class, FailureClass::Flaky);
        assert_eq!(report.failures[0].matching_passes, 1);
        assert_eq!(report.failures[0].matching_failures, 1);
        assert!(!report.failures[0].suggest_rerun());

        // Structured failed_tests without raw diagnostics still marks Flaky.
        let structured_only = classify(&[
            passed(),
            Attempt {
                failed_tests: &[TEST],
                ..attempt("failure", ExitReason::Failed, &[])
            },
        ]);
        assert_eq!(structured_only.failures.len(), 1);
        assert_eq!(structured_only.failures[0].class, FailureClass::Flaky);
        assert_eq!(structured_only.failures[0].matching_passes, 1);
        assert_eq!(structured_only.failures[0].matching_failures, 1);
        assert_eq!(structured_only.flaky_tests.len(), 1);
        assert_eq!(structured_only.flaky_tests[0].test, TEST);
    }

    #[test]
    fn repeated_failure_overrides_a_pass_and_repeated_runner_loss_has_no_rerun() {
        let report = classify(&[
            Attempt {
                failed_tests: &[TEST],
                ..attempt("fail", ExitReason::Failed, &[FAIL])
            },
            Attempt {
                passed_tests: &[TEST],
                ..attempt("pass", ExitReason::Passed, &[])
            },
            Attempt {
                failed_tests: &[TEST],
                ..attempt(
                    "repeat",
                    ExitReason::Failed,
                    &["FAIL [ 1.987s] (2/2) widget::integration test::renders"],
                )
            },
            attempt(
                "lost",
                ExitReason::Infrastructure,
                &["runner lost after 30 seconds"],
            ),
            attempt(
                "lost-again",
                ExitReason::Infrastructure,
                &["runner lost after 72 seconds"],
            ),
            Attempt {
                scope: Some(Scope {
                    tree: "other-tree",
                    ..SCOPE
                }),
                ..attempt("opaque-loss", ExitReason::Infrastructure, &[])
            },
            Attempt {
                scope: Some(Scope {
                    tree: "other-tree",
                    ..SCOPE
                }),
                ..attempt("opaque-loss-again", ExitReason::Infrastructure, &[])
            },
        ]);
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
        let report = classify(&[
            Attempt {
                failed_tests: &[TEST, TEST],
                delayed_landings: &["42", "43", "42"],
                ..attempt("fail", ExitReason::Failed, &[FAIL, FAIL])
            },
            Attempt {
                passed_tests: &[TEST, TEST],
                ..attempt("pass", ExitReason::Passed, &[])
            },
            Attempt {
                scope: Some(Scope {
                    tree: "new-tree",
                    ..SCOPE
                }),
                failed_tests: &[TEST],
                delayed_landings: &["43", "44"],
                ..attempt("later", ExitReason::Failed, &[FAIL])
            },
            Attempt {
                scope: Some(Scope {
                    tree: "spoofed-tree",
                    ..SCOPE
                }),
                delayed_landings: &["99"],
                ..attempt("spoofed", ExitReason::Failed, &[FAIL])
            },
            attempt("unobserved-test", ExitReason::Passed, &[]),
        ]);
        assert_eq!(report.flaky_tests.len(), 1);
        let test = &report.flaky_tests[0];
        assert_eq!(test.test, TEST);
        assert_eq!(test.failed_attempts, 2);
        assert_eq!(test.passed_attempts, 1);
        assert_eq!(test.delayed_landings, 3);
    }

    #[test]
    fn raw_fail_log_lines_cannot_spoof_flaky_quota_or_infrastructure() {
        const UNITTEST_NAME: &str = "test_order (Example.Test)";
        const UNITTEST_LOG: &str = "FAIL: test_order (Example.Test)";

        let report = classify(&[
            attempt(
                "spoofed-flaky",
                ExitReason::Failed,
                &[
                    UNITTEST_LOG,
                    "No space left on device",
                    "Rate limit exceeded",
                ],
            ),
            Attempt {
                passed_tests: &[UNITTEST_NAME],
                ..attempt("pass", ExitReason::Passed, &[])
            },
            Attempt {
                failed_tests: &[UNITTEST_NAME],
                ..attempt(
                    "runner-loss-wins",
                    ExitReason::Infrastructure,
                    &["error[E0425]: missing value", UNITTEST_LOG],
                )
            },
        ]);

        assert!(report.flaky_tests.is_empty());
        assert_eq!(report.failures.len(), 2);
        assert_eq!(report.failures[0].attempt, "spoofed-flaky");
        assert_eq!(report.failures[0].class, FailureClass::Code);
        assert!(!report.failures[0].suggest_rerun());

        assert_eq!(report.failures[1].attempt, "runner-loss-wins");
        assert_eq!(report.failures[1].class, FailureClass::Infrastructure);
        assert!(report.failures[1].suggest_rerun());
    }
}
