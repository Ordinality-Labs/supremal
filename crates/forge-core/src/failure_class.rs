//! Classification of recorded check attempts, independent of batch attribution.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::ci_evidence::ReporterTrust;
use crate::incident::{FailureSignature, parse_failure_signature};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    Passed,
    Failed,
    Infrastructure,
    Quota,
    TimedOut,
    Cancelled,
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
/// check name on the attempt, with an explicitly trusted reporter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope<'a> {
    pub tree: &'a str,
    pub commit: &'a str,
    pub base: &'a str,
    pub workflow: &'a str,
    pub environment: &'a str,
    pub reporter: &'a str,
    pub reporter_trust: ReporterTrust,
}

impl Scope<'_> {
    fn is_known(self) -> bool {
        self.reporter_trust == ReporterTrust::Trusted
            && [
                self.tree,
                self.commit,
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
    pub has_known_scope: bool,
}

impl ClassifiedFailure<'_> {
    pub const fn suggest_rerun(&self) -> bool {
        self.has_known_scope
            && matches!(self.class, FailureClass::Infrastructure)
            && self.matching_failures < 2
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
        "secondary rate limit",
        "usage limit exceeded",
        "too many requests",
        "spending limit",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
        || has_http_status(&normalized, |code| code == 429)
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
        "lost communication with the server",
        "out of memory",
        "oom-kill",
        "oom killer",
        "oomkilled",
        "cannot allocate memory",
        "sigkill",
        "signal 9",
        "signal: 9",
        "exit code 137",
        "exit status 137",
        "exited with code 137",
        "exited with status 137",
        "internal server error",
        "bad gateway",
        "service unavailable",
        "gateway timeout",
        "gateway time-out",
    ]
    .iter()
    .any(|marker| normalized.contains(marker))
        || has_http_status(&normalized, |code| (500..=599).contains(&code))
    {
        Some(FailureClass::Infrastructure)
    } else {
        None
    }
}

fn has_http_status(normalized: &str, matches_code: impl Fn(u16) -> bool) -> bool {
    const PREFIXES: [&str; 7] = [
        "http/1.1 ",
        "http/1.0 ",
        "http/2 ",
        "http ",
        "status code ",
        "status: ",
        "status ",
    ];
    for prefix in PREFIXES {
        let mut rest = normalized;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let bytes = after.as_bytes();
            if bytes.len() >= 3
                && bytes[..3].iter().all(u8::is_ascii_digit)
                && !bytes.get(3).is_some_and(u8::is_ascii_digit)
                && let Ok(code) = after[..3].parse::<u16>()
                && matches_code(code)
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn evidence<'a>(attempt: &Attempt<'a>) -> Vec<Evidence<'a>> {
    if attempt.exit_reason == ExitReason::Passed {
        return Vec::new();
    }
    let explicit = match attempt.exit_reason {
        ExitReason::Infrastructure | ExitReason::TimedOut => Some(FailureClass::Infrastructure),
        ExitReason::Quota => Some(FailureClass::Quota),
        ExitReason::Cancelled => Some(FailureClass::Unknown),
        ExitReason::Failed | ExitReason::Unknown | ExitReason::Passed => None,
    };
    let mut entries = Vec::new();
    let mut fallback = None;
    let mut provider = None;
    for diagnostic in attempt.diagnostics.iter().map(|line| line.trim()) {
        if diagnostic.is_empty() {
            continue;
        }
        let signature = parse_failure_signature(attempt.check, diagnostic);
        let test = !signature.subject.is_empty()
            && matches!(
                signature.kind,
                "nextest-fail" | "cargo-test-fail" | "unittest-fail" | "pytest-fail"
            );
        if test
            || matches!(
                signature.kind,
                "over-baseline"
                    | "cap-too-high"
                    | "compile-error"
                    | "clippy"
                    | "rustfmt"
                    | "linker-error"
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
                    signature: Some(parse_failure_signature(attempt.check, line)),
                    diagnostic: Some(diagnostic),
                    test: false,
                });
            }
        }
        if fallback.is_none() {
            fallback = Some((signature, diagnostic));
        }
    }
    if let Some(class) = explicit {
        // Do not use a test assertion as the identity of an explicitly reported
        // provider or cancelled failure when its own diagnostic is missing.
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
        if let Some(marker) = provider {
            return alloc::vec![marker];
        }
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

/// Classify a snapshot of attempts. Ordering within the snapshot does not
/// change classification. Missing or untrusted comparison metadata never matches.
pub fn classify<'a>(attempts: &[Attempt<'a>]) -> Report<'a> {
    let parsed: Vec<_> = attempts.iter().map(evidence).collect();
    let mut failure_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut pass_history = BTreeMap::<_, BTreeSet<_>>::new();
    let mut scoped_tests = BTreeMap::<_, TestCounts<'_>>::new();

    for (attempt, evidence) in attempts.iter().zip(&parsed) {
        let Some(scope) = attempt.scope.filter(|scope| scope.is_known()) else {
            continue;
        };
        let record_passed_tests = match attempt.exit_reason {
            ExitReason::Passed => true,
            ExitReason::Failed => !evidence.iter().any(|item| {
                matches!(
                    item.class,
                    FailureClass::Infrastructure | FailureClass::Quota
                )
            }),
            ExitReason::Infrastructure
            | ExitReason::Quota
            | ExitReason::TimedOut
            | ExitReason::Cancelled
            | ExitReason::Unknown => false,
        };
        if record_passed_tests {
            for &test in attempt.passed_tests {
                scoped_tests
                    .entry((scope, attempt.check, test))
                    .or_default()
                    .passed
                    .insert(attempt.id);
                pass_history
                    .entry((scope, attempt.check, test))
                    .or_default()
                    .insert(attempt.id);
            }
        }
        for item in evidence {
            if let Some(key) = item.repeat_key() {
                failure_history
                    .entry((scope, attempt.check, item.class.as_str(), key))
                    .or_default()
                    .insert(attempt.id);
            }
            if let Some(signature) = item.signature.as_ref().filter(|_| item.test) {
                let counts = scoped_tests
                    .entry((scope, attempt.check, &signature.subject))
                    .or_default();
                counts.failed.insert(attempt.id);
                counts.delayed.extend(attempt.delayed_landings);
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
            if let (Some(scope), Some(key)) = (scope, item.repeat_key()) {
                matching_failures =
                    failure_history[&(scope, attempt.check, class.as_str(), key)].len();
                if item.test {
                    let test = key.2;
                    if let Some(passes) = pass_history.get(&(scope, attempt.check, test)) {
                        matching_passes = passes.len() - usize::from(passes.contains(attempt.id));
                    }
                    if matching_failures >= 1 && matching_passes >= 1 {
                        class = FailureClass::Flaky;
                        scoped_tests
                            .entry((scope, attempt.check, test))
                            .or_default()
                            .flaky = true;
                    }
                }
            }
            report.failures.push(ClassifiedFailure {
                attempt: attempt.id,
                check: attempt.check,
                class,
                signature: item.signature.clone(),
                diagnostic: item.diagnostic,
                matching_passes,
                matching_failures,
                has_known_scope: scope.is_some(),
            });
        }
    }
    let mut flaky_by_test = BTreeMap::<(&'a str, &str), TestCounts<'a>>::new();
    for ((_scope, check, test), counts) in scoped_tests {
        if counts.flaky {
            let aggregate = flaky_by_test.entry((check, test)).or_default();
            aggregate.failed.extend(counts.failed);
            aggregate.passed.extend(counts.passed);
            aggregate.delayed.extend(counts.delayed);
        }
    }
    for ((check, test), counts) in flaky_by_test {
        report.flaky_tests.push(FlakyTest {
            check,
            test: test.into(),
            failed_attempts: counts.failed.len(),
            passed_attempts: counts.passed.difference(&counts.failed).count(),
            delayed_landings: counts.delayed.len(),
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope<'static> = Scope {
        tree: "tree",
        commit: "commit",
        base: "base",
        workflow: "workflow-digest",
        environment: "windows",
        reporter: "trusted-ci",
        reporter_trust: ReporterTrust::Trusted,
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
            attempt(
                "provider-only",
                ExitReason::Failed,
                &["No space left on device"],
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
        assert!(!report.failures[1].suggest_rerun());
        assert!(report.failures[2].suggest_rerun());
        assert!(
            report.failures[3..]
                .iter()
                .all(|failure| !failure.suggest_rerun())
        );
        assert!(report.failures[6].signature.is_none());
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
    fn infrastructure_repeat_signatures_use_the_cause_line() {
        let report = classify(&[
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
        let failed = || attempt("failure", ExitReason::Failed, &[FAIL, FAIL]);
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
                    commit: "different-commit",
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
                scope: Some(Scope {
                    reporter_trust: ReporterTrust::Untrusted,
                    ..SCOPE
                }),
                ..passed()
            },
            Attempt {
                scope: Some(Scope {
                    reporter_trust: ReporterTrust::Unknown,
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
        for scope in [
            Some(Scope { tree: "", ..SCOPE }),
            Some(Scope {
                commit: "",
                ..SCOPE
            }),
            Some(Scope {
                reporter_trust: ReporterTrust::Untrusted,
                ..SCOPE
            }),
            Some(Scope {
                reporter_trust: ReporterTrust::Unknown,
                ..SCOPE
            }),
        ] {
            let report = classify(&[Attempt { scope, ..failed() }, Attempt { scope, ..passed() }]);
            assert_eq!(report.failures[0].class, FailureClass::Code);
            assert!(report.flaky_tests.is_empty());
        }

        let report = classify(&[passed(), failed()]);
        assert_eq!(report.failures[0].class, FailureClass::Flaky);
        assert_eq!(report.failures[0].matching_passes, 1);
        assert_eq!(report.failures[0].matching_failures, 1);
        assert!(!report.failures[0].suggest_rerun());
    }

    #[test]
    fn repeated_failure_with_pass_is_flaky_and_repeated_runner_loss_has_no_rerun() {
        let report = classify(&[
            attempt("fail", ExitReason::Failed, &[FAIL]),
            Attempt {
                passed_tests: &[TEST],
                ..attempt("pass", ExitReason::Passed, &[])
            },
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
        ]);
        assert_eq!(report.flaky_tests.len(), 1);
        assert_eq!(report.flaky_tests[0].test, TEST);
        assert_eq!(report.flaky_tests[0].failed_attempts, 2);
        assert_eq!(report.flaky_tests[0].passed_attempts, 1);
        assert_eq!(report.flaky_tests[0].delayed_landings, 0);
        assert_eq!(report.failures.len(), 6);
        for failure in &report.failures[..2] {
            assert_eq!(failure.class, FailureClass::Flaky);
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
                delayed_landings: &["43", "44"],
                ..attempt("later", ExitReason::Failed, &[FAIL])
            },
            Attempt {
                scope: None,
                delayed_landings: &["45"],
                ..attempt("unscoped", ExitReason::Failed, &[FAIL])
            },
            attempt("unobserved-test", ExitReason::Passed, &[]),
        ]);
        assert_eq!(report.failures.len(), 3);
        assert_eq!(report.failures[0].class, FailureClass::Flaky);
        assert_eq!(report.failures[1].class, FailureClass::Code);
        assert_eq!(report.failures[2].class, FailureClass::Code);
        assert_eq!(report.flaky_tests.len(), 1);
        let test = &report.flaky_tests[0];
        assert_eq!(test.test, TEST);
        assert_eq!(test.failed_attempts, 1);
        assert_eq!(test.passed_attempts, 1);
        assert_eq!(test.delayed_landings, 2);
    }

    #[test]
    fn ignores_passed_tests_from_crashed_or_provider_failed_attempts() {
        let failed = || attempt("fail", ExitReason::Failed, &[FAIL]);
        for bad_pass in [
            Attempt {
                passed_tests: &[TEST],
                ..attempt("infra-exit", ExitReason::Infrastructure, &[])
            },
            Attempt {
                passed_tests: &[TEST],
                ..attempt("quota-exit", ExitReason::Quota, &[])
            },
            Attempt {
                passed_tests: &[TEST],
                ..attempt("unknown-exit", ExitReason::Unknown, &[])
            },
            Attempt {
                passed_tests: &[TEST],
                ..attempt(
                    "infra-diag",
                    ExitReason::Failed,
                    &["No space left on device"],
                )
            },
            Attempt {
                passed_tests: &[TEST],
                ..attempt("quota-diag", ExitReason::Failed, &["Rate limit exceeded"])
            },
        ] {
            let report = classify(&[failed(), bad_pass]);
            assert_eq!(report.failures[0].class, FailureClass::Code);
            assert_eq!(report.failures[0].matching_passes, 0);
            assert!(report.flaky_tests.is_empty());
        }

        // A Failed attempt without infrastructure/quota evidence still contributes passed_tests.
        let partial_fail = Attempt {
            passed_tests: &[TEST],
            ..attempt(
                "other-test-failed",
                ExitReason::Failed,
                &["FAIL [ 0.100s] (1/2) widget::integration test::other"],
            )
        };
        let report = classify(&[failed(), partial_fail]);
        assert_eq!(report.failures[0].class, FailureClass::Flaky);
        assert_eq!(report.failures[0].matching_passes, 1);
        assert_eq!(report.flaky_tests.len(), 1);
        assert_eq!(report.flaky_tests[0].passed_attempts, 1);
    }

    #[test]
    fn adversarial_spoofed_infra_and_quota_diagnostics_cannot_override_code_failure() {
        use crate::adversarial_corpus::{SPOOFED_INFRA_DIAGNOSTICS, SPOOFED_QUOTA_DIAGNOSTICS};

        let code_signatures = [
            "error[E0425]: missing value",
            FAIL,
            "FAIL: test_paths (scripts.TestCases.test_paths)",
            "ERROR: pqvcs-cli-core: 72 unreferenced `pub` item(s) exceeds baseline cap of 71 (+1; narrow new internal items to `pub(crate)`).",
        ];
        for spoofed in SPOOFED_INFRA_DIAGNOSTICS
            .iter()
            .chain(SPOOFED_QUOTA_DIAGNOSTICS.iter())
        {
            for code in code_signatures {
                let code_first = [code, *spoofed];
                let spoof_first = [*spoofed, code];
                let combined = alloc::format!("{code}\n{spoofed}");
                let combined_slice = [combined.as_str()];
                for (id, diagnostics) in [
                    ("code-first", &code_first[..]),
                    ("spoof-first", &spoof_first[..]),
                    ("combined", &combined_slice[..]),
                ] {
                    let report = classify(&[Attempt {
                        id,
                        check: "windows",
                        scope: Some(SCOPE),
                        exit_reason: ExitReason::Failed,
                        diagnostics,
                        passed_tests: &[],
                        delayed_landings: &[],
                    }]);
                    assert_eq!(
                        report.failures.len(),
                        1,
                        "expected single code failure for {id} with spoofed `{spoofed}`"
                    );
                    assert_eq!(
                        report.failures[0].class,
                        FailureClass::Code,
                        "spoofed `{spoofed}` must not override code failure `{code}`"
                    );
                    assert!(
                        !report.failures[0].suggest_rerun(),
                        "spoofed `{spoofed}` must not enable suggest_rerun"
                    );
                }
            }
        }
    }

    #[test]
    fn adversarial_trusted_exit_reason_still_classifies_provider_failures() {
        use crate::adversarial_corpus::{SPOOFED_INFRA_DIAGNOSTICS, SPOOFED_QUOTA_DIAGNOSTICS};

        let infra_diagnostics = ["error[E0425]: missing value", SPOOFED_INFRA_DIAGNOSTICS[0]];
        let quota_diagnostics = [FAIL, SPOOFED_QUOTA_DIAGNOSTICS[0]];
        let report = classify(&[
            Attempt {
                id: "trusted-infra",
                check: "windows",
                scope: Some(SCOPE),
                exit_reason: ExitReason::Infrastructure,
                diagnostics: &infra_diagnostics,
                passed_tests: &[],
                delayed_landings: &[],
            },
            Attempt {
                id: "trusted-quota",
                check: "windows",
                scope: Some(SCOPE),
                exit_reason: ExitReason::Quota,
                diagnostics: &quota_diagnostics,
                passed_tests: &[],
                delayed_landings: &[],
            },
        ]);
        assert_eq!(report.failures.len(), 2);
        assert_eq!(report.failures[0].class, FailureClass::Infrastructure);
        assert!(report.failures[0].suggest_rerun());
        assert_eq!(report.failures[1].class, FailureClass::Quota);
        assert!(!report.failures[1].suggest_rerun());
    }

    #[test]
    fn parsed_code_beats_provider_log_substrings_unless_exit_reason_is_explicit() {
        let report = classify(&[
            attempt(
                "nextest-conn-refused",
                ExitReason::Failed,
                &[FAIL, "Connection refused (os error 111)"],
            ),
            attempt(
                "cargo-test-503",
                ExitReason::Failed,
                &[
                    "test api::tests::handles_retry ... FAILED",
                    "HTTP/1.1 503 Service Unavailable",
                ],
            ),
            attempt(
                "pytest-oom",
                ExitReason::Failed,
                &[
                    "FAILED tests/test_worker.py::test_alloc - AssertionError",
                    "Out of memory: Killed process",
                ],
            ),
            attempt(
                "unittest-error-rate-limit",
                ExitReason::Failed,
                &[
                    "ERROR: test_client (pkg.TestClient.test_client)",
                    "HTTP 429 Too Many Requests",
                ],
            ),
            attempt(
                "rustfmt-and-conn",
                ExitReason::Failed,
                &[
                    "Diff in crates/forge-core/src/lib.rs:12:",
                    "Connection reset by peer",
                ],
            ),
            attempt(
                "linker-and-disk",
                ExitReason::Failed,
                &[
                    "error: linking with `cc` failed: exit status: 1",
                    "No space left on device",
                ],
            ),
            attempt(
                "explicit-infra",
                ExitReason::Infrastructure,
                &[FAIL, "Connection refused"],
            ),
            attempt(
                "explicit-quota",
                ExitReason::Quota,
                &[FAIL, "HTTP 429 Too Many Requests"],
            ),
        ]);
        assert_eq!(report.failures.len(), 8);
        for failure in &report.failures[..6] {
            assert_eq!(failure.class, FailureClass::Code);
            assert!(!failure.suggest_rerun());
        }
        assert_eq!(report.failures[6].class, FailureClass::Infrastructure);
        assert!(report.failures[6].suggest_rerun());
        assert_eq!(report.failures[7].class, FailureClass::Quota);
        assert!(!report.failures[7].suggest_rerun());
    }

    #[test]
    fn timed_out_and_cancelled_exit_reasons_and_provider_markers() {
        let report = classify(&[
            attempt("timeout-1", ExitReason::TimedOut, &[FAIL]),
            attempt("cancelled-1", ExitReason::Cancelled, &[FAIL, "runner lost"]),
            attempt(
                "gh-server-loss",
                ExitReason::Failed,
                &[
                    "2026-12-28T14:22:05.1234567Z The self-hosted runner 'fv-az1234-567' lost communication with the server.",
                ],
            ),
            attempt(
                "oom-137",
                ExitReason::Failed,
                &["Process completed with exit code 137."],
            ),
            attempt(
                "http-502",
                ExitReason::Failed,
                &["fatal: unable to access repo: The requested URL returned error: HTTP 502"],
            ),
            attempt(
                "http-429",
                ExitReason::Failed,
                &["registry returned status 429 Too Many Requests"],
            ),
            attempt(
                "spending-limit",
                ExitReason::Failed,
                &[
                    "The job was not started because recent account payments have failed or your spending limit needs to be increased.",
                ],
            ),
        ]);
        let classes: Vec<_> = report
            .failures
            .iter()
            .map(|failure| (failure.attempt, failure.class, failure.suggest_rerun()))
            .collect();
        assert_eq!(
            classes,
            [
                ("timeout-1", FailureClass::Infrastructure, true),
                ("cancelled-1", FailureClass::Unknown, false),
                ("gh-server-loss", FailureClass::Infrastructure, true),
                ("oom-137", FailureClass::Infrastructure, true),
                ("http-502", FailureClass::Infrastructure, true),
                ("http-429", FailureClass::Quota, false),
                ("spending-limit", FailureClass::Quota, false),
            ]
        );
    }

    #[test]
    fn suggest_rerun_requires_known_scope_and_caps_normalized_repeats() {
        let missing_scope = Attempt {
            scope: None,
            ..attempt("no-scope", ExitReason::Infrastructure, &["runner lost"])
        };
        let incomplete_scope = Attempt {
            scope: Some(Scope {
                tree: "  ",
                ..SCOPE
            }),
            ..attempt("partial-scope", ExitReason::TimedOut, &[])
        };
        let repeat_a = attempt(
            "loss-a",
            ExitReason::Failed,
            &[
                "2026-12-28T14:22:05.1234567Z The self-hosted runner 'fv-az1234-567' lost communication with the server.",
            ],
        );
        let repeat_b = attempt(
            "loss-b",
            ExitReason::Failed,
            &[
                "2026-12-28T15:01:09.9876543Z The self-hosted runner 'fv-az9999-123' lost communication with the server.",
            ],
        );
        let report = classify(&[missing_scope, incomplete_scope, repeat_a, repeat_b]);
        assert_eq!(report.failures.len(), 4);
        assert_eq!(report.failures[0].class, FailureClass::Infrastructure);
        assert!(!report.failures[0].has_known_scope);
        assert!(!report.failures[0].suggest_rerun());
        assert_eq!(report.failures[1].class, FailureClass::Infrastructure);
        assert!(!report.failures[1].has_known_scope);
        assert!(!report.failures[1].suggest_rerun());
        assert_eq!(report.failures[2].signature, report.failures[3].signature);
        assert_eq!(report.failures[2].matching_failures, 2);
        assert_eq!(report.failures[3].matching_failures, 2);
        assert!(!report.failures[2].suggest_rerun());
        assert!(!report.failures[3].suggest_rerun());
    }
}
