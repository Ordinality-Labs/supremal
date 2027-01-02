//! Exact bindings and names for published runner results.

use alloc::format;
use alloc::string::String;

use crate::ci_evidence::{CheckBinding, CiResult};
use crate::routing::TrustClass;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision<'a> {
    pub commit: &'a str,
    pub tree: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conclusion {
    Success,
    Failure,
    Cancelled,
    Infrastructure,
    Quota,
}

impl Conclusion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::Infrastructure => "infrastructure",
            Self::Quota => "quota",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidReport {
    CheckName,
    Revision,
    ReplacedRevision,
    Binding,
    Attempt,
    LogLink,
}

impl core::fmt::Display for InvalidReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::CheckName => "invalid runner check name",
            Self::Revision => "invalid tested commit or tree OID",
            Self::ReplacedRevision => "tested commit or tree is not the current revision",
            Self::Binding => "invalid runner base, workflow digest, environment, or reporter",
            Self::Attempt => "runner attempt must be positive",
            Self::LogLink => "runner log link must be an HTTP(S) URL without credentials",
        })
    }
}

impl core::error::Error for InvalidReport {}

#[derive(Debug, Clone, Copy)]
pub struct RunnerResult<'a> {
    pub tested: Revision<'a>,
    pub base: &'a str,
    pub workflow_digest: &'a str,
    pub environment: &'a str,
    pub reporter: &'a str,
    pub check: &'a str,
    pub attempt: u32,
    pub conclusion: Conclusion,
    pub log_url: &'a str,
}

/// Constructed by the reporter using the current revision and the
/// authenticated assignment's trust class, not a class claimed by the result.
#[derive(Debug)]
pub struct RunnerReport<'a> {
    result: RunnerResult<'a>,
    trust: TrustClass,
    name: String,
}

impl<'a> RunnerReport<'a> {
    pub fn new(
        result: RunnerResult<'a>,
        current: Revision<'_>,
        trust: TrustClass,
    ) -> Result<Self, InvalidReport> {
        let check = result.check.as_bytes();
        if check.len() > 80
            || !check
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || !check.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
        {
            return Err(InvalidReport::CheckName);
        }
        if !oid(result.tested.commit)
            || !oid(result.tested.tree)
            || result.tested.commit.len() != result.tested.tree.len()
        {
            return Err(InvalidReport::Revision);
        }
        if result.tested != current {
            return Err(InvalidReport::ReplacedRevision);
        }
        if !binding_field(result.base)
            || !binding_field(result.workflow_digest)
            || !binding_field(result.environment)
            || !binding_field(result.reporter)
        {
            return Err(InvalidReport::Binding);
        }
        if result.attempt == 0 {
            return Err(InvalidReport::Attempt);
        }
        let authority = result
            .log_url
            .strip_prefix("https://")
            .or_else(|| result.log_url.strip_prefix("http://"))
            .and_then(|url| url.split(['/', '?', '#']).next());
        if !authority.is_some_and(|host| !host.is_empty() && !host.contains('@'))
            || !result
                .log_url
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\\')
        {
            return Err(InvalidReport::LogLink);
        }
        Ok(Self {
            result,
            trust,
            name: format!("supremal/{}/{}", trust_label(trust), result.check),
        })
    }

    pub fn result(&self) -> RunnerResult<'a> {
        self.result
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn trust_label(&self) -> &'static str {
        trust_label(self.trust)
    }

    pub fn satisfies(
        &self,
        evidence: &CiResult,
        expected: &CheckBinding,
        required: TrustClass,
    ) -> bool {
        self.trust == required
            && self.result.conclusion == Conclusion::Success
            && evidence.binding.commit.as_deref() == Some(self.result.tested.commit)
            && evidence.binding.tree.as_deref() == Some(self.result.tested.tree)
            && evidence.binding.base.as_deref() == Some(self.result.base)
            && evidence.binding.workflow_digest.as_deref() == Some(self.result.workflow_digest)
            && evidence.binding.environment.as_deref() == Some(self.result.environment)
            && evidence.binding.reporter.as_deref() == Some(self.result.reporter)
            && evidence.binding.check.as_deref() == Some(self.result.check)
            && evidence.attempt == Some(self.result.attempt)
            && evidence.compare(expected).satisfies()
    }
}

fn trust_label(trust: TrustClass) -> &'static str {
    match trust {
        TrustClass::Untrusted => "untrusted",
        TrustClass::Trusted => "trusted",
        TrustClass::Protected => "protected",
    }
}

fn binding_field(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

fn oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_evidence::ReporterTrust;

    const REVISION: Revision<'_> = Revision {
        commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };

    const RESULT: RunnerResult<'_> = RunnerResult {
        tested: REVISION,
        base: "base",
        workflow_digest: "workflow",
        environment: "linux/x86_64",
        reporter: "runner-1",
        check: "build.linux",
        attempt: 1,
        conclusion: Conclusion::Success,
        log_url: "https://logs.example/run/1",
    };

    fn trusted_evidence() -> CiResult {
        CiResult {
            binding: CheckBinding {
                commit: Some(REVISION.commit.into()),
                tree: Some(REVISION.tree.into()),
                check: Some(RESULT.check.into()),
                base: Some(RESULT.base.into()),
                workflow_digest: Some(RESULT.workflow_digest.into()),
                environment: Some(RESULT.environment.into()),
                reporter: Some(RESULT.reporter.into()),
            },
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(RESULT.attempt),
            conclusion: Some("success".into()),
        }
    }

    #[test]
    fn class_is_part_of_the_name_and_rule_match() {
        let report = RunnerReport::new(RESULT, REVISION, TrustClass::Untrusted).unwrap();
        assert_eq!(report.name(), "supremal/untrusted/build.linux");
        let evidence = trusted_evidence();
        assert!(report.satisfies(&evidence, &evidence.binding, TrustClass::Untrusted));
        assert!(!report.satisfies(&evidence, &evidence.binding, TrustClass::Trusted));
        assert!(!report.satisfies(&evidence, &evidence.binding, TrustClass::Protected));
        let mut incomplete = evidence.clone();
        incomplete.binding.workflow_digest = None;
        assert!(!report.satisfies(&incomplete, &evidence.binding, TrustClass::Untrusted));
    }

    #[test]
    fn refuses_replaced_commit_or_tree() {
        for revision in [
            Revision {
                commit: REVISION.tree,
                ..REVISION
            },
            Revision {
                tree: REVISION.commit,
                ..REVISION
            },
        ] {
            assert_eq!(
                RunnerReport::new(RESULT, revision, TrustClass::Trusted).unwrap_err(),
                InvalidReport::ReplacedRevision
            );
        }
    }

    #[test]
    fn rejects_spoofed_and_empty_names_and_incomplete_evidence() {
        for check in [
            "",
            "supremal/trusted/build",
            " build",
            "Build",
            "../build",
            "b\nb",
        ] {
            assert_eq!(
                RunnerReport::new(
                    RunnerResult { check, ..RESULT },
                    REVISION,
                    TrustClass::Untrusted
                )
                .unwrap_err(),
                InvalidReport::CheckName
            );
        }
        for (result, error) in [
            (
                RunnerResult {
                    log_url: "",
                    ..RESULT
                },
                InvalidReport::LogLink,
            ),
            (
                RunnerResult {
                    log_url: "https://user:secret@logs.example/run",
                    ..RESULT
                },
                InvalidReport::LogLink,
            ),
            (
                RunnerResult {
                    attempt: 0,
                    ..RESULT
                },
                InvalidReport::Attempt,
            ),
            (
                RunnerResult {
                    tested: Revision {
                        tree: "",
                        ..REVISION
                    },
                    ..RESULT
                },
                InvalidReport::Revision,
            ),
            (RunnerResult { base: "", ..RESULT }, InvalidReport::Binding),
            (
                RunnerResult {
                    workflow_digest: "bad workflow",
                    ..RESULT
                },
                InvalidReport::Binding,
            ),
            (
                RunnerResult {
                    environment: "",
                    ..RESULT
                },
                InvalidReport::Binding,
            ),
            (
                RunnerResult {
                    reporter: "runner\n1",
                    ..RESULT
                },
                InvalidReport::Binding,
            ),
        ] {
            assert_eq!(
                RunnerReport::new(result, REVISION, TrustClass::Trusted).unwrap_err(),
                error
            );
        }
        for conclusion in [
            Conclusion::Failure,
            Conclusion::Cancelled,
            Conclusion::Infrastructure,
            Conclusion::Quota,
        ] {
            let non_passing = RunnerReport::new(
                RunnerResult {
                    conclusion,
                    ..RESULT
                },
                REVISION,
                TrustClass::Trusted,
            )
            .unwrap();
            let evidence = trusted_evidence();
            assert!(!non_passing.satisfies(&evidence, &evidence.binding, TrustClass::Trusted));
        }
        assert_eq!(Conclusion::Infrastructure.as_str(), "infrastructure");
        assert_eq!(Conclusion::Quota.as_str(), "quota");
    }
}
