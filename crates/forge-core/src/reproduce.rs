//! Local reproduction is evidence about one run, never a claim that CI is fixed.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReproductionOutcome {
    Reproduced,
    DidNotReproduce,
    DifferentFailure,
    CannotReproduce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchCause {
    ExitCodeMismatch,
    SignatureMismatch,
    ResourceLimit,
}

impl MismatchCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExitCodeMismatch => "exit_code_mismatch",
            Self::SignatureMismatch => "signature_mismatch",
            Self::ResourceLimit => "resource_limit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapperReport {
    pub outcome: ReproductionOutcome,
    pub actual_exit_code: Option<u8>,
    pub mismatch_cause: Option<MismatchCause>,
}

/// Status of the trusted reproduction wrapper, not of the candidate command.
/// A match requires both the recorded exit code and a literal failure signature.
pub fn classify_wrapper_status(status: Option<u8>) -> ReproductionOutcome {
    match status {
        Some(0) => ReproductionOutcome::Reproduced,
        Some(1) => ReproductionOutcome::DidNotReproduce,
        Some(2) | Some(4) => ReproductionOutcome::DifferentFailure,
        _ => ReproductionOutcome::CannotReproduce,
    }
}

/// Parse the wrapper's bounded structured status line together with its exit
/// code and sandbox resource-limit flag. Raw candidate logs are never returned.
pub fn parse_wrapper_report(
    status: Option<u8>,
    structured_stdout: Option<&str>,
    resource_limit_hit: bool,
) -> WrapperReport {
    let mut parsed_exit: Option<u8> = None;
    let mut parsed_cause: Option<&str> = None;
    if let Some(stdout) = structured_stdout {
        for line in stdout.lines() {
            if let Some(rest) = line.trim().strip_prefix("supremal-status ") {
                let mut fields = rest.split_whitespace();
                let exit_field = fields
                    .next()
                    .and_then(|f| f.strip_prefix("actual_exit="))
                    .and_then(|v| v.parse::<u8>().ok());
                let cause_field = fields.next().and_then(|f| f.strip_prefix("cause="));
                if fields.next().is_none()
                    && let (Some(code), Some(cause)) = (exit_field, cause_field)
                {
                    parsed_exit = Some(code);
                    parsed_cause = Some(cause);
                }
            }
        }
    }
    if resource_limit_hit || status == Some(5) || parsed_cause == Some("resource_limit") {
        return WrapperReport {
            outcome: ReproductionOutcome::CannotReproduce,
            actual_exit_code: parsed_exit,
            mismatch_cause: Some(MismatchCause::ResourceLimit),
        };
    }
    match status {
        Some(0) => WrapperReport {
            outcome: ReproductionOutcome::Reproduced,
            actual_exit_code: parsed_exit,
            mismatch_cause: None,
        },
        Some(1) => WrapperReport {
            outcome: ReproductionOutcome::DidNotReproduce,
            actual_exit_code: parsed_exit.or(Some(0)),
            mismatch_cause: None,
        },
        Some(2) => WrapperReport {
            outcome: ReproductionOutcome::DifferentFailure,
            actual_exit_code: parsed_exit,
            mismatch_cause: Some(MismatchCause::ExitCodeMismatch),
        },
        Some(4) => WrapperReport {
            outcome: ReproductionOutcome::DifferentFailure,
            actual_exit_code: parsed_exit,
            mismatch_cause: Some(MismatchCause::SignatureMismatch),
        },
        _ => WrapperReport {
            outcome: ReproductionOutcome::CannotReproduce,
            actual_exit_code: parsed_exit,
            mismatch_cause: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_failure_match_is_a_reproduction() {
        assert_eq!(
            classify_wrapper_status(Some(0)),
            ReproductionOutcome::Reproduced
        );
        assert_eq!(
            classify_wrapper_status(Some(1)),
            ReproductionOutcome::DidNotReproduce
        );
        assert_eq!(
            classify_wrapper_status(Some(2)),
            ReproductionOutcome::DifferentFailure
        );
        assert_eq!(
            classify_wrapper_status(Some(4)),
            ReproductionOutcome::DifferentFailure
        );
        for status in [None, Some(3), Some(5), Some(125), Some(137), Some(255)] {
            assert_eq!(
                classify_wrapper_status(status),
                ReproductionOutcome::CannotReproduce
            );
        }
    }

    #[test]
    fn parse_wrapper_report_distinguishes_exit_code_signature_and_resource_limits() {
        assert_eq!(
            parse_wrapper_report(
                Some(0),
                Some("supremal-status actual_exit=101 cause=matched\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::Reproduced,
                actual_exit_code: Some(101),
                mismatch_cause: None,
            }
        );
        assert_eq!(
            parse_wrapper_report(
                Some(1),
                Some("supremal-status actual_exit=0 cause=passed\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::DidNotReproduce,
                actual_exit_code: Some(0),
                mismatch_cause: None,
            }
        );
        assert_eq!(
            parse_wrapper_report(
                Some(2),
                Some("supremal-status actual_exit=7 cause=exit_code_mismatch\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::DifferentFailure,
                actual_exit_code: Some(7),
                mismatch_cause: Some(MismatchCause::ExitCodeMismatch),
            }
        );
        assert_eq!(
            parse_wrapper_report(
                Some(4),
                Some("supremal-status actual_exit=1 cause=signature_mismatch\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::DifferentFailure,
                actual_exit_code: Some(1),
                mismatch_cause: Some(MismatchCause::SignatureMismatch),
            }
        );
        assert_eq!(
            parse_wrapper_report(
                Some(5),
                Some("supremal-status actual_exit=153 cause=resource_limit\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::CannotReproduce,
                actual_exit_code: Some(153),
                mismatch_cause: Some(MismatchCause::ResourceLimit),
            }
        );
        assert_eq!(
            parse_wrapper_report(None, None, true),
            WrapperReport {
                outcome: ReproductionOutcome::CannotReproduce,
                actual_exit_code: None,
                mismatch_cause: Some(MismatchCause::ResourceLimit),
            }
        );
        // Ignores untrusted or malformed lines.
        assert_eq!(
            parse_wrapper_report(
                Some(2),
                Some("noise\nsupremal-status actual_exit=bad cause=exit_code_mismatch\n"),
                false,
            ),
            WrapperReport {
                outcome: ReproductionOutcome::DifferentFailure,
                actual_exit_code: None,
                mismatch_cause: Some(MismatchCause::ExitCodeMismatch),
            }
        );
    }
}
