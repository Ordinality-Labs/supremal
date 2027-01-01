//! Local reproduction is evidence about one run, never a claim that CI is fixed.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReproductionOutcome {
    Reproduced,
    DidNotReproduce,
    DifferentFailure,
    CannotReproduce,
}

/// Status of the trusted reproduction wrapper, not of the candidate command.
/// A match requires both the recorded exit code and a literal failure signature.
pub fn classify_wrapper_status(status: Option<u8>) -> ReproductionOutcome {
    match status {
        Some(0) => ReproductionOutcome::Reproduced,
        Some(1) => ReproductionOutcome::DidNotReproduce,
        Some(2) => ReproductionOutcome::DifferentFailure,
        _ => ReproductionOutcome::CannotReproduce,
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
        for status in [None, Some(3), Some(125), Some(137), Some(255)] {
            assert_eq!(
                classify_wrapper_status(status),
                ReproductionOutcome::CannotReproduce
            );
        }
    }
}
