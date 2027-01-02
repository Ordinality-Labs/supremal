use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};

use flate2::read::GzDecoder;
use forge_core::incident::{
    Attribution, AttributionInput, AttributionReason, CheckVerdictEntry, FailureSignature,
    HistoricalBatch, MemberVerdict, attribute_batch, evaluate_isolated_members,
    parse_failure_signature,
};
use forge_core::trunk::CheckVerdict;
use serde_json::Value;

struct MainState {
    timestamp_ms: i64,
    ratchet_broken: bool,
    ratchet_files: Vec<String>,
}

struct BatchMeta {
    timestamp_ms: i64,
    members: Vec<String>,
}

#[test]
fn replays_60_hand_labelled_batches_with_full_agreement_and_zero_false_blames() {
    let events = include_bytes!("../../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let batches_gz =
        include_bytes!("../../../fixtures/ordinality-2026-12-28/failed_batch_logs.json.gz");

    let mut main_timeline: Vec<MainState> = Vec::new();
    let mut batches_opened: BTreeMap<u64, BatchMeta> = BTreeMap::new();

    for line in BufReader::new(GzDecoder::new(&events[..])).lines() {
        let event: Value = serde_json::from_str(&line.unwrap()).unwrap();
        match event["kind"].as_str() {
            Some("main") => {
                let ratchet_files = event["ratchet_files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|item| item.as_str().unwrap().to_owned())
                    .collect();
                main_timeline.push(MainState {
                    timestamp_ms: event["timestamp_ms"].as_i64().unwrap(),
                    ratchet_broken: event["ratchet_broken"].as_bool().unwrap(),
                    ratchet_files,
                });
            }
            Some("batch_opened") => {
                let number = event["number"].as_u64().unwrap();
                let members = event["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|item| item.as_u64().unwrap().to_string())
                    .collect();
                batches_opened.insert(
                    number,
                    BatchMeta {
                        timestamp_ms: event["timestamp_ms"].as_i64().unwrap(),
                        members,
                    },
                );
            }
            _ => {}
        }
    }

    let batches: Vec<Value> = serde_json::from_reader(GzDecoder::new(&batches_gz[..])).unwrap();
    assert_eq!(batches.len(), 60);

    let mut agreed = 0_usize;
    let mut trunk_count = 0_usize;
    let mut unknown_count = 0_usize;

    for batch in &batches {
        let number = batch["number"].as_u64().unwrap();
        let expected_label = batch["label"].as_str().unwrap();
        let expected_broken = batch["ratchet_broken_at_open"].as_bool().unwrap();

        let meta = batches_opened
            .get(&number)
            .unwrap_or_else(|| panic!("missing batch_opened event for batch #{number}"));
        let main_at_open = main_timeline
            .iter()
            .rfind(|state| state.timestamp_ms <= meta.timestamp_ms)
            .unwrap_or_else(|| panic!("missing main state at open for batch #{number}"));
        assert_eq!(
            main_at_open.ratchet_broken, expected_broken,
            "trunk ratchet state mismatch for batch #{number}"
        );

        let trunk_verdicts = [CheckVerdictEntry {
            check: "file-size-ratchet",
            verdict: if main_at_open.ratchet_broken {
                CheckVerdict::Fail
            } else {
                CheckVerdict::Pass
            },
        }];
        let trunk_signatures: Vec<FailureSignature<'_>> = main_at_open
            .ratchet_files
            .iter()
            .map(|path| FailureSignature {
                check: "file-size-ratchet",
                kind: "over-baseline",
                subject: Cow::Borrowed(path.as_str()),
            })
            .collect();

        let mut diagnostics: Vec<&str> = Vec::new();
        let mut batch_signatures: Vec<FailureSignature<'_>> = Vec::new();
        for (check, lines) in batch["excerpts"].as_object().unwrap() {
            for line in lines.as_array().unwrap() {
                let text = line.as_str().unwrap();
                diagnostics.push(text);
                batch_signatures.push(parse_failure_signature(check.as_str(), text));
            }
        }

        let member_refs: Vec<&str> = meta.members.iter().map(String::as_str).collect();
        let decision = attribute_batch(&AttributionInput {
            diagnostics: &diagnostics,
            batch_signatures: &batch_signatures,
            batch_members: &member_refs,
            trunk_verdicts: &trunk_verdicts,
            trunk_signatures: &trunk_signatures,
            isolated_verdicts: None,
            history: &[],
        });

        // Never blame a change or combination across the recorded 60-batch window.
        assert!(
            !matches!(
                decision.attribution,
                Attribution::OneChange { .. } | Attribution::Combination
            ),
            "batch #{number} falsely blamed a change: {decision:?}"
        );

        let actual_label = match decision.attribution {
            Attribution::Infrastructure => "infrastructure",
            Attribution::Trunk => {
                trunk_count += 1;
                "trunk"
            }
            Attribution::OneChange { .. } => "one change",
            Attribution::Combination => "combination",
            Attribution::Unknown => {
                unknown_count += 1;
                "unknown"
            }
        };

        assert_eq!(
            actual_label, expected_label,
            "batch #{number} attribution mismatch (reason: {:?})",
            decision.reason
        );
        agreed += 1;

        if matches!(number, 4939 | 4961) {
            assert_eq!(decision.attribution, Attribution::Unknown);
            assert_eq!(decision.reason, AttributionReason::TrunkVerdictNotEvaluated);
        } else if number == 5096 {
            assert_eq!(decision.attribution, Attribution::Unknown);
            assert_eq!(
                decision.reason,
                AttributionReason::TrunkFailedWithUnmatchedSignature
            );
        }
    }

    assert_eq!(agreed, 60);
    assert_eq!(trunk_count, 28);
    assert_eq!(unknown_count, 32);
}

#[test]
fn skipped_check_historical_batches_never_blame_one_change() {
    let ratchet_sig = parse_failure_signature(
        "check (linux static)",
        "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
    );
    let batch_sigs = [ratchet_sig.clone()];
    let history = [
        HistoricalBatch {
            members: &["4801", "4802"],
            evaluated_checks: &["file-size-ratchet", "check (linux static)"],
            signatures: &batch_sigs,
            finished: true,
        },
        // Path-filtered docs/prototypes/ batches that skipped file-size-ratchet.
        HistoricalBatch {
            members: &["4803"],
            evaluated_checks: &["check (linux site)"],
            signatures: &[],
            finished: true,
        },
        HistoricalBatch {
            members: &["4804"],
            evaluated_checks: &[],
            signatures: &[],
            finished: true,
        },
    ];

    let decision = attribute_batch(&AttributionInput {
        diagnostics: &["ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"],
        batch_signatures: &batch_sigs,
        batch_members: &["4801", "4802"],
        trunk_verdicts: &[CheckVerdictEntry {
            check: "file-size-ratchet",
            verdict: CheckVerdict::Pass,
        }],
        trunk_signatures: &[],
        isolated_verdicts: None,
        history: &history,
    });
    assert_eq!(decision.attribution, Attribution::Unknown);
    assert_eq!(
        decision.reason,
        AttributionReason::InsufficientHistoricalEvidence
    );
}

#[test]
fn mixed_check_trunk_verdicts_block_blame_when_any_failing_check_did_not_pass_on_trunk() {
    let ratchet_sig = parse_failure_signature(
        "check (linux static)",
        "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
    );
    let automation_sig = parse_failure_signature(
        "check (linux automation)",
        "FAIL: test_scope (scripts.automation.test_scope.ScopeTests.test_scope)",
    );
    let batch_sigs = [ratchet_sig.clone(), automation_sig];
    let members = ["4901", "4902"];
    let isolated_one = [
        MemberVerdict {
            change_id: "4901",
            verdicts: &[
                CheckVerdictEntry {
                    check: "file-size-ratchet",
                    verdict: CheckVerdict::Fail,
                },
                CheckVerdictEntry {
                    check: "check (linux automation)",
                    verdict: CheckVerdict::Pass,
                },
            ],
            signatures: std::slice::from_ref(&ratchet_sig),
        },
        MemberVerdict {
            change_id: "4902",
            verdicts: &[
                CheckVerdictEntry {
                    check: "file-size-ratchet",
                    verdict: CheckVerdict::Pass,
                },
                CheckVerdictEntry {
                    check: "check (linux automation)",
                    verdict: CheckVerdict::Pass,
                },
            ],
            signatures: &[],
        },
    ];

    // Only file-size-ratchet passed on trunk; check (linux automation) is absent -> NotEvaluated.
    let absent_second = attribute_batch(&AttributionInput {
        diagnostics: &[],
        batch_signatures: &batch_sigs,
        batch_members: &members,
        trunk_verdicts: &[CheckVerdictEntry {
            check: "file-size-ratchet",
            verdict: CheckVerdict::Pass,
        }],
        trunk_signatures: &[],
        isolated_verdicts: Some(&isolated_one),
        history: &[],
    });
    assert_eq!(absent_second.attribution, Attribution::Unknown);
    assert_eq!(
        absent_second.reason,
        AttributionReason::TrunkVerdictNotEvaluated
    );

    // file-size-ratchet passed on trunk, but check (linux automation) failed on trunk
    // without a matching trunk signature.
    let failed_second = attribute_batch(&AttributionInput {
        diagnostics: &[],
        batch_signatures: &batch_sigs,
        batch_members: &members,
        trunk_verdicts: &[
            CheckVerdictEntry {
                check: "file-size-ratchet",
                verdict: CheckVerdict::Pass,
            },
            CheckVerdictEntry {
                check: "check (linux automation)",
                verdict: CheckVerdict::Fail,
            },
        ],
        trunk_signatures: &[],
        isolated_verdicts: Some(&isolated_one),
        history: &[],
    });
    assert_eq!(failed_second.attribution, Attribution::Unknown);
    assert_eq!(
        failed_second.reason,
        AttributionReason::TrunkFailedWithUnmatchedSignature
    );
}

#[test]
fn multi_check_isolated_verdicts_require_every_member_verdict_for_every_failing_check() {
    let ratchet_sig = parse_failure_signature(
        "check (linux static)",
        "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
    );
    let compile_sig = parse_failure_signature(
        "check (linux static)",
        "error[E0425]: cannot find value `x`",
    );
    let batch_sigs = [ratchet_sig.clone(), compile_sig];
    let members = ["5001", "5002"];
    let trunk_all_pass = [
        CheckVerdictEntry {
            check: "file-size-ratchet",
            verdict: CheckVerdict::Pass,
        },
        CheckVerdictEntry {
            check: "check (linux static)",
            verdict: CheckVerdict::Pass,
        },
    ];

    // Member 5002 omits `check (linux static)` -> must return IncompleteMemberVerdicts.
    let missing_check_on_sibling = [
        MemberVerdict {
            change_id: "5001",
            verdicts: &[
                CheckVerdictEntry {
                    check: "file-size-ratchet",
                    verdict: CheckVerdict::Fail,
                },
                CheckVerdictEntry {
                    check: "check (linux static)",
                    verdict: CheckVerdict::Pass,
                },
            ],
            signatures: std::slice::from_ref(&ratchet_sig),
        },
        MemberVerdict {
            change_id: "5002",
            verdicts: &[CheckVerdictEntry {
                check: "file-size-ratchet",
                verdict: CheckVerdict::Pass,
            }],
            signatures: &[],
        },
    ];
    let incomplete = attribute_batch(&AttributionInput {
        diagnostics: &[],
        batch_signatures: &batch_sigs,
        batch_members: &members,
        trunk_verdicts: &trunk_all_pass,
        trunk_signatures: &[],
        isolated_verdicts: Some(&missing_check_on_sibling),
        history: &[],
    });
    assert_eq!(incomplete.attribution, Attribution::Unknown);
    assert_eq!(
        incomplete.reason,
        AttributionReason::IncompleteMemberVerdicts
    );

    // When both members have verdicts for all failing checks and only 5001 fails, blame 5001.
    let complete_single_culprit = [
        MemberVerdict {
            change_id: "5001",
            verdicts: &[
                CheckVerdictEntry {
                    check: "file-size-ratchet",
                    verdict: CheckVerdict::Fail,
                },
                CheckVerdictEntry {
                    check: "check (linux static)",
                    verdict: CheckVerdict::Pass,
                },
            ],
            signatures: std::slice::from_ref(&ratchet_sig),
        },
        MemberVerdict {
            change_id: "5002",
            verdicts: &[
                CheckVerdictEntry {
                    check: "file-size-ratchet",
                    verdict: CheckVerdict::Pass,
                },
                CheckVerdictEntry {
                    check: "check (linux static)",
                    verdict: CheckVerdict::Pass,
                },
            ],
            signatures: &[],
        },
    ];
    let culprit = attribute_batch(&AttributionInput {
        diagnostics: &[],
        batch_signatures: &batch_sigs,
        batch_members: &members,
        trunk_verdicts: &trunk_all_pass,
        trunk_signatures: &[],
        isolated_verdicts: Some(&complete_single_culprit),
        history: &[],
    });
    assert_eq!(
        culprit.attribution,
        Attribution::OneChange { change_id: "5001" }
    );
    assert_eq!(culprit.reason, AttributionReason::IsolatedSingleCulprit);
}

#[test]
fn empty_batch_signatures_never_return_combination_when_isolated_members_pass() {
    let members = ["5101", "5102"];
    let all_pass = [
        MemberVerdict {
            change_id: "5101",
            verdicts: &[CheckVerdictEntry {
                check: "file-size-ratchet",
                verdict: CheckVerdict::Pass,
            }],
            signatures: &[],
        },
        MemberVerdict {
            change_id: "5102",
            verdicts: &[CheckVerdictEntry {
                check: "file-size-ratchet",
                verdict: CheckVerdict::Pass,
            }],
            signatures: &[],
        },
    ];

    let isolated = evaluate_isolated_members(&members, &[], &all_pass);
    assert_eq!(isolated.attribution, Attribution::Unknown);
    assert_eq!(
        isolated.reason,
        AttributionReason::InsufficientBatchEvidence
    );

    let attributed = attribute_batch(&AttributionInput {
        diagnostics: &[],
        batch_signatures: &[],
        batch_members: &members,
        trunk_verdicts: &[CheckVerdictEntry {
            check: "file-size-ratchet",
            verdict: CheckVerdict::Pass,
        }],
        trunk_signatures: &[],
        isolated_verdicts: Some(&all_pass),
        history: &[],
    });
    assert_eq!(attributed.attribution, Attribution::Unknown);
    assert_eq!(
        attributed.reason,
        AttributionReason::InsufficientBatchEvidence
    );
}
