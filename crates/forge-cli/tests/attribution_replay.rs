use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};

use flate2::read::GzDecoder;
use forge_core::failure_class::ExitReason;
use forge_core::incident::{
    Attribution, AttributionInput, AttributionReason, FailureSignature, attribute_batch,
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

        let trunk_verdict = if main_at_open.ratchet_broken {
            CheckVerdict::Fail
        } else {
            CheckVerdict::Pass
        };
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
            exit_reason: ExitReason::Failed,
            diagnostics: &diagnostics,
            batch_signatures: &batch_signatures,
            batch_members: &member_refs,
            trunk_verdict,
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

        if matches!(number, 4939 | 4961 | 5096) {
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
