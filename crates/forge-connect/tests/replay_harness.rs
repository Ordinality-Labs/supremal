use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use forge_connect::{
    FetchOutcome, GitHubConnector, GraphQlTransport, ProposalRecord, RateBudget, TransportError,
};
use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepDecision, decide_next_step};
use forge_core::sim::ReplayClock;
use serde_json::Value;

struct SingleResponseTransport(VecDeque<Result<String, TransportError>>);

impl GraphQlTransport for SingleResponseTransport {
    fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
        self.0
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Failed("no mock response left".to_owned())))
    }
}

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(rel)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RehearsalOutcome {
    Clean,
    Conflict,
}

#[derive(Debug, Default)]
struct TrunkContext {
    oid: String,
    ratchet_broken: bool,
    passing_checks: HashSet<String>,
}

const HOLD_LABELS: [&str; 4] = ["hold", "do-not-merge", "on-hold", "wip"];

fn is_hold_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    HOLD_LABELS.iter().any(|hold| lower == *hold)
}

fn is_known_review_decision(value: &str) -> bool {
    matches!(value, "APPROVED" | "CHANGES_REQUESTED" | "REVIEW_REQUIRED")
}

fn is_known_mergeable(value: &str) -> bool {
    matches!(value, "MERGEABLE" | "CONFLICTING" | "UNKNOWN")
}

fn is_known_merge_state_status(value: &str) -> bool {
    matches!(
        value,
        "BEHIND" | "BLOCKED" | "CLEAN" | "DIRTY" | "DRAFT" | "HAS_HOOKS" | "UNKNOWN" | "UNSTABLE"
    )
}

fn proposal_to_change_state(
    pr: &ProposalRecord,
    trunk: &TrunkContext,
    rehearsal: Option<RehearsalOutcome>,
    evidence_age_ms: u64,
) -> ChangeState {
    let mut data_missing_or_stale = !pr.checks_complete || !pr.labels_complete;

    if let Some(ref rd) = pr.review_decision
        && !is_known_review_decision(rd)
    {
        data_missing_or_stale = true;
    }
    if let Some(ref m) = pr.mergeable
        && !is_known_mergeable(m)
    {
        data_missing_or_stale = true;
    }
    if let Some(ref ms) = pr.merge_state_status
        && !is_known_merge_state_status(ms)
    {
        data_missing_or_stale = true;
    }

    let conflicts_with_trunk = match rehearsal {
        Some(RehearsalOutcome::Conflict) => true,
        Some(RehearsalOutcome::Clean) => false,
        None => match (pr.mergeable.as_deref(), pr.merge_state_status.as_deref()) {
            (Some("CONFLICTING"), _) | (_, Some("DIRTY")) => true,
            (Some("MERGEABLE"), Some(ms)) if ms != "UNKNOWN" => false,
            (Some("MERGEABLE"), None) => false,
            // Never treat GitHub `mergeable: "UNKNOWN"` (or missing mergeability) as clean or conflicting.
            _ => {
                data_missing_or_stale = true;
                false
            }
        },
    };

    let own_check_failed_while_trunk_passes = pr.checks.iter().any(|check| {
        matches!(
            check.conclusion.as_deref(),
            Some("FAILURE") | Some("TIMED_OUT")
        ) && trunk.passing_checks.contains(&check.name)
    });

    let needs_decision = pr.is_draft
        || matches!(
            pr.review_decision.as_deref(),
            Some("REVIEW_REQUIRED") | Some("CHANGES_REQUESTED")
        )
        || pr.labels.iter().any(|label| is_hold_label(label))
        || matches!(
            pr.merge_state_status.as_deref(),
            Some("DRAFT") | Some("BLOCKED")
        );

    ChangeState {
        data_missing_or_stale,
        own_check_failed_while_trunk_passes,
        conflicts_with_trunk,
        incident_open: trunk.ratchet_broken,
        repairs_open_incident: false,
        needs_decision,
        conflicts_with_change_ahead: false,
        queued: !needs_decision && !conflicts_with_trunk && !own_check_failed_while_trunk_passes,
        evidence_age_ms,
    }
}

fn evaluate_proposal(
    pr: &ProposalRecord,
    trunk: &TrunkContext,
    rehearsals: &HashMap<(u64, String, String), RehearsalOutcome>,
    now_ms: u64,
    fetched_at_ms: u64,
) -> NextStepDecision {
    let rehearsal = pr.head_oid.as_ref().and_then(|head| {
        rehearsals
            .get(&(pr.number, head.clone(), trunk.oid.clone()))
            .copied()
    });
    let state =
        proposal_to_change_state(pr, trunk, rehearsal, now_ms.saturating_sub(fetched_at_ms));
    decide_next_step(&state)
}

#[test]
fn replays_open_changes_fixture_and_verifies_design_section_6_rows_3_and_6() {
    let raw = std::fs::read_to_string(fixture_path("open-changes-2026-12-30/events.jsonl"))
        .expect("read open-changes fixture");
    let events: Vec<(u64, Value)> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let value: Value = serde_json::from_str(line).expect("parse fixture jsonl line");
            let ts = value["timestamp_ms"].as_u64().expect("timestamp_ms");
            (ts, value)
        })
        .collect();
    assert!(!events.is_empty());

    let mut clock = ReplayClock::new(events[0].0, &events).expect("chronological events");
    let mut trunk = TrunkContext::default();
    let mut proposals: HashMap<u64, (ProposalRecord, u64)> = HashMap::new();
    let mut rehearsals: HashMap<(u64, String, String), RehearsalOutcome> = HashMap::new();
    let mut saw_partial_labels = false;

    while let Some((ts, event)) = clock.next_event() {
        let now_ms = *ts;
        assert_eq!(clock.now_ms(), now_ms);
        match event["kind"].as_str().expect("event kind") {
            "trunk_snapshot" => {
                trunk.oid = event["oid"].as_str().unwrap_or_default().to_owned();
                trunk.ratchet_broken = event["ratchet_broken"].as_bool().unwrap_or(false);
                trunk.passing_checks = event["passing_checks"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect();
            }
            "github_open_changes" => {
                let body = event["response"].to_string();
                let mut connector = GitHubConnector::new(
                    SingleResponseTransport(VecDeque::from([Ok(body)])),
                    RateBudget::default_at(0),
                );
                let outcome = connector.fetch_open_changes(
                    "Ordinality-Labs",
                    "ordinality",
                    i64::try_from(now_ms).expect("timestamp fits i64"),
                );
                let records = match outcome {
                    FetchOutcome::Complete { value, .. } => value,
                    FetchOutcome::Partial { value, reason, .. } => {
                        assert!(
                            reason.contains("labels"),
                            "unexpected partial reason: {reason}"
                        );
                        saw_partial_labels = true;
                        value
                    }
                    other => panic!("unexpected connector outcome: {other:?}"),
                };
                for pr in records {
                    proposals.insert(pr.number, (pr, now_ms));
                }

                // Immediately after the first GitHub poll (before local rehearsal arrives),
                // mergeable: "UNKNOWN" PRs (9008, 9009, 9010) must classify as Unknown (Row 1).
                if event["sequence"].as_u64() == Some(1) {
                    for number in [9008_u64, 9009, 9010] {
                        let (pr, fetched_at) = &proposals[&number];
                        let decision =
                            evaluate_proposal(pr, &trunk, &rehearsals, now_ms, *fetched_at);
                        assert_eq!(decision.rule_order, 1, "PR #{number} before rehearsal");
                        assert_eq!(decision.step, NextStep::Unknown);
                        assert_eq!(decision.reason_code, "data_missing_or_stale");
                    }
                }
            }
            "local_rehearsal" => {
                let number = event["number"].as_u64().expect("pr number");
                let head_oid = event["head_oid"].as_str().expect("head_oid").to_owned();
                let trunk_oid = event["trunk_oid"].as_str().expect("trunk_oid").to_owned();
                let outcome = if event["conflicts"].as_bool().unwrap_or(false) {
                    RehearsalOutcome::Conflict
                } else {
                    RehearsalOutcome::Clean
                };
                rehearsals.insert((number, head_oid, trunk_oid), outcome);
            }
            other => panic!("unexpected event kind: {other}"),
        }
    }

    assert!(saw_partial_labels, "expected partial label poll in fixture");
    let end_ms = clock.now_ms();

    let expected: &[(u64, u8, NextStep, &str, Actor)] = &[
        // Row 6: human / maintainer decision required
        (
            9001,
            6,
            NextStep::Decide,
            "needs_decision",
            Actor::Maintainer,
        ),
        (
            9002,
            6,
            NextStep::Decide,
            "needs_decision",
            Actor::Maintainer,
        ),
        (
            9004,
            6,
            NextStep::Decide,
            "needs_decision",
            Actor::Maintainer,
        ),
        (
            9005,
            6,
            NextStep::Decide,
            "needs_decision",
            Actor::Maintainer,
        ),
        // Row 8: approved, clean, non-draft, no hold labels
        (9003, 8, NextStep::Wait, "queued_or_running", Actor::None),
        // Row 3: trunk conflict (including precedence over draft + review + hold)
        (
            9006,
            3,
            NextStep::Repair,
            "conflicts_with_trunk",
            Actor::Agent,
        ),
        (
            9007,
            3,
            NextStep::Repair,
            "conflicts_with_trunk",
            Actor::Agent,
        ),
        // Row 1: mergeable UNKNOWN with no local rehearsal stays Unknown
        (
            9008,
            1,
            NextStep::Unknown,
            "data_missing_or_stale",
            Actor::None,
        ),
        // Local rehearsal resolves mergeable UNKNOWN into Row 3 (conflict) or Row 8 (clean)
        (
            9009,
            3,
            NextStep::Repair,
            "conflicts_with_trunk",
            Actor::Agent,
        ),
        (9010, 8, NextStep::Wait, "queued_or_running", Actor::None),
        // Row 1: unfamiliar reviewDecision never turns into a false clean verdict
        (
            9011,
            1,
            NextStep::Unknown,
            "data_missing_or_stale",
            Actor::None,
        ),
        // Row 2: own check failed while trunk passes
        (9012, 2, NextStep::Repair, "own_check_failed", Actor::Agent),
        // Row 1: truncated labels (labels_complete == false)
        (
            9013,
            1,
            NextStep::Unknown,
            "data_missing_or_stale",
            Actor::None,
        ),
    ];

    for &(number, order, step, reason_code, actor) in expected {
        let (pr, fetched_at) = proposals
            .get(&number)
            .unwrap_or_else(|| panic!("missing PR #{number} from replay"));
        let decision = evaluate_proposal(pr, &trunk, &rehearsals, end_ms, *fetched_at);
        assert_eq!(
            (
                decision.rule_order,
                decision.step,
                decision.reason_code,
                decision.actor
            ),
            (order, step, reason_code, actor),
            "PR #{number} ({}) classified as {decision:?}",
            pr.title
        );
    }
}

#[test]
fn replays_pinned_ordinality_window_with_replay_clock() {
    let gz_bytes = std::fs::read(fixture_path("ordinality-2026-12-28/events.jsonl.gz"))
        .expect("read ordinality-2026-12-28/events.jsonl.gz");
    let raw = gzip::decompress_to_string(&gz_bytes).expect("decompress ordinality events.jsonl.gz");

    let events: Vec<(u64, Value)> = raw
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let value: Value = serde_json::from_str(line).expect("parse ordinality event");
            let ts = value["timestamp_ms"].as_u64().expect("timestamp_ms");
            (ts, value)
        })
        .collect();
    assert_eq!(events.len(), 63_895);

    let expected_json: Value = serde_json::from_str(
        &std::fs::read_to_string(fixture_path("ordinality-2026-12-28/expected.json"))
            .expect("read expected.json"),
    )
    .expect("parse expected.json");

    let mut clock = ReplayClock::new(events[0].0, &events).expect("strict nondecreasing events");
    let mut ratchet_broken = false;
    let mut breakage_prs = Vec::new();
    let mut open_prs: HashSet<u64> = HashSet::new();
    let mut landed_count = 0_usize;
    let mut conflict_count = 0_usize;
    let mut pr_latest_rev: HashMap<u64, u64> = HashMap::new();
    let mut pr_rev_failed: HashMap<(u64, u64), bool> = HashMap::new();

    let mut observed_row2_own_failure = 0_usize;
    let mut observed_row3_trunk_conflict = 0_usize;
    let mut observed_row5_open_incident = 0_usize;
    let mut observed_row8_queued_or_running = 0_usize;

    while let Some((ts, event)) = clock.next_event() {
        let now_ms = *ts;
        assert_eq!(clock.now_ms(), now_ms);
        match event["kind"].as_str().expect("kind") {
            "main" => {
                let broken = event["ratchet_broken"].as_bool().unwrap_or(false);
                if broken && !ratchet_broken {
                    if let Some(pr) = event["landing_pr"].as_u64() {
                        breakage_prs.push(pr);
                    }
                    // When a ratchet incident opens, healthy open PRs must get Row 5 (Wait / do_not_push).
                    for &pr_num in &open_prs {
                        let rev = pr_latest_rev.get(&pr_num).copied().unwrap_or(0);
                        let own_failed =
                            pr_rev_failed.get(&(pr_num, rev)).copied().unwrap_or(false);
                        if !own_failed {
                            let decision = decide_next_step(&ChangeState {
                                data_missing_or_stale: false,
                                own_check_failed_while_trunk_passes: false,
                                conflicts_with_trunk: false,
                                incident_open: true,
                                repairs_open_incident: false,
                                needs_decision: false,
                                conflicts_with_change_ahead: false,
                                queued: true,
                                evidence_age_ms: 0,
                            });
                            assert_eq!(decision.rule_order, 5);
                            assert_eq!(decision.step, NextStep::Wait);
                            assert_eq!(decision.reason_code, "open_incident");
                            assert!(decision.do_not_push);
                            observed_row5_open_incident += 1;
                        }
                    }
                }
                ratchet_broken = broken;
            }
            "pr_opened" => {
                if let Some(number) = event["number"].as_u64() {
                    open_prs.insert(number);
                }
            }
            "revision" => {
                if let (Some(number), Some(index)) =
                    (event["number"].as_u64(), event["index"].as_u64())
                {
                    pr_latest_rev.insert(number, index);
                }
            }
            "pr_check" => {
                if let (Some(number), Some(index), Some(conclusion)) = (
                    event["number"].as_u64(),
                    event["index"].as_u64(),
                    event["conclusion"].as_str(),
                ) {
                    let failed = matches!(conclusion, "FAILURE" | "TIMED_OUT");
                    if failed {
                        pr_rev_failed.insert((number, index), true);
                        if !ratchet_broken && pr_latest_rev.get(&number) == Some(&index) {
                            let decision = decide_next_step(&ChangeState {
                                data_missing_or_stale: false,
                                own_check_failed_while_trunk_passes: true,
                                conflicts_with_trunk: false,
                                incident_open: false,
                                repairs_open_incident: false,
                                needs_decision: false,
                                conflicts_with_change_ahead: false,
                                queued: false,
                                evidence_age_ms: 0,
                            });
                            assert_eq!(decision.rule_order, 2);
                            assert_eq!(decision.step, NextStep::Repair);
                            assert_eq!(decision.reason_code, "own_check_failed");
                            observed_row2_own_failure += 1;
                        }
                    } else if conclusion == "SUCCESS"
                        && !ratchet_broken
                        && pr_latest_rev.get(&number) == Some(&index)
                        && !pr_rev_failed
                            .get(&(number, index))
                            .copied()
                            .unwrap_or(false)
                    {
                        let decision = decide_next_step(&ChangeState {
                            data_missing_or_stale: false,
                            own_check_failed_while_trunk_passes: false,
                            conflicts_with_trunk: false,
                            incident_open: false,
                            repairs_open_incident: false,
                            needs_decision: false,
                            conflicts_with_change_ahead: false,
                            queued: true,
                            evidence_age_ms: 0,
                        });
                        assert_eq!(decision.rule_order, 8);
                        assert_eq!(decision.step, NextStep::Wait);
                        assert_eq!(decision.reason_code, "queued_or_running");
                        observed_row8_queued_or_running += 1;
                    }
                }
            }
            "conflict_replay" => {
                conflict_count += 1;
                if event["breaker_at"].is_u64() {
                    let decision = decide_next_step(&ChangeState {
                        data_missing_or_stale: false,
                        own_check_failed_while_trunk_passes: false,
                        conflicts_with_trunk: true,
                        incident_open: ratchet_broken,
                        repairs_open_incident: false,
                        needs_decision: false,
                        conflicts_with_change_ahead: false,
                        queued: false,
                        evidence_age_ms: 0,
                    });
                    assert_eq!(decision.rule_order, 3);
                    assert_eq!(decision.step, NextStep::Repair);
                    assert_eq!(decision.reason_code, "conflicts_with_trunk");
                    observed_row3_trunk_conflict += 1;
                }
            }
            "pr_landed" => {
                if let Some(number) = event["number"].as_u64() {
                    open_prs.remove(&number);
                    landed_count += 1;
                }
            }
            "batch_opened"
            | "batch_check"
            | "landing_replay"
            | "linux_gate_snapshot"
            | "pairwise_conflict" => {}
            other => panic!("unexpected event kind in pinned window: {other}"),
        }
    }

    let expected_breakages: Vec<u64> = expected_json["breakages"]
        .as_array()
        .expect("breakages array")
        .iter()
        .map(|row| row["landing_pr"].as_u64().expect("landing_pr"))
        .collect();
    assert_eq!(breakage_prs, expected_breakages);
    assert_eq!(landed_count, 200);
    assert_eq!(conflict_count, 96);
    assert!(observed_row2_own_failure > 0);
    assert_eq!(observed_row3_trunk_conflict, 96);
    assert!(observed_row5_open_incident > 0);
    assert!(observed_row8_queued_or_running > 0);
}

/// Minimal pure-Rust RFC 1952 (gzip) + RFC 1951 (deflate) decompressor so the
/// replay test reads `events.jsonl.gz` offline on every platform without extra
/// crate dependencies or external commands.
mod gzip {
    const MAX_BITS: usize = 15;

    pub fn decompress_to_string(input: &[u8]) -> Result<String, String> {
        let bytes = decompress(input)?;
        String::from_utf8(bytes).map_err(|err| format!("invalid utf-8: {err}"))
    }

    fn decompress(input: &[u8]) -> Result<Vec<u8>, String> {
        if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 {
            return Err("not a valid gzip deflate stream".to_owned());
        }
        let flg = input[3];
        let mut pos = 10;
        if flg & 0x04 != 0 {
            if pos + 2 > input.len() {
                return Err("truncated FEXTRA".to_owned());
            }
            let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
            pos += 2 + xlen;
        }
        if flg & 0x08 != 0 {
            while pos < input.len() && input[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if flg & 0x10 != 0 {
            while pos < input.len() && input[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
        if flg & 0x02 != 0 {
            pos += 2;
        }
        if pos + 8 > input.len() {
            return Err("truncated gzip header".to_owned());
        }

        let mut reader = BitReader::new(&input[pos..input.len() - 8]);
        let mut out = Vec::new();
        inflate(&mut reader, &mut out)?;

        let expected_isize = u32::from_le_bytes([
            input[input.len() - 4],
            input[input.len() - 3],
            input[input.len() - 2],
            input[input.len() - 1],
        ]);
        if (out.len() as u32) != expected_isize {
            return Err(format!(
                "gzip ISIZE mismatch: got {}, expected {expected_isize}",
                out.len() as u32
            ));
        }
        Ok(out)
    }

    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
        buf: u32,
        bits: u8,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                buf: 0,
                bits: 0,
            }
        }

        fn ensure(&mut self, n: u8) -> Result<(), String> {
            while self.bits < n {
                if self.pos >= self.data.len() {
                    return Err("unexpected end of deflate stream".to_owned());
                }
                self.buf |= u32::from(self.data[self.pos]) << self.bits;
                self.pos += 1;
                self.bits += 8;
            }
            Ok(())
        }

        fn read_bits(&mut self, n: u8) -> Result<u16, String> {
            if n == 0 {
                return Ok(0);
            }
            self.ensure(n)?;
            let val = (self.buf & ((1_u32 << n) - 1)) as u16;
            self.buf >>= n;
            self.bits -= n;
            Ok(val)
        }

        fn align_byte(&mut self) {
            let drop = self.bits % 8;
            self.buf >>= drop;
            self.bits -= drop;
        }

        fn read_u16_le(&mut self) -> Result<u16, String> {
            self.align_byte();
            let lo = self.read_bits(8)?;
            let hi = self.read_bits(8)?;
            Ok(lo | (hi << 8))
        }
    }

    struct Huffman {
        counts: [u16; MAX_BITS + 1],
        symbols: Vec<u16>,
    }

    impl Huffman {
        fn build(lengths: &[u8]) -> Result<Self, String> {
            let mut counts = [0_u16; MAX_BITS + 1];
            for &len in lengths {
                let len = usize::from(len);
                if len > MAX_BITS {
                    return Err("huffman code length exceeds 15".to_owned());
                }
                if len > 0 {
                    counts[len] += 1;
                }
            }
            let mut offsets = [0_usize; MAX_BITS + 1];
            let mut total = 0_usize;
            for bits in 1..=MAX_BITS {
                offsets[bits] = total;
                total += usize::from(counts[bits]);
            }
            let mut symbols = vec![0_u16; total];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let idx = usize::from(len);
                    symbols[offsets[idx]] = sym as u16;
                    offsets[idx] += 1;
                }
            }
            Ok(Self { counts, symbols })
        }

        fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, String> {
            let mut code = 0_i32;
            let mut first = 0_i32;
            let mut index = 0_usize;
            for len in 1..=MAX_BITS {
                code |= i32::from(reader.read_bits(1)?);
                let count = i32::from(self.counts[len]);
                if code - count < first {
                    return Ok(self.symbols[index + (code - first) as usize]);
                }
                index += count as usize;
                first = (first + count) << 1;
                code <<= 1;
            }
            Err("invalid huffman code".to_owned())
        }
    }

    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CODE_LEN_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    fn inflate(reader: &mut BitReader<'_>, out: &mut Vec<u8>) -> Result<(), String> {
        loop {
            let bfinal = reader.read_bits(1)?;
            let btype = reader.read_bits(2)?;
            match btype {
                0 => {
                    let len = reader.read_u16_le()?;
                    let nlen = reader.read_u16_le()?;
                    if len != !nlen {
                        return Err("invalid stored block length".to_owned());
                    }
                    for _ in 0..len {
                        out.push(reader.read_bits(8)? as u8);
                    }
                }
                1 => {
                    let mut lit_lens = [0_u8; 288];
                    lit_lens[..144].fill(8);
                    lit_lens[144..256].fill(9);
                    lit_lens[256..280].fill(7);
                    lit_lens[280..288].fill(8);
                    let dist_lens = [5_u8; 32];
                    let lit_tree = Huffman::build(&lit_lens)?;
                    let dist_tree = Huffman::build(&dist_lens)?;
                    decode_block(reader, &lit_tree, &dist_tree, out)?;
                }
                2 => {
                    let hlit = usize::from(reader.read_bits(5)?) + 257;
                    let hdist = usize::from(reader.read_bits(5)?) + 1;
                    let hclen = usize::from(reader.read_bits(4)?) + 4;
                    let mut code_lens = [0_u8; 19];
                    for &slot in &CODE_LEN_ORDER[..hclen] {
                        code_lens[slot] = reader.read_bits(3)? as u8;
                    }
                    let code_tree = Huffman::build(&code_lens)?;
                    let mut lengths = Vec::with_capacity(hlit + hdist);
                    while lengths.len() < hlit + hdist {
                        let sym = code_tree.decode(reader)?;
                        match sym {
                            0..=15 => lengths.push(sym as u8),
                            16 => {
                                let repeat = usize::from(reader.read_bits(2)?) + 3;
                                let prev = *lengths.last().ok_or("invalid repeat")?;
                                lengths.resize(lengths.len() + repeat, prev);
                            }
                            17 => {
                                let repeat = usize::from(reader.read_bits(3)?) + 3;
                                lengths.resize(lengths.len() + repeat, 0);
                            }
                            18 => {
                                let repeat = usize::from(reader.read_bits(7)?) + 11;
                                lengths.resize(lengths.len() + repeat, 0);
                            }
                            _ => return Err("invalid code length symbol".to_owned()),
                        }
                    }
                    let lit_tree = Huffman::build(&lengths[..hlit])?;
                    let dist_tree = Huffman::build(&lengths[hlit..hlit + hdist])?;
                    decode_block(reader, &lit_tree, &dist_tree, out)?;
                }
                _ => return Err("invalid deflate block type".to_owned()),
            }
            if bfinal != 0 {
                break;
            }
        }
        Ok(())
    }

    fn decode_block(
        reader: &mut BitReader<'_>,
        lit_tree: &Huffman,
        dist_tree: &Huffman,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        loop {
            let sym = lit_tree.decode(reader)?;
            match sym {
                0..=255 => out.push(sym as u8),
                256 => return Ok(()),
                257..=285 => {
                    let idx = usize::from(sym - 257);
                    let length =
                        usize::from(LEN_BASE[idx]) + usize::from(reader.read_bits(LEN_EXTRA[idx])?);
                    let dist_sym = usize::from(dist_tree.decode(reader)?);
                    if dist_sym >= DIST_BASE.len() {
                        return Err("invalid distance symbol".to_owned());
                    }
                    let dist = usize::from(DIST_BASE[dist_sym])
                        + usize::from(reader.read_bits(DIST_EXTRA[dist_sym])?);
                    if dist == 0 || dist > out.len() {
                        return Err("invalid back-reference distance".to_owned());
                    }
                    for _ in 0..length {
                        let byte = out[out.len() - dist];
                        out.push(byte);
                    }
                }
                _ => return Err("invalid literal/length symbol".to_owned()),
            }
        }
    }
}
