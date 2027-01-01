use std::path::Path;
use std::process::{Command, Output};

use forge_core::ci_evidence::{BoundCiResult, CheckBinding, Claim, IdentityClaims, ReporterTrust};
use forge_core::failure_class::ExitReason;
use forge_core::result_applicability::InputFingerprints;
use forge_core::trunk::CheckVerdict;
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;
use serde_json::{Value, json};

fn sup(args: &[&str], db: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
    cmd.args(args);
    if let Some(db) = db {
        cmd.env("SUP_STORE_PATH", db);
    }
    cmd.output().expect("run sup")
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("parse JSON output")
}

#[test]
fn cli_trunk_next_why_packet_read_live_bound_ci_results_from_store() {
    let dir = std::env::temp_dir().join(format!("sup-ci-pipeline-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let db = dir.join("supremal.db");

    let store = SqliteStore::open(&db).expect("open store");
    store
        .append_ci_result(
            CiScope {
                provider: "github",
                instance: "github.com",
                repository: "acme/app",
            },
            &BoundCiResult {
                id: "run-infra-42".to_owned(),
                binding: CheckBinding {
                    tree: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                    commit: Some("1111111111111111111111111111111111111111".to_owned()),
                    base: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
                    check: Some("ci/unit".to_owned()),
                    workflow_digest: Some("sha256:wf-1".to_owned()),
                    environment: Some("ubuntu-24.04".to_owned()),
                    reporter: Some("github-app:15368".to_owned()),
                },
                reporter_trust: ReporterTrust::Trusted,
                verdict: CheckVerdict::Fail,
                exit_reason: ExitReason::Infrastructure,
                diagnostics: vec!["runner lost connection".to_owned()],
                passed_tests: Vec::new(),
                delayed_landings: Vec::new(),
                identity_claims: IdentityClaims {
                    intent: Claim::Same,
                    content: Claim::Same,
                    review: Claim::Unknown,
                    tested_candidate: Claim::Same,
                },
                inputs: InputFingerprints::new(),
                attempt: Some(1),
                ..BoundCiResult::default()
            },
        )
        .expect("append ci result");
    drop(store);

    let trunk_out = sup(&["trunk", "--json"], Some(&db));
    assert_eq!(trunk_out.status.code(), Some(0));
    let trunk = parse_json(&trunk_out);
    assert_eq!(trunk["data"]["health"], "broken");
    assert_eq!(
        trunk["data"]["checks"][0]["failure_class"],
        "infrastructure"
    );

    let next_out = sup(&["next", "--json"], Some(&db));
    assert_eq!(next_out.status.code(), Some(0));
    let next = parse_json(&next_out);
    assert_eq!(next["data"]["total"], 1);
    assert_eq!(next["data"]["items"][0]["step"], "wait");
    assert_eq!(
        next["data"]["items"][0]["reason_code"],
        "infrastructure_failure"
    );

    let why_out = sup(&["why", "acme/app", "--json"], Some(&db));
    assert_eq!(why_out.status.code(), Some(0));
    let why = parse_json(&why_out);
    assert_eq!(why["data"]["step"], "wait");
    assert_eq!(why["data"]["reason_code"], "infrastructure_failure");

    let packet_input = dir.join("packet.json");
    std::fs::write(&packet_input, r#"{"target":"acme/app","step":"repair"}"#)
        .expect("write packet input");
    let pkt_out = sup(
        &[
            "packet",
            "acme/app",
            "--input",
            packet_input.to_str().unwrap(),
            "--json",
        ],
        Some(&db),
    );
    assert_eq!(pkt_out.status.code(), Some(0));
    let pkt = parse_json(&pkt_out);
    assert_eq!(pkt["data"]["step"], "wait");
    assert_eq!(pkt["data"]["reason_code"], "infrastructure_failure");
    assert_eq!(pkt["data"]["failure_class"], "infrastructure");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_classify_and_result_explain_accept_canonical_bound_ci_result_json() {
    let dir =
        std::env::temp_dir().join(format!("sup-ci-pipeline-canonical-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let classify_file = dir.join("classify.json");
    std::fs::write(
        &classify_file,
        json!({
            "results": [{
                "id": "run-1",
                "binding": {
                    "tree": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "check": "ci/test",
                    "workflow_digest": "sha256:wf-1",
                    "environment": "ubuntu-24.04",
                    "reporter": "github-app:15368"
                },
                "reporter_trust": "trusted",
                "verdict": "fail",
                "exit_reason": "quota",
                "diagnostics": ["rate limit exceeded"]
            }]
        })
        .to_string(),
    )
    .expect("write classify input");

    let out = sup(
        &[
            "classify",
            "--input",
            classify_file.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let payload = parse_json(&out);
    assert_eq!(payload["data"]["failures"][0]["class"], "quota");

    let explain_file = dir.join("explain.json");
    std::fs::write(
        &explain_file,
        json!({
            "result": {
                "id": "run-1",
                "binding": {
                    "tree": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "check": "ci/test",
                    "workflow_digest": null,
                    "environment": "ubuntu-24.04",
                    "reporter": "github-app:15368"
                },
                "reporter_trust": "trusted",
                "verdict": "pass"
            },
            "candidate": {
                "tree": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "base_commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "check_name": "ci/test",
                "workflow_digest": "sha256:wf-1",
                "environment": "ubuntu-24.04",
                "reporter": "github-app:15368",
                "reporter_trusted": true
            }
        })
        .to_string(),
    )
    .expect("write explain input");

    let explain_out = sup(
        &[
            "result",
            "explain",
            "--input",
            explain_file.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(explain_out.status.code(), Some(2));
    let explain = parse_json(&explain_out);
    assert_eq!(explain["data"]["status"], "cannot-tell");
    assert_eq!(
        explain["data"]["reasons"][0]["field"]["binding"],
        "workflow digest"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
