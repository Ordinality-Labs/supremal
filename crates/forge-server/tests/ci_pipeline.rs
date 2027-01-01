use std::collections::BTreeMap;

use forge_connect::github::persist_trunk_checks;
use forge_connect::model::{CheckEntry, TrunkTip};
use forge_core::check_class::CheckClass;
use forge_core::ci_evidence::{
    BoundCiResult, CheckBinding, Claim, IdentityClaims, ReporterTrust, evaluate_ci_results,
};
use forge_core::failure_class::ExitReason;
use forge_core::result_applicability::{
    Applicability, CandidateSpec, CheckInputDeclaration, InputFingerprints, InputKey, InputKind,
    ReuseLogEntry, ReusePolicy, verify_declaration_against_history,
};
use forge_core::trunk::{CheckVerdict, HostGateStatus};
use forge_server::packet::packet_json_with_store;
use forge_server::views::{evaluate_store_ci, next_from_store, trunk_from_store, why_from_store};
use forge_server::why::render_bound_ci_html;
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;
use tempfile::tempdir;

fn scope<'a>(repo: &'a str) -> CiScope<'a> {
    CiScope {
        provider: "github",
        instance: "github.com",
        repository: repo,
    }
}

fn bound_result(
    id: &str,
    check: &str,
    verdict: CheckVerdict,
    exit_reason: ExitReason,
    diagnostic: Option<&str>,
) -> BoundCiResult {
    BoundCiResult {
        id: id.to_owned(),
        binding: CheckBinding {
            tree: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
            commit: Some("1111111111111111111111111111111111111111".to_owned()),
            base: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
            check: Some(check.to_owned()),
            workflow_digest: Some("sha256:workflow-1".to_owned()),
            environment: Some("ubuntu-24.04".to_owned()),
            reporter: Some("github-app:15368".to_owned()),
        },
        reporter_trust: ReporterTrust::Trusted,
        verdict,
        exit_reason,
        diagnostics: diagnostic.into_iter().map(str::to_owned).collect(),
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
    }
}

#[test]
fn github_trunk_sync_persists_bound_results_and_drives_views_and_html() {
    let dir = tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("sup.db")).expect("open store");
    let tip = TrunkTip {
        account: None,
        branch: "main".to_owned(),
        oid: "1111111111111111111111111111111111111111".to_owned(),
        tree_oid: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        parents: vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()],
        committed_at: Some("2026-04-01T12:00:00Z".to_owned()),
        checks: vec![CheckEntry {
            name: "cargo-test".to_owned(),
            status: Some("completed".to_owned()),
            conclusion: Some("failure".to_owned()),
            database_id: Some(9001),
            workflow_digest: Some("sha256:wf-trunk".to_owned()),
            environment: Some("ubuntu-24.04".to_owned()),
            reporter: Some("github-app:15368".to_owned()),
            attempt: Some(1),
            diagnostics: vec!["error[E0308]: mismatched types".to_owned()],
            ..CheckEntry::default()
        }],
        checks_complete: true,
    };
    let persisted = persist_trunk_checks(&store, scope("acme/repo"), &tip, |reporter| {
        if reporter == Some("github-app:15368") {
            ReporterTrust::Trusted
        } else {
            ReporterTrust::Untrusted
        }
    })
    .expect("persist trunk checks");
    assert_eq!(persisted.len(), 1);

    let trunk = trunk_from_store(&store);
    assert_eq!(trunk["data"]["health"], "broken");
    assert_eq!(trunk["data"]["checks"][0]["name"], "cargo-test");
    assert_eq!(trunk["data"]["checks"][0]["verdict"], "fail");
    assert_eq!(trunk["data"]["checks"][0]["failure_class"], "code");

    let next = next_from_store(&store, None);
    assert_eq!(next["data"]["total"], 1);
    assert_eq!(next["data"]["items"][0]["step"], "repair");
    assert_eq!(next["data"]["items"][0]["reason_code"], "own_check_failed");
    assert_eq!(next["data"]["items"][0]["actor"], "agent");

    let why = why_from_store(&store, "acme/repo");
    assert_eq!(why["data"]["step"], "repair");
    assert_eq!(why["data"]["checks"][0]["binding_status"], "applies");

    let evals = evaluate_store_ci(&store).expect("evaluate store ci");
    let html = render_bound_ci_html(&evals[0].1.checks);
    assert!(html.contains("cargo-test"));
    assert!(html.contains("code"));
}

#[test]
fn infrastructure_and_quota_failures_never_route_to_repair_or_repair_packet() {
    let dir = tempdir().expect("tempdir");

    // Infrastructure failure -> Wait, do_not_push, repair packet refused.
    let infra_store = SqliteStore::open(dir.path().join("infra.db")).expect("open infra");
    infra_store
        .append_ci_result(
            scope("acme/infra"),
            &bound_result(
                "run-infra-1",
                "ci/test",
                CheckVerdict::Fail,
                ExitReason::Infrastructure,
                Some("runner lost connection"),
            ),
        )
        .expect("append infra");
    let next_infra = next_from_store(&infra_store, None);
    assert_eq!(next_infra["data"]["items"][0]["step"], "wait");
    assert_eq!(
        next_infra["data"]["items"][0]["reason_code"],
        "infrastructure_failure"
    );
    assert_eq!(next_infra["data"]["items"][0]["do_not_push"], true);
    let infra_pkt: serde_json::Value = serde_json::from_str(
        &packet_json_with_store(
            r#"{"target":"acme/infra","step":"repair"}"#,
            Some("acme/infra"),
            None,
            Some(&infra_store),
        )
        .expect("build infra packet"),
    )
    .expect("parse infra packet");
    assert_eq!(infra_pkt["step"], "wait");
    assert_eq!(infra_pkt["reason_code"], "infrastructure_failure");
    assert_eq!(infra_pkt["failure_class"], "infrastructure");

    // Quota failure -> Decide (maintainer), do_not_push, repair step downgraded to decide.
    let quota_store = SqliteStore::open(dir.path().join("quota.db")).expect("open quota");
    quota_store
        .append_ci_result(
            scope("acme/quota"),
            &bound_result(
                "run-quota-1",
                "ci/test",
                CheckVerdict::Fail,
                ExitReason::Quota,
                Some("API rate limit exceeded"),
            ),
        )
        .expect("append quota");
    let next_quota = next_from_store(&quota_store, None);
    assert_eq!(next_quota["data"]["items"][0]["step"], "decide");
    assert_eq!(
        next_quota["data"]["items"][0]["reason_code"],
        "quota_failure"
    );
    assert_eq!(next_quota["data"]["items"][0]["actor"], "maintainer");
    assert_eq!(next_quota["data"]["items"][0]["do_not_push"], true);
    let quota_pkt: serde_json::Value = serde_json::from_str(
        &packet_json_with_store(
            r#"{"target":"acme/quota","step":"repair"}"#,
            Some("acme/quota"),
            None,
            Some(&quota_store),
        )
        .expect("build quota packet"),
    )
    .expect("parse quota packet");
    assert_eq!(quota_pkt["step"], "decide");
    assert_eq!(quota_pkt["reason_code"], "quota_failure");
    assert_eq!(quota_pkt["failure_class"], "quota");
}

#[test]
fn untrusted_or_incomplete_binding_is_not_evaluated_and_preserves_identity_claims() {
    let dir = tempdir().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("untrusted.db")).expect("open store");
    let mut partial = bound_result(
        "run-partial-1",
        "ci/build",
        CheckVerdict::Fail,
        ExitReason::Failed,
        Some("compile error"),
    );
    partial.binding.workflow_digest = None;
    partial.reporter_trust = ReporterTrust::Untrusted;
    partial.identity_claims = IdentityClaims {
        intent: Claim::Same,
        content: Claim::Different,
        review: Claim::Unknown,
        tested_candidate: Claim::Different,
    };
    store
        .append_ci_result(scope("acme/partial"), &partial)
        .expect("append partial");

    let trunk = trunk_from_store(&store);
    assert_eq!(trunk["data"]["health"], "unknown");
    assert_eq!(trunk["data"]["checks"][0]["verdict"], "not-evaluated");
    assert_eq!(trunk["data"]["checks"][0]["binding_status"], "cannot-tell");

    let why = why_from_store(&store, "acme/partial");
    assert_ne!(why["data"]["step"], "repair");
    let check = &why["data"]["checks"][0];
    assert_eq!(check["identity_claims"]["intent"], "same");
    assert_eq!(check["identity_claims"]["content"], "different");
    assert_eq!(check["identity_claims"]["review"], "unknown");
    assert_eq!(check["identity_claims"]["tested_candidate"], "different");
    let explanation = check["binding_explanation"].as_str().expect("explanation");
    assert!(
        explanation.contains("workflow digest") || explanation.contains("untrusted"),
        "explanation must name missing binding field or untrusted reporter: {explanation}"
    );
}

#[test]
fn declared_input_cross_tree_reuse_logs_reuse_entry_through_unified_pipeline() {
    let mut inputs = InputFingerprints::new();
    inputs.insert(
        InputKey {
            kind: InputKind::Path,
            name: "crates/forge-core/src/lib.rs".to_owned(),
        },
        "sha256:lib-v1".to_owned(),
    );
    let mut recorded = bound_result(
        "run-reuse-1",
        "lint",
        CheckVerdict::Pass,
        ExitReason::Passed,
        None,
    );
    recorded.inputs = inputs.clone();

    let candidate = CandidateSpec {
        tree: Some("cccccccccccccccccccccccccccccccccccccccc".to_owned()),
        base_commit: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
        check_name: Some("lint".to_owned()),
        workflow_digest: Some("sha256:workflow-1".to_owned()),
        environment: Some("ubuntu-24.04".to_owned()),
        reporter: Some("github-app:15368".to_owned()),
        reporter_trusted: true,
        inputs,
    };

    let declaration = CheckInputDeclaration {
        check_name: "lint".to_owned(),
        class: CheckClass::Composable,
        paths: vec!["crates/forge-core/src/lib.rs".to_owned()],
        lockfiles: Vec::new(),
        tool_versions: Vec::new(),
    };
    let history = vec![recorded.clone()];
    let verified =
        verify_declaration_against_history(&declaration, &history).expect("verify declaration");
    let mut declarations = BTreeMap::new();
    declarations.insert(
        "lint".to_owned(),
        (&verified, ReusePolicy { enabled: true }),
    );

    let mut logged: Vec<ReuseLogEntry> = Vec::new();
    let eval = evaluate_ci_results(
        &[recorded],
        &candidate,
        &declarations,
        HostGateStatus::Unknown,
        |entry| {
            logged.push(entry.clone());
            Ok::<(), ()>(())
        },
    )
    .expect("evaluate");

    assert_eq!(eval.checks.len(), 1);
    assert_eq!(
        eval.checks[0].applicability,
        Applicability::Applies {
            reused_across_trees: true
        }
    );
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].check_name, "lint");
    assert_eq!(logged[0].source_result_id, "run-reuse-1");
}
