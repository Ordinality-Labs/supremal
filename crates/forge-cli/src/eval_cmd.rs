use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::trunk::{
    CheckVerdict, HostGateStatus, NotEvaluatedReason, TrunkHealth, VerdictBasis,
};
use forge_eval::{EvalPolicy, OpenChange, RepairOutcomeSummary};
use forge_git::ManagedMirror;
use forge_server::{NotificationGate, TrunkRepairSnapshot, evaluate_trunk_and_repairs};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

static NEXT_TEMP_DATA_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default)]
pub struct EvalOptions {
    pub repo: Option<String>,
    pub data_dir: Option<String>,
    pub trusted_trunk: Option<String>,
    pub trunk: Option<String>,
    pub failing_files: Vec<String>,
    pub candidates: Vec<OpenChange>,
}

pub fn parse_candidate_spec(raw: &str) -> Result<OpenChange, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!(
            "invalid --candidate `{raw}` (expected PR:REV or PR:REV:TIMESTAMP)"
        ));
    }
    let pr_number: u64 = parts[0]
        .parse()
        .map_err(|_| format!("invalid PR number in --candidate `{raw}`"))?;
    let revision = parts[1].trim();
    if revision.is_empty() {
        return Err(format!("empty revision in --candidate `{raw}`"));
    }
    let updated_at_secs = if let Some(ts) = parts.get(2) {
        ts.parse::<u64>()
            .map_err(|_| format!("invalid timestamp in --candidate `{raw}`"))?
    } else {
        0
    };
    Ok(OpenChange {
        pr_number,
        revision: revision.to_owned(),
        updated_at_secs,
        touched_paths: Vec::new(),
    })
}

fn run_snapshot(opts: &EvalOptions) -> Result<TrunkRepairSnapshot, (u8, String)> {
    let Some(repo) = opts.repo.as_deref() else {
        return Err((EXIT_USAGE, String::from("missing --repo path")));
    };

    let mut ephemeral_dir: Option<PathBuf> = None;
    let data_dir = if let Some(dir) = opts.data_dir.as_deref() {
        PathBuf::from(dir)
    } else {
        let id = NEXT_TEMP_DATA_ID.fetch_add(1, Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("supremal-cli-eval-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        ephemeral_dir = Some(tmp.clone());
        tmp
    };

    let mirror = ManagedMirror::ensure_from_local(&data_dir, "cli-repo", repo)
        .map_err(|err| (EXIT_UNREADABLE, format!("failed to open repository: {err}")))?;

    let trunk_rev = opts.trunk.as_deref().unwrap_or("HEAD");
    let trusted_rev = opts.trusted_trunk.as_deref().unwrap_or(trunk_rev);

    let mut gate = NotificationGate::new();
    let result = evaluate_trunk_and_repairs(
        &mirror,
        trusted_rev,
        trunk_rev,
        &opts.failing_files,
        &opts.candidates,
        HostGateStatus::Unknown,
        &EvalPolicy::default(),
        &mut gate,
    )
    .map_err(|err| (EXIT_FAILED, format!("evaluation failed: {err}")));

    if let Some(tmp) = ephemeral_dir {
        let _ = fs::remove_dir_all(tmp);
    }

    result
}

pub fn run_trunk(json_out: bool, fail_on_broken: bool, opts: &EvalOptions) -> ExitCode {
    let snapshot = match run_snapshot(opts) {
        Ok(s) => s,
        Err((code, msg)) => {
            if json_out {
                emit_json("trunk", false, &json!({ "error": msg }).to_string());
            } else {
                eprintln!("{msg}");
            }
            return ExitCode::from(code);
        }
    };

    let health = trunk_health_str(snapshot.trunk.status.health);
    let host_gate = host_gate_str(snapshot.trunk.status.host_gate);
    let checks_json: Vec<Value> = snapshot
        .trunk
        .checks
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "verdict": verdict_str(c.decision.verdict),
                "basis": basis_str(c.decision.basis),
                "reason": c.decision.reason.map(reason_str),
                "diagnostic": c.diagnostic,
            })
        })
        .collect();

    let repairs_json: Vec<Value> = snapshot.repairs.iter().map(repair_report_json).collect();

    let exit = if fail_on_broken && snapshot.trunk.status.health == TrunkHealth::Broken {
        EXIT_FAILED
    } else {
        EXIT_OK
    };

    if json_out {
        let data = json!({
            "health": health,
            "host_gate": host_gate,
            "trunk_commit": snapshot.trunk.trunk_commit,
            "trusted_trunk_commit": snapshot.trunk.trusted_trunk_commit,
            "checks": checks_json,
            "repairs": repairs_json,
        });
        emit_json("trunk", true, &data.to_string());
    } else {
        println!(
            "Trunk: {health} (host gate: {host_gate}, commit: {})",
            snapshot.trunk.trunk_commit
        );
        for c in &snapshot.trunk.checks {
            println!(
                "  check {}: {} ({})",
                c.name,
                verdict_str(c.decision.verdict),
                basis_str(c.decision.basis)
            );
        }
        for r in &snapshot.repairs {
            match &r.outcome {
                RepairOutcomeSummary::Found {
                    pr_number,
                    revision,
                } => {
                    println!(
                        "  repair for {}: PR #{pr_number} ({revision})",
                        r.check_name
                    );
                }
                RepairOutcomeSummary::NoneFound { tested } => {
                    println!(
                        "  repair for {}: none found (tested {tested})",
                        r.check_name
                    );
                }
            }
        }
    }

    ExitCode::from(exit)
}

pub fn run_incident(json_out: bool, opts: &EvalOptions) -> ExitCode {
    let snapshot = match run_snapshot(opts) {
        Ok(s) => s,
        Err((code, msg)) => {
            if json_out {
                emit_json("incident", false, &json!({ "error": msg }).to_string());
            } else {
                eprintln!("{msg}");
            }
            return ExitCode::from(code);
        }
    };

    let open_incidents: Vec<Value> = snapshot
        .repairs
        .iter()
        .map(|r| {
            json!({
                "check": r.check_name,
                "trunk_commit": r.trunk_commit,
                "health": "broken",
                "repair": repair_report_json(r),
            })
        })
        .collect();

    if json_out {
        let data = json!({
            "open_incidents": open_incidents,
        });
        emit_json("incident", true, &data.to_string());
    } else if snapshot.repairs.is_empty() {
        println!("Open incidents: none.");
    } else {
        println!("Open incidents: {}", snapshot.repairs.len());
        for r in &snapshot.repairs {
            match &r.outcome {
                RepairOutcomeSummary::Found {
                    pr_number,
                    revision,
                } => {
                    println!(
                        "  {} (broken on {}): repair found -> PR #{pr_number} ({revision})",
                        r.check_name, r.trunk_commit
                    );
                }
                RepairOutcomeSummary::NoneFound { tested } => {
                    println!(
                        "  {} (broken on {}): no repair found (tested {tested})",
                        r.check_name, r.trunk_commit
                    );
                }
            }
        }
    }

    ExitCode::from(EXIT_OK)
}

fn repair_report_json(report: &forge_eval::RepairSearchReport) -> Value {
    match &report.outcome {
        RepairOutcomeSummary::Found {
            pr_number,
            revision,
        } => json!({
            "check": report.check_name,
            "status": "found",
            "pr_number": pr_number,
            "revision": revision,
            "tested": report.evaluations.len(),
        }),
        RepairOutcomeSummary::NoneFound { tested } => json!({
            "check": report.check_name,
            "status": "none_found",
            "tested": tested,
        }),
    }
}

const fn trunk_health_str(health: TrunkHealth) -> &'static str {
    match health {
        TrunkHealth::Working => "working",
        TrunkHealth::Broken => "broken",
        TrunkHealth::Unknown => "unknown",
    }
}

const fn host_gate_str(gate: HostGateStatus) -> &'static str {
    match gate {
        HostGateStatus::Green => "green",
        HostGateStatus::Red => "red",
        HostGateStatus::Unknown => "unknown",
    }
}

const fn verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

const fn basis_str(basis: VerdictBasis) -> &'static str {
    match basis {
        VerdictBasis::Observed => "observed",
        VerdictBasis::Evaluated => "evaluated",
        VerdictBasis::Carried => "carried",
        VerdictBasis::NotEvaluated => "not_evaluated",
    }
}

const fn reason_str(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::Skipped => "skipped",
        NotEvaluatedReason::Neutral => "neutral",
        NotEvaluatedReason::Cancelled => "cancelled",
        NotEvaluatedReason::Absent => "absent",
        NotEvaluatedReason::TimedOut => "timed_out",
        NotEvaluatedReason::MemoryLimit => "memory_limit",
        NotEvaluatedReason::DiskLimit => "disk_limit",
        NotEvaluatedReason::ProcessLimit => "process_limit",
        NotEvaluatedReason::NetworkBlocked => "network_blocked",
        NotEvaluatedReason::SandboxUnavailable => "sandbox_unavailable",
        NotEvaluatedReason::CheckerModifiedByChange => "checker_modified_by_change",
        NotEvaluatedReason::InputsChanged => "inputs_changed",
        NotEvaluatedReason::UntrustedReporter => "untrusted_reporter",
    }
}
