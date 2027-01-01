use std::path::Path;
use std::process::ExitCode;

use forge_server::vcs::{
    agent_runs_data, change_history_data, change_links_data, explain_undo_data,
};
use forge_server::views::redact_secrets;
use serde_json::{Value, json};

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &[String]) -> ExitCode {
    let Some((subcommand, rest)) = args.split_first() else {
        return usage();
    };
    match subcommand.as_str() {
        "history" => run_history(rest),
        "agent-runs" => run_agent_runs(rest),
        "undo-explain" => run_undo_explain(rest),
        "link-suggestions" => run_link_suggestions(rest),
        _ => usage(),
    }
}

fn run_history(args: &[String]) -> ExitCode {
    let mut rev: Option<&str> = None;
    let mut repo: Option<&str> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json_out => json_out = true,
            "--repo" if repo.is_none() => {
                let Some(val) = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                else {
                    return usage();
                };
                repo = Some(val.as_str());
                i += 1;
            }
            other if other.starts_with('-') => return usage(),
            other if rev.is_none() => rev = Some(other),
            _ => return usage(),
        }
        i += 1;
    }
    let Some(rev) = rev else {
        return usage();
    };
    let repo_path = Path::new(repo.unwrap_or("."));
    match change_history_data(repo_path, rev, false) {
        Ok(data) => {
            if json_out {
                emit_json("vcs history", true, &data.to_string());
            } else {
                print_history(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("vcs history", json_out, &err.to_string()),
    }
}

fn run_agent_runs(args: &[String]) -> ExitCode {
    let Some((repo, json_out)) = parse_repo_and_json(args) else {
        return usage();
    };
    let repo_path = Path::new(repo.unwrap_or("."));
    match agent_runs_data(repo_path, false) {
        Ok(data) => {
            if json_out {
                emit_json("vcs agent-runs", true, &data.to_string());
            } else {
                print_agent_runs(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("vcs agent-runs", json_out, &err.to_string()),
    }
}

fn run_undo_explain(args: &[String]) -> ExitCode {
    let mut run_id: Option<&str> = None;
    let mut repo: Option<&str> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json_out => json_out = true,
            "--repo" if repo.is_none() => {
                let Some(val) = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                else {
                    return usage();
                };
                repo = Some(val.as_str());
                i += 1;
            }
            "--run" if run_id.is_none() => {
                let Some(val) = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                else {
                    return usage();
                };
                run_id = Some(val.as_str());
                i += 1;
            }
            _ => return usage(),
        }
        i += 1;
    }
    let repo_path = Path::new(repo.unwrap_or("."));
    match explain_undo_data(repo_path, run_id, false) {
        Ok(data) => {
            if json_out {
                emit_json("vcs undo-explain", true, &data.to_string());
            } else {
                print_undo_explain(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("vcs undo-explain", json_out, &err.to_string()),
    }
}

fn run_link_suggestions(args: &[String]) -> ExitCode {
    let Some((repo, json_out)) = parse_repo_and_json(args) else {
        return usage();
    };
    let repo_path = Path::new(repo.unwrap_or("."));
    match change_links_data(repo_path, false) {
        Ok(data) => {
            if json_out {
                emit_json("vcs link-suggestions", true, &data.to_string());
            } else {
                print_link_suggestions(&data);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("vcs link-suggestions", json_out, &err.to_string()),
    }
}

fn parse_repo_and_json(args: &[String]) -> Option<(Option<&str>, bool)> {
    let mut repo: Option<&str> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json_out => json_out = true,
            "--repo" if repo.is_none() => {
                let val = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))?;
                repo = Some(val.as_str());
                i += 1;
            }
            _ => return None,
        }
        i += 1;
    }
    Some((repo, json_out))
}

fn print_history(data: &Value) {
    let vcs = data["vcs"].as_str().unwrap_or("unknown");
    let rev = data["rev"].as_str().unwrap_or("");
    let revisions = data["revisions"].as_array();
    println!("VCS history ({vcs}) for {rev}:");
    match revisions {
        Some(items) if !items.is_empty() => {
            for item in items {
                let id = item["revision"].as_str().unwrap_or("");
                let change = item["change_id"].as_str().unwrap_or("-");
                let desc = item["description"].as_str().unwrap_or("");
                let first_line = desc.lines().next().unwrap_or("");
                println!("  {id} [change: {change}] {first_line}");
            }
        }
        _ => println!("  No revisions found."),
    }
    print_notices(data);
}

fn print_agent_runs(data: &Value) {
    let vcs = data["vcs"].as_str().unwrap_or("unknown");
    println!("Agent runs ({vcs}):");
    match data["runs"].as_array() {
        Some(runs) if !runs.is_empty() => {
            for run in runs {
                let id = run["run_id"].as_str().unwrap_or("");
                let status = run["status"].as_str().unwrap_or("");
                let workload = run["workload"].as_str().unwrap_or("-");
                let undone = if run["undone"].as_bool().unwrap_or(false) {
                    " [undone]"
                } else {
                    ""
                };
                println!("  {id} ({status}, workload: {workload}){undone}");
            }
        }
        _ => println!("  No agent runs recorded."),
    }
    print_notices(data);
}

fn print_undo_explain(data: &Value) {
    let vcs = data["vcs"].as_str().unwrap_or("unknown");
    println!("Undo explanation ({vcs}, dry-run only):");
    let Some(exp) = data["explanation"].as_object() else {
        println!("  Undo preview is not supported by this VCS backend.");
        print_notices(data);
        return;
    };
    let local = exp
        .get("reversible_local")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let published = exp
        .get("not_reversible_published")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    println!("  Reversible local changes: {local}");
    if let Some(items) = exp.get("reversible_local").and_then(Value::as_array) {
        for item in items {
            let action = item["action"].as_str().unwrap_or("");
            let path = item["path"].as_str().unwrap_or("");
            println!("    [{action}] {path}");
        }
    }
    println!("  Not reversible (published): {published}");
    if let Some(items) = exp
        .get("not_reversible_published")
        .and_then(Value::as_array)
    {
        for item in items {
            let rev = item["revision"].as_str().unwrap_or("");
            let reason = item["reason"].as_str().unwrap_or("");
            println!("    {rev}: {reason}");
        }
    }
    print_notices(data);
}

fn print_link_suggestions(data: &Value) {
    let vcs = data["vcs"].as_str().unwrap_or("unknown");
    println!("Change link suggestions ({vcs}):");
    match data["suggestions"].as_array() {
        Some(items) if !items.is_empty() => {
            for item in items {
                let jj = item["jj_change_id"].as_str().unwrap_or("");
                let existing = item["existing_head"].as_str().unwrap_or("");
                let question = item["question"].as_str().unwrap_or("");
                println!("  {jj} -> {existing}: {question}");
            }
        }
        _ => println!("  No link suggestions."),
    }
    print_notices(data);
}

fn print_notices(data: &Value) {
    if let Some(losses) = data["git_backend_losses"].as_array() {
        for loss in losses {
            if let Some(msg) = loss["message"].as_str() {
                println!("  Note (git backend loss): {msg}");
            }
        }
    }
    if let Some(unsupported) = data["unsupported_operations"].as_array() {
        for item in unsupported {
            if let (Some(op), Some(reason)) = (item["operation"].as_str(), item["reason"].as_str())
            {
                println!("  Unsupported ({op}): {reason}");
            }
        }
    }
}

fn emit_error(command: &str, json_out: bool, raw_message: &str) -> ExitCode {
    let message = redact_secrets(raw_message);
    if json_out {
        emit_json(command, false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("sup {command}: {message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup vcs <history <REV> | agent-runs | undo-explain [--run ID] | link-suggestions> [--repo PATH] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
