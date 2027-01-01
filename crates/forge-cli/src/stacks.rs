use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::stack::{StackGraph, StackProposalInput, build_stack_graph};
use forge_git::{RehearsalLimits, local_heads, rehearse, resolve_commits};
use forge_server::views;
use forge_store::{RecordKind, SqliteStore};
use serde_json::{Value, json};

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json,
    redact_secrets,
};

struct Options {
    store: Option<PathBuf>,
    repo: Option<PathBuf>,
    trunk: String,
    json: bool,
}

fn parse(args: &[String]) -> Option<Options> {
    let mut store = None;
    let mut repo = None;
    let mut trunk = String::from("main");
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--store" if store.is_none() => {
                let value = iter.next().filter(|s| !s.is_empty())?;
                store = Some(PathBuf::from(value));
            }
            "--repo" if repo.is_none() => {
                let value = iter.next().filter(|s| !s.is_empty())?;
                repo = Some(PathBuf::from(value));
            }
            "--trunk" => {
                let value = iter.next().filter(|s| !s.is_empty())?;
                trunk = value.clone();
            }
            _ => return None,
        }
    }
    Some(Options {
        store,
        repo,
        trunk,
        json,
    })
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let Some(options) = parse(args) else {
        let usage = "Usage: sup stacks [--store PATH] [--repo PATH] [--trunk REV] [--json]";
        if args.iter().any(|a| a == "--json") {
            emit_json("stacks", false, &json!({"error": usage}).to_string());
        } else {
            eprintln!("{usage}");
        }
        return ExitCode::from(EXIT_USAGE);
    };

    if let Some(repo) = &options.repo {
        return run_repo(repo, &options.trunk, options.json);
    }

    let store_path = options
        .store
        .clone()
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    if !store_path.exists() {
        if options.store.is_some() {
            let msg = format!("cannot open store at {}", store_path.display());
            return error(options.json, &msg, EXIT_UNREADABLE);
        }
        let data = json!({
            "advisory": true,
            "source": "empty",
            "stacks": [],
            "standalone": [],
            "ambiguous": [],
            "cycles": [],
        });
        return output(options.json, &data);
    }

    let store = match SqliteStore::open_readonly(&store_path) {
        Ok(store) => store,
        Err(err) => {
            return error(
                options.json,
                &redact_secrets(&err.to_string()),
                EXIT_UNREADABLE,
            );
        }
    };

    let stored_stacks = match store.list_view_records(RecordKind::Stack) {
        Ok(records) => records,
        Err(err) => {
            return error(
                options.json,
                &redact_secrets(&err.to_string()),
                EXIT_UNREADABLE,
            );
        }
    };

    if !stored_stacks.is_empty() {
        let items: Vec<Value> = stored_stacks.iter().map(views::stack_record_json).collect();
        let data = json!({
            "advisory": true,
            "source": "store",
            "stacks": items,
            "standalone": [],
            "ambiguous": [],
            "cycles": [],
        });
        return output(options.json, &data);
    }

    // Fallback: passively reconstruct from stored proposal records if present.
    let proposal_records = match store.list_view_records(RecordKind::Proposal) {
        Ok(records) => records,
        Err(err) => {
            return error(
                options.json,
                &redact_secrets(&err.to_string()),
                EXIT_UNREADABLE,
            );
        }
    };
    let proposals: Vec<StackProposalInput> = proposal_records
        .iter()
        .filter_map(|record| {
            let v: Value = serde_json::from_str(&record.payload).ok()?;
            let id = v
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or(&record.id)
                .to_owned();
            let base_ref = v
                .get("base_ref")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let head_ref = v.get("head_ref").and_then(Value::as_str).map(str::to_owned);
            let head_oid = v.get("head_oid").and_then(Value::as_str).map(str::to_owned);
            let parent_oids = v
                .get("parent_oids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let state = v
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("open")
                .to_owned();
            let title = v
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Some(StackProposalInput {
                id,
                base_ref,
                head_ref,
                head_oid,
                parent_oids,
                state,
                title,
            })
        })
        .collect();

    let graph = build_stack_graph(&proposals);
    let data = graph_json("proposals", &graph);
    output(options.json, &data)
}

fn run_repo(repo: &Path, trunk_rev: &str, json_out: bool) -> ExitCode {
    let trunk_oid = match resolve_commits(repo, &[trunk_rev]) {
        Ok(mut oids) => oids.pop().expect("one trunk oid"),
        Err(err) => return error(json_out, &redact_secrets(&err.to_string()), EXIT_FAILED),
    };
    let branch_heads = match local_heads(repo, Some(&trunk_oid)) {
        Ok(heads) => heads,
        Err(err) => return error(json_out, &redact_secrets(&err.to_string()), EXIT_FAILED),
    };
    if branch_heads.is_empty() {
        let data = json!({
            "advisory": true,
            "source": "git",
            "trunk": trunk_oid,
            "stacks": [],
            "standalone": [],
            "ambiguous": [],
            "cycles": [],
        });
        return output(json_out, &data);
    }

    let mut name_by_oid: BTreeMap<String, String> = BTreeMap::new();
    let mut oids = Vec::with_capacity(branch_heads.len());
    for (refname, oid) in &branch_heads {
        let short = refname.strip_prefix("refs/heads/").unwrap_or(refname);
        name_by_oid
            .entry(oid.clone())
            .or_insert_with(|| short.to_owned());
        oids.push(oid.clone());
    }

    let report = match rehearse(
        repo,
        &trunk_oid,
        &oids,
        RehearsalLimits::default(),
        None,
        false,
    ) {
        Ok(report) => report,
        Err(err) => return error(json_out, &redact_secrets(&err.to_string()), EXIT_FAILED),
    };

    let parent_by_child: BTreeMap<&str, &str> = report
        .stack_parents
        .iter()
        .map(|(child, parent)| (child.as_str(), parent.as_str()))
        .collect();

    let proposals: Vec<StackProposalInput> = name_by_oid
        .iter()
        .map(|(oid, branch)| {
            let parent_oid = parent_by_child.get(oid.as_str()).copied();
            let base_ref = parent_oid
                .and_then(|p| name_by_oid.get(p).cloned())
                .unwrap_or_else(|| trunk_rev.to_owned());
            let parent_oids = parent_oid.map(|p| vec![p.to_owned()]).unwrap_or_default();
            StackProposalInput {
                id: branch.clone(),
                base_ref,
                head_ref: Some(branch.clone()),
                head_oid: Some(oid.clone()),
                parent_oids,
                state: "open".to_owned(),
                title: branch.clone(),
            }
        })
        .collect();

    let graph = build_stack_graph(&proposals);
    let mut data = graph_json("git", &graph);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("trunk".to_owned(), json!(trunk_oid));
    }
    output(json_out, &data)
}

fn graph_json(source: &str, graph: &StackGraph) -> Value {
    let stacks: Vec<Value> = graph
        .stacks
        .iter()
        .map(|stack| {
            let nodes: Vec<Value> = stack
                .nodes
                .iter()
                .enumerate()
                .map(|(position, node)| {
                    json!({
                        "id": node.id,
                        "parent_id": node.parent_id,
                        "children": node.children,
                        "depth": node.depth,
                        "position": position,
                        "evidence": node.evidence.map(|e| e.as_str()),
                    })
                })
                .collect();
            json!({
                "id": stack.id,
                "root_id": stack.root_id,
                "base_ref": stack.base_ref,
                "members": stack.members,
                "nodes": nodes,
            })
        })
        .collect();
    let ambiguous: Vec<Value> = graph
        .ambiguous
        .iter()
        .map(|item| {
            json!({
                "child_id": item.child_id,
                "base_ref": item.base_ref,
                "candidates": item.candidates,
            })
        })
        .collect();
    json!({
        "advisory": true,
        "source": source,
        "stacks": stacks,
        "standalone": graph.standalone,
        "ambiguous": ambiguous,
        "cycles": graph.cycles,
    })
}

fn output(json_out: bool, data: &Value) -> ExitCode {
    if json_out {
        emit_json("stacks", true, &data.to_string());
    } else {
        let stacks = data["stacks"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        if stacks.is_empty() {
            println!("No stacks detected (read-only advisory view).");
        } else {
            for stack in stacks {
                let id = stack["id"].as_str().unwrap_or("stack");
                let base = stack["base_ref"].as_str().unwrap_or("trunk");
                println!("{id} (base: {base})");
                if let Some(nodes) = stack["nodes"].as_array() {
                    for (idx, node) in nodes.iter().enumerate() {
                        let node_id = node["id"]
                            .as_str()
                            .or_else(|| node["proposal_id"].as_str())
                            .unwrap_or("?");
                        let depth = node["depth"].as_u64().unwrap_or(0) as usize;
                        let indent = "  ".repeat(depth + 1);
                        let parent = node["parent_id"].as_str().unwrap_or(base);
                        println!("{indent}{}. {node_id} (on {parent})", idx + 1);
                    }
                }
            }
        }
        if let Some(cycles) = data["cycles"].as_array()
            && !cycles.is_empty()
        {
            println!("Dependency cycles detected: {}", cycles.len());
        }
        if let Some(ambiguous) = data["ambiguous"].as_array()
            && !ambiguous.is_empty()
        {
            println!("Ambiguous links left unknown: {}", ambiguous.len());
        }
    }
    ExitCode::from(EXIT_OK)
}

fn error(json_out: bool, message: &str, code: u8) -> ExitCode {
    if json_out {
        emit_json("stacks", false, &json!({"error": message}).to_string());
    } else {
        eprintln!("stacks: {message}");
    }
    ExitCode::from(code)
}
