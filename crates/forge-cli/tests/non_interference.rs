mod common;

use std::collections::BTreeSet;
use std::fs;
use std::process::Stdio;

use common::CheckoutGuard;
use forge_cli::TOP_LEVEL_COMMANDS;

struct SubcommandCase {
    command: &'static str,
    build_args: fn(&CheckoutGuard) -> Vec<String>,
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

fn store_path(guard: &CheckoutGuard, name: &str) -> String {
    guard
        .scratch_dir()
        .join(name)
        .to_string_lossy()
        .into_owned()
}

const SUBCOMMAND_MATRIX: &[SubcommandCase] = &[
    SubcommandCase {
        command: "auth",
        build_args: |_| owned(&["auth", "status"]),
    },
    SubcommandCase {
        command: "backup",
        build_args: |_| owned(&["backup", "status", "--json"]),
    },
    SubcommandCase {
        command: "browse",
        build_args: |_| owned(&["browse", "tree", "--repo", ".", "--json"]),
    },
    SubcommandCase {
        command: "budget",
        build_args: |guard| {
            vec![
                "budget".into(),
                "list".into(),
                "--store".into(),
                store_path(guard, "budget.db"),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "claim",
        build_args: |guard| {
            vec![
                "claim".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--actor".into(),
                "bot".into(),
                "--scope".into(),
                "incident".into(),
                "--repository".into(),
                "org/repo".into(),
                "--target".into(),
                "1".into(),
                "--delegation-id".into(),
                "d1".into(),
                "--ttl-ms".into(),
                "60000".into(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "claims",
        build_args: |guard| {
            vec![
                "claims".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "classify",
        build_args: |guard| {
            let input = guard.scratch_dir().join("classify.json");
            fs::write(&input, r#"{"attempts":[]}"#).unwrap();
            vec![
                "classify".into(),
                "--input".into(),
                input.to_string_lossy().into_owned(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "delegate",
        build_args: |guard| {
            vec![
                "delegate".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--human".into(),
                "oncall".into(),
                "--agent".into(),
                "bot".into(),
                "--scope".into(),
                "incident".into(),
                "--repository".into(),
                "org/repo".into(),
                "--target".into(),
                "1".into(),
                "--delegation-id".into(),
                "d1".into(),
                "--ttl-ms".into(),
                "60000".into(),
                "--max-attempts".into(),
                "1".into(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "diff",
        build_args: |_| {
            owned(&[
                "diff", "--repo", ".", "--base", "main", "--head", "HEAD", "--json",
            ])
        },
    },
    SubcommandCase {
        command: "doctor",
        build_args: |_| owned(&["doctor", "--json"]),
    },
    SubcommandCase {
        command: "export",
        build_args: |_| owned(&["export"]),
    },
    SubcommandCase {
        command: "fixture",
        build_args: |guard| {
            let input = guard.scratch_dir().join("fixture.json");
            fs::write(&input, r#"{"events":[]}"#).unwrap();
            vec![
                "fixture".into(),
                "clean".into(),
                input.to_string_lossy().into_owned(),
            ]
        },
    },
    SubcommandCase {
        command: "heartbeat",
        build_args: |guard| {
            vec![
                "heartbeat".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--actor".into(),
                "bot".into(),
                "--claim-id".into(),
                "1".into(),
                "--ttl-ms".into(),
                "60000".into(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "incident",
        build_args: |_| owned(&["incident", "--json"]),
    },
    SubcommandCase {
        command: "init",
        build_args: |_| owned(&["init", "--json"]),
    },
    SubcommandCase {
        command: "mcp",
        build_args: |guard| {
            vec![
                "mcp".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--actor".into(),
                "bot".into(),
            ]
        },
    },
    SubcommandCase {
        command: "mirror",
        build_args: |guard| {
            vec![
                "mirror".into(),
                "status".into(),
                "--db".into(),
                store_path(guard, "mirror.db"),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "next",
        build_args: |_| owned(&["next", "--json"]),
    },
    SubcommandCase {
        command: "packet",
        build_args: |_| owned(&["packet", "pr-1", "--json"]),
    },
    SubcommandCase {
        command: "profile",
        build_args: |_| owned(&["profile"]),
    },
    SubcommandCase {
        command: "refresh",
        build_args: |guard| {
            let data_dir = guard.scratch_dir().join("refresh-data");
            vec![
                "refresh".into(),
                ".".into(),
                data_dir.to_string_lossy().into_owned(),
                "main".into(),
                "HEAD".into(),
                "near".into(),
                "no-incident".into(),
            ]
        },
    },
    SubcommandCase {
        command: "rehearse",
        build_args: |_| owned(&["rehearse", "--repo", ".", "--json"]),
    },
    SubcommandCase {
        command: "release",
        build_args: |guard| {
            vec![
                "release".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--actor".into(),
                "bot".into(),
                "--claim-id".into(),
                "1".into(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "repo",
        build_args: |_| owned(&["repo", "list", "--json"]),
    },
    SubcommandCase {
        command: "report",
        build_args: |_| owned(&["report", "landing", "--json"]),
    },
    SubcommandCase {
        command: "reproduce",
        build_args: |_| owned(&["reproduce"]),
    },
    SubcommandCase {
        command: "restore",
        build_args: |_| owned(&["restore"]),
    },
    SubcommandCase {
        command: "result",
        build_args: |_| owned(&["result", "reuse-log", "--json"]),
    },
    SubcommandCase {
        command: "resume",
        build_args: |_| owned(&["resume"]),
    },
    SubcommandCase {
        command: "reviews",
        build_args: |_| owned(&["reviews", "inbox", "--json"]),
    },
    SubcommandCase {
        command: "route-sim",
        build_args: |guard| {
            let events = guard.scratch_dir().join("route-sim.jsonl");
            fs::write(&events, "").unwrap();
            vec![
                "route-sim".into(),
                "--events".into(),
                events.to_string_lossy().into_owned(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "runner",
        build_args: |guard| {
            vec![
                "runner".into(),
                "list".into(),
                "--store".into(),
                store_path(guard, "runner.db"),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "serve",
        // Bounded non-blocking invocation so CI completes without waiting on a listener.
        build_args: |_| owned(&["serve", "--bind", "not-a-socket-addr"]),
    },
    SubcommandCase {
        command: "stop",
        build_args: |_| owned(&["stop", "--json"]),
    },
    SubcommandCase {
        command: "suggest",
        build_args: |_| owned(&["suggest", "order", "--json"]),
    },
    SubcommandCase {
        command: "takeover",
        build_args: |guard| {
            vec![
                "takeover".into(),
                "--store".into(),
                store_path(guard, "claims.db"),
                "--human".into(),
                "oncall".into(),
                "--claim-id".into(),
                "1".into(),
                "--ttl-ms".into(),
                "60000".into(),
                "--json".into(),
            ]
        },
    },
    SubcommandCase {
        command: "trunk",
        build_args: |_| owned(&["trunk", "--json"]),
    },
    SubcommandCase {
        command: "ui",
        // Bounded non-blocking invocation (`--json` prints the snapshot and exits immediately).
        build_args: |_| owned(&["ui", "--json"]),
    },
    SubcommandCase {
        command: "why",
        build_args: |_| owned(&["why", "pr-42", "--json"]),
    },
];

#[test]
fn subcommand_inventory_matches_authoritative_list() {
    let mut matrix_keys = BTreeSet::new();
    for case in SUBCOMMAND_MATRIX {
        assert!(
            matrix_keys.insert(case.command),
            "duplicate subcommand in non-interference matrix: {}",
            case.command
        );
    }

    let mut authoritative = BTreeSet::new();
    for &cmd in TOP_LEVEL_COMMANDS {
        assert!(
            authoritative.insert(cmd),
            "duplicate subcommand in authoritative TOP_LEVEL_COMMANDS: {cmd}"
        );
    }

    let missing: Vec<&str> = authoritative.difference(&matrix_keys).copied().collect();
    let extra: Vec<&str> = matrix_keys.difference(&authoritative).copied().collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "non-interference matrix does not match forge_cli::TOP_LEVEL_COMMANDS: missing={missing:?}, extra={extra:?}"
    );
}

const SHARD_COUNT: usize = 6;
const TESTED_SHARDS: &[usize] = &[0, 1, 2, 3, 4, 5];

fn shard_cases(shard: usize) -> impl Iterator<Item = &'static SubcommandCase> {
    assert!(shard < SHARD_COUNT, "invalid shard index {shard}");
    SUBCOMMAND_MATRIX
        .iter()
        .enumerate()
        .filter(move |(idx, _)| idx % SHARD_COUNT == shard)
        .map(|(_, case)| case)
}

fn assert_shard_preserves_dirty_checkout_and_git_config(shard: usize) {
    let guard = CheckoutGuard::new(&format!("matrix-shard-{shard}"));
    for case in shard_cases(shard) {
        let args = (case.build_args)(&guard);
        assert_eq!(
            args.first().map(String::as_str),
            Some(case.command),
            "matrix case {} must invoke itself",
            case.command
        );
        let output = guard
            .sup_command()
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|err| panic!("failed to run sup {}: {err}", case.command));
        assert!(
            output.status.code().is_some(),
            "sup {} terminated by signal",
            case.command
        );
        guard.assert_clean();
    }
}

#[test]
fn subcommand_shards_cover_entire_matrix() {
    let shard_indices: BTreeSet<usize> = TESTED_SHARDS.iter().copied().collect();
    let expected_indices: BTreeSet<usize> = (0..SHARD_COUNT).collect();
    assert_eq!(
        shard_indices, expected_indices,
        "TESTED_SHARDS must cover every shard index 0..{SHARD_COUNT}"
    );

    let mut covered = BTreeSet::new();
    let mut total = 0usize;
    for &shard in TESTED_SHARDS {
        for case in shard_cases(shard) {
            assert!(
                covered.insert(case.command),
                "subcommand {} covered by multiple shards",
                case.command
            );
            total += 1;
        }
    }

    let expected: BTreeSet<&str> = SUBCOMMAND_MATRIX.iter().map(|c| c.command).collect();
    assert_eq!(
        total,
        SUBCOMMAND_MATRIX.len(),
        "sharded subcommand count must match SUBCOMMAND_MATRIX"
    );
    assert_eq!(
        covered, expected,
        "shards must cover every subcommand in SUBCOMMAND_MATRIX"
    );
}

#[test]
fn subcommands_shard_0_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(0);
}

#[test]
fn subcommands_shard_1_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(1);
}

#[test]
fn subcommands_shard_2_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(2);
}

#[test]
fn subcommands_shard_3_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(3);
}

#[test]
fn subcommands_shard_4_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(4);
}

#[test]
fn subcommands_shard_5_preserve_dirty_checkout_and_git_config() {
    assert_shard_preserves_dirty_checkout_and_git_config(5);
}
