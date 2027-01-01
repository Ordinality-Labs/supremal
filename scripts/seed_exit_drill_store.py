#!/usr/bin/env python3
"""Seed a deterministic reference Supremal store for offline exit drills and release verification.

Populates:
- SQLite schema initialized by `sup` itself (`sup stop --json`)
- Observations, derived views (repository + closed incident), recorded action + action_log
- Content-addressed file in `files/<sha256>`
- Bare Git repository in `git/` with a real commit on `refs/heads/main`
- Default local `storage.json`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sqlite3
import subprocess
import tempfile


def run(cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def seed_store(sup_bin: pathlib.Path, data_dir: pathlib.Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "supremal.db"

    # Initialize the SQLite database using the real `sup` binary so the schema version
    # and default automation_state row match the binary under test.
    run([str(sup_bin), "budget", "list", "--store", str(db_path), "--json"])
    env = os.environ.copy()
    env["SUP_STORE_PATH"] = str(db_path)
    run([str(sup_bin), "stop", "--json", "--reason", "seed exit drill"], env=env)

    # Populate authoritative records: observations, derived views (including a closed
    # incident), and a completed historical action + action_log.
    obs_payload = json.dumps({"kind": "pr", "number": 42, "title": "exit-drill seed"}, separators=(",", ":"))
    obs_digest = hashlib.sha256(obs_payload.encode("utf-8")).hexdigest()

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO observations
                (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "github",
                "github.com",
                "acct-ci",
                "obs-exit-drill-1",
                1_700_000_001_000,
                1_700_000_001_000,
                obs_digest,
                obs_payload,
            ),
        )
        seq = cur.lastrowid

        cur.execute(
            "INSERT INTO view_repositories (id, source_seq, payload) VALUES (?, ?, ?)",
            (
                "repo:ordinality/supremal",
                seq,
                json.dumps(
                    {"name": "ordinality/supremal", "default_branch": "main"},
                    separators=(",", ":"),
                ),
            ),
        )
        cur.execute(
            "INSERT INTO view_incidents (id, source_seq, payload) VALUES (?, ?, ?)",
            (
                "inc-closed-ci-1",
                seq,
                json.dumps(
                    {"id": "inc-closed-ci-1", "status": "closed", "resolved_at_ms": 1_700_000_002_000},
                    separators=(",", ":"),
                ),
            ),
        )
        cur.execute(
            """
            INSERT INTO actions
                (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "act-ci-1",
                "idem-act-ci-1",
                "local_write",
                "done",
                "human:ci",
                "acct-ci",
                None,
                json.dumps({"kind": "merge", "pr": 42}, separators=(",", ":")),
                json.dumps({"merged": True}, separators=(",", ":")),
                1_700_000_001_000,
                1_700_000_002_000,
            ),
        )
        cur.execute(
            """
            INSERT INTO action_log
                (action_id, idempotency_key, event_kind, state, initiator, agent, executor, account, grant_id, detail, created_at_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "act-ci-1",
                "idem-act-ci-1",
                "completed",
                "done",
                "human:ci",
                None,
                "local",
                "acct-ci",
                None,
                "done",
                1_700_000_002_000,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # Content-addressed file store entry.
    files_dir = data_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    artifact_bytes = b"supremal exit-drill reference artifact\n"
    artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()
    (files_dir / artifact_sha).write_bytes(artifact_bytes)

    # Bare Git repository with one real commit on refs/heads/main.
    git_dir = data_dir / "git"
    run(["git", "init", "--bare", "--initial-branch=main", str(git_dir)])
    with tempfile.TemporaryDirectory(prefix="sup-seed-work-") as work_tmp:
        work_dir = pathlib.Path(work_tmp)
        run(["git", "init", "--initial-branch=main", str(work_dir)])
        (work_dir / "README.md").write_text("supremal exit drill\n", encoding="utf-8")
        git_env = os.environ.copy()
        git_env.update(
            {
                "GIT_AUTHOR_NAME": "Supremal CI",
                "GIT_AUTHOR_EMAIL": "ci@supremal.local",
                "GIT_COMMITTER_NAME": "Supremal CI",
                "GIT_COMMITTER_EMAIL": "ci@supremal.local",
                "GIT_AUTHOR_DATE": "1700000000 +0000",
                "GIT_COMMITTER_DATE": "1700000000 +0000",
            }
        )
        run(["git", "add", "README.md"], cwd=work_dir, env=git_env)
        run(["git", "commit", "-m", "initial exit-drill commit"], cwd=work_dir, env=git_env)
        run(["git", "push", str(git_dir), "HEAD:refs/heads/main"], cwd=work_dir, env=git_env)

    # Local storage configuration (matches StorageConfig::from_json_str).
    storage_cfg = {
        "records": {"backend": "sqlite"},
        "git_data": {"backend": "bare-git"},
        "files": {"backend": "filesystem"},
    }
    (data_dir / "storage.json").write_text(
        json.dumps(storage_cfg, indent=2) + "\n", encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sup", required=True, type=pathlib.Path, help="Path to the sup binary")
    parser.add_argument("--data-dir", required=True, type=pathlib.Path, help="Target data directory")
    args = parser.parse_args()
    seed_store(args.sup, args.data_dir)


if __name__ == "__main__":
    main()
