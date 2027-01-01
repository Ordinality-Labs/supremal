import json
from pathlib import Path
import sys
import time

scenario, *args = sys.argv[1:]
shared = args[:2] if scenario == "shared" else None
if shared:
    args = args[2:]
assert args.pop() == "--json", args
command = " ".join(args[:2]) if args[0] in ("agent", "rehearse") else args[0]
envelope = {"schema": "ordinality.cli.v1", "command": command, "ok": True}
run_id = "run-001"
revision = "ord-revision:4"
change = "ord-change:1"
if shared:
    revision, parent = shared
exit_code = 0

if command == "status":
    assert args == ["status", "--no-snapshot"]
    if not scenario.startswith("colocated-"):
        assert not Path(".ord").is_dir()
    if scenario == "slow-status":
        time.sleep(30)
    if scenario in ("invalid-json", "colocated-invalid-json"):
        print("not valid json")
        sys.exit(1)
    data = {}
    if scenario in ("unknown", "colocated-unknown"):
        envelope["schema"] = "ordinality.cli.v2"
    elif scenario == "malformed":
        envelope["command"] = "log"
    elif scenario in ("plain", "denied", "status-lock-error", "colocated-lock", "colocated-plain"):
        envelope["ok"] = False
        if scenario in ("plain", "colocated-plain"):
            kind = "no_repository"
            message = "status was refused"
            hint = "check repository access"
        elif scenario in ("status-lock-error", "colocated-lock"):
            kind = "lock_failed"
            message = "repository lock is held by another process"
            hint = "wait for other ord command to finish"
        else:
            kind = "permission_denied"
            message = "status was refused"
            hint = "check repository access"
        envelope["error"] = {
            "kind": kind,
            "message": message,
            "hint": hint,
        }
        print(json.dumps(envelope), file=sys.stderr)
        sys.exit(1)
elif command == "log":
    assert args == ["log", "--all"]
    data = {"revisions": [] if scenario == "empty" else [
        {"change_id": change, "revision": revision, "parents": [parent if shared else "ord-revision:base"],
         "agent_run": run_id, "remotes": ["origin/main"], "description": "Published change"},
        {"change_id": "unrelated", "revision": "local", "parents": [], "agent_run": None,
         "remotes": [], "description": "Local change"},
    ]}
elif command == "evolog":
    assert args == ["evolog", "-r", revision]
    data = {"entries": [
        {"change_id": change, "revision": f"ord-revision:{i}",
         "predecessors": [f"ord-revision:{i-1}"] if i > 1 else [],
         "description": operation}
        for i, operation in [(4, "rebase"), (3, "amend"), (2, "amend"), (1, "original")]
    ]}
    if shared:
        data = {"entries": [{"change_id": change, "revision": revision,
                             "predecessors": [], "description": "Published change"}]}
elif command == "agent list":
    assert args == ["agent", "list"]
    data = {"runs": [] if scenario == "empty" else [{"run_id": run_id}]}
elif command == "agent show":
    assert args == ["agent", "show", run_id]
    data = {"run_id": run_id, "status": "completed", "workload": "tests",
            "started_at": "start", "ended_at": "end", "undone": False,
            "changed_paths": ["a.txt"], "timeline": [{"revision": None}, {"revision": revision}]}
elif command == "undo":
    assert args in (["undo", "--run", run_id, "--dry-run"], ["undo", "--dry-run"])
    data = {"schema": "pqvcs/undo/v1", "dry_run": scenario != "unsafe-undo"}
    if "--run" in args:
        data.update(run_id=run_id, plans=[{"path": "a.txt", "action": "restore"}])
    else:
        data["working_copy_changes"] = []
elif command == "rehearse pairs":
    assert args[2] == "--base" and args[4:6] == ["--limit", "256"]
    flags = args[6::2]
    heads = args[7::2]
    assert flags == ["--candidate"] * len(heads) and len(heads) >= 1, args
    if scenario == "lock-error":
        envelope["ok"] = False
        envelope["error"] = {
            "kind": "lock_failed",
            "message": "repository lock is held",
            "hint": "wait for other ord operations to finish",
        }
        print(json.dumps(envelope), file=sys.stderr)
        sys.exit(1)
    if scenario == "rehearse-invalid-json":
        print("{broken")
        sys.exit(1)
    if len(heads) == 1:
        head = heads[0]
        cand = {
            "index": 0,
            "name": head,
            "source": "explicit",
            "head": "git-sha1:" + head,
            "state": "rehearsed",
            "conflicts": [],
        }
        if scenario == "trunk-conflict":
            cand["state"] = "conflicts-with-base"
            cand["conflicts"] = [{"path": "path.txt", "kind": "content"}]
        elif scenario == "trunk-unavailable":
            cand["state"] = "unavailable"
            cand["reason"] = "missing object"
        data = {
            "schema": "pqvcs/rehearsal/v1",
            "stage": "pairs",
            "complete": scenario != "trunk-unavailable",
            "candidates": [cand],
            "pairs": [],
        }
    else:
        left, right = heads[0], heads[1]
        # M9's rename-vs-edit: Ordinality sees the old path as modify/delete.
        cand0 = {
            "index": 0,
            "name": right,
            "source": "explicit",
            "head": "git-sha1:" + right,
            "state": "rehearsed",
            "conflicts": [],
        }
        cand1 = {
            "index": 1,
            "name": left,
            "source": "explicit",
            "head": "git-sha1:" + left,
            "state": "rehearsed",
            "conflicts": [],
        }
        if scenario == "trunk-conflict":
            cand1["state"] = "conflicts-with-base"
            cand1["conflicts"] = [{"path": "path.txt", "kind": "content"}]
        data = {
            "schema": "pqvcs/rehearsal/v1",
            "stage": "pairs",
            "complete": True,
            "candidates": [
                cand0,
                cand1,
                {"index": 2, "name": "unrelated", "source": "git-ref", "state": "rehearsed", "conflicts": []},
            ],
            "pairs": [
                {"a": 0, "b": 1, "class": "conflict",
                 "conflicts": [{"path": "a.txt", "kind": "modify-delete"}]},
                {"a": 0, "b": 2, "class": "clean-disjoint"},
            ],
        }
        if scenario == "pair-error":
            data["pairs"][0].update({"class": "error", "error": "missing blob"})
            exit_code = 1
        if scenario == "pair-incomplete":
            data.update(complete=False, incomplete_reason="overlay cap", pairs=[])
            exit_code = 2
        if scenario == "invalid-pair":
            data["pairs"][0]["b"] = 10
        if scenario == "trunk-conflict":
            data["pairs"] = []
        if shared or scenario == "pair-clean":
            data["pairs"][0] = {"a": 0, "b": 1, "class": "clean-disjoint"}
else:
    raise AssertionError(args)

envelope["data"] = data
print(json.dumps(envelope))
sys.exit(exit_code)
