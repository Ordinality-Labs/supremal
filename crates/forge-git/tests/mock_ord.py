import json
import os
from pathlib import Path
import sys
import time

scenario, *args = sys.argv[1:]
shared = args[:2] if scenario == "shared" else None
if shared:
    args = args[2:]
assert args.pop(0) == "--json", args
assert not (
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_SYSTEM",
        "GIT_DIR",
        "GIT_WORK_TREE",
    }
    & os.environ.keys()
)
assert os.environ.get("GIT_CONFIG_NOSYSTEM") == "1"
assert os.environ.get("GIT_ATTR_NOSYSTEM") == "1"
assert os.environ.get("GIT_NO_REPLACE_OBJECTS") == "1"
assert os.environ.get("GIT_CONFIG_GLOBAL") in ("/dev/null", "NUL")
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
    assert not Path(".ord").is_dir()
    if scenario == "slow-status":
        time.sleep(30)
    data = {}
    if scenario == "unknown":
        envelope["schema"] = "ordinality.cli.v2"
    elif scenario == "malformed":
        envelope["command"] = "log"
    elif scenario in ("plain", "denied"):
        envelope["ok"] = False
        envelope["error"] = {
            "kind": "no_repository" if scenario == "plain" else "permission_denied",
            "message": "status was refused",
            "hint": "check repository access",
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
    assert args == ["evolog", f"--revision={revision}"], args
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
    if scenario == "hostile-run-id":
        data = {"runs": [{"run_id": "--stat"}]}
    elif scenario == "hostile-run-id-control":
        data = {"runs": [{"run_id": "run-001\n--stat"}]}
    else:
        data = {"runs": [] if scenario == "empty" else [{"run_id": run_id}]}
elif command == "agent show":
    assert args == ["agent", "show", "--", run_id], args
    data = {"run_id": run_id, "status": "completed", "workload": "tests",
            "started_at": "start", "ended_at": "end", "undone": False,
            "changed_paths": ["a.txt"], "timeline": [{"revision": None}, {"revision": revision}]}
elif command == "undo":
    assert args in (["undo", f"--run={run_id}", "--dry-run"], ["undo", "--dry-run"]), args
    data = {"schema": "pqvcs/undo/v1", "dry_run": scenario != "unsafe-undo"}
    if any(arg.startswith("--run=") for arg in args):
        data.update(run_id=run_id, plans=[{"path": "a.txt", "action": "restore"}])
    else:
        data["working_copy_changes"] = []
elif command == "rehearse pairs":
    assert args[2].startswith("--base=") and args[3:5] == ["--limit", "256"], args
    assert len(args) == 7 and all(a.startswith("--candidate=") for a in args[5:]), args
    left, right = [a.split("=", 1)[1] for a in args[5:]]
    # M9's rename-vs-edit: Ordinality sees the old path as modify/delete.
    data = {"schema": "pqvcs/rehearsal/v1", "stage": "pairs", "complete": True,
            "candidates": [
                {"index": 0, "name": right, "source": "explicit", "head": "git-sha1:" + right},
                {"index": 1, "name": left, "source": "explicit", "head": "git-sha1:" + left},
                {"index": 2, "name": "unrelated", "source": "git-ref"},
            ],
            "pairs": [
                {"a": 0, "b": 1, "class": "conflict",
                 "conflicts": [{"path": "a.txt", "kind": "modify-delete"}]},
                {"a": 0, "b": 2, "class": "clean-disjoint"},
            ]}
    if scenario == "pair-error":
        data["pairs"][0].update({"class": "error", "error": "missing blob"})
        exit_code = 1
    if scenario == "pair-incomplete":
        data.update(complete=False, incomplete_reason="overlay cap", pairs=[])
        exit_code = 2
    if scenario == "invalid-pair":
        data["pairs"][0]["b"] = 10
    if shared:
        data["pairs"][0] = {"a": 0, "b": 1, "class": "clean-disjoint"}
else:
    raise AssertionError(args)

envelope["data"] = data
print(json.dumps(envelope))
sys.exit(exit_code)
