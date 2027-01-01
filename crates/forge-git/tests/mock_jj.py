import json
import os
from pathlib import Path
import re
import sys
import time

scenario, *args = sys.argv[1:]
expected_prefix = [
    "--ignore-working-copy",
    "--no-pager",
    "--color=never",
    "--at-operation=@",
    "--config=ui.log-word-wrap=false",
    '--config=ui.paginate="never"',
    '--config=ui.pager=""',
    '--config=ui.diff-formatter=":summary"',
    '--config=fsmonitor.backend="none"',
    "--config=git.subprocess=false",
    '--config=git.executable-path="git"',
    '--config=signing.behavior="drop"',
]
assert args[: len(expected_prefix)] == expected_prefix, args
args = args[len(expected_prefix) :]
assert args[0] in ("root", "log", "evolog") or args == ["git", "root"], args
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
assert os.environ.get("JJ_CONFIG") in ("/dev/null", "NUL")
assert os.environ.get("GIT_CONFIG_NOSYSTEM") == "1"
assert os.environ.get("GIT_ATTR_NOSYSTEM") == "1"
assert os.environ.get("GIT_NO_REPLACE_OBJECTS") == "1"
assert os.environ.get("GIT_CONFIG_GLOBAL") in ("/dev/null", "NUL")

workspace = next((path for path in (Path.cwd(), *Path.cwd().parents)
                  if (path / "jj-fixture.json").is_file()), None)
if args == ["root"]:
    if scenario == "slow":
        time.sleep(30)
    if scenario == "denied":
        sys.exit("Error: workspace access denied")
    if workspace is None:
        sys.exit('Error: There is no jj repo in "."')
    print(workspace)
    sys.exit()

fixture = workspace / "jj-fixture.json"
base, left, right = json.loads(fixture.read_text(encoding="utf-8"))
git_dir = workspace / ".jj/repo/store/git" if scenario == "standalone" else workspace / ".git"
if args == ["git", "root"]:
    print(git_dir)
    sys.exit()

assert args[:3] == [args[0], "--no-graph", "-r"]
assert args[4] == "-T" and len(args) == 6
if args[0] == "log" and args[3] == "trunk()":
    assert args[5] == "commit_id"
    if scenario == "missing-trunk":
        sys.exit("Warning: Failed to resolve `revset-aliases.trunk()`: Revision `missing@origin` doesn't exist\n"
                 "Hint: Use `jj config edit --repo` to adjust the `trunk()` alias.\n"
                 "Error: Revision `missing@origin` doesn't exist")
    if scenario == "trunk-error":
        sys.exit("Internal error: Failed to read the operation store")
    if scenario == "slow-trunk":
        time.sleep(30)
    text = {"malformed": "invalid", "empty": "", "virtual": "0" * 40}.get(scenario, base)
    sys.stdout.write(text)
    sys.exit()
assert 'raw_escape_sequence("\\0")' in args[5], args
assert 'raw_escape_sequence("\\x1e")' in args[5] and not re.search(r"\bjson\(", args[5]), args
change_id = "klmnopqrstuvzyxwklmnopqrstuvzyxw"
if args[0] == "evolog" and args[3] == change_id[:8]:
    sys.exit(f"Error: Change ID {chr(96)}{args[3]}{chr(96)} is divergent")
assert args[3] in (("all()",) if args[0] == "log" else (
    f"change_id({change_id})", f"change_id({change_id[:8]})", f"commit_id({left})")), args
assert "predecessors.map" in args[5] if args[0] == "evolog" else "predecessors.map" not in args[5]

if scenario == "malformed":
    sys.stdout.buffer.write(b"left\x00jj-change\x00")
    sys.exit()
if scenario == "empty":
    sys.exit()

predecessor = "d" * 40
history = args[0] == "evolog"
rows = [
    (left, change_id, base, "true", "true", "origin upstream", json.dumps("Published change"), "true",
     predecessor if history else ""),
    (right, change_id, base, "true", "false", "", json.dumps("Other | \0 \x1e head"), "false",
     predecessor if history else ""),
]
if history:
    rows.append((predecessor, change_id, base, "false", "false", "", '""', "false", ""))
for row in rows:
    sys.stdout.buffer.write(("\0".join(row) + "\x1e").encode("utf-8"))
