import json
import os
from pathlib import Path
import sys
import time

scenario, *args = sys.argv[1:]
assert args[:5] == ["--ignore-working-copy", "--no-pager", "--color=never",
                    "--at-operation=@", "--config=ui.log-word-wrap=false"], args
args = args[5:]
assert args[0] in ("root", "log", "evolog") or args == ["git", "root"], args
assert not ({"GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "SSH_ASKPASS"} & os.environ.keys())

fixture = Path("jj-fixture.json")
if args == ["root"]:
    if scenario == "slow":
        time.sleep(30)
    if scenario == "denied":
        sys.exit("Error: workspace access denied")
    if not fixture.is_file():
        sys.exit('Error: There is no jj repo in "."')
    print(Path.cwd())
    sys.exit()

base, left, right = json.loads(fixture.read_text(encoding="utf-8"))
git_dir = Path.cwd() / ".jj/repo/store/git" if scenario == "standalone" else Path.cwd() / ".git"
if args == ["git", "root"]:
    print(git_dir)
    sys.exit()

assert args[:3] == [args[0], "--no-graph", "-r"]
assert args[4] == "-T" and len(args) == 6
assert 'raw_escape_sequence("\\0")' in args[5], args
change_id = "klmnopqrstuvzyxwklmnopqrstuvzyxw"
if args[0] == "evolog" and args[3] == change_id[:8]:
    sys.exit(f"Error: Change ID {chr(96)}{args[3]}{chr(96)} is divergent")
assert args[3] in (("all()",) if args[0] == "log" else (
    f"change_id({change_id})", f"change_id({change_id[:8]})")), args
assert "predecessors.map" in args[5] if args[0] == "evolog" else "predecessors.map" not in args[5]

if scenario == "malformed":
    sys.stdout.buffer.write(b"left\x00jj-change\x00")
    sys.exit()
if scenario == "empty":
    sys.exit()

predecessor = "d" * 40
history = args[0] == "evolog"
rows = [
    (left, change_id, base, "true", "true", '["origin"]', json.dumps("Published change"), "true",
     predecessor if history else ""),
    (right, change_id, base, "true", "false", "[]", json.dumps("Other | \0 head"), "false",
     predecessor if history else ""),
]
if history:
    rows.append((predecessor, change_id, base, "false", "false", "[]", '""', "false", ""))
for row in rows:
    sys.stdout.buffer.write(("\0".join(row) + "\0").encode("utf-8"))
