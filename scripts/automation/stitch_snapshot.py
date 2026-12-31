"""Build and validate offline Supremal repository snapshots."""

import argparse
import glob
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPO = "Ordinality-Labs/supremal"
WORKSPACE = "23be8478-b6e0-4b53-8479-e282cb1cfec9"
SCHEMA = "supremal.stitch.snapshot.v1"
MAP_SCHEMA = "supremal.workspace-map.v1"
DOCS = (
    "AGENTS.md", "README.md", "docs/README.md", "docs/requirements.md",
    "docs/design.md", "docs/evidence.md",
)
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def load_object(path):
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def check_binding(root):
    if load_object(root / ".stitch.json").get("workspace") != WORKSPACE:
        raise ValueError(f".stitch.json must bind workspace {WORKSPACE}")


def workspace_map(root):
    def manifest(directory):
        return tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))

    workspace = manifest(root).get("workspace", {})
    members = workspace.get("members")
    if not isinstance(members, list) or not members or not all(
        isinstance(member, str) and member.strip() for member in members
    ):
        raise ValueError("Cargo.toml must declare nonempty workspace.members")
    excluded = {
        path for pattern in workspace.get("exclude", [])
        for path in glob.glob(pattern, root_dir=root, recursive=True)
    }
    crates = {}
    for member in members:
        paths = set(glob.glob(member, root_dir=root, recursive=True)) - excluded
        if not paths and not glob.has_magic(member):
            if member not in excluded:
                raise ValueError(f"workspace member does not exist: {member}")
        for relative in paths:
            directory = (root / relative).resolve()
            if not directory.is_relative_to(root.resolve()):
                raise ValueError("workspace member must be inside the repository")
            if not directory.is_dir() and glob.has_magic(member):
                continue
            package = manifest(directory).get("package", {})
            name = package.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"{relative}/Cargo.toml must declare package.name")
            path = directory.relative_to(root.resolve()).as_posix()
            if name in crates and crates[name] != path:
                raise ValueError(f"duplicate workspace package: {name}")
            crates[name] = path
    if not crates:
        raise ValueError("Cargo.toml workspace has no packages")
    return {"schema": MAP_SCHEMA, "members": [
        {"name": name, "path": path} for name, path in sorted(crates.items())
    ]}


def doc_inventory(root):
    docs = {}
    for name in DOCS:
        data = (root / name).read_bytes()
        if not data.strip():
            raise ValueError(f"{name} is empty")
        docs[name] = hashlib.sha256(data).hexdigest()
    return docs


def git_state(root, recent_commits):
    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(root), *args], text=True, encoding="utf-8", errors="replace",
            stderr=subprocess.PIPE,
        )

    head = git("rev-parse", "HEAD").strip()
    status = git("status", "--porcelain=v1", "--no-renames", "--untracked-files=all", "-z")
    return {
        "branch": git("rev-parse", "--abbrev-ref", "HEAD").strip(),
        "head": head,
        "dirty_count": status.count("\0"),
        "recent_commits": git("log", "-n", str(recent_commits), "--format=%H", head).splitlines(),
    }


def validate_snapshot(snapshot, root=None, *, allow_dirty=False, allow_missing_spannercg=False):
    if not isinstance(snapshot, dict) or snapshot.get("schema") != SCHEMA or snapshot.get("repo") != REPO:
        raise ValueError(f"expected a {SCHEMA} snapshot for {REPO}")
    timestamp = snapshot.get("collectedAt")
    if not isinstance(timestamp, str) or datetime.fromisoformat(timestamp).utcoffset() is None:
        raise ValueError("collectedAt must be a timezone-aware ISO timestamp")
    git = snapshot.get("git")
    if not isinstance(git, dict) or not isinstance(git.get("branch"), str) or not git["branch"]:
        raise ValueError("snapshot must include a Git branch")
    head = git.get("head")
    commits = git.get("recent_commits")
    if not isinstance(head, str) or not COMMIT.fullmatch(head) or not isinstance(commits, list) or not all(
        isinstance(commit, str) and COMMIT.fullmatch(commit) for commit in commits
    ):
        raise ValueError("snapshot must include valid Git commit IDs")
    dirty = git.get("dirty_count")
    if type(dirty) is not int or dirty < 0:
        raise ValueError("git.dirty_count must be a nonnegative integer")
    if dirty and not allow_dirty:
        raise ValueError("working tree is dirty (use --allow-dirty for local validation)")
    members = snapshot.get("crates")
    if not isinstance(members, list) or not members or not all(
        isinstance(member, dict) and set(member) == {"name", "path"}
        and all(isinstance(value, str) and value.strip() for value in member.values())
        for member in members
    ) or len({member["name"] for member in members}) != len(members):
        raise ValueError("invalid workspace crates")
    docs = snapshot.get("docHashes")
    if not isinstance(docs, dict) or set(docs) != set(DOCS) or not all(
        isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) for digest in docs.values()
    ):
        raise ValueError("invalid core document inventory or SHA-256 hashes")
    graph = snapshot.get("spannercg")
    if graph is None:
        if not allow_missing_spannercg:
            raise ValueError("SpannerCG status is required (provide --spannercg-json)")
    elif not isinstance(graph, dict) or not graph:
        raise ValueError("SpannerCG status must be a nonempty JSON object")
    if root is not None:
        if members != workspace_map(root)["members"]:
            raise ValueError("workspace crates do not match Cargo manifests")
        if docs != doc_inventory(root):
            raise ValueError("core document hashes have drifted")


def build_snapshot(root, *, spannercg_json=None, allow_dirty=False, allow_missing_spannercg=False,
                   compact=False, skip_doc_drift_check=False, recent_commits=None):
    count = (5 if compact else 20) if recent_commits is None else recent_commits
    if count < 0:
        raise ValueError("--recent-commits must be nonnegative")
    payload = {
        "schema": SCHEMA,
        "repo": REPO,
        "collectedAt": datetime.now(timezone.utc).isoformat(),
        "git": git_state(root, count),
        "crates": workspace_map(root)["members"],
        "docHashes": doc_inventory(root),
    }
    if spannercg_json is not None:
        payload["spannercg"] = load_object(spannercg_json)
    validate_snapshot(
        payload, None if skip_doc_drift_check else root, allow_dirty=allow_dirty,
        allow_missing_spannercg=allow_missing_spannercg,
    )
    return payload


def check(root):
    exclusions = load_object(root / "spannercg.json").get("exclude")
    ignore = [line.strip() for line in (root / ".spannercgignore").read_text(encoding="utf-8").splitlines()
              if line.strip() and not line.lstrip().startswith("#")]
    if exclusions != ignore or "fixtures/**" not in ignore:
        raise ValueError("SpannerCG exclusions must match in order and include fixtures/**")
    check_binding(root)
    validate_snapshot({
        "schema": SCHEMA, "repo": REPO, "collectedAt": "2026-01-01T00:00:00+00:00",
        "git": {"branch": "main", "head": "0" * 40, "dirty_count": 0, "recent_commits": []},
        "crates": workspace_map(root)["members"], "docHashes": doc_inventory(root),
        "spannercg": {"repo": {"status": "ready"}},
    }, root)


def render(value, compact=False):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, **(
        {"separators": (",", ":")} if compact else {"indent": 2}
    )) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "workspace-map", "build", "validate"):
        command = commands.add_parser(name)
        command.add_argument("--repo-root", type=Path, default=None if name == "validate" else ROOT)
        if name in ("workspace-map", "build"):
            command.add_argument("--compact", action="store_true")
        if name in ("build", "validate"):
            command.add_argument("--allow-dirty", action="store_true")
            command.add_argument("--allow-missing-spannercg", action="store_true")
        if name == "build":
            command.add_argument("--spannercg-json", type=Path)
            command.add_argument("--skip-doc-drift-check", action="store_true")
            command.add_argument("--recent-commits", type=int)
            command.add_argument("--output", type=Path)
        if name == "validate":
            command.add_argument("snapshot", type=Path)
    options = vars(parser.parse_args(argv))
    name = options.pop("command")
    root = options.pop("repo_root")
    try:
        if name == "check":
            check(root)
            print("OK: SpannerCG exclusions, Stitch workspace, Cargo members, docs, and snapshot schema")
        elif name == "validate":
            validate_snapshot(load_object(options.pop("snapshot")), root, **options)
            print("OK: snapshot is valid")
        else:
            output = options.pop("output", None)
            compact = options.pop("compact")
            payload = workspace_map(root) if name == "workspace-map" else build_snapshot(
                root, compact=compact, **options
            )
            rendered = render(payload, compact)
            if output is None:
                sys.stdout.write(rendered)
            else:
                output.write_text(rendered, encoding="utf-8")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
