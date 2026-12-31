#!/usr/bin/env python3
"""Fetch or compute the pinned Ordinality window, or build redacted fixtures."""

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

try:
    from replay_check import BAD, LINUX_GATE, REQUIRED, RATCHET_JOBS, redact, scan
except ModuleNotFoundError:
    from scripts.replay_check import BAD, LINUX_GATE, REQUIRED, RATCHET_JOBS, redact, scan

PIN = "628e9a62e3edff15302dc28a9d4418ae164aaa2c"
AUTHOR_HASH_PREFIX = "supremal-author:"
MERGE_PR_RE = re.compile(r"^Merge pull request #(\d+)\b")
REPO = 'repository(owner:"Ordinality-Labs",name:"ordinality")'
BATCH_WINDOWS = [
    ("2026-12-29T00:00:00Z", "2026-12-29T14:00:00Z"),
    ("2026-12-29T14:00:01Z", "2026-12-30T05:00:00Z"),
    ("2026-12-30T05:00:01Z", "2026-12-30T18:00:00Z"),
]
MAIN_SINCE = "2026-12-28T23:00:00Z"
QUEUE = "Mergify Merge Queue"
RATCHET = [sys.executable, "scripts/check-file-size-ratchet.py", "--check-slack"]
SYNC_SUBJECTS = ("Merge branch 'main'", "Merge remote-tracking branch 'origin/main'")
CHECK_FIELDS = "name title conclusion startedAt completedAt"


def git(*args, cwd=None, env=None, stdin=None):
    out = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", *args],
        cwd=cwd, env=env, input=stdin, capture_output=True,
    )
    if out.returncode:
        raise SystemExit(f"git {args[0]} failed: {out.stderr.decode('utf8', 'replace')[:300]}")
    return out.stdout.decode("utf8", "replace")


def gql(body):
    for _ in range(3):
        out = subprocess.run(
            ["gh", "api", "graphql", "-f", "query=query{" + body + "}"],
            capture_output=True, encoding="utf8", errors="replace",
        )
        try:
            data = json.loads(out.stdout)
        except json.JSONDecodeError:
            continue
        if not data.get("errors"):
            return data["data"]
    raise SystemExit("GitHub query failed: " + (out.stdout + out.stderr)[:300])


def ts(text):
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def hash_author(login):
    if not login:
        return None
    return hashlib.sha256(f"{AUTHOR_HASH_PREFIX}{login}".encode("utf-8")).hexdigest()[:12]


def merge_pr_number(subject):
    match = MERGE_PR_RE.search(subject or "")
    return int(match[1]) if match else None


def after(cursor):
    return ",after:" + json.dumps(cursor) if cursor else ""


def contexts(cursor=None):
    return "contexts(first:100%s){pageInfo{hasNextPage endCursor} nodes{... on CheckRun{%s}}}" % (after(cursor), CHECK_FIELDS)


def checks_of(oid, rollup):
    page = (rollup or {}).get("contexts") or {}
    found = list(page.get("nodes", []))
    while page.get("pageInfo", {}).get("hasNextPage"):
        more = contexts(page["pageInfo"]["endCursor"])
        data = gql(REPO + '{object(expression:"%s"){... on Commit{statusCheckRollup{%s}}}}' % (oid, more))
        page = data["repository"]["object"]["statusCheckRollup"]["contexts"]
        found += page["nodes"]
    return [c for c in found if c.get("name")]


def main_line():
    rows = git("log", "--first-parent", "--reverse", "--format=%H %ct", PIN).splitlines()
    return [(h, int(t)) for h, t in (row.split() for row in rows)]


def fetch_prs():
    merges = []
    for row in git("log", "--first-parent", "--format=%H%x09%P%x09%s", PIN).splitlines():
        sha, parents, subject = row.split("\t", 2)
        match = re.match(r"Merge pull request #(\d+) from [^/]+/", subject)
        if match and len(parents.split()) == 2:
            merges.append((int(match[1]), sha, *parents.split()))
    fields = (
        "createdAt mergedAt author{login} mergeCommit{oid} commits(first:50){pageInfo{hasNextPage} "
        "nodes{commit{oid committedDate statusCheckRollup{" + contexts() + "}}}}"
    )
    prs = []
    for i in range(0, 200, 10):
        group = merges[i : i + 10]
        body = " ".join("p%d:pullRequest(number:%d){%s}" % (n, n, fields) for n, *_ in group)
        data = gql(REPO + "{" + body + "}")["repository"]
        for number, sha, base, head in group:
            pr = data["p%d" % number]
            commits = [n["commit"] for n in pr["commits"]["nodes"]]
            assert pr["mergeCommit"]["oid"] == sha and commits[-1]["oid"] == head
            assert not pr["commits"]["pageInfo"]["hasNextPage"]
            revisions = [
                dict(oid=c["oid"], at=c["committedDate"], checks=checks_of(c["oid"], c["statusCheckRollup"]))
                for c in commits
            ]
            author = (pr.get("author") or {}).get("login")
            prs.append(dict(number=number, opened=pr["createdAt"], merged=pr["mergedAt"],
                            landed_on=base, author=author, commits=revisions))
    return prs


def fetch_batches():
    batches = []
    for low, high in BATCH_WINDOWS:
        cursor, more = None, True
        while more:
            query = "repo:Ordinality-Labs/ordinality is:pr author:app/mergify created:%s..%s" % (low, high)
            page = gql(
                'search(type:ISSUE,first:25%s,query:"%s"){pageInfo{hasNextPage endCursor} nodes{... on PullRequest{'
                "number title createdAt commits(last:1){nodes{commit{oid statusCheckRollup{%s}}}}}}}"
                % (after(cursor), query, contexts())
            )["search"]
            for node in page["nodes"]:
                commit = node["commits"]["nodes"][0]["commit"] if node["commits"]["nodes"] else {}
                found = ((commit.get("statusCheckRollup") or {}).get("contexts") or {}).get("nodes", [])
                batches.append(
                    dict(number=node["number"], title=node["title"], opened=node["createdAt"], checks=[c for c in found if c.get("name")])
                )
            cursor, more = page["pageInfo"]["endCursor"], page["pageInfo"]["hasNextPage"]
    return batches


def fetch_main():
    line, tips, cursor, more = {h for h, _ in main_line()}, [], None, True
    while more:
        page = gql(
            REPO + '{object(expression:"%s"){... on Commit{history(first:20%s,since:"%s"){'
            "pageInfo{hasNextPage endCursor} nodes{oid statusCheckRollup{%s}}}}}}" % (PIN, after(cursor), MAIN_SINCE, contexts())
        )["repository"]["object"]["history"]
        for node in page["nodes"]:
            if node["oid"] in line:
                found = checks_of(node["oid"], node["statusCheckRollup"])
                tips.append(dict(oid=node["oid"], checks={c["name"]: c["conclusion"] for c in found}))
        cursor, more = page["pageInfo"]["endCursor"], page["pageInfo"]["hasNextPage"]
    return tips


def fetch(root):
    for name, rows in (("prs", fetch_prs()), ("batches", fetch_batches()), ("main", fetch_main())):
        (root / f"{name}.json").write_text(json.dumps(rows))
        print(name, len(rows))


def first_green(pr, index):
    """(when all five required checks had passed on a revision, when it was replaced or merged)."""
    commits, commit = pr["commits"], pr["commits"][index]
    start, stop = max(ts(pr["opened"]), ts(commit["at"])), ts(pr["merged"])
    if index + 1 < len(commits):
        stop = min(stop, ts(commits[index + 1]["at"]))
    latest = []
    for name in REQUIRED:
        runs = [c for c in commit["checks"] if c["name"] == name and c["completedAt"] and ts(c["completedAt"]) <= stop]
        latest.append(max(runs, key=lambda c: c["completedAt"], default={}))
    done = max((ts(c["completedAt"]) for c in latest if c), default=0)
    return (done, stop) if all(c.get("conclusion") == "SUCCESS" for c in latest) and done >= start else None


def merge_all(head, bases, env):
    """[(clean, conflicted paths)] of head against each base, in one Git process."""
    if not bases:
        return []
    text = "".join(f"{base} {head}\n" for base in bases).encode()
    fields = git("merge-tree", "--write-tree", "--stdin", "--name-only", "--no-messages", env=env, stdin=text).split("\0")
    rows, i = [], 0
    while i < len(fields) - 1:
        clean, i, paths = int(fields[i].strip()) == 1, i + 2, set()
        while i < len(fields) and fields[i] not in ("", "\n"):
            paths.add(fields[i])
            i += 1
        rows.append((clean, sorted(paths)))
        i += 1
    assert len(rows) == len(bases)
    return rows


def reported_conflicts(prs, times, syncs):
    """Green revisions the queue dropped for a base conflict, whose next commit merged main."""
    rows = []
    for pr in prs:
        for i, commit in enumerate(pr["commits"][:-1]):
            green = first_green(pr, i)
            if not green or pr["commits"][i + 1]["oid"] not in syncs:
                continue
            ends = {
                min(ts(pr["merged"]), ts(c["completedAt"]))
                for c in commit["checks"]
                if c["name"] == QUEUE and c["conclusion"] == "NEUTRAL"
                and "conflict with base branch" in (c["title"] or "").lower()
                and ts(c["completedAt"]) > ts(c["startedAt"])
            }
            start = max(ts(pr["opened"]), ts(commit["at"]))
            for told in sorted(ends):
                if green[0] <= told <= green[1]:
                    rows.append(dict(pr=pr["number"], head=commit["oid"], at=start, told=told, stop=bisect_right(times, told + 120)))
    return rows


def pairwise_conflicts(prs, env):
    """Non-clean pairwise merges across overlapping PRs in the window."""
    ordered = sorted(prs, key=lambda pr: pr["number"])
    meta = {}
    for pr in ordered:
        number = pr["number"]
        opened, merged = ts(pr["opened"]), ts(pr["merged"])
        first = pr["commits"][0]
        head = first["oid"]
        head_at = max(opened, ts(first["at"]))
        base = git("merge-base", pr["landed_on"], head).strip()
        touched = set(git("diff", "--name-only", base, head).splitlines())
        meta[number] = (opened, merged, head, head_at, touched)

    def check_pair_group(index):
        na = ordered[index]["number"]
        opened_a, merged_a, head_a, head_a_at, touched_a = meta[na]
        partners = []
        for j in range(index + 1, len(ordered)):
            nb = ordered[j]["number"]
            opened_b, merged_b, head_b, head_b_at, touched_b = meta[nb]
            if opened_a <= merged_b and opened_b <= merged_a and (touched_a & touched_b):
                partners.append((nb, head_b, head_b_at, touched_b))
        if not partners:
            return []
        results = merge_all(head_a, [head_b for _, head_b, _, _ in partners], env)
        found = []
        for (nb, _, head_b_at, touched_b), (clean, paths) in zip(partners, results):
            if clean:
                continue
            shared = sorted(path for path in paths if path in touched_a and path in touched_b)
            if shared:
                found.append(dict(pr_a=na, pr_b=nb, head_a_at=head_a_at, head_b_at=head_b_at, paths=shared))
        return found

    with ThreadPoolExecutor(12) as pool:
        return [item for group in pool.map(check_pair_group, range(len(ordered))) for item in group]


def compute(root):
    prs, line = json.loads((root / "prs.json").read_text()), main_line()
    position = {h: i for i, (h, _) in enumerate(line)}
    subjects = (row.split("\t") for row in git("log", "--merges", "--format=%H%x09%s", PIN).splitlines())
    syncs = {row[0] for row in subjects if row[1].startswith(SYNC_SUBJECTS)}
    reported = reported_conflicts(prs, [t for _, t in line], syncs)
    landed = [dict(pr=p["number"], head=p["commits"][-1]["oid"], stop=position[p["landed_on"]] + 1) for p in prs]
    scratch = tempfile.mkdtemp(prefix="forge-objects-")
    common = git("rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    env = dict(os.environ, GIT_OBJECT_DIRECTORY=scratch, GIT_ALTERNATE_OBJECT_DIRECTORIES=common + "/objects")

    def replay(row):
        ancestors = set(git("rev-list", row["head"]).split())
        start = next(i for i in range(len(line) - 1, -1, -1) if line[i][0] in ancestors) + 1
        results = merge_all(row["head"], [h for h, _ in line[start : row["stop"]]], env)
        first = next((i for i, (clean, _) in enumerate(results) if not clean), None)
        row.update(tried=len(results), breaker=None, paths=[])
        if first is not None:
            row.update(breaker=line[start + first], paths=results[-1][1])
            if "told" in row:
                sibling = git("rev-parse", row["breaker"][0] + "^2").strip()
                row["predictable"] = not merge_all(row["head"], [sibling], env)[0][0]
                row["sibling_at"] = int(git("show", "-s", "--format=%ct", sibling))
        return row

    try:
        with ThreadPoolExecutor(12) as pool:
            conflicts = dict(
                reported=list(pool.map(replay, reported)),
                landed=list(pool.map(replay, landed)),
            )
        conflicts["pairwise"] = pairwise_conflicts(prs, env)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    wanted = {m["oid"] for m in json.loads((root / "main.json").read_text())}
    ratchet = run_ratchet([(h, t) for h, t in line if h in wanted], str(root / "worktree"))
    (root / "conflicts.json").write_text(json.dumps(conflicts))
    (root / "ratchet.json").write_text(json.dumps(ratchet))
    print("reported conflicts", len(reported), "| landed heads", len(landed),
          "| pairwise conflicts", len(conflicts["pairwise"]), "| main commits checked", len(ratchet))


def run_ratchet(tips, tree):
    """Each main commit's own ratchet, run on that commit. CI skipped it on some of them."""
    env, rows = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"), []
    git("worktree", "add", "--detach", tree, tips[0][0])
    try:
        for oid, at in tips:
            git("checkout", "--detach", "--force", "--quiet", oid, cwd=tree)
            run = subprocess.run(RATCHET, cwd=tree, env=env, capture_output=True, encoding="utf8", errors="replace")
            files = sorted(set(re.findall(r"^ERROR: ([^:\n]+):", run.stdout + run.stderr, re.M)))
            rows.append(dict(oid=oid, at=at, broken=run.returncode != 0, files=files))
    finally:
        git("worktree", "remove", "--force", tree)
    return rows


def load(root, name):
    return json.loads((root / f"{name}.json").read_text(encoding="utf-8-sig"))


def put_gzip(path, rows):
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
        for row in rows:
            zipped.write((json.dumps(row, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8"))


def members(batch):
    return [int(number) for number in re.findall(r"#(\d+)", batch["title"].split("stacked")[0].split(":", 2)[1])]


def event_stream(prs, batches, tips, ratchet, conflicts, line, subjects):
    rows = []

    def add(at, kind, **fields):
        rows.append(dict(timestamp_ms=at * 1000, kind=kind, **fields))

    for record in ratchet:
        oid = record["oid"]
        add(record["at"], "main", oid=oid, landing_pr=merge_pr_number(subjects.get(oid, "")),
            ratchet_broken=record["broken"], ratchet_files=[redact(path) for path in record["files"]])

    for order, batch in enumerate(batches):
        number, opened = batch["number"], ts(batch["opened"])
        add(opened, "batch_opened", number=number, members=members(batch), source_order=order)
        for check in batch["checks"]:
            started = ts(check["startedAt"]) if check["startedAt"] else None
            done = ts(check["completedAt"]) if check["completedAt"] else None
            add(max(opened, done or started or opened), "batch_check", number=number,
                name=redact(check["name"]), conclusion=check["conclusion"], started_at=started, completed_at=done)

    merged_at = {}
    for pr in prs:
        number, opened, merged = pr["number"], ts(pr["opened"]), ts(pr["merged"])
        merged_at[number] = merged
        add(opened, "pr_opened", number=number, author_hash=hash_author(pr.get("author")))
        for i, revision in enumerate(pr["commits"]):
            committed = max(opened, ts(revision["at"]))
            add(committed, "revision", number=number, index=i, oid=revision["oid"], committed_at=committed)
            for check in revision["checks"]:
                if check["name"] not in REQUIRED or not check["completedAt"]:
                    continue
                done = ts(check["completedAt"])
                add(max(committed, done), "pr_check", number=number, index=i, name=check["name"],
                    conclusion=check["conclusion"], completed_at=done)
        add(merged, "pr_landed", number=number)

    for group, kind in (("reported", "conflict_replay"), ("landed", "landing_replay")):
        for order, result in enumerate(conflicts[group]):
            number = result["pr"]
            breaker, sibling_at = result["breaker"], result.get("sibling_at")
            latest_base = line[result["stop"] - 1][1]
            at = max(latest_base, sibling_at or 0, result.get("told", merged_at[number]))
            fact = dict(number=number, head=result["head"], tried=result["tried"],
                        breaker_at=breaker[1] if breaker else None,
                        breaker_pr=merge_pr_number(subjects.get(breaker[0], "")) if breaker else None)
            if group == "reported":
                fact.update(source_order=order, head_at=result["at"], reported_at=result["told"],
                            predictable=result.get("predictable", False), sibling_at=sibling_at,
                            paths=[redact(path) for path in result["paths"]])
            add(at, kind, **fact)

    for pair in conflicts.get("pairwise", []):
        at = max(pair["head_a_at"], pair["head_b_at"])
        add(at, "pairwise_conflict", pr_a=pair["pr_a"], pr_b=pair["pr_b"],
            paths=[redact(path) for path in pair["paths"]])

    # The history query recorded verdicts, but not their completion times.
    add(max(row["timestamp_ms"] for row in rows) // 1000, "linux_gate_snapshot",
        verdicts={tip["oid"]: tip["checks"][LINUX_GATE] for tip in tips if LINUX_GATE in tip["checks"]})
    for seq, row in enumerate(sorted(rows, key=lambda row: row["timestamp_ms"])):
        yield dict(row, sequence=seq)


RATCHET_ERROR = re.compile(r"^ERROR: ([^:]+): .*(?:lines exceeds|allowlist cap)")
INFRA_ERROR = re.compile(
    r"(?i)no space left on device|connection (?:timed out|reset|refused)|could not resolve host|runner lost"
)


def log_sample(logs, batches, ratchet, size=60):
    rows = sorted(logs, key=lambda row: (row["opened"], row["number"]))
    if len(rows) < size:
        raise ValueError(f"need at least {size} failed batch logs")
    times = [ts(row["opened"]) for row in rows]
    selected = list(range(len(rows)))
    while len(selected) > size:
        closest = min(range(1, len(selected) - 1),
                      key=lambda i: times[selected[i + 1]] - times[selected[i - 1]])
        del selected[closest]
    trunk_times = [row["at"] for row in ratchet]
    batches = {batch["number"]: batch for batch in batches}
    for i in selected:
        row = rows[i]
        batch = batches[row["number"]]
        if row["opened"] != batch["opened"] or not any(c["conclusion"] in BAD for c in batch["checks"]):
            raise ValueError(f"log does not match a failed batch: {row['number']}")
        pos = bisect_right(trunk_times, times[i]) - 1
        trunk = ratchet[pos] if pos >= 0 else dict(broken=None, files=[])
        excerpts, ratchet_paths = {}, set()
        for job, lines in row["errs"].items():
            if job == RATCHET_JOBS[0]:
                ratchet_paths.update(match[1] for text in lines if (match := RATCHET_ERROR.match(text)))
            diagnostics = [
                line for line in lines
                if line.startswith(("ERROR: ", "error[", "error: ", "FAILED: ", "FAIL: ", "AssertionError:",
                                    "File-size ratchet failed"))
                or INFRA_ERROR.search(line)
            ]
            if job != RATCHET_JOBS[0]:
                diagnostics = [line for line in diagnostics if line.startswith(("FAIL: ", "FAILED: ")) or INFRA_ERROR.search(line)]
            if diagnostics:
                excerpts[redact(job)] = [redact(line)[:600] for line in dict.fromkeys(diagnostics)]
        shared = sorted(ratchet_paths.intersection(trunk["files"]))
        if trunk["broken"] and shared:
            label = "trunk"
            reason = f"File-size ratchet already failed on trunk at batch open: {shared[0]}."
        elif (len(members(batch)) == 1 and "stacked" not in batch["title"] and
              trunk["broken"] is False and ratchet_paths):
            label = "one change"
            reason = f"One unstacked change failed the file-size ratchet on intact trunk: {min(ratchet_paths)}."
        elif any(INFRA_ERROR.search(line) for lines in excerpts.values() for line in lines):
            label = "infrastructure"
            reason = "The job excerpt reports a runner, disk or network failure."
        else:
            label = "unknown"
            if trunk["broken"]:
                reason = "Trunk was broken, but no excerpt matches a failing trunk ratchet path."
            elif ratchet_paths:
                reason = "The batch violates the file-size ratchet on intact trunk; no isolated member results identify a change or combination."
            else:
                reason = "The available job excerpts do not isolate an individual change, combination or infrastructure failure."
        yield dict(number=row["number"], opened=row["opened"], label=label, reason=redact(reason),
                   ratchet_broken_at_open=trunk["broken"], excerpts=excerpts)


def build(root, output):
    prs, batches, tips, ratchet, conflicts, logs = (
        load(root, name) for name in ("prs", "batches", "main", "ratchet", "conflicts", "logs")
    )
    subjects = dict(row.split("\t", 1) for row in
                    git("log", "--first-parent", "--format=%H%x09%s", PIN).splitlines())
    put_gzip(output / "events.jsonl.gz", event_stream(prs, batches, tips, ratchet, conflicts, main_line(), subjects))
    put_gzip(output / "failed_batch_logs.json.gz", [list(log_sample(logs, batches, ratchet))])
    issues = scan(output)
    if issues:
        raise SystemExit("\n".join(issues))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("fetch", "compute", "build"))
    parser.add_argument("raw", type=Path, help="directory for raw data; build also requires logs.json")
    parser.add_argument("--repo", type=Path, required=True, help="Ordinality checkout with the pinned commit")
    parser.add_argument("--output", type=Path, help="fixture directory for build")
    args = parser.parse_args()
    if args.action == "build" and args.output is None:
        parser.error("build requires --output")
    root = args.raw.resolve()
    output = args.output.resolve() if args.output else None
    os.chdir(args.repo)
    root.mkdir(parents=True, exist_ok=True)
    if args.action == "build":
        output.mkdir(parents=True, exist_ok=True)
        build(root, output)
    else:
        {"fetch": fetch, "compute": compute}[args.action](root)


if __name__ == "__main__":
    main()
