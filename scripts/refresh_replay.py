"""Rehearse recorded branch refreshes against each merge commit's second parent."""

import argparse
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    from replay_check import WINDOW, read_events
    from replay_fetch import PIN, git
except ModuleNotFoundError:
    from scripts.replay_check import WINDOW, read_events
    from scripts.replay_fetch import PIN, git


def collect(repo, events, pin=PIN):
    """Identify main merges by their parents, not by every queued head change."""
    main = [row.split() for row in git("log", "--first-parent", "--reverse",
                                      "--format=%H %ct", pin, cwd=repo).splitlines()]
    main_oids = {oid for oid, _ in main}
    revisions = [event for event in events if event["kind"] == "revision"]
    main_event_times = [event["timestamp_ms"] // 1000 for event in events if event["kind"] == "main"]
    trunk_start = min(main_event_times) if main_event_times else min(int(at) for _, at in main)
    trunk_end = max(int(at) for _, at in main)
    history = git("log", "--merges", "--format=%H %ct %P", pin, cwd=repo)
    merges = {fields[0]: fields[1:] for row in history.splitlines() if len(fields := row.split()) == 4}
    candidates = []
    seen = set()
    skipped_non_merge = 0
    for revision in revisions:
        oid = revision["oid"]
        pair = (revision["number"], oid)
        if pair in seen:
            continue
        seen.add(pair)
        if oid not in merges:
            skipped_non_merge += 1
            continue
        if oid in main_oids:
            continue
        commit_time, old_head, merged_base = merges[oid]
        at = int(commit_time)
        if merged_base not in main_oids or old_head in main_oids or not trunk_start <= at <= trunk_end:
            continue
        candidates.append((revision["number"], oid, at, old_head, merged_base))

    print(
        f"refresh_replay: rehearsed {len(candidates)} 2-parent main merge(s) reachable from {pin[:12]}; "
        f"skipped {skipped_non_merge} revision(s) not 2-parent merges reachable from PIN "
        f"(excludes rebase refreshes, squash-merged PRs, and unmerged PRs)",
        file=sys.stderr,
    )

    common = git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=repo).strip()

    def rehearse(item):
        number, oid, at, head, base = item
        data = {"number": number, "refresh": oid, "at": at, "head_before": head, "trunk": base}
        with tempfile.TemporaryDirectory(prefix="sup-refresh-") as scratch:
            env = dict(os.environ, GIT_OBJECT_DIRECTORY=scratch,
                       GIT_ALTERNATE_OBJECT_DIRECTORIES=str(Path(common) / "objects"))
            state = subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null",
                                    "merge-tree", "--write-tree", "--name-only", "--no-messages",
                                    base, head], env=env, capture_output=True).returncode
        reason = {0: "clean_text_merge", 1: "merge_conflict"}.get(state, "rehearsal_unavailable")
        return dict(data, reason=reason)

    with ThreadPoolExecutor(8) as pool:
        return sorted(pool.map(rehearse, candidates), key=lambda row: (row["at"], row["number"], row["refresh"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="Ordinality checkout containing the pinned window")
    parser.add_argument("--fixture", type=Path, default=WINDOW)
    args = parser.parse_args()
    print("number,refresh,at,head_before,trunk,reason")
    for row in collect(args.repo, list(read_events(args.fixture))):
        print(",".join(str(row[key]) for key in ("number", "refresh", "at", "head_before", "trunk", "reason")))


if __name__ == "__main__":
    main()
