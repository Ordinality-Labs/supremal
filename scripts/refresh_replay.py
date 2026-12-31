"""Rehearse recorded branch refreshes against main immediately before the merge."""

import argparse
import os
import subprocess
import tempfile
from bisect import bisect_left
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from replay_check import WINDOW, read_events
from replay_fetch import PIN, git


def collect(repo, events):
    """Identify main merges by their parents, not by every queued head change."""
    main = [row.split() for row in git("log", "--first-parent", "--reverse",
                                      "--format=%H %ct", PIN, cwd=repo).splitlines()]
    main_oids = {oid for oid, _ in main}
    main_times = [int(at) for _, at in main]
    if main_times != sorted(main_times):
        raise ValueError("main timestamps are not chronological")
    revisions = [event for event in events if event["kind"] == "revision"]
    trunk_start = min(event["timestamp_ms"] // 1000 for event in events if event["kind"] == "main")
    trunk_end = int(main[-1][1])
    history = git("log", "--merges", "--format=%H %ct %P", PIN, cwd=repo)
    merges = {fields[0]: fields[1:] for row in history.splitlines() if len(fields := row.split()) == 4}
    candidates = []
    for revision in revisions:
        oid = revision["oid"]
        if oid not in merges or oid in main_oids:
            continue
        commit_time, old_head, merged_base = merges[oid]
        at = int(commit_time)
        if merged_base not in main_oids or old_head in main_oids or not trunk_start <= at <= trunk_end:
            continue
        index = bisect_left(main_times, at)
        if index == 0:
            continue
        # A trunk commit in the same second has no reliable relative ordering.
        same_second = index < len(main) and main_times[index] == at
        base = main[index - 1][0]
        candidates.append((revision["number"], oid, at, old_head, base, same_second))

    common = git("rev-parse", "--path-format=absolute", "--git-common-dir", cwd=repo).strip()

    def rehearse(item):
        number, oid, at, head, base, same_second = item
        data = {"number": number, "refresh": oid, "at": at, "head_before": head, "trunk": base}
        if same_second:
            return dict(data, reason="ambiguous_order")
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
