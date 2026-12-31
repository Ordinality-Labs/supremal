#!/usr/bin/env python3
"""Replay the checked-in evidence without Git, subprocesses or network access."""

import argparse
import gzip
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from math import ceil
from pathlib import Path
from statistics import median

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
WINDOW = FIXTURES / "ordinality-2026-12-28"
REPAIR_FIXTURES = FIXTURES / "repair-candidates"
MAX_REPAIR_CANDIDATES = 20
LINUX_GATE = "check (linux)"
REQUIRED = (LINUX_GATE, "check (windows)", "check (macos apple silicon)",
            "Gitleaks secret scan", "Privacy & hygiene guard")
RATCHET_JOBS = ("check (linux static)", "check (linux automation)")
BAD = ("FAILURE", "TIMED_OUT")
PATTERNS = {
    "email": re.compile(r"[\w.!#$%&'*+/=?^_{}~-]+@(?:[\w-]+\.)+[\w-]+"),
    "token": re.compile(
        r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
        r"glpat-[\w-]{15,}|xox[baprs]-[\w-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
        r"AIza[\w-]{35}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
        r"eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,})\b"
    ),
    "credential": re.compile(
        r"(?i)(?:\b(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[A-Za-z0-9._+/=-]{12,}|"
        r"\b(?:[\w-]*(?:token|secret|password|api[_ -]?key|access[_ -]?key))"
        r"""["']?\s*[:=]\s*["']?[\w./+=-]{8,}|"""
        r"://[^/\s:@]+:[^/\s@]+@)"
    ),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}


def redact(text):
    for pattern in PATTERNS.values():
        text = pattern.sub("[REDACTED]", text)
    return text


def scan(root):
    issues = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8") as stream:
            for line, text in enumerate(stream, 1):
                for name, pattern in PATTERNS.items():
                    if pattern.search(text):
                        issues.append(f"{path.relative_to(root)}:{line}: {name}")
    return issues


class ReplayClock:
    def __init__(self, events):
        self.now_ms = 0
        self._events = iter(events)
        self._pending = None
        self._last_key = (-1, -1)

    def _peek(self):
        if self._pending is None:
            event = next(self._events, None)
            if event is not None:
                key = (event["timestamp_ms"], event["sequence"])
                if key[0] < 0 or key[1] != self._last_key[1] + 1 or key <= self._last_key:
                    raise ValueError("events are not in strict chronological sequence")
                self._last_key = key
                self._pending = event
        return self._pending

    def advance_to(self, timestamp_ms):
        self.now_ms = max(self.now_ms, timestamp_ms)
        while (event := self._peek()) is not None and event["timestamp_ms"] <= self.now_ms:
            self._pending = None
            yield event

    def __iter__(self):
        while (event := self._peek()) is not None:
            yield from self.advance_to(event["timestamp_ms"])


def read_events(root):
    with gzip.open(root / "events.jsonl.gz", "rt", encoding="utf-8") as stream:
        for line in stream:
            yield json.loads(line)


def join(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def length(spans):
    return sum(b - a for a, b in spans)


def inside(spans, low, high):
    return sum(max(0, min(high, b) - max(low, a)) for a, b in spans)


def utc_minute(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%m-%d %H:%M")


def spread(seconds):
    seconds = sorted(seconds)
    return {
        "count": len(seconds),
        "median_minutes": round(median(seconds) / 60, 1),
        "p90_minutes": round(seconds[ceil(0.9 * len(seconds)) - 1] / 60, 1),
    }


def percent(part, total):
    return round(100 * part / total)


class Replay:
    def __init__(self):
        self.main = []
        self.linux_gate = {}
        self.batches = {}
        self.prs = {}
        self.landed = []
        self.conflicts = []
        self.merge_landings = []
        self.pairwise_conflicts = []

    def observe(self, event):
        at = event["timestamp_ms"] // 1000
        match event["kind"]:
            case "main":
                self.main.append((at, event))
            case "linux_gate_snapshot":
                self.linux_gate = event["verdicts"]
            case "batch_opened":
                broken = self.main[-1][1]["ratchet_broken"] if self.main else None
                self.batches[event["number"]] = dict(event, opened=at, checks=[], broken=broken)
            case "batch_check":
                self.batches[event["number"]]["checks"].append((at, event))
            case "pr_opened":
                self.prs[event["number"]] = {
                    "revisions": {},
                    "checks": defaultdict(list),
                    "author_hash": event.get("author_hash"),
                }
            case "revision":
                self.prs[event["number"]]["revisions"][event["index"]] = event["committed_at"]
            case "pr_check":
                pr = self.prs[event["number"]]
                pr["checks"][event["index"]].append(event)
            case "pr_landed":
                first_green = self.first_green(self.prs[event["number"]], at)
                self.landed.append((at, event["number"], first_green))
            case "conflict_replay":
                self.conflicts.append(event)
            case "landing_replay":
                self.merge_landings.append(event)
            case "pairwise_conflict":
                self.pairwise_conflicts.append(event)
            case kind:
                raise ValueError(f"unexpected event kind: {kind}")

    @staticmethod
    def first_green(pr, merged):
        revisions = pr["revisions"]
        for index, start in sorted(revisions.items()):
            stop = min(merged, revisions.get(index + 1, merged))
            latest = {}
            for check in pr["checks"][index]:
                done = check["completed_at"]
                name = check["name"]
                if done <= stop and (name not in latest or done > latest[name]["completed_at"]):
                    latest[name] = check
            if all(name in latest and latest[name]["conclusion"] == "SUCCESS" for name in REQUIRED):
                done = max(check["completed_at"] for check in latest.values())
                if done >= start:
                    return done
        raise ValueError("landed PR has no green revision")

    def batch_results(self):
        ran = [b for b in self.batches.values() if b["checks"]]
        failed = {b["number"] for b in ran if any(c["conclusion"] in BAD for _, c in b["checks"])}
        seconds = Counter()
        for batch in ran:
            for _, check in batch["checks"]:
                if (check["started_at"] is not None and check["completed_at"] is not None
                        and check["conclusion"] != "SKIPPED" and not check["name"].startswith("Mergify")):
                    seconds[batch["number"] in failed] += check["completed_at"] - check["started_at"]
        queue = {
            "batches": len(self.batches),
            "failed": len(failed),
            "job_minutes": round(sum(seconds.values()) / 60),
            "failed_batch_job_percent": percent(seconds[True], sum(seconds.values())),
            "failed_in_ratchet_jobs": sum(
                any(c["name"] in RATCHET_JOBS and c["conclusion"] in BAD for _, c in b["checks"])
                for b in ran
            ),
        }
        for state, word in ((True, "broken"), (False, "intact")):
            rows = [b for b in ran if b["broken"] is state]
            queue[f"ratchet_{word}"] = {
                "batches": len(rows),
                "failed_percent": percent(sum(b["number"] in failed for b in rows), len(rows)),
            }
        return ran, failed, queue

    def trunk_results(self, ran, failed):
        start, end = self.main[0][0], self.main[-1][0]
        spans = []
        for i, (at, event) in enumerate(self.main):
            if event["ratchet_broken"]:
                stop = self.main[i + 1][0] if i + 1 < len(self.main) else end
                if spans and spans[-1][1] == at:
                    spans[-1][1] = stop
                else:
                    spans.append([at, stop, event])
        gate = [(at, self.linux_gate.get(event["oid"])) for at, event in self.main]
        gate = [(at, verdict) for at, verdict in gate if verdict in ("SUCCESS", "FAILURE")]
        red = [[at, gate[i + 1][0] if i + 1 < len(gate) else end]
               for i, (at, verdict) in enumerate(gate) if verdict == "FAILURE"]
        ratchet = [span[:2] for span in spans]
        either = join(ratchet + red)
        trunk = {
            "commits": len(self.main),
            "window_hours": round((end - start) / 3600, 1),
            "ratchet_broken_percent": percent(length(ratchet), end - start),
            "linux_gate_red_percent": percent(length(red), end - start),
            "either_broken_percent": percent(length(either), end - start),
            "broken_but_not_red_hours": round((length(either) - length(join(red))) / 3600, 1),
        }
        breakages, incidents = [], []
        for start, stop, event in spans:
            number = event["landing_pr"]
            passing = [b for b in ran if b["number"] not in failed and number in b["members"]]
            landing = max(passing, key=lambda b: b["source_order"], default=None)
            said = {c["name"]: c["conclusion"] for _, c in landing["checks"]} if landing else {}
            opened = [b for b in ran if start <= b["opened"] < stop]
            breakages.append({
                "landing_pr": number,
                "from": utc_minute(start),
                "until": utc_minute(stop),
                "landing_batch_ratchet_jobs": [said.get(job) for job in RATCHET_JOBS],
                "batches_opened": len(opened),
                "batches_failed": sum(b["number"] in failed for b in opened),
                "files": event["ratchet_files"][:3],
            })
            incidents.append({"landing_pr": number, "opened": utc_minute(start),
                              "closed": None if stop == end and self.main[-1][1]["ratchet_broken"] else utc_minute(stop)})
        return trunk, breakages, incidents, ratchet, either

    def results(self):
        ran, failed, queue = self.batch_results()
        trunk, breakages, incidents, ratchet, either = self.trunk_results(ran, failed)
        ordered = sorted(self.landed, reverse=True)
        landings = {
            "count": len(ordered),
            "heads_conflicting_with_main": sum(bool(row["breaker_at"]) for row in self.merge_landings),
            "heads_rehearsed": len(self.merge_landings),
        }
        for group, rows in (("newest_100", ordered[:100]), ("previous_100", ordered[100:])):
            whole = sum(merged - green for merged, _, green in rows)
            landings[group] = {
                "ratchet_broken_percent": percent(sum(inside(ratchet, green, merged) for merged, _, green in rows), whole),
                "either_broken_percent": percent(sum(inside(either, green, merged) for merged, _, green in rows), whole),
            }
        hits = [row for row in self.conflicts if row["breaker_at"] is not None]
        conflicts = {
            "reported": len(self.conflicts),
            "reproduced": len(hits),
            "merges_tried": sum(row["tried"] for row in self.conflicts + self.merge_landings),
            "main_to_report": spread([max(0, row["reported_at"] - max(row["breaker_at"], row["head_at"])) for row in hits]),
            "sibling_to_report": spread([max(0, row["reported_at"] - max(row["sibling_at"], row["head_at"]))
                                         for row in hits if row["predictable"]]),
            "most_contended_files": [list(pair) for pair in Counter(
                path for row in sorted(hits, key=lambda row: row["source_order"]) for path in row["paths"]
            ).most_common(3)],
        }
        return dict(queue=queue, trunk=trunk, breakages=breakages, incidents=incidents,
                    landings=landings, conflicts=conflicts)


def replay(root):
    state = Replay()
    for event in ReplayClock(read_events(root)):
        state.observe(event)
    return state.results()


def _parse_utc(timestamp):
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def evaluate_repair_case(case, max_candidates=MAX_REPAIR_CANDIDATES):
    failing_files = set(case["failing_files"])
    ordered = sorted(
        enumerate(case["candidates"]),
        key=lambda item: (_parse_utc(item[1]["updated_at"]), -item[0]),
        reverse=True,
    )
    tested = 0
    for _, candidate in ordered:
        if not (set(candidate["touched_files"]) & failing_files):
            continue
        if tested >= max_candidates:
            break
        tested += 1
        if candidate["merge_status"] == "clean" and candidate["merged_check_verdict"] == "pass":
            return {
                "id": case["id"],
                "outcome": "found",
                "pr_number": candidate["pr_number"],
                "revision": candidate["revision"],
                "tested": tested,
            }
    return {
        "id": case["id"],
        "outcome": "none_found",
        "pr_number": None,
        "revision": None,
        "tested": tested,
    }


def score_repair_outcomes(actual_cases, expected_cases):
    expected_by_id = {row["id"]: row for row in expected_cases}
    if {row["id"] for row in actual_cases} != set(expected_by_id):
        raise ValueError("actual repair case IDs do not match expected.json")

    positive_cases = 0
    negative_cases = 0
    true_positives = 0
    false_negatives = 0
    true_negatives = 0
    false_positives = 0

    for actual in actual_cases:
        expected = expected_by_id[actual["id"]]
        if expected["outcome"] == "found":
            positive_cases += 1
            if (
                actual["outcome"] == "found"
                and actual["pr_number"] == expected["pr_number"]
                and actual["revision"] == expected["revision"]
            ):
                true_positives += 1
            elif actual["outcome"] == "found":
                false_negatives += 1
                false_positives += 1
            else:
                false_negatives += 1
        else:
            negative_cases += 1
            if actual["outcome"] == "none_found":
                true_negatives += 1
            else:
                false_positives += 1

    recall_denom = true_positives + false_negatives
    fp_denom = false_positives + true_negatives
    return {
        "total_cases": len(actual_cases),
        "positive_cases": positive_cases,
        "negative_cases": negative_cases,
        "true_positives": true_positives,
        "false_negatives": false_negatives,
        "true_negatives": true_negatives,
        "false_positives": false_positives,
        "recall_percent": round(100.0 * true_positives / recall_denom, 2) if recall_denom else 100.0,
        "false_positive_percent": round(100.0 * false_positives / fp_denom, 2) if fp_denom else 0.0,
    }


def evaluate_repair_fixture(root):
    data = json.loads((root / "cases.json").read_text(encoding="utf-8"))
    expected = json.loads((root / "expected.json").read_text(encoding="utf-8"))
    max_candidates = data.get("max_candidates", MAX_REPAIR_CANDIDATES)
    actual_cases = [evaluate_repair_case(case, max_candidates=max_candidates) for case in data["cases"]]
    metrics = score_repair_outcomes(actual_cases, expected["cases"])
    return {
        "max_candidates": max_candidates,
        "metrics": metrics,
        "cases": actual_cases,
    }


def _min_degree_order(order, edges):
    """Order conflicting nodes by smallest remaining degree while keeping independent slots fixed."""
    neighbors = defaultdict(set)
    for a, b in edges:
        neighbors[a].add(b)
        neighbors[b].add(a)
    positions = {node: index for index, node in enumerate(order)}
    remaining = {node: len(adjacent) for node, adjacent in neighbors.items()}
    suggested = []
    for slot in order:
        if slot in neighbors:
            pick = min(
                remaining,
                key=lambda node: (remaining[node], len(neighbors[node]), positions[node], node),
            )
            del remaining[pick]
            for neighbor in neighbors[pick]:
                if neighbor in remaining:
                    remaining[neighbor] -= 1
            suggested.append(pick)
        else:
            suggested.append(slot)
    return suggested


def _count_repairs(order, edges):
    """Count distinct changes that must be repaired because a conflicting peer landed earlier."""
    positions = {node: index for index, node in enumerate(order)}
    repaired = {
        max((a, b), key=positions.__getitem__)
        for a, b in edges
        if a in positions and b in positions
    }
    return len(repaired)


def _same_author_grouped_repairs(real_order, edges, authors):
    """Simulate combining colliding same-author changes, then min-degree ordering cross-author conflicts."""
    parent = {node: node for node in real_order}

    def find(node):
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for a, b in edges:
        author_a, author_b = authors.get(a), authors.get(b)
        if author_a is not None and author_a == author_b:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)

    grouped_order = list(dict.fromkeys(find(node) for node in real_order))
    grouped_edges = {
        (min(ra, rb), max(ra, rb))
        for a, b in edges
        if (ra := find(a)) != (rb := find(b))
    }
    if not grouped_edges:
        return 0
    return _count_repairs(_min_degree_order(grouped_order, grouped_edges), grouped_edges)


def evaluate_ordering(root):
    """Simulate real vs. suggested landing order offline to evaluate the Linear ORD-24 gate."""
    state = Replay()
    for event in ReplayClock(read_events(root)):
        state.observe(event)

    real_order = [number for _, number, _ in state.landed]
    landed_set = set(real_order)
    if not state.pairwise_conflicts:
        return {
            "has_pairwise_conflicts": False,
            "error": "fixture contains no pairwise_conflict events",
            "landings": len(real_order),
            "participating_prs": 0,
            "pairwise_conflicts": 0,
            "same_author_conflicts": 0,
            "cross_author_conflicts": 0,
            "real_repairs": 0,
            "suggested_repairs": 0,
            "same_author_grouped_repairs": 0,
            "repair_reduction_pct": 0.0,
            "passes_ord_24_gate": False,
        }

    edges = {
        (min(row["pr_a"], row["pr_b"]), max(row["pr_a"], row["pr_b"]))
        for row in state.pairwise_conflicts
        if row["pr_a"] != row["pr_b"] and row["pr_a"] in landed_set and row["pr_b"] in landed_set
    }
    participating = {node for pair in edges for node in pair}
    authors = {number: pr.get("author_hash") for number, pr in state.prs.items()}
    same_author_conflicts = sum(
        1 for a, b in edges if authors.get(a) is not None and authors.get(a) == authors.get(b)
    )
    real_repairs = _count_repairs(real_order, edges)
    suggested_order = _min_degree_order(real_order, edges)
    suggested_repairs = _count_repairs(suggested_order, edges)
    same_author_grouped_repairs = _same_author_grouped_repairs(real_order, edges, authors)
    repair_reduction_pct = (
        round(100.0 * (real_repairs - suggested_repairs) / real_repairs, 1)
        if real_repairs
        else 0.0
    )
    return {
        "has_pairwise_conflicts": True,
        "landings": len(real_order),
        "participating_prs": len(participating),
        "pairwise_conflicts": len(edges),
        "same_author_conflicts": same_author_conflicts,
        "cross_author_conflicts": len(edges) - same_author_conflicts,
        "real_repairs": real_repairs,
        "suggested_repairs": suggested_repairs,
        "same_author_grouped_repairs": same_author_grouped_repairs,
        "repair_reduction_pct": repair_reduction_pct,
        "passes_ord_24_gate": suggested_repairs < real_repairs,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=WINDOW)
    parser.add_argument("--scan", action="store_true", help="scan all repository fixtures for emails and secrets")
    parser.add_argument(
        "--repair-fixture",
        type=Path,
        nargs="?",
        const=REPAIR_FIXTURES,
        default=None,
        help="evaluate offline repair-candidate fixture against its expected.json",
    )
    parser.add_argument("--ordering", action="store_true", help="evaluate real vs. suggested landing order offline")
    args = parser.parse_args()
    if args.scan:
        issues = scan(FIXTURES)
        if issues:
            parser.exit(1, "\n".join(issues) + "\n")
        print("Fixture scan clean")
        return
    if args.repair_fixture is not None:
        actual = evaluate_repair_fixture(args.repair_fixture)
        expected = json.loads((args.repair_fixture / "expected.json").read_text(encoding="utf-8"))
        print(json.dumps(actual, indent=2))
        if actual != expected:
            differing = [name for name in sorted(actual.keys() | expected.keys()) if actual.get(name) != expected.get(name)]
            parser.exit(1, f"Repair fixture differs from expected.json: {', '.join(differing)}\n")
        print("Repair fixture matches expected.json")
        return
    if args.ordering:
        report = evaluate_ordering(args.directory)
        print(json.dumps(report, indent=2))
        if not report["has_pairwise_conflicts"]:
            parser.exit(1, report["error"] + "\n")
        return
    actual = replay(args.directory)
    expected = json.loads((args.directory / "expected.json").read_text(encoding="utf-8"))
    print(json.dumps(actual, indent=2))
    if actual != expected:
        differing = [name for name in sorted(actual.keys() | expected.keys()) if actual.get(name) != expected.get(name)]
        parser.exit(1, f"Replay differs from expected.json: {', '.join(differing)}\n")
    print("Replay matches expected.json")


if __name__ == "__main__":
    main()
