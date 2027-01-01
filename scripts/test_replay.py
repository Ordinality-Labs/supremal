import gzip
import io
import json
import os
import subprocess
import tempfile
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from scripts.replay_check import (
    BAD,
    FIXTURES,
    ORD_24_MIN_REDUCTION_PCT,
    REQUIRED,
    WINDOW,
    Replay,
    ReplayClock,
    evaluate_ordering,
    find_sup_bin,
    main as replay_check_main,
    read_events,
    replay,
    scan,
)
from scripts.replay_fetch import event_stream, hash_author, put_gzip


def _resolve_sup_bin():
    try:
        return find_sup_bin()
    except FileNotFoundError:
        return None


class LandingOrderReplayTests(unittest.TestCase):
    def test_rust_advisors_agree_on_315_pair_recorded_window_and_derived_exclusion(self):
        sup_bin = _resolve_sup_bin()
        if sup_bin is None:
            self.skipTest("built sup binary not found; run `cargo build` or set SUP_REPLAY_BIN")

        state = Replay()
        for event in ReplayClock(read_events(WINDOW)):
            state.observe(event)
        real_order = [str(number) for _, number, _ in state.landed]
        landed = set(real_order)

        edge_paths = {}
        for row in state.pairwise_conflicts:
            a, b = str(row["pr_a"]), str(row["pr_b"])
            if a != b and a in landed and b in landed:
                key = tuple(sorted((a, b)))
                edge_paths.setdefault(key, set()).update(row.get("paths", ()))

        self.assertEqual(len(real_order), 200)
        self.assertEqual(len(edge_paths), 315)

        conflicts = [
            {"change_a": a, "change_b": b, "paths": sorted(paths), "collision_count": 1}
            for (a, b), paths in sorted(edge_paths.items())
        ]
        snapshot = {
            "changes": [
                {
                    "id": change,
                    "queue_position": index,
                    "changed_lines": 0,
                    "diff_size": 0,
                    "rehearsal": {"state": "rehearsed"},
                }
                for index, change in enumerate(real_order)
            ],
            "conflicts": conflicts,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rehearsal.json"
            path.write_text(json.dumps(snapshot), encoding="utf-8")
            rehearse_proc = subprocess.run(
                [str(sup_bin), "rehearse", "--json", "--input", str(path)],
                check=True,
                capture_output=True,
                text=True,
            )
            suggest_proc = subprocess.run(
                [str(sup_bin), "suggest", "order", "--json", "--input", str(path)],
                check=True,
                capture_output=True,
                text=True,
            )
        rehearse_data = json.loads(rehearse_proc.stdout)["data"]
        suggest_data = json.loads(suggest_proc.stdout)["data"]
        self.assertTrue(rehearse_data["advisory"])
        self.assertTrue(suggest_data["advisory"])

        rehearse_conflicted = [row["id"] for row in rehearse_data["ordered"]]
        rehearse_indep = {row["id"] for row in rehearse_data["independent"]}
        suggest_conflicted = [
            row["id"] for row in suggest_data["ordered"] if row["id"] not in rehearse_indep
        ]
        # Both CLI advisors delegate to the same core engine and produce identical conflicted order.
        self.assertEqual(rehearse_conflicted, suggest_conflicted)
        self.assertEqual(len(rehearse_conflicted), 150)
        self.assertEqual(len(rehearse_indep), 50)

        # Evaluate via replay_check.evaluate_ordering without and with derived-file exclusion.
        baseline = evaluate_ordering(WINDOW, sup_bin=sup_bin)
        self.assertEqual(baseline["pairwise_conflicts"], 315)
        self.assertEqual(baseline["participating_prs"], 150)
        self.assertEqual(baseline["independent_prs"], 50)
        self.assertEqual(baseline["real_repairs"], 93)
        self.assertEqual(baseline["suggested_repairs"], 78)
        self.assertEqual(baseline["repair_reduction_pct"], 16.1)
        self.assertEqual(baseline["ord_24_gate_pct"], ORD_24_MIN_REDUCTION_PCT)
        self.assertFalse(baseline["passes_ord_24_gate"])

        with_derived = evaluate_ordering(
            WINDOW,
            sup_bin=sup_bin,
            derived_files=[
                {
                    "path": "scripts/file-size-ratchet-baseline.json",
                    "rule": "add_differences",
                }
            ],
        )
        self.assertEqual(with_derived["derived_only_conflicts"], 157)
        self.assertEqual(with_derived["independent_prs"], 65)  # 15 freed independent PRs
        self.assertEqual(with_derived["real_repairs"], 93)
        self.assertEqual(with_derived["non_derived_real_repairs"], 78)
        self.assertEqual(with_derived["suggested_repairs"], 72)
        self.assertEqual(with_derived["repair_reduction_pct"], 22.6)
        self.assertFalse(with_derived["passes_ord_24_gate"])


class ReplayTests(unittest.TestCase):
    def test_recording_matches_reference_evidence_without_external_calls(self):
        expected = json.loads((WINDOW / "expected.json").read_text(encoding="utf-8"))
        with patch("socket.socket", side_effect=AssertionError("offline replay opened a socket")), patch(
            "subprocess.Popen", side_effect=AssertionError("offline replay spawned a process")
        ):
            actual = replay(WINDOW)
        self.assertEqual(actual, expected)
        self.assertEqual([row["landing_pr"] for row in actual["breakages"]], [4568, 4884, 4851])
        self.assertEqual([row["landing_pr"] for row in actual["incidents"]], [4568, 4884, 4851])
        self.assertIsNone(actual["incidents"][-1]["closed"])

    def test_clock_only_reveals_events_when_their_timestamp_arrives(self):
        events = [{"timestamp_ms": t, "sequence": i} for i, t in enumerate((3, 5, 5, 7))]
        clock = ReplayClock(events)
        self.assertEqual(list(clock.advance_to(2)), [])
        self.assertEqual(list(clock.advance_to(3)), events[:1])
        self.assertEqual(list(clock.advance_to(5)), events[1:3])
        self.assertEqual(list(clock.advance_to(4)), [])
        self.assertEqual(clock.now_ms, 5)
        self.assertEqual(list(clock), events[3:])
        self.assertEqual(list(clock), [])

    def test_clock_accepts_empty_and_rejects_unordered_input(self):
        self.assertEqual(list(ReplayClock([])), [])
        for pair in (
            [{"timestamp_ms": 4, "sequence": 0}, {"timestamp_ms": 3, "sequence": 1}],
            [{"timestamp_ms": 3, "sequence": 0}, {"timestamp_ms": 3, "sequence": 0}],
        ):
            with self.assertRaisesRegex(ValueError, "chronological sequence"):
                list(ReplayClock(pair))

    def test_future_trunk_change_and_check_outcome_are_not_visible(self):
        state = Replay()
        clock = ReplayClock(read_events(WINDOW))
        breakage = int(datetime.fromisoformat("2026-12-30T03:22:04+00:00").timestamp()) * 1000
        for event in clock.advance_to(breakage - 1):
            state.observe(event)
        self.assertFalse(state.main[-1][1]["ratchet_broken"])
        before = {number: len(batch["checks"]) for number, batch in state.batches.items()}
        for event in clock.advance_to(breakage):
            state.observe(event)
        self.assertTrue(state.main[-1][1]["ratchet_broken"])
        self.assertEqual(state.main[-1][1]["landing_pr"], 4568)
        for number, count in before.items():
            for timestamp, check in state.batches[number]["checks"][:count]:
                self.assertLess(timestamp * 1000, breakage)
                self.assertLess(check["completed_at"] * 1000, breakage)
        self.assertEqual(state.linux_gate, {})

    def test_log_sample_spans_window_and_matches_failed_batches(self):
        with gzip.open(WINDOW / "failed_batch_logs.json.gz", "rt", encoding="utf-8") as stream:
            logs = json.load(stream)
        self.assertEqual(len({row["number"] for row in logs}), 60)
        self.assertEqual(len(logs), 60)
        opened = [datetime.fromisoformat(row["opened"]) for row in logs]
        self.assertEqual(opened, sorted(opened))
        halves = Counter((at.day, at.hour // 12) for at in opened)
        self.assertEqual(set(halves), {(29, 0), (29, 1), (30, 0), (30, 1)})
        self.assertGreaterEqual(min(halves.values()), 5)
        self.assertGreaterEqual((opened[-1] - opened[0]).total_seconds(), 40 * 3600)
        state = Replay()
        for event in ReplayClock(read_events(WINDOW)):
            state.observe(event)
        for row, at in zip(logs, opened):
            with self.subTest(batch=row["number"]):
                batch = state.batches[row["number"]]
                self.assertEqual(batch["opened"], int(at.timestamp()))
                self.assertTrue(any(check["conclusion"] in BAD for _, check in batch["checks"]))
                self.assertIs(row["ratchet_broken_at_open"], batch["broken"])
                self.assertIn(row["label"], {"trunk", "one change", "combination", "infrastructure", "unknown"})
                if row["label"] == "trunk":
                    self.assertTrue(batch["broken"])
                self.assertTrue(row["reason"].strip())
                self.assertTrue(row["excerpts"])
                self.assertTrue(all(lines for lines in row["excerpts"].values()))

    def test_fixtures_are_clean_and_under_25_mb(self):
        self.assertEqual(scan(FIXTURES), [])
        self.assertLess(sum(path.stat().st_size for path in FIXTURES.rglob("*") if path.is_file()), 25_000_000)

    def test_scan_rejects_sensitive_text_inside_gzip_and_plain_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plain.txt").write_text("test" + chr(64) + "example.org\n", encoding="utf-8")
            with gzip.open(root / "packed.json.gz", "wt", encoding="utf-8") as zipped:
                json.dump({"value": "ghp" + "_" + "a" * 36}, zipped)
            self.assertEqual(scan(root), ["packed.json.gz:1: token", "plain.txt:1: email"])

    def test_hash_author_truncates_sha256_and_handles_missing_author(self):
        digest = hash_author("alice-dev")
        self.assertIsNotNone(digest)
        self.assertRegex(digest, r"^[0-9a-f]{12}$")
        self.assertEqual(digest, hash_author("alice-dev"))
        self.assertNotEqual(digest, hash_author("bob-dev"))
        self.assertNotIn("alice", digest)
        self.assertIsNone(hash_author(None))
        self.assertIsNone(hash_author(""))

    def test_event_stream_emits_author_hash_breaker_pr_and_pairwise_conflicts_in_order(self):
        prs = [
            {
                "number": 10,
                "opened": "2026-12-29T00:01:00Z",
                "merged": "2026-12-29T00:10:00Z",
                "author": "alice@example.com",
                "commits": [
                    {
                        "oid": "a" * 40,
                        "at": "2026-12-29T00:02:00Z",
                        "checks": [
                            {"name": name, "conclusion": "SUCCESS", "completedAt": "2026-12-29T00:05:00Z"}
                            for name in REQUIRED
                        ],
                    }
                ],
            },
            {
                "number": 11,
                "opened": "2026-12-29T00:03:00Z",
                "merged": "2026-12-29T00:12:00Z",
                "author": None,
                "commits": [
                    {
                        "oid": "b" * 40,
                        "at": "2026-12-29T00:04:00Z",
                        "checks": [
                            {"name": name, "conclusion": "SUCCESS", "completedAt": "2026-12-29T00:06:00Z"}
                            for name in REQUIRED
                        ],
                    }
                ],
            },
        ]
        line = [("m0", 1798502400), ("m1", 1798502700), ("m2", 1798502800)]
        subjects = {
            "m0": "Initial commit",
            "m1": "Merge pull request #10 from org/branch",
            "m2": "Direct trunk hotfix without PR merge",
        }
        ratchet = [{"oid": "m0", "at": 1798502400, "broken": False, "files": []}]
        conflicts = {
            "reported": [
                {
                    "pr": 11,
                    "head": "b" * 40,
                    "tried": 2,
                    "stop": 2,
                    "breaker": ["m1", 1798502700],
                    "at": 1798502640,
                    "told": 1798502760,
                    "predictable": True,
                    "sibling_at": 1798502520,
                    "paths": ["src/shared.rs"],
                },
                {
                    "pr": 11,
                    "head": "b" * 40,
                    "tried": 1,
                    "stop": 3,
                    "breaker": ["m2", 1798502800],
                    "at": 1798502640,
                    "told": 1798502860,
                    "predictable": False,
                    "sibling_at": None,
                    "paths": ["src/other.rs"],
                },
            ],
            "landed": [],
            "pairwise": [
                {
                    "pr_a": 10,
                    "pr_b": 11,
                    "head_a_at": 1798502520,
                    "head_b_at": 1798502640,
                    "paths": ["src/shared.rs", "owner@example.org/file.rs"],
                }
            ],
        }
        events = list(event_stream(prs, [], [], ratchet, conflicts, line, subjects))
        # Strict chronological sequence validated by ReplayClock
        observed = list(ReplayClock(events))
        self.assertEqual(len(observed), len(events))

        opened = {e["number"]: e for e in events if e["kind"] == "pr_opened"}
        self.assertRegex(opened[10]["author_hash"], r"^[0-9a-f]{12}$")
        self.assertIsNone(opened[11]["author_hash"])

        replays = [e for e in events if e["kind"] == "conflict_replay"]
        self.assertEqual([e["breaker_pr"] for e in replays], [10, None])

        pairwise = [e for e in events if e["kind"] == "pairwise_conflict"]
        self.assertEqual(len(pairwise), 1)
        self.assertEqual(pairwise[0]["timestamp_ms"], 1798502640 * 1000)
        self.assertEqual(pairwise[0]["pr_a"], 10)
        self.assertEqual(pairwise[0]["pr_b"], 11)
        self.assertEqual(pairwise[0]["paths"], ["src/shared.rs", "[REDACTED]/file.rs"])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            put_gzip(root / "events.jsonl.gz", events)
            self.assertEqual(scan(root), [])

    @staticmethod
    def _write_synthetic_fixture(root, prs, pairwise):
        events = []
        base = 1798500000
        for idx, (number, author_hash) in enumerate(prs):
            opened = base + idx * 10
            events.append({"timestamp_ms": opened * 1000, "kind": "pr_opened", "number": number, **({"author_hash": author_hash} if author_hash is not False else {})})
            events.append({"timestamp_ms": (opened + 1) * 1000, "kind": "revision", "number": number, "index": 0, "oid": f"{number:040x}", "committed_at": opened + 1})
            for name in REQUIRED:
                events.append({"timestamp_ms": (opened + 2) * 1000, "kind": "pr_check", "number": number, "index": 0, "name": name, "conclusion": "SUCCESS", "completed_at": opened + 2})
            events.append({"timestamp_ms": (base + 1000 + idx * 10) * 1000, "kind": "pr_landed", "number": number})
        for idx, (a, b) in enumerate(pairwise):
            events.append({"timestamp_ms": (base + 500 + idx) * 1000, "kind": "pairwise_conflict", "pr_a": a, "pr_b": b, "paths": ["shared.rs"]})
        ordered = [dict(row, sequence=seq) for seq, row in enumerate(sorted(events, key=lambda r: r["timestamp_ms"]))]
        put_gzip(root / "events.jsonl.gz", ordered)

    def test_evaluate_ordering_passes_and_fails_ord_24_gate_offline(self):
        sup_bin = _resolve_sup_bin()
        if sup_bin is None:
            self.skipTest("built sup binary not found; run `cargo build` or set SUP_REPLAY_BIN")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Hub PR 1 lands first in real order -> 3 repairs; suggested moves hub behind leaves -> 1 repair (66.7% >= 25% PASS)
            same_author = hash_author("agent-a")
            other_author = hash_author("agent-b")
            self._write_synthetic_fixture(
                root,
                [(1, same_author), (2, same_author), (3, other_author), (4, other_author)],
                [(1, 2), (1, 3), (1, 4)],
            )
            with patch("socket.socket", side_effect=AssertionError("opened socket")):
                report = evaluate_ordering(root, sup_bin=sup_bin)
            self.assertTrue(report["has_pairwise_conflicts"])
            self.assertEqual(report["real_repairs"], 3)
            self.assertEqual(report["suggested_repairs"], 1)
            self.assertEqual(report["repair_reduction_pct"], 66.7)
            self.assertEqual(report["ord_24_gate_pct"], 25.0)
            self.assertEqual(report["same_author_conflicts"], 1)
            self.assertEqual(report["cross_author_conflicts"], 2)
            self.assertTrue(report["passes_ord_24_gate"])

            # Sub-25% positive reduction (5 -> 4 repairs = 20.0% < 25%) must FAIL the ORD-24 gate.
            # Component 1: hub 100 -> leaves 101, 102 (2 -> 1 repairs)
            # Component 2: 3 disjoint pairs (3 -> 3 repairs)
            sub_gate_dir = root / "sub_gate"
            sub_gate_dir.mkdir()
            self._write_synthetic_fixture(
                sub_gate_dir,
                [
                    (100, other_author),
                    (101, other_author),
                    (102, other_author),
                    (200, other_author),
                    (201, other_author),
                    (202, other_author),
                    (203, other_author),
                    (204, other_author),
                    (205, other_author),
                ],
                [(100, 101), (100, 102), (200, 201), (202, 203), (204, 205)],
            )
            sub_gate = evaluate_ordering(sub_gate_dir, sup_bin=sup_bin)
            self.assertEqual(sub_gate["real_repairs"], 5)
            self.assertEqual(sub_gate["suggested_repairs"], 4)
            self.assertEqual(sub_gate["repair_reduction_pct"], 20.0)
            self.assertFalse(sub_gate["passes_ord_24_gate"])

            # Symmetric triangle -> any order requires 2 repairs -> NO-GO
            nogo_dir = root / "nogo"
            nogo_dir.mkdir()
            self._write_synthetic_fixture(
                nogo_dir,
                [(10, same_author), (11, other_author), (12, None)],
                [(10, 11), (11, 12), (10, 12)],
            )
            nogo = evaluate_ordering(nogo_dir, sup_bin=sup_bin)
            self.assertEqual(nogo["real_repairs"], 2)
            self.assertEqual(nogo["suggested_repairs"], 2)
            self.assertEqual(nogo["repair_reduction_pct"], 0.0)
            self.assertFalse(nogo["passes_ord_24_gate"])

            # Legacy fixture without author_hash or pairwise_conflict events
            legacy_dir = root / "legacy"
            legacy_dir.mkdir()
            self._write_synthetic_fixture(legacy_dir, [(20, False), (21, False)], [])
            legacy = evaluate_ordering(legacy_dir, sup_bin=sup_bin)
            self.assertFalse(legacy["has_pairwise_conflicts"])
            self.assertFalse(legacy["passes_ord_24_gate"])
            self.assertIn("pairwise_conflict", legacy["error"])

            stdout, stderr = io.StringIO(), io.StringIO()
            with patch("sys.argv", ["replay_check.py", "--ordering", str(legacy_dir)]), redirect_stdout(stdout), redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as ctx:
                    replay_check_main()
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn("pairwise_conflict", stderr.getvalue())

    def test_evaluate_ordering_on_recorded_window_offline(self):
        sup_bin = _resolve_sup_bin()
        if sup_bin is None:
            self.skipTest("built sup binary not found; run `cargo build` or set SUP_REPLAY_BIN")

        with patch("socket.socket", side_effect=AssertionError("offline ordering opened a socket")):
            report = evaluate_ordering(WINDOW, sup_bin=sup_bin)
        self.assertTrue(report["has_pairwise_conflicts"])
        self.assertEqual(report["pairwise_conflicts"], 315)
        self.assertGreater(report["same_author_conflicts"], 0)
        self.assertEqual(report["real_repairs"], 93)
        self.assertEqual(report["suggested_repairs"], 78)
        self.assertEqual(report["repair_reduction_pct"], 16.1)
        self.assertEqual(report["ord_24_gate_pct"], 25.0)
        self.assertFalse(report["passes_ord_24_gate"])


if __name__ == "__main__":
    unittest.main()
