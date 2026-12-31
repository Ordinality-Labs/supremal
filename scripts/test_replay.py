import gzip
import json
import tempfile
import unittest
from collections import Counter
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from scripts.replay_check import BAD, FIXTURES, WINDOW, Replay, ReplayClock, read_events, replay, scan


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


if __name__ == "__main__":
    unittest.main()
