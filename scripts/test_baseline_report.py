import json
import csv
import unittest
from io import StringIO
from unittest.mock import patch

from scripts.baseline_report import (
    COMMAND,
    SCHEMA,
    compute_baseline_report,
    main,
    parse_iso_utc,
    render_text,
)
from scripts.replay_check import REQUIRED, WINDOW, read_events


def _ev(seq: int, ts_s: int, kind: str, **fields) -> dict:
    return {"sequence": seq, "timestamp_ms": ts_s * 1000, "kind": kind, **fields}


class BaselineReportTests(unittest.TestCase):
    def test_rehearsal_annotations_do_not_become_landing_or_failure_evidence(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [
            _ev(0, t0, "pr_opened", number=1),
            _ev(1, t0 + 60, "pr_landed", number=1),
        ]
        expected = compute_baseline_report(events)
        for kind in ("landing_replay", "pairwise_conflict"):
            with self.subTest(kind=kind):
                annotated = events + [_ev(2, t0 + 60, kind, number=999)]
                self.assertEqual(compute_baseline_report(annotated), expected)

    def test_unfamiliar_events_are_still_rejected(self):
        events = [_ev(0, parse_iso_utc("2026-12-29"), "unknown_observation")]
        with self.assertRaisesRegex(ValueError, "unexpected event kind"):
            compute_baseline_report(events)

    def test_recorded_refreshes_distinguish_clean_conflicted_and_unknown(self):
        with (WINDOW / "refreshes.csv").open(encoding="utf-8", newline="") as source:
            refreshes = list(csv.DictReader(source))
        envelope = compute_baseline_report(read_events(WINDOW), refreshes=refreshes)
        result = envelope["data"]["branch_refreshes"]
        self.assertEqual(result["recorded_made"], 608)
        self.assertEqual(result["would_avoid"], 291)
        self.assertEqual(result["recorded_made_by_rehearsal_result"], {
            "clean_text_merge": 291, "merge_conflict": 314, "ambiguous_order": 3,
        })
        clean = result["unnecessary_recorded_refreshes"][0]
        self.assertEqual(clean["number"], 3337)
        self.assertEqual(clean["refresh"], "d52bffb12ea1ec69dc4fb70050b615e2064b44d0")
        self.assertIn(f"Unnecessary: PR #3337 at {clean['refresh']}", render_text(envelope))
        empty = compute_baseline_report(read_events(WINDOW))["data"]["branch_refreshes"]
        self.assertEqual(empty["recorded_made"], 0)
        self.assertEqual(empty["unnecessary_recorded_refreshes"], [])

    def test_recorded_window_matches_d2_and_evidence_offline(self):
        with patch("socket.socket", side_effect=AssertionError("opened a socket")), patch(
            "subprocess.Popen", side_effect=AssertionError("spawned a process")
        ):
            envelope = compute_baseline_report(read_events(WINDOW), source=str(WINDOW))

        self.assertEqual(envelope["schema"], SCHEMA)
        self.assertEqual(envelope["command"], COMMAND)
        self.assertTrue(envelope["ok"])
        d = envelope["data"]
        self.assertEqual(d["volume"]["landed_prs"], 200)
        self.assertEqual(d["volume"]["queue_batches"], 941)
        self.assertEqual(d["volume"]["failed_queue_batches"], 659)
        self.assertEqual(d["trunk"]["ratchet_broken_percent"], 30)
        self.assertEqual(d["trunk"]["linux_gate_red_percent"], 32)
        self.assertEqual(d["trunk"]["either_broken_percent"], 44)
        self.assertEqual(d["trunk"]["broken_but_not_red_hours"], 5.1)
        # D2 recorded window baseline is 203 minutes median.
        self.assertEqual(round(d["time_to_verified_landing"]["first_green_to_merge"]["median_minutes"]), 203)
        self.assertGreater(d["time_to_verified_landing"]["unverified_at_end_ratchet"], 0)
        self.assertEqual(d["breakdown"]["review"]["status"], "not_measured")
        self.assertFalse(d["d2_evaluation"]["meets_d2"])
        self.assertTrue(d["d2_evaluation"]["meets_volume_target"])
        self.assertFalse(d["d2_evaluation"]["meets_time_target"])
        self.assertGreaterEqual(len(d["limits"]), 4)

    def test_date_range_filtering_scopes_landings_and_batches(self):
        from_ts = parse_iso_utc("2026-12-30", end_of_day=False)
        to_ts = parse_iso_utc("2026-12-30", end_of_day=True)
        full = compute_baseline_report(read_events(WINDOW))["data"]
        scoped = compute_baseline_report(read_events(WINDOW), from_ts=from_ts, to_ts=to_ts)["data"]

        self.assertGreater(scoped["volume"]["landed_prs"], 0)
        self.assertLess(scoped["volume"]["landed_prs"], full["volume"]["landed_prs"])
        self.assertLess(scoped["volume"]["queue_batches"], full["volume"]["queue_batches"])

    def test_synthetic_open_closed_unverified_and_strict_verification(self):
        t0 = parse_iso_utc("2026-12-29T00:00:00Z")
        events = [
            _ev(0, t0, "main", oid="m0", landing_pr=None, ratchet_broken=False, ratchet_files=[]),
            # PR 1: opened at t0, green at t0+600, merged at t0+1200 on broken main,
            # ratchet fixed at t0+2400, linux gate passes at t0+3000.
            _ev(1, t0, "pr_opened", number=1),
            _ev(2, t0, "revision", number=1, index=0, oid="p1r0", committed_at=t0),
        ]
        seq = 3
        for name in REQUIRED:
            events.append(
                _ev(seq, t0 + 600, "pr_check", number=1, index=0, name=name, conclusion="SUCCESS", completed_at=t0 + 600)
            )
            seq += 1
        events.extend([
            # PR 2: still open at end of window
            _ev(seq, t0 + 900, "pr_opened", number=2),
            # PR 3: closed unmerged
            _ev(seq + 1, t0 + 1000, "pr_opened", number=3),
            # PR 1 merges onto broken trunk
            _ev(seq + 2, t0 + 1200, "main", oid="m1", landing_pr=1, ratchet_broken=True, ratchet_files=["a.py"]),
            _ev(seq + 3, t0 + 1200, "pr_landed", number=1),
            # PR 3 closes unmerged at t0+1600 (10m age)
            _ev(seq + 4, t0 + 1600, "pr_closed", number=3),
            # Ratchet fixed at t0+2400 (but linux gate missing/unknown -> not strict verified)
            _ev(seq + 5, t0 + 2400, "main", oid="m2", landing_pr=10, ratchet_broken=False, ratchet_files=[]),
            # Linux gate passes at t0+3000 -> strict verified
            _ev(seq + 6, t0 + 3000, "main", oid="m3", landing_pr=11, ratchet_broken=False, ratchet_files=[]),
            _ev(
                seq + 7,
                t0 + 3000,
                "linux_gate_snapshot",
                verdicts={"m0": "SUCCESS", "m1": "FAILURE", "m3": "SUCCESS"},
            ),
        ])

        d = compute_baseline_report(events)["data"]
        self.assertEqual(d["volume"]["landed_prs"], 1)
        self.assertEqual(d["time_to_verified_landing"]["publication_to_merge"]["median_minutes"], 20.0)
        self.assertEqual(d["time_to_verified_landing"]["publication_to_ratchet_verified"]["median_minutes"], 40.0)
        self.assertEqual(d["time_to_verified_landing"]["publication_to_strict_verified"]["median_minutes"], 50.0)
        self.assertEqual(d["unmerged"]["open"]["count"], 1)
        self.assertEqual(d["unmerged"]["open"]["age"]["median_minutes"], 35.0)
        self.assertEqual(d["unmerged"]["closed_unmerged"]["count"], 1)
        self.assertEqual(d["unmerged"]["closed_unmerged"]["age"]["median_minutes"], 10.0)
        self.assertIsNone(d["unmerged"]["note"])

    def test_filtered_landing_keeps_queue_attempts_from_before_the_window(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [
            _ev(0, t0, "pr_opened", number=1),
            _ev(1, t0 + 60, "batch_opened", number=2, members=[1]),
            _ev(2, t0 + 180, "batch_check", number=2, name="CI", conclusion="SUCCESS",
                started_at=t0 + 120, completed_at=t0 + 180),
            _ev(3, t0 + 240, "pr_landed", number=1),
        ]

        d = compute_baseline_report(events, from_ts=t0 + 120)["data"]
        self.assertEqual(d["volume"]["queue_batches"], 0)
        self.assertEqual(d["breakdown"]["queue_wall_time"]["median_minutes"], 2.0)
        self.assertEqual(d["breakdown"]["batch_ci_wall_time"]["median_minutes"], 1.0)
        self.assertEqual(d["breakdown"]["batch_ci_job_time"]["median_minutes"], 1.0)

    def test_filtered_trunk_downtime_includes_time_between_window_edges_and_commits(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [
            _ev(0, t0, "main", oid="m0", ratchet_broken=True),
            _ev(1, t0 + 3600, "main", oid="m1", ratchet_broken=False),
            _ev(2, t0 + 7200, "main", oid="m2", ratchet_broken=True),
            _ev(3, t0 + 14400, "main", oid="m3", ratchet_broken=False),
            _ev(4, t0 + 14400, "linux_gate_snapshot",
                verdicts={"m0": "FAILURE", "m1": "SUCCESS", "m2": "FAILURE", "m3": "SUCCESS"}),
        ]

        d = compute_baseline_report(events, from_ts=t0 + 1800, to_ts=t0 + 10800)["data"]
        self.assertEqual(d["window"]["main_commits"], 2)
        self.assertEqual(d["window"]["main_span_hours"], 2.5)
        self.assertEqual(d["trunk"]["ratchet_broken_percent"], 60)
        self.assertEqual(d["trunk"]["linux_gate_red_percent"], 60)
        self.assertEqual(d["trunk"]["either_broken_percent"], 60)

        between_commits = compute_baseline_report(
            events, from_ts=t0 + 9000, to_ts=t0 + 10800
        )["data"]
        self.assertEqual(between_commits["window"]["main_commits"], 0)
        self.assertEqual(between_commits["trunk"]["either_broken_percent"], 100)

    def test_report_rejects_a_window_starting_after_the_recording(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [_ev(0, t0, "pr_opened", number=1)]

        for to_ts in (None, t0 + 120):
            with self.subTest(to_ts=to_ts):
                with self.assertRaisesRegex(ValueError, "no events found in the selected range"):
                    compute_baseline_report(events, from_ts=t0 + 60, to_ts=to_ts)

        data = compute_baseline_report(events, from_ts=t0)["data"]
        self.assertEqual(data["unmerged"]["open"]["count"], 1)

    def test_cli_json_and_text_modes(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = main([str(WINDOW), "--json", "--from", "2026-12-30", "--to", "2026-12-30"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["schema"], SCHEMA)
        self.assertEqual(payload["command"], COMMAND)

        text = render_text(payload)
        self.assertIn("Baseline Report: Time to Verified Landing", text)
        self.assertIn("D2 Target Check", text)
        self.assertIn("Limits", text)

    def test_verification_accepts_the_matching_merge_commit_before_landing(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [
            _ev(0, t0, "pr_opened", number=1),
            _ev(1, t0, "pr_opened", number=2),
            _ev(2, t0 + 60, "main", oid="m1", landing_pr=1, ratchet_broken=False),
            _ev(3, t0 + 120, "pr_landed", number=1),
            _ev(4, t0 + 120, "pr_landed", number=2),
            _ev(5, t0 + 120, "linux_gate_snapshot", verdicts={"m1": "SUCCESS"}),
        ]

        ttvl = compute_baseline_report(events)["data"]["time_to_verified_landing"]
        for mode in ("ratchet", "strict"):
            with self.subTest(mode=mode):
                verified = ttvl[f"publication_to_{mode}_verified"]
                self.assertEqual(verified["count"], 1)
                self.assertEqual(verified["median_minutes"], 2.0)
                self.assertEqual(ttvl[f"unverified_at_end_{mode}"], 1)

    def test_date_filter_clamps_end_to_recorded_span_on_fixture(self):
        from_ts = parse_iso_utc("2026-12-30", end_of_day=False)
        to_ts = parse_iso_utc("2026-12-30", end_of_day=True)
        d = compute_baseline_report(read_events(WINDOW), from_ts=from_ts, to_ts=to_ts)["data"]

        self.assertEqual(d["window"]["from"], "2026-12-30T00:00:00Z")
        self.assertEqual(d["window"]["to"], "2026-12-30T18:07:08Z")
        self.assertEqual(d["window"]["requested_from"], "2026-12-30T00:00:00Z")
        self.assertEqual(d["window"]["requested_to"], "2026-12-30T23:59:59Z")
        self.assertEqual(d["window"]["days"], 0.75)
        self.assertEqual(d["window"]["main_span_hours"], 18.1)
        self.assertEqual(d["trunk"]["ratchet_broken_percent"], 72)
        self.assertEqual(d["trunk"]["linux_gate_red_percent"], 50)
        self.assertEqual(d["trunk"]["either_broken_percent"], 78)

    def test_date_filter_clamps_both_bounds_to_recorded_span_on_fixture(self):
        from_ts = parse_iso_utc("2026-12-28", end_of_day=False)
        to_ts = parse_iso_utc("2026-12-30", end_of_day=True)
        d = compute_baseline_report(read_events(WINDOW), from_ts=from_ts, to_ts=to_ts)["data"]

        self.assertEqual(d["window"]["from"], "2026-12-28T00:19:29Z")
        self.assertEqual(d["window"]["to"], "2026-12-30T18:07:08Z")
        self.assertEqual(d["window"]["requested_from"], "2026-12-28T00:00:00Z")
        self.assertEqual(d["window"]["requested_to"], "2026-12-30T23:59:59Z")
        self.assertEqual(d["window"]["days"], 2.74)
        self.assertEqual(d["volume"]["landed_prs"], 200)
        self.assertEqual(d["volume"]["landings_per_day_window"], 73.0)

    def test_report_rejects_empty_and_disjoint_ranges_and_handles_boundary_equality(self):
        t0 = parse_iso_utc("2026-12-29")
        events = [
            _ev(0, t0, "pr_opened", number=1),
            _ev(1, t0 + 120, "pr_landed", number=1),
        ]

        with self.assertRaisesRegex(ValueError, "no events found in the selected range"):
            compute_baseline_report([])

        for kwargs in (
            {"to_ts": t0 - 1},
            {"from_ts": t0 - 120, "to_ts": t0 - 1},
            {"from_ts": t0 + 121},
            {"from_ts": t0 + 100, "to_ts": t0 + 50},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(ValueError, "no events found in the selected range"):
                    compute_baseline_report(events, **kwargs)

        at_start = compute_baseline_report(events, from_ts=t0 - 60, to_ts=t0)["data"]
        self.assertEqual(at_start["window"]["from"], "2026-12-29T00:00:00Z")
        self.assertEqual(at_start["window"]["to"], "2026-12-29T00:00:00Z")
        self.assertEqual(at_start["unmerged"]["open"]["count"], 1)

        at_end = compute_baseline_report(events, from_ts=t0 + 120, to_ts=t0 + 240)["data"]
        self.assertEqual(at_end["window"]["from"], "2026-12-29T00:02:00Z")
        self.assertEqual(at_end["window"]["to"], "2026-12-29T00:02:00Z")
        self.assertEqual(at_end["volume"]["landed_prs"], 1)

    def test_first_green_ignores_non_required_checks_and_post_green_reruns(self):
        t0 = parse_iso_utc("2026-12-29T00:00:00Z")
        events = [
            _ev(0, t0, "pr_opened", number=1),
            _ev(1, t0, "revision", number=1, index=0, oid="p1r0", committed_at=t0),
        ]
        seq = 2
        # All REQUIRED checks pass by t0 + 600.
        for offset, name in enumerate(REQUIRED):
            done = t0 + 300 + (300 if offset == len(REQUIRED) - 1 else 0)
            events.append(
                _ev(seq, done, "pr_check", number=1, index=0, name=name, conclusion="SUCCESS", completed_at=done)
            )
            seq += 1
        # A slower optional non-required check finishes later (and even fails), and a
        # required check is re-run after first green; neither should shift first_green.
        events.extend([
            _ev(
                seq,
                t0 + 900,
                "pr_check",
                number=1,
                index=0,
                name="optional-docs-preview",
                conclusion="FAILURE",
                completed_at=t0 + 900,
            ),
            _ev(
                seq + 1,
                t0 + 1200,
                "pr_check",
                number=1,
                index=0,
                name=REQUIRED[0],
                conclusion="SUCCESS",
                completed_at=t0 + 1200,
            ),
            _ev(
                seq + 2,
                t0 + 1500,
                "pr_check",
                number=1,
                index=0,
                name=REQUIRED[1],
                conclusion="FAILURE",
                completed_at=t0 + 1500,
            ),
            _ev(seq + 3, t0 + 1800, "pr_landed", number=1),
        ])

        d = compute_baseline_report(events)["data"]
        # First green at t0+600, landed at t0+1800 -> 20.0 minutes (not 10.0m or None).
        self.assertEqual(d["time_to_verified_landing"]["first_green_to_merge"]["count"], 1)
        self.assertEqual(d["time_to_verified_landing"]["first_green_to_merge"]["median_minutes"], 20.0)


if __name__ == "__main__":
    unittest.main()
