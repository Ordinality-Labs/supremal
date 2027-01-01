import copy
from contextlib import redirect_stdout
from datetime import date, timedelta
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.f1_gate import COUNTS, SCHEMA, InvalidEvidence, assess, main


ROOT = Path(__file__).resolve().parents[1]


def complete_ledger():
    days = []
    for index in range(7):
        days.append({
            "date": (date(2026, 12, 1) + timedelta(days=index)).isoformat(),
            "evidence": f"private:day-{index + 1}",
            "service_running_all_day": True,
            "comparison_complete": True,
            "hourly_api_points": [0] * 24,
            **dict.fromkeys(COUNTS, 0),
            "trunk_comparisons": 1,
            "incident_comparisons": 1,
            "next_step_comparisons": 1,
        })
    return {
        "schema": SCHEMA,
        "repository": "test-owner/test-repo",
        "supremal_revision": "a" * 40,
        "days": days,
        "mcp": {"agent": "test-agent", "feedback": "Helped locate a failure.",
                "evidence": "private:mcp"},
        "operator": {"name": "Daniel", "keep_running": True,
                     "reason": "Useful during the trial.", "evidence": "private:decision"},
        "staged_breakage": {"detected": True, "wrongly_blamed_changes": 0,
                            "evidence": "private:staged"},
    }


class F1GateTests(unittest.TestCase):
    def test_complete_clean_week_and_one_false_incident_pass_offline(self):
        ledger = complete_ledger()
        ledger["days"][0]["false_incidents"] = 1
        original = copy.deepcopy(ledger)
        with patch("socket.socket", side_effect=AssertionError("network")), patch(
            "subprocess.Popen", side_effect=AssertionError("subprocess")
        ):
            result = assess(ledger)
        self.assertEqual(result["data"]["status"], "passed")
        self.assertTrue(result["ok"])
        self.assertEqual(ledger, original)

    def test_known_gate_violations_fail_even_with_missing_evidence(self):
        for key in ("missed_breakages", "wrongly_blamed_changes", "github_writes", "checkout_writes"):
            with self.subTest(key=key):
                ledger = complete_ledger()
                ledger["days"][0]["actual_breakages"] = 1
                ledger["days"][0][key] = 1
                ledger["mcp"]["evidence"] = None
                result = assess(ledger)
                self.assertEqual(result["data"]["status"], "failed")
                self.assertFalse(result["ok"])
                self.assertIn(f"days[0].{key}", result["data"]["failures"])
                self.assertIn("mcp.evidence", result["data"]["missing"])

    def test_false_incident_limit_applies_across_days(self):
        ledger = complete_ledger()
        ledger["days"][0]["false_incidents"] = 1
        ledger["days"][6]["false_incidents"] = 1
        self.assertIn("false_incidents_exceed_one", assess(ledger)["data"]["failures"])

    def test_every_hour_must_be_known_and_strictly_below_1000(self):
        for value, status in ((None, "incomplete"), (999, "passed"), (1000, "failed")):
            ledger = complete_ledger()
            ledger["days"][6]["hourly_api_points"][23] = value
            self.assertEqual(assess(ledger)["data"]["status"], status)

    def test_unknown_daily_counts_and_absent_comparisons_never_pass(self):
        for key in COUNTS:
            ledger = complete_ledger()
            ledger["days"][0][key] = None
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)
        for key in ("trunk_comparisons", "incident_comparisons", "next_step_comparisons"):
            ledger = complete_ledger()
            ledger["days"][0][key] = 0
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)

    def test_missing_daily_coverage_and_evidence_never_pass(self):
        for key in ("service_running_all_day", "comparison_complete", "evidence"):
            ledger = complete_ledger()
            ledger["days"][0][key] = None
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)
        for key in ("service_running_all_day", "comparison_complete"):
            ledger = complete_ledger()
            ledger["days"][0][key] = False
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)

    def test_week_must_be_complete_and_consecutive_but_input_order_does_not_matter(self):
        ledger = complete_ledger()
        ledger["days"].reverse()
        self.assertTrue(assess(ledger)["ok"])
        ledger["days"].pop()
        self.assertEqual(assess(ledger)["data"]["status"], "incomplete")
        ledger = complete_ledger()
        ledger["days"][6]["date"] = "2026-12-08"
        self.assertIn("consecutive_days_required", assess(ledger)["data"]["missing"])

    def test_actual_breakage_waives_staging_but_unknown_breakage_count_does_not_pass(self):
        ledger = complete_ledger()
        ledger["staged_breakage"] = None
        self.assertEqual(assess(ledger)["data"]["status"], "incomplete")
        ledger["days"][0]["actual_breakages"] = 1
        self.assertTrue(assess(ledger)["ok"])
        ledger["days"][0]["actual_breakages"] = None
        self.assertEqual(assess(ledger)["data"]["status"], "incomplete")

    def test_staged_breakage_requires_detection_and_evidence(self):
        for key in ("detected", "wrongly_blamed_changes", "evidence"):
            ledger = complete_ledger()
            ledger["staged_breakage"][key] = None
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)
        for key, value in (("detected", False), ("wrongly_blamed_changes", 1)):
            ledger = complete_ledger()
            ledger["staged_breakage"][key] = value
            self.assertEqual(assess(ledger)["data"]["status"], "failed", key)

    def test_mcp_and_operator_feedback_required_but_negative_decision_is_valid(self):
        for section, keys in (("mcp", ("agent", "feedback", "evidence")),
                              ("operator", ("name", "reason", "evidence", "keep_running"))):
            for key in keys:
                ledger = complete_ledger()
                ledger[section][key] = None
                self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)
        ledger = complete_ledger()
        ledger["operator"]["keep_running"] = False
        self.assertTrue(assess(ledger)["ok"])

    def test_invalid_shapes_types_dates_and_inconsistent_counts_are_rejected(self):
        mutations = [
            lambda x: x.update(schema="future"),
            lambda x: x.update(supremal_revision="main"),
            lambda x: x.update(typo=0),
            lambda x: x.update(days=x["days"] + [x["days"][0]]),
            lambda x: x["days"][0].update(date="20261201"),
            lambda x: x["days"][0].update(date="2026-12-02"),
            lambda x: x["days"][0].update(hourly_api_points=[0] * 23),
            lambda x: x["days"][0].update(actual_breakages=True),
            lambda x: x["days"][0].update(missed_breakages=1),
            lambda x: x["days"][0].update(service_running_all_day=1),
            lambda x: x["days"][0].update(evidence=" "),
            lambda x: x["operator"].update(keep_running="yes"),
        ]
        for mutate in mutations:
            ledger = complete_ledger()
            mutate(ledger)
            with self.assertRaises(InvalidEvidence):
                assess(ledger)
        for value in (-1, 0.0, "0", False, [], {}):
            ledger = complete_ledger()
            ledger["days"][0]["hourly_api_points"][0] = value
            with self.assertRaises(InvalidEvidence):
                assess(ledger)

    def test_cli_exit_codes_and_output_do_not_echo_evidence_or_input_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ledger.json"
            for status, code in (("passed", 0), ("failed", 1), ("incomplete", 2)):
                ledger = complete_ledger()
                ledger["mcp"]["evidence"] = "private-mcp-record-do-not-print"
                if status == "failed":
                    ledger["days"][0]["github_writes"] = 1
                elif status == "incomplete":
                    ledger["days"] = []
                path.write_text(json.dumps(ledger), encoding="utf-8")
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/f1_gate.py"), str(path), "--json"],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(json.loads(result.stdout)["data"]["status"], status)
                self.assertNotIn("private-mcp-record", result.stdout + result.stderr)
            for raw in ('{"secret-field":', '{"schema":0,"schema":1}', '[]', 'null'):
                path.write_text(raw, encoding="utf-8")
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(main([str(path), "--json"]), 65)
                self.assertNotIn("secret-field", output.getvalue())
            path.write_bytes(b"\xff")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(path)]), 74)
                self.assertEqual(main([str(path.with_name("absent"))]), 74)

    def test_checked_in_template_is_incomplete(self):
        template = ROOT / "fixtures/f1-live-trial/ledger.template.json"
        self.assertEqual(assess(json.loads(template.read_text()))["data"]["status"], "incomplete")

    def test_missing_trial_identity_cannot_pass_even_with_a_complete_week(self):
        for key, value in (("repository", None), ("supremal_revision", None),
                           ("supremal_revision", "0" * 40)):
            ledger = complete_ledger()
            ledger[key] = value
            self.assertEqual(assess(ledger)["data"]["status"], "incomplete", key)


if __name__ == "__main__":
    unittest.main()
