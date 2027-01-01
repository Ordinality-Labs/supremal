"""Offline assessment of operator-recorded evidence for the ORD-20 live trial.

This checks an evidence ledger, not the authenticity of its assertions. No
network requests, subprocesses, or changes to the trial installation are made.
"""

import argparse
from datetime import date, timedelta
import json
from pathlib import Path
import re


SCHEMA = "supremal.f1-trial.v1"
COUNTS = (
    "trunk_comparisons", "incident_comparisons", "next_step_comparisons",
    "actual_breakages", "missed_breakages", "false_incidents",
    "wrongly_blamed_changes", "github_writes", "checkout_writes",
)
FLAGS = ("service_running_all_day", "comparison_complete")


class InvalidEvidence(ValueError):
    pass


def fields(value, expected, path):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise InvalidEvidence(f"{path}: fields must match the documented format")


def text(value, path):
    if not isinstance(value, str) or not value.strip():
        raise InvalidEvidence(f"{path}: expected nonempty text")


def boolean(value, path):
    if value is not None and type(value) is not bool:
        raise InvalidEvidence(f"{path}: expected a boolean or null")


def count(value, path):
    if value is not None and (type(value) is not int or value < 0):
        raise InvalidEvidence(f"{path}: expected a nonnegative integer or null")


def assess(ledger):
    """Return passed, failed, or incomplete; unknown evidence can never pass."""
    fields(ledger, ("schema", "repository", "supremal_revision", "days",
                    "mcp", "operator", "staged_breakage"), "ledger")
    if ledger["schema"] != SCHEMA:
        raise InvalidEvidence("ledger.schema: unsupported version")
    failures, missing = [], []
    if ledger["repository"] is None:
        missing.append("ledger.repository")
    else:
        text(ledger["repository"], "ledger.repository")
    revision = ledger["supremal_revision"]
    if revision is None or revision == "0" * 40:
        missing.append("ledger.supremal_revision")
    elif not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise InvalidEvidence("ledger.supremal_revision: expected a full Git commit ID")
    if not isinstance(ledger["days"], list) or len(ledger["days"]) > 7:
        raise InvalidEvidence("ledger.days: expected at most seven daily records")

    dates = []
    false_incidents = 0
    actual_breakages = 0
    breakages_known = True
    if len(ledger["days"]) < 7:
        missing.append("seven_days_required")
    for index, day in enumerate(ledger["days"]):
        path = f"days[{index}]"
        fields(day, ("date", "evidence", "hourly_api_points", *FLAGS, *COUNTS), path)
        try:
            parsed_date = date.fromisoformat(day["date"])
            if parsed_date.isoformat() != day["date"]:
                raise ValueError
        except (TypeError, ValueError):
            raise InvalidEvidence(f"{path}.date: expected YYYY-MM-DD") from None
        dates.append(parsed_date)
        if day["evidence"] is None:
            missing.append(f"{path}.evidence")
        else:
            text(day["evidence"], f"{path}.evidence")
        for key in FLAGS:
            boolean(day[key], f"{path}.{key}")
            if day[key] is not True:
                missing.append(f"{path}.{key}")
        for key in COUNTS:
            value = day[key]
            count(value, f"{path}.{key}")
            if value is None:
                missing.append(f"{path}.{key}")
            elif key.endswith("_comparisons") and value == 0:
                missing.append(f"{path}.{key}")
            elif key in ("missed_breakages", "wrongly_blamed_changes",
                         "github_writes", "checkout_writes") and value > 0:
                failures.append(f"{path}.{key}")
        if day["actual_breakages"] is None:
            breakages_known = False
        else:
            actual_breakages += day["actual_breakages"]
            if (day["missed_breakages"] is not None
                    and day["missed_breakages"] > day["actual_breakages"]):
                raise InvalidEvidence(f"{path}: missed breakages exceed actual breakages")
        false_incidents += day["false_incidents"] or 0
        points = day["hourly_api_points"]
        if not isinstance(points, list) or len(points) != 24:
            raise InvalidEvidence(f"{path}.hourly_api_points: expected 24 UTC hourly totals")
        for hour, value in enumerate(points):
            key = f"{path}.hourly_api_points[{hour}]"
            count(value, key)
            if value is None:
                missing.append(key)
            elif value >= 1000:
                failures.append(key)
    if len(set(dates)) != len(dates):
        raise InvalidEvidence("ledger.days: duplicate dates")
    if any(b != a + timedelta(days=1) for a, b in zip(sorted(dates), sorted(dates)[1:])):
        missing.append("consecutive_days_required")
    if false_incidents > 1:
        failures.append("false_incidents_exceed_one")

    mcp = ledger["mcp"]
    fields(mcp, ("agent", "feedback", "evidence"), "mcp")
    operator = ledger["operator"]
    fields(operator, ("name", "keep_running", "reason", "evidence"), "operator")
    boolean(operator["keep_running"], "operator.keep_running")
    if operator["keep_running"] is None:
        missing.append("operator.keep_running")
    for section, value, keys in (
        ("mcp", mcp, ("agent", "feedback", "evidence")),
        ("operator", operator, ("name", "reason", "evidence")),
    ):
        for key in keys:
            if value[key] is None:
                missing.append(f"{section}.{key}")
            else:
                text(value[key], f"{section}.{key}")

    staged = ledger["staged_breakage"]
    if staged is not None:
        fields(staged, ("detected", "wrongly_blamed_changes", "evidence"), "staged_breakage")
        boolean(staged["detected"], "staged_breakage.detected")
        count(staged["wrongly_blamed_changes"], "staged_breakage.wrongly_blamed_changes")
        if staged["evidence"] is not None:
            text(staged["evidence"], "staged_breakage.evidence")
        if staged["detected"] is False:
            failures.append("staged_breakage_not_detected")
        if (staged["wrongly_blamed_changes"] or 0) > 0:
            failures.append("staged_breakage_wrongly_blamed_changes")
    if breakages_known and actual_breakages == 0:
        if staged is None:
            missing.append("staged_breakage_required")
        else:
            for key, value in staged.items():
                if value is None:
                    missing.append(f"staged_breakage.{key}")

    status = "failed" if failures else "incomplete" if missing else "passed"
    return {
        "schema": SCHEMA, "command": "f1-gate", "ok": status == "passed",
        "data": {"status": status, "days_recorded": len(dates),
                 "failures": failures, "missing": missing,
                 "basis": "operator_recorded_evidence"},
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvidence("duplicate JSON field")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ledger", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        ledger = json.loads(args.ledger.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        result = assess(ledger)
    except (OSError, UnicodeError):
        result = {"ok": False, "error": "cannot read UTF-8 evidence ledger"}
        code = 74
    except (ValueError, RecursionError):
        # Do not echo arbitrary ledger text, JSON keys, or paths into reports.
        result = {"ok": False, "error": "invalid evidence ledger; see docs/f1-live-trial.md"}
        code = 65
    else:
        code = {"passed": 0, "failed": 1, "incomplete": 2}[result["data"]["status"]]
    if args.json:
        print(json.dumps(result, sort_keys=True))
    elif "error" in result:
        print(result["error"])
    else:
        data = result["data"]
        print(f"F1 gate: {data['status']} ({data['days_recorded']}/7 days)")
        for key in ("failures", "missing"):
            for item in data[key]:
                print(f"  {key}: {item}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
