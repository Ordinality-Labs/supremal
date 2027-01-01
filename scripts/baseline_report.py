#!/usr/bin/env python3
"""Compute the time-to-verified-landing baseline report for any date range.

Works offline against recorded event fixtures (e.g., fixtures/ordinality-2026-12-28)
and supports optional date filtering (--from / --to) and versioned JSON output
(--json, schema ordinality.forge.v1).
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from math import ceil
from pathlib import Path
from statistics import median
from typing import Any

# Support running both as `python scripts/baseline_report.py` and as a module.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.replay_check import (
    BAD,
    REQUIRED,
    WINDOW,
    ReplayClock,
    inside,
    join,
    length,
    percent,
    read_events,
)

SCHEMA = "ordinality.forge.v1"
COMMAND = "baseline-report"
D2_TARGET_MEDIAN_MINUTES = 60.0
D2_TARGET_LANDINGS_PER_DAY = 80.0


def parse_iso_utc(value: str, *, end_of_day: bool = False) -> int:
    """Parse an ISO-8601 date (YYYY-MM-DD) or datetime into UTC epoch seconds."""
    text = value.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        suffix = "T23:59:59+00:00" if end_of_day else "T00:00:00+00:00"
        return int(datetime.fromisoformat(text + suffix).timestamp())
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.astimezone(timezone.utc).timestamp())


def fmt_utc(ts: int | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def stats_minutes(seconds: list[int | float]) -> dict[str, Any]:
    if not seconds:
        return {"count": 0, "median_minutes": None, "p90_minutes": None, "max_minutes": None}
    ordered = sorted(seconds)
    p90_idx = ceil(0.9 * len(ordered)) - 1
    return {
        "count": len(ordered),
        "median_minutes": round(median(ordered) / 60.0, 1),
        "p90_minutes": round(ordered[p90_idx] / 60.0, 1),
        "max_minutes": round(ordered[-1] / 60.0, 1),
    }


def _first_green(pr: dict[str, Any], stop_cap: int) -> int | None:
    """Return timestamp when all required checks first passed on any revision."""
    revisions: dict[int, int] = pr["revisions"]
    required = set(REQUIRED)
    for index, start in sorted(revisions.items()):
        stop = min(stop_cap, revisions.get(index + 1, stop_cap))
        checks = sorted(
            (
                check
                for check in pr["checks"][index]
                if check["name"] in required and check["completed_at"] <= stop
            ),
            key=lambda check: check["completed_at"],
        )
        latest: dict[str, str] = {}
        for i, check in enumerate(checks):
            done = check["completed_at"]
            latest[check["name"]] = check["conclusion"]
            if i + 1 < len(checks) and checks[i + 1]["completed_at"] == done:
                continue
            if done >= start and all(latest.get(name) == "SUCCESS" for name in REQUIRED):
                return done
    return None


def _build_trunk_spans(
    main_events: list[tuple[int, dict[str, Any]]],
    linux_gate: dict[str, str],
    window_end: int,
) -> tuple[list[list[int]], list[list[int]], list[list[int]]]:
    if not main_events:
        return [], [], []
    ratchet_spans: list[list[int]] = []
    for i, (at, event) in enumerate(main_events):
        if event["ratchet_broken"]:
            stop = main_events[i + 1][0] if i + 1 < len(main_events) else window_end
            stop = max(stop, at)
            if ratchet_spans and ratchet_spans[-1][1] == at:
                ratchet_spans[-1][1] = stop
            else:
                ratchet_spans.append([at, stop])
    gate_points = [
        (at, linux_gate.get(event["oid"]))
        for at, event in main_events
        if linux_gate.get(event["oid"]) in ("SUCCESS", "FAILURE")
    ]
    red_spans: list[list[int]] = [
        [at, max(at, gate_points[i + 1][0] if i + 1 < len(gate_points) else window_end)]
        for i, (at, verdict) in enumerate(gate_points)
        if verdict == "FAILURE"
    ]
    either_spans = join(ratchet_spans + red_spans)
    return ratchet_spans, red_spans, either_spans


def _first_verified_after(
    pr_number: int,
    landed_at: int,
    main_events: list[tuple[int, dict[str, Any]]],
    linux_gate: dict[str, str],
    *,
    require_linux_gate_success: bool,
) -> int | None:
    """Return when the PR's merge commit or a later main commit passes."""
    for at, event in main_events:
        if at < landed_at and event.get("landing_pr") != pr_number:
            continue
        if event["ratchet_broken"]:
            continue
        if require_linux_gate_success:
            if linux_gate.get(event["oid"]) != "SUCCESS":
                continue
        return max(at, landed_at)
    return None


def compute_baseline_report(
    events: Any,
    *,
    from_ts: int | None = None,
    to_ts: int | None = None,
    source: str = str(WINDOW),
    refreshes=(),
) -> dict[str, Any]:
    """Build the structured baseline report from an ordered event iterable."""
    main_events: list[tuple[int, dict[str, Any]]] = []
    linux_gate: dict[str, str] = {}
    batches: dict[int, dict[str, Any]] = {}
    prs: dict[int, dict[str, Any]] = {}
    conflicts_by_pr: dict[int, list[int]] = defaultdict(list)
    reviews_seen = 0
    first_recorded_ts: int | None = None
    last_recorded_ts: int | None = None

    for event in ReplayClock(events):
        at = event["timestamp_ms"] // 1000
        if first_recorded_ts is None:
            first_recorded_ts = at
        last_recorded_ts = at
        if to_ts is not None and at > to_ts and event["kind"] != "linux_gate_snapshot":
            continue
        kind = event["kind"]
        if kind == "main":
            main_events.append((at, event))
        elif kind == "linux_gate_snapshot":
            linux_gate = event["verdicts"]
        elif kind == "batch_opened":
            batches[event["number"]] = {
                "opened": at,
                "members": event["members"],
                "checks": [],
                "source_order": event.get("source_order", 0),
            }
        elif kind == "batch_check":
            batch = batches.get(event["number"])
            if batch is not None:
                batch["checks"].append((at, event))
        elif kind == "pr_opened":
            prs[event["number"]] = {
                "number": event["number"],
                "opened": at,
                "landed": None,
                "closed": None,
                "revisions": {},
                "checks": defaultdict(list),
            }
        elif kind == "revision":
            pr = prs.get(event["number"])
            if pr is not None:
                pr["revisions"][event["index"]] = event["committed_at"]
        elif kind == "pr_check":
            pr = prs.get(event["number"])
            if pr is not None:
                pr["checks"][event["index"]].append(event)
        elif kind == "pr_landed":
            pr = prs.get(event["number"])
            if pr is not None:
                pr["landed"] = at
        elif kind == "pr_closed":
            pr = prs.get(event["number"])
            if pr is not None:
                pr["closed"] = at
        elif kind == "conflict_replay":
            conflicts_by_pr[event["number"]].append(event.get("reported_at", at))
        elif kind == "pr_review":
            reviews_seen += 1
        elif kind in ("landing_replay", "pairwise_conflict"):
            # Rehearsal annotations are not PR lifecycle/check observations.
            # They share the recorded stream but cannot establish a landing,
            # first-green timestamp, or failed check for this baseline.
            pass
        else:
            raise ValueError(f"unexpected event kind: {kind}")

    if (
        first_recorded_ts is None
        or last_recorded_ts is None
        or (not prs and not main_events)
        or (from_ts is not None and from_ts > last_recorded_ts)
        or (to_ts is not None and to_ts < first_recorded_ts)
    ):
        raise ValueError("no events found in the selected range")

    effective_end = min(to_ts, last_recorded_ts) if to_ts is not None else last_recorded_ts
    effective_start = (
        max(from_ts, first_recorded_ts)
        if from_ts is not None
        else (main_events[0][0] if main_events else min(p["opened"] for p in prs.values()))
    )
    if effective_start > effective_end:
        raise ValueError("no events found in the selected range")

    ratchet_spans, red_spans, either_spans = _build_trunk_spans(
        main_events, linux_gate, effective_end
    )

    # Index queue batches by member PR number.
    batches_by_pr: dict[int, list[dict[str, Any]]] = defaultdict(list)
    ran_batches: list[dict[str, Any]] = []
    failed_batch_ids: set[int] = set()
    for batch_num, batch in batches.items():
        for member in batch["members"]:
            batches_by_pr[member].append(batch)
        if from_ts is not None and batch["opened"] < from_ts:
            continue
        if to_ts is not None and batch["opened"] > to_ts:
            continue
        if batch["checks"]:
            ran_batches.append(batch)
            if any(c["conclusion"] in BAD for _, c in batch["checks"]):
                failed_batch_ids.add(batch_num)

    landed_records: list[dict[str, Any]] = []
    open_records: list[dict[str, Any]] = []
    closed_unmerged_records: list[dict[str, Any]] = []

    pub_to_merge: list[int] = []
    pub_to_ratchet_verified: list[int] = []
    pub_to_strict_verified: list[int] = []
    green_to_merge: list[int] = []
    green_to_ratchet_verified: list[int] = []

    broken_ratchet_after_green: list[int] = []
    broken_either_after_green: list[int] = []
    broken_ratchet_total: list[int] = []
    broken_either_total: list[int] = []
    queue_wall_seconds: list[int] = []
    batch_ci_wall_seconds: list[int] = []
    batch_ci_job_seconds: list[int] = []
    repair_seconds: list[int] = []

    unverified_ratchet_count = 0
    unverified_strict_count = 0

    for pr in prs.values():
        if pr["landed"] is not None:
            landed_at = pr["landed"]
            if from_ts is not None and landed_at < from_ts:
                continue
            if to_ts is not None and landed_at > to_ts:
                continue

            opened_at = pr["opened"]
            first_green = _first_green(pr, landed_at)
            ratchet_verified = _first_verified_after(
                pr["number"], landed_at, main_events, linux_gate, require_linux_gate_success=False
            )
            strict_verified = _first_verified_after(
                pr["number"], landed_at, main_events, linux_gate, require_linux_gate_success=True
            )

            pub_to_merge.append(max(0, landed_at - opened_at))
            if ratchet_verified is not None:
                pub_to_ratchet_verified.append(max(0, ratchet_verified - opened_at))
            else:
                unverified_ratchet_count += 1
            if strict_verified is not None:
                pub_to_strict_verified.append(max(0, strict_verified - opened_at))
            else:
                unverified_strict_count += 1

            end_for_total = ratchet_verified if ratchet_verified is not None else landed_at
            broken_ratchet_total.append(inside(ratchet_spans, opened_at, end_for_total))
            broken_either_total.append(inside(either_spans, opened_at, end_for_total))

            if first_green is not None:
                green_to_merge.append(max(0, landed_at - first_green))
                if ratchet_verified is not None:
                    green_to_ratchet_verified.append(max(0, ratchet_verified - first_green))
                broken_ratchet_after_green.append(inside(ratchet_spans, first_green, landed_at))
                broken_either_after_green.append(inside(either_spans, first_green, landed_at))

            # Queueing & CI from batches that included this PR.
            pr_batch_spans: list[list[int]] = []
            pr_ci_spans: list[list[int]] = []
            pr_ci_jobs = 0
            for batch in batches_by_pr.get(pr["number"], []):
                if not batch["checks"]:
                    continue
                end_b = max(
                    (c.get("completed_at") or t for t, c in batch["checks"]),
                    default=batch["opened"],
                )
                pr_batch_spans.append([batch["opened"], max(batch["opened"], end_b)])
                for _, check in batch["checks"]:
                    started = check.get("started_at")
                    completed = check.get("completed_at")
                    if (
                        started is not None
                        and completed is not None
                        and completed >= started
                        and check["conclusion"] != "SKIPPED"
                        and not check["name"].startswith("Mergify")
                    ):
                        pr_ci_spans.append([started, completed])
                        pr_ci_jobs += completed - started
            queue_wall_seconds.append(length(join(pr_batch_spans)))
            batch_ci_wall_seconds.append(length(join(pr_ci_spans)))
            batch_ci_job_seconds.append(pr_ci_jobs)

            # Repair span: from earliest conflict report (or first green) to last revision.
            rev_times = sorted(pr["revisions"].values())
            if len(rev_times) > 1:
                anchors = [t for t in conflicts_by_pr.get(pr["number"], []) if opened_at <= t <= landed_at]
                if first_green is not None:
                    anchors.append(first_green)
                if anchors:
                    repair_start = min(anchors)
                    repair_end = max(rev_times[-1], repair_start)
                    repair_seconds.append(min(repair_end, landed_at) - repair_start)
                else:
                    repair_seconds.append(0)
            else:
                repair_seconds.append(0)

            landed_records.append(
                {
                    "number": pr["number"],
                    "opened_at": fmt_utc(opened_at),
                    "first_green_at": fmt_utc(first_green),
                    "landed_at": fmt_utc(landed_at),
                    "ratchet_verified_at": fmt_utc(ratchet_verified),
                    "strict_verified_at": fmt_utc(strict_verified),
                    "attempts": len(batches_by_pr.get(pr["number"], [])),
                }
            )
        elif pr["closed"] is not None:
            closed_at = pr["closed"]
            if from_ts is not None and closed_at < from_ts:
                continue
            if to_ts is not None and closed_at > to_ts:
                continue
            closed_unmerged_records.append(
                {
                    "number": pr["number"],
                    "opened_at": fmt_utc(pr["opened"]),
                    "closed_at": fmt_utc(closed_at),
                    "age_seconds": max(0, closed_at - pr["opened"]),
                }
            )
        else:
            if to_ts is not None and pr["opened"] > to_ts:
                continue
            open_records.append(
                {
                    "number": pr["number"],
                    "opened_at": fmt_utc(pr["opened"]),
                    "age_seconds": max(0, effective_end - pr["opened"]),
                }
            )

    # Landings per day calculations.
    range_seconds = max(1, effective_end - effective_start)
    range_days = range_seconds / 86400.0
    landed_timestamps = sorted(
        prs[r["number"]]["landed"] for r in landed_records if prs[r["number"]]["landed"] is not None
    )
    landing_span_days = (
        max(1, landed_timestamps[-1] - landed_timestamps[0]) / 86400.0
        if len(landed_timestamps) >= 2
        else range_days
    )
    landings_per_day_window = round(len(landed_records) / range_days, 1)
    landings_per_day_span = round(len(landed_records) / landing_span_days, 1)

    total_green_to_merge = sum(green_to_merge)
    green_stats = stats_minutes(green_to_merge)
    d2_median_ok = (
        green_stats["median_minutes"] is not None
        and green_stats["median_minutes"] < D2_TARGET_MEDIAN_MINUTES
    )
    d2_volume_ok = landings_per_day_window >= D2_TARGET_LANDINGS_PER_DAY

    main_in_range = [
        (at, ev)
        for at, ev in main_events
        if (from_ts is None or at >= from_ts) and (to_ts is None or at <= to_ts)
    ]
    main_start = max(effective_start, main_events[0][0]) if main_events else effective_start
    main_end = (
        effective_end if from_ts is not None or to_ts is not None or not main_events
        else main_events[-1][0]
    )
    main_span = max(1, main_end - main_start)

    recorded_refreshes = []
    for row in refreshes:
        at = int(row["at"])
        if effective_start <= at <= effective_end:
            recorded_refreshes.append(dict(row, at=at, number=int(row["number"])))
    refresh_reasons = {}
    for row in recorded_refreshes:
        reason = row["reason"]
        refresh_reasons[reason] = refresh_reasons.get(reason, 0) + 1
    unnecessary = [row for row in recorded_refreshes if row["reason"] == "clean_text_merge"]

    window_data: dict[str, Any] = {
        "from": fmt_utc(effective_start),
        "to": fmt_utc(effective_end),
        "days": round(range_days, 2),
        "main_commits": len(main_in_range),
        "main_span_hours": round(main_span / 3600.0, 1),
    }
    if from_ts is not None:
        window_data["requested_from"] = fmt_utc(from_ts)
    if to_ts is not None:
        window_data["requested_to"] = fmt_utc(to_ts)

    data = {
        "branch_refreshes": {
            "recorded_made": len(recorded_refreshes),
            "recorded_made_by_rehearsal_result": refresh_reasons,
            "would_avoid": len(unnecessary),
            "unnecessary_recorded_refreshes": unnecessary,
            "limits": "Counts observed merges from first-parent main into recorded PR heads, not all pushes. "
                      "A clean text rehearsal would have avoided the refresh; a conflict does not establish "
                      "queue proximity or incident state. Commit time stands in for push time.",
        },
        "source": source,
        "window": window_data,
        "volume": {
            "landed_prs": len(landed_records),
            "landings_per_day_window": landings_per_day_window,
            "landings_per_day_active_span": landings_per_day_span,
            "active_landing_span_days": round(landing_span_days, 2),
            "queue_batches": len(ran_batches),
            "failed_queue_batches": len(failed_batch_ids),
            "failed_batch_percent": percent(len(failed_batch_ids), len(ran_batches)) if ran_batches else None,
        },
        "trunk": {
            "ratchet_broken_percent": percent(inside(ratchet_spans, main_start, main_end), main_span),
            "linux_gate_red_percent": percent(inside(red_spans, main_start, main_end), main_span),
            "either_broken_percent": percent(inside(either_spans, main_start, main_end), main_span),
            "broken_but_not_red_hours": round(
                (inside(either_spans, main_start, main_end) - inside(red_spans, main_start, main_end)) / 3600.0,
                1,
            ),
        },
        "time_to_verified_landing": {
            "publication_to_merge": stats_minutes(pub_to_merge),
            "publication_to_ratchet_verified": stats_minutes(pub_to_ratchet_verified),
            "publication_to_strict_verified": stats_minutes(pub_to_strict_verified),
            "first_green_to_merge": green_stats,
            "first_green_to_ratchet_verified": stats_minutes(green_to_ratchet_verified),
            "unverified_at_end_ratchet": unverified_ratchet_count,
            "unverified_at_end_strict": unverified_strict_count,
        },
        "breakdown": {
            "broken_trunk_ratchet_total": stats_minutes(broken_ratchet_total),
            "broken_trunk_either_total": stats_minutes(broken_either_total),
            "broken_trunk_ratchet_after_green": stats_minutes(broken_ratchet_after_green),
            "broken_trunk_either_after_green": stats_minutes(broken_either_after_green),
            "broken_trunk_ratchet_share_of_green_to_merge_percent": (
                percent(sum(broken_ratchet_after_green), total_green_to_merge)
                if total_green_to_merge
                else None
            ),
            "broken_trunk_either_share_of_green_to_merge_percent": (
                percent(sum(broken_either_after_green), total_green_to_merge)
                if total_green_to_merge
                else None
            ),
            "queue_wall_time": stats_minutes(queue_wall_seconds),
            "batch_ci_wall_time": stats_minutes(batch_ci_wall_seconds),
            "batch_ci_job_time": stats_minutes(batch_ci_job_seconds),
            "repair_post_anchor": stats_minutes(repair_seconds),
            "review": (
                {"status": "measured", "events": reviews_seen}
                if reviews_seen
                else {
                    "status": "not_measured",
                    "reason": "No review events are present in this dataset.",
                }
            ),
        },
        "unmerged": {
            "open": {
                "count": len(open_records),
                "age": stats_minutes([r["age_seconds"] for r in open_records]),
            },
            "closed_unmerged": {
                "count": len(closed_unmerged_records),
                "age": stats_minutes([r["age_seconds"] for r in closed_unmerged_records]),
            },
            "note": (
                None
                if (open_records or closed_unmerged_records)
                else "No open or closed-unmerged PR events are present in this dataset (recorded fixture covers merged PRs only)."
            ),
        },
        "d2_evaluation": {
            "target_median_green_to_merge_minutes": D2_TARGET_MEDIAN_MINUTES,
            "target_landings_per_day": D2_TARGET_LANDINGS_PER_DAY,
            "measured_median_green_to_merge_minutes": green_stats["median_minutes"],
            "measured_landings_per_day_window": landings_per_day_window,
            "meets_time_target": d2_median_ok,
            "meets_volume_target": d2_volume_ok,
            "meets_d2": d2_median_ok and d2_volume_ok,
        },
        "design_section_19_baselines": [
            {"metric": "Landing to verdict (fast check)", "budget_p95": "60s", "status": "measured_externally", "value": "Ratchet ~0.6s (Evidence)"},
            {"metric": "Trunk breaks to incident open", "budget_p95": "2m", "status": "not_measured", "value": None},
            {"metric": "next --json for 200 changes", "budget_p95": "200ms", "status": "not_built", "value": None},
            {"metric": "Rehearse 1 new head vs 200 others", "budget_p95": "2s", "status": "measured_externally", "value": "~0.3s at 666 pairs/s (Evidence)"},
            {"metric": "Full rehearsal of 200 heads", "budget_p95": "45s", "status": "measured_externally", "value": "~30s estimated at 666 pairs/s (Evidence)"},
            {"metric": "GitHub API use", "budget_p95": "1,000 pts/hr", "status": "estimated", "value": "~480 pts/hr (Design §10)"},
            {"metric": "Web app / diff / memory / store / hosting / restore", "budget_p95": "varies", "status": "not_built", "value": None},
        ],
        "limits": [
            "Recorded fixture covers 200 merged PRs only; open and closed-unmerged PRs are not in events.jsonl.gz.",
            "Review timing is not measured because review events are not recorded in the fixture.",
            "PR-level check started_at timestamps are absent; CI time is reported from queue batch checks only.",
            "Commit timestamps stand in for push times.",
            "Strict verified landing requires both ratchet_broken=false and linux_gate=SUCCESS; missing gate verdicts stay unverified.",
            "Time overlapping a broken trunk indicates when waiting happened, not a proven causal saving.",
        ],
    }

    return {
        "schema": SCHEMA,
        "command": COMMAND,
        "ok": True,
        "data": data,
    }


def _fmt_stat(stat: dict[str, Any]) -> str:
    if not stat or stat["count"] == 0:
        return "n=0"
    return f"median {stat['median_minutes']}m, p90 {stat['p90_minutes']}m, max {stat['max_minutes']}m (n={stat['count']})"


def render_text(envelope: dict[str, Any]) -> str:
    d = envelope["data"]
    w = d["window"]
    v = d["volume"]
    t = d["trunk"]
    ttvl = d["time_to_verified_landing"]
    b = d["breakdown"]
    u = d["unmerged"]
    d2 = d["d2_evaluation"]
    refreshes = d["branch_refreshes"]

    lines = [
        f"Baseline Report: Time to Verified Landing ({d['source']})",
        f"Window: {w['from']} -> {w['to']} ({w['days']} days, {w['main_commits']} main commits)",
        "",
        "Branch Refreshes",
        f"  Recorded merges from main: {refreshes['recorded_made']}",
        f"  Rehearsal results: {', '.join(f'{reason}={count}' for reason, count in refreshes['recorded_made_by_rehearsal_result'].items()) or 'none'}",
        f"  Would avoid: {refreshes['would_avoid']}",
        f"  {refreshes['limits']}",
        *[f"  Unnecessary: PR #{row['number']} at {row['refresh']} ({row['reason']})"
          for row in refreshes["unnecessary_recorded_refreshes"]],
        "",
        "Volume & Queue",
        f"  Landed PRs: {v['landed_prs']}",
        f"  Landings/day (window): {v['landings_per_day_window']} (active span {v['active_landing_span_days']}d: {v['landings_per_day_active_span']}/day)",
        f"  Queue batches: {v['queue_batches']} ({v['failed_queue_batches']} failed, {v['failed_batch_percent']}%)",
        f"  Trunk broken: ratchet {t['ratchet_broken_percent']}%, linux-gate red {t['linux_gate_red_percent']}%, either {t['either_broken_percent']}% ({t['broken_but_not_red_hours']}h broken while gate not red)",
        "",
        "Time to Verified Landing",
        f"  Publication -> merge:              {_fmt_stat(ttvl['publication_to_merge'])}",
        f"  Publication -> ratchet verified:   {_fmt_stat(ttvl['publication_to_ratchet_verified'])} (unverified at end: {ttvl['unverified_at_end_ratchet']})",
        f"  Publication -> strict verified:    {_fmt_stat(ttvl['publication_to_strict_verified'])} (unverified at end: {ttvl['unverified_at_end_strict']})",
        f"  First green -> merge (D2):         {_fmt_stat(ttvl['first_green_to_merge'])}",
        f"  First green -> ratchet verified:   {_fmt_stat(ttvl['first_green_to_ratchet_verified'])}",
        "",
        "Time Breakdown",
        f"  Broken trunk (ratchet, total):     {_fmt_stat(b['broken_trunk_ratchet_total'])}",
        f"  Broken trunk (either, total):      {_fmt_stat(b['broken_trunk_either_total'])}",
        f"  Broken trunk (ratchet, >green):    {_fmt_stat(b['broken_trunk_ratchet_after_green'])} ({b['broken_trunk_ratchet_share_of_green_to_merge_percent']}% of green->merge)",
        f"  Broken trunk (either, >green):     {_fmt_stat(b['broken_trunk_either_after_green'])} ({b['broken_trunk_either_share_of_green_to_merge_percent']}% of green->merge)",
        f"  Queue wall time (batches):         {_fmt_stat(b['queue_wall_time'])}",
        f"  Batch CI wall time:                {_fmt_stat(b['batch_ci_wall_time'])}",
        f"  Batch CI job time:                 {_fmt_stat(b['batch_ci_job_time'])}",
        f"  Repair (post-anchor revisions):    {_fmt_stat(b['repair_post_anchor'])}",
        (
            f"  Review:                            {b['review']['events']} events"
            if b["review"]["status"] == "measured"
            else f"  Review:                            not measured ({b['review']['reason']})"
        ),
        "",
        "Open & Closed Unmerged PRs",
        f"  Open:            {u['open']['count']} ({_fmt_stat(u['open']['age'])})",
        f"  Closed unmerged: {u['closed_unmerged']['count']} ({_fmt_stat(u['closed_unmerged']['age'])})",
    ]
    if u["note"]:
        lines.append(f"  Note: {u['note']}")

    lines.extend([
        "",
        "D2 Target Check",
        f"  Target: median < {d2['target_median_green_to_merge_minutes']}m green->merge at >= {d2['target_landings_per_day']} landings/day",
        f"  Actual: median {d2['measured_median_green_to_merge_minutes']}m at {d2['measured_landings_per_day_window']} landings/day -> {'PASS' if d2['meets_d2'] else 'FAIL'}",
        "",
        "Limits",
    ])
    for limit in d["limits"]:
        lines.append(f"  - {limit}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=WINDOW, help="fixture directory containing events.jsonl.gz")
    parser.add_argument("--from", dest="from_date", help="start UTC date or ISO-8601 timestamp (inclusive)")
    parser.add_argument("--to", dest="to_date", help="end UTC date or ISO-8601 timestamp (inclusive)")
    parser.add_argument("--json", action="store_true", help="emit versioned JSON (ordinality.forge.v1)")
    args = parser.parse_args(argv)

    from_ts = parse_iso_utc(args.from_date, end_of_day=False) if args.from_date else None
    to_ts = parse_iso_utc(args.to_date, end_of_day=True) if args.to_date else None
    if from_ts is not None and to_ts is not None and from_ts > to_ts:
        parser.error("--from must be earlier than or equal to --to")

    refresh_path = args.directory / "refreshes.csv"
    refreshes = []
    if refresh_path.is_file():
        with refresh_path.open(encoding="utf-8", newline="") as stream:
            refreshes = list(csv.DictReader(stream))
    envelope = compute_baseline_report(
        read_events(args.directory),
        from_ts=from_ts,
        to_ts=to_ts,
        source=str(args.directory),
        refreshes=refreshes,
    )
    if args.json:
        print(json.dumps(envelope, indent=2))
    else:
        print(render_text(envelope))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
