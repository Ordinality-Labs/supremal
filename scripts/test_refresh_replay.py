import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from scripts.refresh_replay import collect


def _git(repo: Path, *args: str, ts: int | None = None, check: bool = True) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if ts is not None:
        stamp = f"@{ts} +0000"
        env["GIT_AUTHOR_DATE"] = stamp
        env["GIT_COMMITTER_DATE"] = stamp
    env.setdefault("GIT_AUTHOR_NAME", "Test User")
    env.setdefault("GIT_AUTHOR_EMAIL", "test@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Test User")
    env.setdefault("GIT_COMMITTER_EMAIL", "test@example.com")
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", *args],
        env=env,
        capture_output=True,
        text=True,
        check=check,
    )


def _head(repo: Path) -> str:
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _commit_file(repo: Path, name: str, content: str, message: str, ts: int) -> str:
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", message, ts=ts)
    return _head(repo)


def _init_repo(repo: Path) -> str:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    return _commit_file(repo, "shared.txt", "base\n", "initial main", ts=1000)


class RefreshReplayTests(unittest.TestCase):
    def test_rehearses_against_merged_base_under_clock_skew(self):
        with tempfile.TemporaryDirectory(prefix="sup-refresh-test-") as tmp:
            repo = Path(tmp)
            m0 = _init_repo(repo)

            # Main advances with clock skew: m1 has ts=2000 (clean wrt PR #1),
            # m2 has earlier ts=1500 (conflicts with PR #1 on shared.txt).
            m1 = _commit_file(repo, "other.txt", "m1\n", "main m1", ts=2000)
            m2 = _commit_file(repo, "shared.txt", "main-m2\n", "main m2", ts=1500)

            # PR #1 branches from m0, modifies shared.txt, then refreshes by merging m2
            # at ts=2000 (same second as m1, and after m2).
            _git(repo, "checkout", "-b", "pr-1", m0)
            pr1_head = _commit_file(repo, "shared.txt", "pr1\n", "pr1 change", ts=1200)
            merge_proc = _git(repo, "merge", "--no-ff", "--no-commit", m2, ts=2000, check=False)
            self.assertNotEqual(merge_proc.returncode, 0)
            (repo / "shared.txt").write_text("resolved\n", encoding="utf-8")
            _git(repo, "add", "shared.txt")
            _git(repo, "commit", "-m", "merge m2 into pr1", ts=2000)
            pr1_refresh = _head(repo)

            # PR #2 branches from m0, modifies an unrelated file, and merges m1
            # in the exact same second as m1 (ts=2000).
            _git(repo, "checkout", "-b", "pr-2", m0)
            pr2_head = _commit_file(repo, "clean.txt", "pr2\n", "pr2 change", ts=1200)
            _git(repo, "merge", "--no-ff", "-m", "merge m1 into pr2", m1, ts=2000)
            pr2_refresh = _head(repo)

            # Land both PRs on main so both refreshes are reachable from pin.
            _git(repo, "checkout", "main")
            _git(repo, "merge", "--no-ff", "-m", "land pr1", "pr-1", ts=2100)
            _git(repo, "merge", "--no-ff", "-m", "land pr2", "pr-2", ts=2200)
            pin = _head(repo)

            events = [
                {"kind": "main", "timestamp_ms": 1000 * 1000, "oid": m0},
                {"kind": "revision", "number": 1, "oid": pr1_refresh},
                {"kind": "revision", "number": 2, "oid": pr2_refresh},
            ]

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rows = collect(repo, events, pin=pin)

            self.assertEqual(len(rows), 2)
            by_pr = {row["number"]: row for row in rows}
            self.assertEqual(by_pr[1], {
                "number": 1,
                "refresh": pr1_refresh,
                "at": 2000,
                "head_before": pr1_head,
                "trunk": m2,
                "reason": "merge_conflict",
            })
            self.assertEqual(by_pr[2], {
                "number": 2,
                "refresh": pr2_refresh,
                "at": 2000,
                "head_before": pr2_head,
                "trunk": m1,
                "reason": "clean_text_merge",
            })

    def test_deduplicates_revision_pairs(self):
        with tempfile.TemporaryDirectory(prefix="sup-refresh-test-") as tmp:
            repo = Path(tmp)
            m0 = _init_repo(repo)
            m1 = _commit_file(repo, "other.txt", "m1\n", "main m1", ts=1100)

            _git(repo, "checkout", "-b", "pr-10", m0)
            pr_head = _commit_file(repo, "feature.txt", "v1\n", "pr10 change", ts=1200)
            _git(repo, "merge", "--no-ff", "-m", "merge main", m1, ts=1300)
            refresh_oid = _head(repo)

            _git(repo, "checkout", "main")
            _git(repo, "merge", "--no-ff", "-m", "land pr10", "pr-10", ts=1400)
            pin = _head(repo)

            events = [
                {"kind": "main", "timestamp_ms": 1000 * 1000, "oid": m0},
                {"kind": "revision", "number": 10, "oid": refresh_oid},
                {"kind": "revision", "number": 10, "oid": refresh_oid},
            ]

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rows = collect(repo, events, pin=pin)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["number"], 10)
            self.assertEqual(rows[0]["refresh"], refresh_oid)
            self.assertEqual(rows[0]["head_before"], pr_head)
            self.assertEqual(rows[0]["trunk"], m1)
            self.assertEqual(rows[0]["reason"], "clean_text_merge")

    def test_excludes_non_merge_revisions_and_reports_coverage_to_stderr(self):
        with tempfile.TemporaryDirectory(prefix="sup-refresh-test-") as tmp:
            repo = Path(tmp)
            m0 = _init_repo(repo)
            m1 = _commit_file(repo, "other.txt", "m1\n", "main m1", ts=1100)

            # 1. Valid 2-parent merge refresh (included).
            _git(repo, "checkout", "-b", "pr-valid", m0)
            _commit_file(repo, "valid.txt", "v1\n", "valid change", ts=1150)
            _git(repo, "merge", "--no-ff", "-m", "merge main", m1, ts=1200)
            valid_refresh = _head(repo)

            # 2. Rebase refresh (1-parent commit on top of m1, reachable after landing).
            _git(repo, "checkout", "-b", "pr-rebase", m1)
            rebased_oid = _commit_file(repo, "rebased.txt", "r1\n", "rebased change", ts=1210)

            # 3. Squash-merged PR (original branch commit is not reachable from main).
            _git(repo, "checkout", "-b", "pr-squash", m0)
            squash_orig_oid = _commit_file(repo, "squash.txt", "s1\n", "squash change", ts=1220)

            # 4. Unmerged PR (branch never merged to main).
            _git(repo, "checkout", "-b", "pr-unmerged", m0)
            unmerged_oid = _commit_file(repo, "unmerged.txt", "u1\n", "unmerged change", ts=1230)

            # 5. Octopus merge (3 parents, reachable from main).
            _git(repo, "checkout", "-b", "side-a", m0)
            _commit_file(repo, "side_a.txt", "a\n", "side a", ts=1160)
            _git(repo, "checkout", "-b", "side-b", m0)
            _commit_file(repo, "side_b.txt", "b\n", "side b", ts=1170)
            _git(repo, "checkout", "-b", "pr-octopus", m0)
            _commit_file(repo, "oct.txt", "o\n", "oct base", ts=1180)
            _git(repo, "merge", "--no-ff", "-m", "octopus merge", "side-a", "side-b", ts=1240)
            octopus_oid = _head(repo)

            # Land valid, rebased, octopus, and squashed PRs on main.
            _git(repo, "checkout", "main")
            _git(repo, "merge", "--no-ff", "-m", "land valid", "pr-valid", ts=1300)
            _git(repo, "merge", "--no-ff", "-m", "land rebase", "pr-rebase", ts=1310)
            _git(repo, "merge", "--no-ff", "-m", "land octopus", "pr-octopus", ts=1320)
            _git(repo, "merge", "--squash", "pr-squash", ts=1330)
            _git(repo, "commit", "-m", "squash land", ts=1330)
            pin = _head(repo)

            events = [
                {"kind": "main", "timestamp_ms": 1000 * 1000, "oid": m0},
                {"kind": "revision", "number": 1, "oid": valid_refresh},
                {"kind": "revision", "number": 2, "oid": rebased_oid},
                {"kind": "revision", "number": 3, "oid": squash_orig_oid},
                {"kind": "revision", "number": 4, "oid": unmerged_oid},
                {"kind": "revision", "number": 5, "oid": octopus_oid},
            ]

            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rows = collect(repo, events, pin=pin)

            self.assertEqual([row["number"] for row in rows], [1])
            note = stderr.getvalue()
            self.assertIn("skipped 4 revision(s)", note)
            self.assertIn("rebase refreshes", note)
            self.assertIn("squash-merged PRs", note)
            self.assertIn("unmerged PRs", note)

    def test_non_0_1_merge_tree_exit_maps_to_rehearsal_unavailable(self):
        with tempfile.TemporaryDirectory(prefix="sup-refresh-test-") as tmp:
            repo = Path(tmp)
            m0 = _init_repo(repo)
            m1 = _commit_file(repo, "other.txt", "m1\n", "main m1", ts=1100)

            _git(repo, "checkout", "-b", "pr-err", m0)
            _commit_file(repo, "f.txt", "v1\n", "change", ts=1150)
            _git(repo, "merge", "--no-ff", "-m", "merge main", m1, ts=1200)
            refresh_oid = _head(repo)

            _git(repo, "checkout", "main")
            _git(repo, "merge", "--no-ff", "-m", "land", "pr-err", ts=1300)
            pin = _head(repo)

            events = [
                {"kind": "main", "timestamp_ms": 1000 * 1000, "oid": m0},
                {"kind": "revision", "number": 9, "oid": refresh_oid},
            ]

            real_run = subprocess.run

            def fake_run(cmd, *args, **kwargs):
                if "merge-tree" in cmd:
                    return subprocess.CompletedProcess(cmd, returncode=128, stdout=b"", stderr=b"missing object")
                return real_run(cmd, *args, **kwargs)

            stderr = io.StringIO()
            with patch("scripts.refresh_replay.subprocess.run", side_effect=fake_run), redirect_stderr(stderr):
                rows = collect(repo, events, pin=pin)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["reason"], "rehearsal_unavailable")


if __name__ == "__main__":
    unittest.main()
