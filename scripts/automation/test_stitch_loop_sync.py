import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import stitch_loop_sync as sync


class StitchLoopSyncTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        payload = {"git": {"head": "1" * 40}}
        for target, value in (
            ("build_snapshot", payload),
            ("check_binding", None),
        ):
            mock = patch.object(sync.snapshot, target, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def run_sync(self, *flags, env=None):
        telemetry = self.root / "telemetry.json"
        summary = self.root / "summary.md"
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = sync.main([
                "--repo-root", str(self.root), "--telemetry-out", str(telemetry),
                "--step-summary", str(summary), *flags,
            ], {} if env is None else env)
        return result, output.getvalue(), telemetry.read_text(), summary.read_text()

    def test_cli_dry_run_invokes_create_and_strips_credentials(self):
        response = subprocess.CompletedProcess([], 0, '{"success":true,"data":{"dryRun":true}}', "")
        with patch.object(sync, "stitch_command", return_value=["stitch"]), \
             patch.object(sync.subprocess, "run", return_value=response) as run:
            result, _, telemetry, _ = self.run_sync(
                "--context-id", "existing", "--snapshot-out", str(self.root / "snapshot.json"),
                env={"STITCH_API_KEY": "secret-key", "SPANNERCG_ACCESS_TOKEN": "graph-token"},
            )
        self.assertEqual(result, 0)
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["stitch", "create", "context"])
        self.assertEqual(command[-1], "--dry-run")
        self.assertEqual(run.call_args.kwargs["env"], {})
        body = json.loads(command[command.index("--json") + 1])
        self.assertEqual(body["dataSource"], "supremal-repo-snapshot")
        self.assertEqual(body["schema"], sync.snapshot.SCHEMA)
        self.assertEqual(body["data"], json.loads((self.root / "snapshot.json").read_text()))
        self.assertFalse(json.loads(telemetry)["published"])

    def test_offline_fallback_and_explicit_missing_cli(self):
        with patch.object(sync, "stitch_command", return_value=None):
            self.assertIn("validated offline", self.run_sync()[1])
            result, output, _, _ = self.run_sync("--stitch-bin", "missing")
        self.assertEqual(result, 1)
        self.assertIn("executable not found", output)

    def test_update_requires_auth_and_edits_when_id_given(self):
        response = subprocess.CompletedProcess([], 0, '{"success":true}', "")
        with patch.object(sync, "stitch_command", return_value=["stitch"]), \
             patch.object(sync.subprocess, "run", return_value=response) as run:
            run.return_value = subprocess.CompletedProcess([], 0, '{"authenticated":false}', "")
            self.assertEqual(self.run_sync("--update")[0], 1)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], ["stitch", "status", "--json"])
            run.return_value = response
            for flags, command in (
                ((), ["create", "context"]),
                (("--context-id", "ctx-1"), ["edit", "context", "ctx-1"]),
            ):
                with self.subTest(command=command):
                    self.assertEqual(self.run_sync("--update", *flags, env={
                        "STITCH_ACCESS_TOKEN": "oauth-secret",
                    })[0], 0)
                    self.assertEqual(run.call_args.args[0][1:1 + len(command)], command)
                    self.assertNotIn("--dry-run", run.call_args.args[0])

    def test_update_accepts_a_signed_in_cli_without_environment_credentials(self):
        signed_in = subprocess.CompletedProcess([], 0, '{"authenticated":true}', "")
        published = subprocess.CompletedProcess([], 0, '{"success":true}', "")
        with patch.object(sync, "stitch_command", return_value=["custom-stitch"]) as resolve, \
             patch.object(sync.subprocess, "run", side_effect=[signed_in, published]) as run:
            self.assertEqual(self.run_sync("--update", "--stitch-bin", "custom-stitch")[0], 0)
        resolve.assert_called_once_with("custom-stitch")
        self.assertEqual(run.call_args_list[0].args[0], ["custom-stitch", "status", "--json"])
        self.assertEqual(run.call_args_list[1].args[0][:3], ["custom-stitch", "create", "context"])

    def test_cli_errors_are_redacted_in_all_outputs(self):
        env = {key: f"test-secret-{n}" for n, key in enumerate(sync.SECRET_KEYS)}
        error = " ".join([*env.values(), "Bearer another-secret"])
        response = subprocess.CompletedProcess([], 2, "", error)
        with patch.object(sync, "stitch_command", return_value=["stitch"]), \
             patch.object(sync.subprocess, "run", return_value=response):
            result, *outputs = self.run_sync("--update", env=env)
        self.assertEqual(result, 1)
        self.assertIn("[REDACTED]", outputs[0])
        for output in outputs:
            for secret in (*env.values(), "another-secret"):
                self.assertNotIn(secret, output)

    def test_workflow_contract(self):
        workflow = (sync.snapshot.ROOT / ".github/workflows/stitch-loop-sync.yml").read_text()
        for text in (
            "branches: [main]", "23 7 * * *", "default: dry-run",
            "stitch-loop-sync-" + "$" + "{{ github.ref }}",
            "cancel-in-progress: true", "contents: read", "id-token: write",
            "GCP_WIF_PROVIDER", "GCP_WIF_SERVICE_ACCOUNT",
            "Manual Stitch update requires the STITCH_API_KEY repository secret.",
            "stitch enable loop", '--step-summary "$GITHUB_STEP_SUMMARY"',
        ):
            with self.subTest(text=text):
                self.assertIn(text, workflow)
        self.assertLess(workflow.index("stitch_snapshot.py check"), workflow.index("id: gate"))
        self.assertLess(workflow.index("id: gate"), workflow.index("google-github-actions/auth@"))
