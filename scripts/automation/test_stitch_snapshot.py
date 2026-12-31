import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.automation import stitch_snapshot as snapshot


class StitchSnapshotTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
        self.write("crates/core/Cargo.toml", '[package]\nname = "example-core"\n')
        self.write(".stitch.json", json.dumps({"workspace": snapshot.WORKSPACE}))
        self.write("spannercg.json", '{"exclude":["fixtures/**"]}')
        self.write(".spannercgignore", "# Fixture exclusions\nfixtures/**\n")
        for name in snapshot.DOCS:
            self.write(name, "# Fixture\n")

    def write(self, name, contents):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")
        return path

    def cli(self, *args):
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = snapshot.main([*args, "--repo-root", str(self.root)])
        return code, output.getvalue(), errors.getvalue()

    def test_check_passes_and_rejects_binding_exclusion_and_doc_errors(self):
        self.assertEqual(self.cli("check")[0], 0)
        for path, invalid in (
            (".stitch.json", "{}"), (".spannercgignore", ""), ("docs/design.md", " \n"),
        ):
            with self.subTest(path=path):
                original = (self.root / path).read_text()
                self.write(path, invalid)
                self.assertEqual(self.cli("check")[0], 1)
                self.write(path, original)

    def test_workspace_map_uses_manifests_without_subprocesses(self):
        with patch.object(snapshot.subprocess, "check_output", side_effect=AssertionError):
            code, output, _ = self.cli("workspace-map", "--compact")
        self.assertEqual(code, 0)
        self.assertEqual(len(output.splitlines()), 1)
        self.assertEqual(json.loads(output), {
            "schema": "supremal.workspace-map.v1",
            "members": [{"name": "example-core", "path": "crates/core"}],
        })
        self.write("Cargo.toml", "[workspace]\nmembers = []")
        self.assertEqual(self.cli("workspace-map")[0], 1)

    def test_build_validate_and_doc_drift(self):
        state = {"branch": "main", "head": "1" * 40, "recent_commits": [], "dirty_count": 0}
        graph = self.write("graph.json", '{"repo":{"status":"ready"}}')
        destination = self.root / "snapshot.json"
        with patch.object(snapshot, "git_state", return_value=state) as git:
            self.assertEqual(self.cli("build")[0], 1)
            self.assertEqual(self.cli("build", "--allow-missing-spannercg")[0], 0)
            code, _, _ = self.cli("build", "--spannercg-json", str(graph), "--compact",
                                  "--recent-commits", "0", "--output", str(destination))
            self.assertEqual(code, 0)
            git.assert_called_with(self.root, 0)
            state["dirty_count"] = 1
            self.assertEqual(self.cli("build", "--allow-missing-spannercg")[0], 1)
        self.assertEqual(self.cli("validate", str(destination))[0], 0)
        self.write("docs/design.md", "changed")
        self.assertIn("hashes have drifted", self.cli("validate", str(destination))[2])
        self.write("snapshot.json", "{}")
        self.assertEqual(self.cli("validate", str(destination))[0], 1)
