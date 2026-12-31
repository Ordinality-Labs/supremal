import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class SpannerCGConfigTest(unittest.TestCase):
    def test_exclusions_match_in_order(self):
        config = json.loads((ROOT / "spannercg.json").read_text(encoding="utf-8"))
        lines = (ROOT / ".spannercgignore").read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines and lines[0].startswith("#"))
        patterns = [
            line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(config["exclude"], patterns)
        self.assertIn("fixtures/**", config["exclude"])
        self.assertIn("fixtures/**", patterns)

    def test_workflow_targets_supremal_and_uses_pinned_cli(self):
        workflow = self.read_workflow()
        self.assertIn("Ordinality-Labs/supremal", workflow)
        self.assertIn("@google-cloud/spannercg@0.1.19", workflow)

    def test_only_publish_job_can_write_id_tokens(self):
        workflow = self.read_workflow()
        job_headers = list(re.finditer(r"^  ([\w-]+):[^\S\n]*$", workflow, re.MULTILINE))
        grants = list(
            re.finditer(r"^[ \t]*id-token:[ \t]*write[ \t]*(?:#.*)?$", workflow, re.MULTILINE)
        )
        self.assertEqual(len(grants), 1)
        grant = grants[0]
        self.assertRegex(grant.group(), r"^      id-token:")
        enclosing_job = next(
            (header.group(1) for header in reversed(job_headers) if header.start() < grant.start()),
            None,
        )
        self.assertEqual(enclosing_job, "publish")

    @staticmethod
    def read_workflow():
        path = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"
        return path.read_text(encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
