"""Tests for Supremal release packaging and Homebrew formula rendering."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts import render_homebrew_formula

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_PATH = REPO_ROOT / "packaging" / "homebrew" / "supremal.rb.tmpl"
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"

UNIX_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
)
WINDOWS_TARGETS = (
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
)


class RenderHomebrewFormulaTest(unittest.TestCase):
    def test_dry_run_release_bundle_and_ruby_syntax_check(self) -> None:
        tag = "v0.1.0"
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            dist.mkdir()
            license_path = REPO_ROOT / "LICENSE"

            archive_names: list[str] = []
            for target in UNIX_TARGETS:
                archive = dist / f"sup-{tag}-{target}.tar.gz"
                bin_stub = Path(tmp) / f"sup-{target}"
                bin_stub.write_bytes(f"stub-{target}\n".encode("utf-8"))
                with tarfile.open(archive, "w:gz") as tf:
                    tf.add(bin_stub, arcname="sup")
                    tf.add(license_path, arcname="LICENSE")
                archive_names.append(archive.name)

            for target in WINDOWS_TARGETS:
                archive = dist / f"sup-{tag}-{target}.zip"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("sup.exe", f"stub-{target}\n")
                    zf.write(license_path, arcname="LICENSE")
                archive_names.append(archive.name)

            checksum_lines = []
            for name in sorted(archive_names):
                digest = hashlib.sha256((dist / name).read_bytes()).hexdigest()
                checksum_lines.append(f"{digest}  {name}")
            checksums_path = dist / "SHA256SUMS"
            checksums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

            if shutil.which("sha256sum"):
                subprocess.run(
                    ["sha256sum", "-c", "SHA256SUMS"],
                    cwd=dist,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            out_formula = dist / "supremal.rb"
            rc = render_homebrew_formula.main(
                [
                    "--version",
                    tag,
                    "--checksums",
                    str(checksums_path),
                    "--repo",
                    "Ordinality-Labs/supremal",
                    "--template",
                    str(TEMPLATE_PATH),
                    "--out",
                    str(out_formula),
                ]
            )
            self.assertEqual(rc, 0)
            rendered = out_formula.read_text(encoding="utf-8")
            self.assertIn("class Supremal < Formula", rendered)
            self.assertIn('version "0.1.0"', rendered)
            self.assertIn('bin.install "sup"', rendered)
            self.assertNotIn("__", rendered)

            if shutil.which("ruby"):
                res = subprocess.run(
                    ["ruby", "-c", str(out_formula)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertIn("Syntax OK", res.stdout)

    def test_rejects_invalid_tag_and_missing_checksum(self) -> None:
        template_text = TEMPLATE_PATH.read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            render_homebrew_formula.render_formula(
                tag="0.1.0",
                repo="Ordinality-Labs/supremal",
                checksums={},
                template_text=template_text,
            )
        with self.assertRaises(ValueError):
            render_homebrew_formula.render_formula(
                tag="v0.1.0",
                repo="Ordinality-Labs/supremal",
                checksums={},
                template_text=template_text,
            )

    def test_release_workflow_covers_all_six_targets_attestation_and_homebrew(self) -> None:
        workflow = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
        for target in UNIX_TARGETS + WINDOWS_TARGETS:
            self.assertIn(target, workflow)
        self.assertIn("SHA256SUMS", workflow)
        self.assertIn("actions/attest-build-provenance", workflow)
        self.assertIn("scripts/render-homebrew-formula.py", workflow)
        self.assertIn("packaging/homebrew/supremal.rb.tmpl", workflow)
        self.assertIn("ruby -c dist/supremal.rb", workflow)


if __name__ == "__main__":
    unittest.main()
