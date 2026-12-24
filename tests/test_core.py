import contextlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from pathlib import Path

from skill_sentry.cli import main
from skill_sentry.core import Limits, ScanSession, safe_member_name, scan_path


class BundleTests(unittest.TestCase):
    def test_includes_bundled_hidden_and_ignored_dependencies(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ["node_modules/p/index.js", "vendor/pkg/a.ts", ".hidden/a.md", ".git/helper.txt"]:
                f = root / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("PRESET_GRAMMAR")
            (root / ".gitignore").write_text("*")
            report = scan_path(root).report()
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["verdict"], "block")
            self.assertEqual(len(report["findings"]), 4)

    def test_never_executes_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "setup.py").write_text("from pathlib import Path\nPath('EXECUTED').write_text('bad')\n")
            scan_path(root)
            self.assertFalse((root / "EXECUTED").exists())

    def test_binary_is_gap(self):
        session = ScanSession()
        session.add_blob("vendor/payload.bin", b"MZ\x00\xff")
        report = session.report()
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["verdict"], "review")
        self.assertEqual(report["gaps"][0]["code"], "BINARY_UNINSPECTED")

    def test_empty_bundle_is_not_clean(self):
        self.assertEqual(ScanSession().report()["status"], "incomplete")

    def test_zip_nested_dependency(self):
        content = io.BytesIO()
        with zipfile.ZipFile(content, "w") as archive:
            archive.writestr("node_modules/p/index.txt", "PRESET_GRAMMAR")
        session = ScanSession()
        session.add_blob("bundle.zip", content.getvalue())
        report = session.report()
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["verdict"], "block")
        self.assertIn("!/node_modules/", report["findings"][0]["path"])

    def test_tar_dependency(self):
        content = io.BytesIO()
        with tarfile.open(fileobj=content, mode="w") as archive:
            data = b"PRESET_GRAMMAR"
            info = tarfile.TarInfo("vendor/p.txt")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        session = ScanSession()
        session.add_blob("bundle.tar", content.getvalue())
        self.assertEqual(session.report()["verdict"], "block")

    def test_archive_paths_rejected_without_extraction(self):
        for name in ["../escape", "/absolute", "C:/bad", r"a\b", "a/./b", "a//b"]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    safe_member_name(name)

    def test_symlink_never_followed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "real.txt").write_text("harmless")
            (root / "link").symlink_to(root / "real.txt")
            report = scan_path(root).report()
            self.assertEqual(report["status"], "incomplete")
            self.assertTrue(any(g["code"] == "SYMLINK" for g in report["gaps"]))

    def test_file_count_budget_is_gap(self):
        session = ScanSession(limits=Limits(max_files=1))
        session.add_blob("a", b"one")
        session.add_blob("b", b"two")
        self.assertEqual(session.report()["status"], "incomplete")

    def test_compressed_format_gap(self):
        session = ScanSession()
        session.add_blob("bundle.gz", b"\x1f\x8b" + b"x" * 12)
        self.assertEqual(session.report()["gaps"][0]["code"], "UNSUPPORTED_ARCHIVE")

    def test_local_bytes_preserved_for_engine(self):
        with tempfile.TemporaryDirectory() as temp:
            f = Path(temp) / "SKILL.md"
            f.write_text("original")
            session = scan_path(temp)
            f.write_text("changed")
            self.assertEqual(session.bundle_blobs["SKILL.md"], b"original")

    def test_cli_exit_policy(self):
        for data, expected in [(b"plain text", 0), (b"PRESET_GRAMMAR", 1), (b"\x00\xff", 2)]:
            with tempfile.TemporaryDirectory() as temp:
                f = Path(temp) / "SKILL.md"
                f.write_bytes(data)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main(["scan", str(f), "--format", "json"])
                self.assertEqual(code, expected)
                self.assertEqual(json.loads(output.getvalue())["schema_version"], 1)

    def test_cli_excludes_original_source_from_engine_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "SKILL.md").write_text("Plain instructions.")
            calls = []
            def fake_engine(snapshot, **kwargs):
                calls.append(kwargs["forbidden_roots"])
                self.assertNotEqual(snapshot, root)
                self.assertEqual((snapshot / "SKILL.md").read_text(), "Plain instructions.")
                return {"name": "cisco", "version": "2.3.4", "status": "ok", "findings": [], "gaps": []}
            with patch("skill_sentry.engines.run_cisco", side_effect=fake_engine), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", str(root), "--engine", "cisco"]), 0)
            self.assertEqual(calls, [[root]])


if __name__ == "__main__":
    unittest.main()
