"""Independent regressions for security boundaries, using inert local fixtures.

No fixture executes target code, installs a target package, or contacts a network.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import os
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from skill_sentry.acquisition import parse_github_url, scan_github
from skill_sentry.cli import _text_report, main
from skill_sentry.core import Limits, ScanSession, scan_path


BENIGN = b"Ordinary documentation.\n"
MARKER = b"PRESET_GRAMMAR\n"


def zip_bytes(entries):
    """Build an archive from (name, bytes, optional Unix file type) records."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, payload, mode in entries:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            default_mode = stat.S_IFDIR | 0o755 if name.endswith("/") else stat.S_IFREG | 0o600
            info.external_attr = (default_mode if mode is None else mode) << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def tar_bytes(entries):
    """Build an uncompressed archive from (name, type, bytes) records."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mode = 0o600
            info.size = len(payload) if kind == tarfile.REGTYPE else 0
            archive.addfile(info, io.BytesIO(payload) if kind == tarfile.REGTYPE else None)
    return buffer.getvalue()


def inspect_archive(name, data, limits=None):
    session = ScanSession(limits=limits)
    session.add_blob(name, data)
    return session.report()


class SecurityReviewTests(unittest.TestCase):
    def assert_incomplete(self, report):
        self.assertEqual(report["status"], "incomplete")
        self.assertNotEqual(report["verdict"], "no-baseline-findings")
        self.assertTrue(report["gaps"])

    def test_target_ignored_and_hidden_dependencies_remain_in_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".gitignore").write_text("node_modules/\nvendor/\n.hidden/\n.git/\n")
            paths = [
                "node_modules/example/index.js",
                "vendor/helper.py",
                ".hidden/helper.js",
                ".git/helper.js",
            ]
            for relative in paths:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(MARKER)
            report = scan_path(root).report()
            inventoried = {entry["path"] for entry in report["inventory"]}
            matched = {finding["path"] for finding in report["findings"]}
            for relative in paths:
                with self.subTest(path=relative):
                    self.assertIn(relative, inventoried)
                    self.assertIn(relative, matched)

    def test_zip_file_directory_conflicts_are_incomplete(self):
        cases = [
            [("a/", b"", None), ("a", BENIGN, None)],
            [("a", BENIGN, None), ("a/", b"", None)],
            [("a", BENIGN, None), ("a/b.txt", BENIGN, None)],
            [("a/b.txt", BENIGN, None), ("a", BENIGN, None)],
        ]
        for entries in cases:
            with self.subTest(names=[entry[0] for entry in entries]):
                self.assert_incomplete(inspect_archive("sample.zip", zip_bytes(entries)))

    def test_tar_file_directory_conflicts_are_incomplete(self):
        cases = [
            [("a/", tarfile.DIRTYPE, b""), ("a", tarfile.REGTYPE, BENIGN)],
            [("a", tarfile.REGTYPE, BENIGN), ("a/", tarfile.DIRTYPE, b"")],
            [("a", tarfile.REGTYPE, BENIGN), ("a/b.txt", tarfile.REGTYPE, BENIGN)],
            [("a/b.txt", tarfile.REGTYPE, BENIGN), ("a", tarfile.REGTYPE, BENIGN)],
        ]
        for entries in cases:
            with self.subTest(names=[entry[0] for entry in entries]):
                self.assert_incomplete(inspect_archive("sample.tar", tar_bytes(entries)))

    def test_duplicate_directory_members_cannot_disappear_from_validation(self):
        zip_entries = [("a/", b"", None), ("a/", b"", None), ("readme.txt", BENIGN, None)]
        tar_entries = [("a/", tarfile.DIRTYPE, b""), ("a/", tarfile.DIRTYPE, b""),
                       ("readme.txt", tarfile.REGTYPE, BENIGN)]
        with mock.patch("warnings.warn"):
            zipped = zip_bytes(zip_entries)
        self.assert_incomplete(inspect_archive("sample.zip", zipped))
        self.assert_incomplete(inspect_archive("sample.tar", tar_bytes(tar_entries)))

    def test_archive_names_colliding_by_case_or_unicode_are_incomplete(self):
        for first, second in [("A.py", "a.py"), ("caf\u00e9.py", "cafe\u0301.py")]:
            with self.subTest(first=first, second=second):
                data = zip_bytes([(first, BENIGN, None), (second, BENIGN, None)])
                self.assert_incomplete(inspect_archive("sample.zip", data))

    def test_zip_unix_special_modes_are_not_plain_text_files(self):
        for mode in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK):
            with self.subTest(mode=mode):
                data = zip_bytes([("special", b"", mode | 0o600), ("readme.txt", BENIGN, None)])
                report = inspect_archive("sample.zip", data)
                self.assert_incomplete(report)
                special = [entry for entry in report["inventory"] if entry["path"].endswith("!/special")]
                self.assertTrue(special)
                self.assertTrue(all(entry["status"] == "uninspected" for entry in special))

    def test_tar_directories_consume_the_entry_budget(self):
        data = tar_bytes([
            ("one/", tarfile.DIRTYPE, b""),
            ("two/", tarfile.DIRTYPE, b""),
            ("three/", tarfile.DIRTYPE, b""),
            ("readme.txt", tarfile.REGTYPE, BENIGN),
        ])
        report = inspect_archive("sample.tar", data, Limits(max_archive_entries=2))
        self.assert_incomplete(report)
        self.assertTrue(any("ENTRY_LIMIT" in gap["code"] for gap in report["gaps"]))

    def test_corrupt_deflate_is_an_incomplete_report_not_an_exception(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("readme.txt", BENIGN)
        data = bytearray(buffer.getvalue())
        name_length, extra_length = struct.unpack_from("<HH", data, 26)
        compressed_start = 30 + name_length + extra_length
        # The reserved DEFLATE block type is a parser-error fixture, not code.
        data[compressed_start] = 0x07
        self.assert_incomplete(inspect_archive("sample.zip", bytes(data)))

    def test_terminal_evidence_cannot_inject_controls_or_fake_report_lines(self):
        session = ScanSession()
        session.add_blob("prefix\x1b[2J\r\nFORGED RESULT.txt", MARKER)
        rendered = _text_report(session.report())
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\r", rendered)
        self.assertNotIn("\nFORGED RESULT", rendered)
        self.assertIn("SS006", rendered)

    def _run_cli(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                return main(argv)
            except SystemExit as error:
                return error.code

    def test_rejected_output_inside_target_is_never_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "readme.txt").write_bytes(BENIGN)
            output = root / "report.json"
            code = self._run_cli(["scan", str(root), "--format", "json", "--output", str(output)])
            self.assertEqual(code, 2)
            self.assertFalse(output.exists())

    def test_output_parent_alias_into_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            target = parent / "target"
            target.mkdir()
            (target / "readme.txt").write_bytes(BENIGN)
            alias = parent / "outside-looking-name"
            try:
                alias.symlink_to(target, target_is_directory=True)
            except (NotImplementedError, OSError):
                self.skipTest("This platform cannot create the symlink fixture.")
            code = self._run_cli(["scan", str(target), "--output", str(alias / "report.json")])
            self.assertEqual(code, 2)
            self.assertFalse((target / "report.json").exists())

    def test_incomplete_http_response_becomes_acquisition_gap(self):
        client = mock.Mock()
        client.get.side_effect = http.client.IncompleteRead(b"partial", 32)
        session, blobs = scan_github("https://github.com/example/repository", client=client)
        self.assertFalse(blobs)
        report = session.report()
        self.assert_incomplete(report)
        self.assertTrue(any(gap["code"] == "ACQUISITION_FAILED" for gap in report["gaps"]))

    def test_url_control_characters_are_rejected_before_normalization(self):
        for url in (
            "https://git\nhub.com/example/repository",
            "https://github.com/example/repository\t",
            "\x01https://github.com/example/repository",
        ):
            with self.subTest(url=repr(url)):
                with self.assertRaises(ValueError):
                    parse_github_url(url)

    def test_source_urls_cannot_select_other_origins_or_escape_subpaths(self):
        for url in (
            "http://github.com/example/repository",
            "https://github.com.evil.example/example/repository",
            "https://github.com@127.0.0.1/example/repository",
            "https://github.com/example/repository?token=secret",
            "https://github.com/example/repository/tree/main/%2e%2e/private",
            "file:///etc/passwd",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    parse_github_url(url)

    def test_github_acquisition_uses_immutable_objects_and_includes_dependencies(self):
        commit_sha, tree_sha = "a" * 40, "b" * 40
        files = {
            "SKILL.md": BENIGN,
            ".gitignore": b"node_modules/\n.hidden/\n",
            "node_modules/example/index.js": MARKER,
            ".hidden/helper.js": MARKER,
        }
        prefix = "/repos/example/repository"
        responses = {
            prefix: {"default_branch": "main"},
            prefix + "/commits/main": {"sha": commit_sha, "commit": {"tree": {"sha": tree_sha}}},
        }
        entries = []
        for path, data in files.items():
            git_object = b"blob " + str(len(data)).encode("ascii") + b"\x00" + data
            object_sha = hashlib.sha1(git_object, usedforsecurity=False).hexdigest()
            entries.append({"path": path, "type": "blob", "mode": "100644", "size": len(data), "sha": object_sha})
            responses[prefix + "/git/blobs/" + object_sha] = {
                "encoding": "base64", "content": base64.b64encode(data).decode("ascii"),
            }
        responses[prefix + "/git/trees/" + tree_sha + "?recursive=1"] = {"truncated": False, "tree": entries}

        class Client:
            def __init__(self):
                self.paths = []
                self.requests = 0
                self.max_requests = 50

            def get(self, path, **_):
                self.paths.append(path)
                self.requests += 1
                return responses[path]

        client = Client()
        session, blobs = scan_github("https://github.com/example/repository", client=client)
        report = session.report()
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["source"]["commit"], commit_sha)
        self.assertEqual(set(blobs), set(files))
        matched = {finding["path"] for finding in report["findings"]}
        self.assertIn("node_modules/example/index.js", matched)
        self.assertIn(".hidden/helper.js", matched)
        self.assertEqual(client.paths[0:3], [prefix, prefix + "/commits/main",
                                            prefix + "/git/trees/" + tree_sha + "?recursive=1"])
        self.assertTrue(all(path.startswith(prefix + "/git/blobs/") for path in client.paths[3:]))

    def test_symlink_target_is_not_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            target = parent / "target"
            target.mkdir()
            outside = parent / "outside.txt"
            outside.write_bytes(MARKER)
            try:
                (target / "helper.js").symlink_to(outside)
            except (NotImplementedError, OSError):
                self.skipTest("This platform cannot create the symlink fixture.")
            report = scan_path(target).report()
            self.assert_incomplete(report)
            self.assertFalse(report["findings"])
            self.assertNotIn("outside.txt", {entry["path"] for entry in report["inventory"]})

    def test_standalone_archive_does_not_require_directory_descriptors(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "bundle.zip"
            archive.write_bytes(zip_bytes([("helper.txt", MARKER, None)]))
            real_open = os.open

            def unsupported_directory_open(path, flags, mode=0o777, *, dir_fd=None):
                if dir_fd is not None:
                    raise NotImplementedError("Directory-relative opens unavailable on simulated platform")
                if Path(path).is_dir():
                    raise PermissionError("Directory descriptors unavailable on simulated platform")
                return real_open(path, flags, mode)

            with mock.patch("skill_sentry.core.os.supports_dir_fd", set()), \
                 mock.patch("skill_sentry.core.os.open", side_effect=unsupported_directory_open):
                report = scan_path(archive).report()
            self.assertEqual(report["status"], "complete")
            self.assertTrue(any(finding["rule_id"] == "SS006" for finding in report["findings"]))
            self.assertTrue(any(entry["path"].endswith("helper.txt") for entry in report["inventory"]))

    def test_local_directory_depth_limit_retains_a_gap(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            deeper = target / "one" / "two" / "three"
            deeper.mkdir(parents=True)
            (target / "SKILL.md").write_bytes(BENIGN)
            (deeper / "helper.txt").write_bytes(MARKER)
            report = scan_path(target, limits=Limits(max_directory_depth=2)).report()
            self.assert_incomplete(report)
            self.assertTrue(any(gap["code"] == "DIRECTORY_DEPTH_LIMIT" for gap in report["gaps"]))
            self.assertFalse(report["findings"])
            self.assertNotIn("one/two/three/helper.txt", {entry["path"] for entry in report["inventory"]})


if __name__ == "__main__":
    unittest.main()
