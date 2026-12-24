"""Metadata-only update checks. All network responses are local test fixtures."""

import contextlib
import copy
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from skill_sentry import engines

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("skill_sentry_check_upstreams", ROOT / "scripts" / "check_upstreams.py")
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class UpstreamTests(unittest.TestCase):
    def setUp(self):
        self.manifest = checker.load_manifest(ROOT / "upstreams.json")
        self.entry = self.manifest["upstreams"][0]
        self.single = {**self.manifest, "upstreams": [copy.deepcopy(self.entry)]}

    def fixtures(self, entry=None, latest=None, latest_sha=None, pinned_sha=None):
        entry = entry or self.entry
        latest = latest or entry["tag"]
        base = "https://api.github.com/repos/" + entry["repository"]
        return {
            base + "/commits/" + entry["tag"]: {"sha": pinned_sha or entry["commit"]},
            base + "/releases/latest": {
                "tag_name": latest, "draft": False, "prerelease": False,
                "published_at": "2026-12-22T00:00:00Z", "html_url": "https://untrusted.invalid/ignored",
            },
            **({base + "/commits/" + latest: {"sha": latest_sha or "1" * 40}} if latest != entry["tag"] else {}),
        }

    def test_manifest_requirement_and_adapter_pins_stay_consistent(self):
        pins = {entry["id"]: entry for entry in self.manifest["upstreams"]}
        self.assertEqual(pins["cisco"]["version"], engines.CISCO_PINNED_VERSION)
        self.assertEqual(pins["cisco"]["commit"], engines.CISCO_PINNED_COMMIT)
        self.assertEqual(pins["nvidia"]["version"], engines.NVIDIA_PINNED_VERSION)
        self.assertEqual(pins["nvidia"]["commit"], engines.NVIDIA_PINNED_COMMIT)
        self.assertEqual(pins["nvidia"]["integration"], "planned")
        requirements = [line.strip() for line in (ROOT / "requirements-engines.txt").read_text().splitlines()
                        if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(requirements, [pins["cisco"]["package"] + "==" + pins["cisco"]["version"]])

    def test_same_release_and_commit_is_up_to_date(self):
        fixtures = self.fixtures()
        calls = []

        def fetch(url):
            calls.append(url)
            return fixtures[url]

        result = checker.check_upstreams(self.single, fetch=fetch, checked_at="2026-12-22T00:00:00Z")
        self.assertEqual(result["upstreams"][0]["status"], "up_to_date")
        self.assertFalse(result["review_required"])
        self.assertFalse(result["errors"])
        self.assertEqual(len(calls), 2)

    def test_new_release_requires_review_and_never_mutates_pins(self):
        fixtures = self.fixtures(latest="2.4.0")
        before = copy.deepcopy(self.single)
        result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
        entry = result["upstreams"][0]
        self.assertEqual(entry["status"], "update_available")
        self.assertTrue(result["review_required"])
        self.assertEqual(self.single, before)
        self.assertTrue(entry["latest"]["url"].startswith("https://github.com/cisco-ai-defense/skill-scanner/"))
        self.assertNotIn("untrusted.invalid", json.dumps(result))

    def test_moved_evaluated_tag_is_not_up_to_date(self):
        fixtures = self.fixtures(pinned_sha="2" * 40)
        result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
        self.assertEqual(result["upstreams"][0]["status"], "pin_mismatch")
        self.assertTrue(result["review_required"])

    def test_pin_mismatch_takes_priority_over_new_release(self):
        fixtures = self.fixtures(latest="2.4.0", pinned_sha="2" * 40)
        result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
        self.assertEqual(result["upstreams"][0]["status"], "pin_mismatch")

    def test_older_release_requires_review(self):
        fixtures = self.fixtures(latest="2.3.0")
        result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
        self.assertEqual(result["upstreams"][0]["status"], "review_required")

    def test_draft_prerelease_and_nonsemantic_versions_require_review(self):
        for changes in ({"draft": True}, {"prerelease": True}, {"tag_name": "vNext"}, {"tag_name": "2.4.0-rc.1"}, {"draft": None}):
            with self.subTest(changes=changes):
                fixtures = self.fixtures()
                fixtures["https://api.github.com/repos/" + self.entry["repository"] + "/releases/latest"].update(changes)
                result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
                self.assertEqual(result["upstreams"][0]["status"], "review_required")
                self.assertTrue(result["review_required"])

    def test_one_lookup_failure_does_not_hide_other_upstream(self):
        fixtures = self.fixtures(self.manifest["upstreams"][1])

        def fetch(url):
            if "/cisco-ai-defense/" in url:
                raise checker.UpstreamCheckError("GitHub API returned HTTP 503.")
            return fixtures[url]

        result = checker.check_upstreams(self.manifest, fetch=fetch)
        self.assertEqual([entry["status"] for entry in result["upstreams"]], ["error", "up_to_date"])
        self.assertTrue(result["errors"])
        self.assertTrue(result["review_required"])

    def test_invalid_commit_response_is_error(self):
        fixtures = self.fixtures(pinned_sha="short")
        result = checker.check_upstreams(self.single, fetch=fixtures.__getitem__)
        self.assertEqual(result["upstreams"][0]["status"], "error")
        self.assertTrue(result["errors"])

    def test_malformed_manifest_rejected_before_lookup(self):
        for changes in ({"repository": "../../other"}, {"repository": "https://attacker.invalid/x"},
                        {"commit": "short"}, {"tag": "v3.0.0"}, {"version": "2.3.4; command"},
                        {"integration": "maybe"}):
            with self.subTest(changes=changes):
                manifest = copy.deepcopy(self.single)
                manifest["upstreams"][0].update(changes)
                with self.assertRaises(checker.UpstreamCheckError):
                    checker.validate_manifest(manifest)
        duplicate = copy.deepcopy(self.single)
        duplicate["upstreams"].append(copy.deepcopy(duplicate["upstreams"][0]))
        with self.assertRaises(checker.UpstreamCheckError):
            checker.validate_manifest(duplicate)
        with self.assertRaises(checker.UpstreamCheckError):
            checker.validate_manifest({**self.single, "schema_version": 2})

    def test_json_duplicate_keys_and_oversize_manifest_rejected(self):
        with self.assertRaises(checker.UpstreamCheckError):
            checker._json_loads('{"a": 1, "a": 2}')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            path.write_text(" " * 70_000)
            with self.assertRaises(checker.UpstreamCheckError):
                checker.load_manifest(path)

    def test_api_request_uses_verified_host_and_bounded_response(self):
        with self.assertRaises(checker.UpstreamCheckError):
            checker.fetch_github_json("https://attacker.invalid/repos/x/y", token="test-token")
        opener = mock.Mock()
        opener.open.return_value = io.BytesIO(b'{"sha":"' + b"a" * 40 + b'"}')
        with mock.patch.object(checker.urllib.request, "build_opener", return_value=opener):
            result = checker.fetch_github_json("https://api.github.com/repos/x/y/commits/1.0.0", token="test-token")
        self.assertEqual(result["sha"], "a" * 40)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 15.0)
        opener.open.return_value = io.BytesIO(b"x" * (checker.MAX_RESPONSE_BYTES + 1))
        with mock.patch.object(checker.urllib.request, "build_opener", return_value=opener):
            with self.assertRaises(checker.UpstreamCheckError):
                checker.fetch_github_json("https://api.github.com/repos/x/y/releases/latest")

    def test_redirects_are_not_followed(self):
        with self.assertRaises(checker.UpstreamCheckError):
            checker._NoRedirects().redirect_request(None, None, 302, "", {}, "https://attacker.invalid")

    def test_markdown_has_official_links_and_escapes_untrusted_names(self):
        manifest = copy.deepcopy(self.single)
        manifest["upstreams"][0]["name"] = "Name | [unsafe](url)\n<script>"
        result = checker.check_upstreams(manifest, fetch=self.fixtures().__getitem__)
        rendered = checker.markdown_report(result)
        self.assertIn("\\|", rendered)
        self.assertIn("\\[unsafe\\]", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertIn("https://github.com/cisco-ai-defense/skill-scanner", rendered)

    def test_cli_reports_and_exit_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest = directory / "pins.json"
            manifest.write_text(json.dumps(self.single))
            json_path, markdown_path = directory / "reports" / "report.json", directory / "report.md"
            argv = ["--manifest", str(manifest), "--json", str(json_path), "--markdown", str(markdown_path)]
            fixtures = self.fixtures(latest="2.4.0")
            with mock.patch.object(checker, "fetch_github_json", side_effect=lambda url, **kwargs: fixtures[url]) as fetch:
                with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "not-read-by-default"}):
                    self.assertEqual(checker.main(argv), 0)
                    self.assertEqual(checker.main(argv + ["--fail-on-update"]), 1)
                self.assertTrue(all(call.kwargs.get("token") is None for call in fetch.call_args_list))
            self.assertTrue(json.loads(json_path.read_text())["review_required"])
            self.assertIn("update\\_available", markdown_path.read_text())
            with mock.patch.object(checker, "fetch_github_json", side_effect=checker.UpstreamCheckError("Offline")):
                self.assertEqual(checker.main(argv), 2)
            self.assertTrue(json.loads(json_path.read_text())["errors"])

    def test_cli_cannot_overwrite_manifest_or_share_report_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            manifest = Path(temporary) / "pins.json"
            original = json.dumps(self.single)
            manifest.write_text(original)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(checker.main(["--manifest", str(manifest), "--json", str(manifest)]), 2)
            self.assertEqual(manifest.read_text(), original)


if __name__ == "__main__":
    unittest.main()
