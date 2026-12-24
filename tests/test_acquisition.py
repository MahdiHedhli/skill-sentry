import base64
import hashlib
import unittest

from skill_sentry.acquisition import GitHubClient, parse_github_url, scan_github


class FakeGitHub:
    def __init__(self, *, truncated=False, blob=b"PRESET_GRAMMAR", corrupt=False, extra=None):
        self.blob = blob
        self.sha = hashlib.sha1(b"blob " + str(len(blob)).encode() + b"\x00" + blob, usedforsecurity=False).hexdigest()
        self.truncated = truncated
        self.corrupt = corrupt
        self.extra = extra or []
        self.calls = []

    def get(self, path, max_bytes=None):
        self.calls.append(path)
        if path == "/repos/test/skill":
            return {"default_branch": "main"}
        if "/commits/" in path:
            return {"sha": "1" * 40, "commit": {"tree": {"sha": "2" * 40}}}
        if "/git/trees/" in path:
            return {"truncated": self.truncated, "tree": [
                {"path": "node_modules/p/index.js", "type": "blob", "mode": "100644", "size": len(self.blob), "sha": self.sha},
            ] + self.extra}
        if "/git/blobs/" in path:
            data = b"wrong" if self.corrupt else self.blob
            return {"encoding": "base64", "content": base64.b64encode(data).decode()}
        raise AssertionError(path)


class AcquisitionTests(unittest.TestCase):
    def test_strict_host_allowlist(self):
        invalid = ["http://github.com/a/b", "https://github.com.evil.test/a/b", "https://x@github.com/a/b",
                   "https://127.0.0.1/a/b", "file:///etc/passwd", "https://github.com:443/a/b",
                   "https://github.com/a/b?token=x", "https://github.com/a/b#x"]
        for url in invalid:
            with self.subTest(url=url), self.assertRaises(ValueError):
                parse_github_url(url)

    def test_tree_scope(self):
        parsed = parse_github_url("https://github.com/test/skill/tree/main/skills/one")
        self.assertEqual(parsed.subpath, "skills/one")
        self.assertEqual(parsed.ref, "main")

    def test_ref_slash_with_root_supported(self):
        self.assertEqual(parse_github_url("https://github.com/test/skill", "feature/safe").ref, "feature/safe")

    def test_immutable_commit_and_vendor_bytes(self):
        fake = FakeGitHub()
        session, blobs = scan_github("https://github.com/test/skill", client=fake)
        report = session.report()
        self.assertEqual(report["source"]["commit"], "1" * 40)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["verdict"], "block")
        self.assertIn("node_modules/p/index.js", blobs)
        self.assertIn("/repos/test/skill/git/trees/" + "2" * 40 + "?recursive=1", fake.calls)

    def test_truncated_tree_incomplete(self):
        session, _ = scan_github("https://github.com/test/skill", client=FakeGitHub(truncated=True))
        self.assertEqual(session.report()["status"], "incomplete")

    def test_wrong_blob_identity_rejected(self):
        session, blobs = scan_github("https://github.com/test/skill", client=FakeGitHub(corrupt=True))
        self.assertEqual(session.report()["status"], "incomplete")
        self.assertFalse(blobs)

    def test_submodule_is_not_silently_ignored(self):
        fake = FakeGitHub(extra=[{"path": "vendor/external", "type": "commit", "mode": "160000", "sha": "3" * 40}])
        session, _ = scan_github("https://github.com/test/skill", client=fake)
        self.assertTrue(any(g["code"] == "SUBMODULE_UNINSPECTED" for g in session.report()["gaps"]))

    def test_request_budget(self):
        client = GitHubClient(max_requests=0)
        with self.assertRaises(RuntimeError):
            client.get("/repos/test/skill")


if __name__ == "__main__":
    unittest.main()
