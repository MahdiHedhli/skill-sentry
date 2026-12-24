"""GitHub-only acquisition. Resolve once, then read immutable Git objects."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .core import Limits, ScanSession, safe_member_name


@dataclass(frozen=True)
class GitHubTarget:
    owner: str
    repository: str
    ref: str | None = None
    subpath: str = ""
    single_file: bool = False


def parse_github_url(url: str, ref: str | None = None) -> GitHubTarget:
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("Control characters are not permitted in a GitHub URL.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "github.com" or parsed.query or parsed.fragment:
        raise ValueError("Use an HTTPS github.com repository URL without credentials, query, or fragment.")
    parts = [urllib.parse.unquote(p) for p in parsed.path.strip("/").split("/")]
    if len(parts) < 2:
        raise ValueError("A GitHub owner and repository are required.")
    owner, repository = parts[:2]
    repository = repository.removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repository) or repository in (".", ".."):
        raise ValueError("Invalid GitHub owner or repository.")
    subpath, single = "", False
    if len(parts) > 2:
        if len(parts) < 4 or parts[2] not in ("tree", "blob"):
            raise ValueError("Use a repository, tree, or blob URL.")
        if ref is not None:
            raise ValueError("Use --ref with a repository root URL; tree/blob URLs already select a ref.")
        ref = parts[3]
        single = parts[2] == "blob"
        if len(parts) > 4:
            subpath = safe_member_name("/".join(parts[4:]))
        elif single:
            raise ValueError("A blob URL must select a file.")
    if ref is not None and (not ref or len(ref) > 250 or any(ord(c) < 32 for c in ref) or any(c in ref for c in ("?", "#", "\\", "\x00"))):
        raise ValueError("Invalid revision.")
    return GitHubTarget(owner, repository, ref, subpath, single)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects are disabled", headers, fp)


class GitHubClient:
    def __init__(self, *, max_requests: int = 50, timeout: float = 15.0):
        self.max_requests = max_requests
        self.timeout = timeout
        self.requests = 0
        # Do not inherit proxy configuration or netrc authentication for untrusted acquisition.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def get(self, path: str, max_bytes: int = 4 * 1024 * 1024) -> dict:
        if not path.startswith("/repos/") or "://" in path or any(c in path for c in ("\r", "\n", "\\", "#")):
            raise ValueError("Invalid GitHub API path.")
        if self.requests >= self.max_requests:
            raise RuntimeError("GitHub request budget exhausted.")
        self.requests += 1
        request = urllib.request.Request(
            "https://api.github.com" + path,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "skill-sentry/0.1.0",
                     "X-GitHub-Api-Version": "2022-11-28"},
            method="GET",
        )
        with self.opener.open(request, timeout=self.timeout) as response:
            data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("GitHub response exceeded byte budget.")
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ValueError("Unexpected GitHub response.")
        return value


def _sha(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", value):
        raise ValueError("GitHub did not return an immutable commit or object ID.")
    return value.lower()


def scan_github(url: str, *, ref: str | None = None, limits: Limits | None = None, client=None) -> tuple[ScanSession, dict[str, bytes]]:
    target = parse_github_url(url, ref)
    session = ScanSession({"kind": "github", "url": url, "repository": target.owner + "/" + target.repository,
                           "ref": target.ref, "subpath": target.subpath}, limits)
    api = client or GitHubClient()
    prefix = "/repos/" + target.owner + "/" + target.repository
    blobs: dict[str, bytes] = {}
    try:
        selected_ref = target.ref
        if selected_ref is None:
            selected_ref = api.get(prefix).get("default_branch")
            if not isinstance(selected_ref, str) or not selected_ref:
                raise ValueError("Default branch unavailable.")
        commit = api.get(prefix + "/commits/" + urllib.parse.quote(selected_ref, safe=""))
        commit_sha = _sha(commit.get("sha"))
        tree_sha = _sha(commit["commit"]["tree"]["sha"])
        session.source.update({"ref": selected_ref, "commit": commit_sha})
        tree = api.get(prefix + "/git/trees/" + tree_sha + "?recursive=1", max_bytes=8 * 1024 * 1024)
        if tree.get("truncated") is not False:
            session.gap("TRUNCATED_TREE", "", "GitHub did not provide a complete tree; narrow the URL to a skill or use a local snapshot.")
        entries = tree.get("tree")
        if not isinstance(entries, list):
            raise ValueError("Missing Git tree.")
        selected = []
        for item in entries:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise ValueError("Malformed Git tree entry.")
            path = safe_member_name(item["path"])
            if target.subpath and not (path == target.subpath or path.startswith(target.subpath + "/")):
                continue
            if target.single_file and path != target.subpath:
                continue
            if item.get("type") == "tree":
                continue
            selected.append((path, item))
        if not selected:
            session.gap("EMPTY_SCOPE", target.subpath, "Selected scope contains no available files.")
        if target.single_file:
            session.gap("SINGLE_FILE_SCOPE", target.subpath, "A single-file URL cannot establish complete skill-bundle coverage.")
        for index, (full_path, item) in enumerate(selected):
            path = full_path[len(target.subpath) + 1:] if target.subpath and full_path.startswith(target.subpath + "/") else full_path
            if not session.can_add(path):
                break
            if item.get("type") == "commit" or item.get("mode") == "160000":
                session.uninspected(path, "SUBMODULE_UNINSPECTED", "Submodule contents are not bundled in this Git tree.", kind="submodule")
                continue
            if item.get("mode") == "120000":
                session.uninspected(path, "SYMLINK", "Git symlink was not followed.", kind="symlink")
                continue
            size = item.get("size")
            if item.get("type") != "blob" or item.get("mode") not in ("100644", "100755") or not isinstance(size, int) or size < 0:
                session.uninspected(path, "UNSUPPORTED_GIT_ENTRY", "Git entry has an unsupported type or invalid size.")
                continue
            if size > session.limits.max_file_bytes or session.total_bytes + size > session.limits.max_total_bytes:
                session.uninspected(path, "FILE_SIZE_LIMIT", "Git blob exceeds a scan byte budget.", size=size)
                continue
            try:
                object_sha = _sha(item.get("sha"))
                obj = api.get(prefix + "/git/blobs/" + object_sha, max_bytes=2 * session.limits.max_file_bytes + 4096)
                if obj.get("encoding") != "base64" or not isinstance(obj.get("content"), str):
                    raise ValueError("Unsupported Git blob representation.")
                content = base64.b64decode("".join(obj["content"].split()), validate=True)
                if len(content) != size:
                    raise ValueError("Git blob size mismatch.")
                object_bytes = b"blob " + str(len(content)).encode("ascii") + b"\x00" + content
                if hashlib.sha1(object_bytes, usedforsecurity=False).hexdigest() != object_sha:
                    raise ValueError("Git object contents did not match their identifier.")
                session.add_blob(path, content)
                blobs[path] = content
            except (ValueError, OSError, RuntimeError, KeyError, urllib.error.URLError, http.client.HTTPException) as exc:
                session.uninspected(path, "ACQUISITION_FAILED", f"Git blob unavailable or invalid ({type(exc).__name__}).", size=size)
                if getattr(api, "requests", 0) >= getattr(api, "max_requests", 50):
                    for remaining_path, remaining_item in selected[index + 1:]:
                        relative = remaining_path[len(target.subpath) + 1:] if target.subpath and remaining_path.startswith(target.subpath + "/") else remaining_path
                        if not session.can_add(relative):
                            break
                        session.uninspected(relative, "REQUEST_LIMIT", "GitHub request budget exhausted.", size=remaining_item.get("size", 0))
                    break
    except (ValueError, OSError, RuntimeError, KeyError, TypeError, urllib.error.URLError, http.client.HTTPException) as exc:
        session.gap("ACQUISITION_FAILED", "", f"Repository acquisition did not finish ({type(exc).__name__}).")
    return session, blobs
