#!/usr/bin/env python3
"""Compare evaluated scanner pins with official GitHub release metadata.

This script reads metadata and writes review reports.  It never downloads or
executes release assets, changes pins, installs packages, or merges updates.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
MAX_MANIFEST_BYTES = 65_536
MAX_RESPONSE_BYTES = 2_000_000
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_STABLE_VERSION = re.compile(r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


class UpstreamCheckError(ValueError):
    """Invalid manifest or untrustworthy metadata response."""


def _json_loads(text: str):
    def no_constants(value: str):
        raise UpstreamCheckError("Non-finite JSON value in metadata.")

    def no_duplicates(pairs):
        output = {}
        for key, value in pairs:
            if key in output:
                raise UpstreamCheckError("Duplicate JSON object key in metadata.")
            output[key] = value
        return output

    return json.loads(text, parse_constant=no_constants, object_pairs_hook=no_duplicates)


def version_tuple(value: str) -> tuple[int, int, int] | None:
    match = _STABLE_VERSION.fullmatch(value) if isinstance(value, str) else None
    return tuple(map(int, match.groups())) if match else None


def validate_manifest(manifest: object) -> dict:
    if not isinstance(manifest, dict) or type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1:
        raise UpstreamCheckError("Expected manifest schema_version 1.")
    upstreams = manifest.get("upstreams")
    if not isinstance(upstreams, list) or not 1 <= len(upstreams) <= 20:
        raise UpstreamCheckError("The manifest must contain between 1 and 20 upstreams.")
    try:
        dt.date.fromisoformat(manifest["reviewed_on"])
    except (KeyError, TypeError, ValueError):
        raise UpstreamCheckError("reviewed_on must be an ISO calendar date.") from None
    identifiers = set()
    for entry in upstreams:
        if not isinstance(entry, dict):
            raise UpstreamCheckError("Each upstream must be a JSON object.")
        for key in ("id", "name", "repository", "version", "tag", "commit", "package", "license", "integration"):
            if not isinstance(entry.get(key), str) or not 1 <= len(entry[key]) <= 200:
                raise UpstreamCheckError(f"Each upstream needs a bounded string {key}.")
        if not _ID.fullmatch(entry["id"]) or entry["id"] in identifiers:
            raise UpstreamCheckError("Upstream IDs must be unique lowercase identifiers.")
        identifiers.add(entry["id"])
        repository = entry["repository"]
        if not _REPOSITORY.fullmatch(repository) or any(part in {".", ".."} for part in repository.split("/")):
            raise UpstreamCheckError("Repositories must be GitHub owner/name values.")
        version = version_tuple(entry["version"])
        if version is None or entry["version"].startswith("v"):
            raise UpstreamCheckError("Evaluated versions must use stable major.minor.patch notation.")
        if version_tuple(entry["tag"]) != version:
            raise UpstreamCheckError("Evaluated tags must match their stable version, optionally prefixed with v.")
        if not _COMMIT.fullmatch(entry["commit"]):
            raise UpstreamCheckError("Evaluated commits must be full lowercase 40-character Git SHAs.")
        if entry["integration"] not in {"implemented", "planned"}:
            raise UpstreamCheckError("integration must be implemented or planned.")
    return manifest


def load_manifest(path: str | os.PathLike) -> dict:
    with Path(path).open("rb") as stream:
        content = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(content) > MAX_MANIFEST_BYTES:
        raise UpstreamCheckError("The manifest exceeds the 64 KiB limit.")
    try:
        return validate_manifest(_json_loads(content.decode("utf-8")))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise UpstreamCheckError(f"Invalid manifest JSON ({type(exc).__name__}).") from None


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UpstreamCheckError("GitHub API redirects require manual review.")


def fetch_github_json(url: str, *, token: str | None = None, timeout: float = 15.0) -> dict:
    """Only send optional credentials to the fixed official GitHub API host."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "api.github.com" or not parsed.path.startswith("/repos/") or parsed.query or parsed.fragment:
        raise UpstreamCheckError("Only official GitHub repository API URLs are allowed.")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "skill-sentry-upstream-check/1", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers, method="GET")
    # No environment proxy configuration or redirects can reroute a supplied
    # GitHub token. TLS verification is Python's verified default.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirects())
    try:
        with opener.open(request, timeout=timeout) as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise UpstreamCheckError(f"GitHub API returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpstreamCheckError(f"GitHub API request failed ({type(exc).__name__}).") from None
    if len(payload) > MAX_RESPONSE_BYTES:
        raise UpstreamCheckError("GitHub API response exceeded the 2 MB limit.")
    try:
        value = _json_loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise UpstreamCheckError(f"GitHub API returned invalid JSON ({type(exc).__name__}).") from None
    if not isinstance(value, dict):
        raise UpstreamCheckError("GitHub API response must be an object.")
    return value


def _commit(repository: str, tag: str, fetch: Callable[[str], dict]) -> str:
    url = f"https://api.github.com/repos/{repository}/commits/{urllib.parse.quote(tag, safe='')}"
    response = fetch(url)
    value = response.get("sha") if isinstance(response, dict) else None
    if not isinstance(value, str) or not _COMMIT.fullmatch(value):
        raise UpstreamCheckError("GitHub did not return a full commit SHA for a release tag.")
    return value


def check_upstreams(manifest: dict, *, fetch: Callable[[str], dict] = fetch_github_json, checked_at: str | None = None) -> dict:
    """Return review metadata without changing the evaluated manifest."""
    validate_manifest(manifest)
    report = {
        "schema_version": 1,
        "checked_at": checked_at or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "reviewed_on": manifest["reviewed_on"], "review_required": False, "errors": False,
        "upstreams": [],
    }
    for entry in manifest["upstreams"]:
        repository = entry["repository"]
        base = "https://github.com/" + repository
        result = {
            "id": entry["id"], "name": entry["name"], "repository": repository,
            "integration": entry["integration"], "package": entry["package"],
            "evaluated": {"version": entry["version"], "tag": entry["tag"], "commit": entry["commit"],
                          "url": base + "/tree/" + entry["commit"]},
            "latest": None, "status": "error", "review_required": True, "notes": [],
        }
        try:
            pinned_now = _commit(repository, entry["tag"], fetch)
            result["evaluated"]["current_tag_commit"] = pinned_now
            release_url = f"https://api.github.com/repos/{repository}/releases/latest"
            release = fetch(release_url)
            if not isinstance(release, dict):
                raise UpstreamCheckError("Latest release metadata must be an object.")
            tag = release.get("tag_name")
            if not isinstance(tag, str) or not 1 <= len(tag) <= 128:
                raise UpstreamCheckError("Latest release is missing a bounded tag_name.")
            # A stable tag is required before constructing a tag lookup URL.
            latest_version = version_tuple(tag)
            if latest_version is None or release.get("draft") is not False or release.get("prerelease") is not False:
                result["status"] = "review_required"
                result["notes"].append("Latest-release metadata is not an explicitly stable, published semantic version.")
            else:
                latest_commit = pinned_now if tag == entry["tag"] else _commit(repository, tag, fetch)
                result["latest"] = {
                    "version": ".".join(map(str, latest_version)), "tag": tag,
                    "commit": latest_commit, "published_at": release.get("published_at"),
                    "url": base + "/releases/tag/" + urllib.parse.quote(tag, safe=""),
                }
                evaluated_version = version_tuple(entry["version"])
                if latest_version > evaluated_version:
                    result["status"] = "update_available"
                    result["notes"].append("Review the new release, dependency changes, and adapter contract before updating the pin.")
                elif latest_version < evaluated_version:
                    result["status"] = "review_required"
                    result["notes"].append("GitHub's latest release is older than the evaluated pin; inspect release metadata manually.")
                elif latest_commit != entry["commit"]:
                    result["status"] = "pin_mismatch"
                    result["notes"].append("The release for the evaluated version resolves to a different commit.")
                else:
                    result["status"] = "up_to_date"
                    result["review_required"] = False
            if pinned_now != entry["commit"]:
                result["status"] = "pin_mismatch"
                result["review_required"] = True
                result["notes"].append("The evaluated tag no longer resolves to the recorded commit. Do not silently accept a moved tag.")
        except (UpstreamCheckError, ValueError, OSError, TypeError, KeyError) as exc:
            result["status"] = "error"
            # Error prose does not include tokens, response bodies, or tracebacks.
            result["notes"].append(str(exc)[:500] if isinstance(exc, UpstreamCheckError) else f"Metadata lookup failed ({type(exc).__name__}).")
            report["errors"] = True
        report["review_required"] = report["review_required"] or result["review_required"]
        report["upstreams"].append(result)
    return report


def _markdown_text(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    for character in ("\\", "`", "*", "_", "[", "]", "<", ">", "|"):
        text = text.replace(character, "\\" + character)
    return text[:500]


def markdown_report(report: dict) -> str:
    lines = ["# Upstream scanner review", "", f"Checked: {_markdown_text(report['checked_at'])}", "",
             "This report compares official release metadata with evaluated pins. It does not approve or install an update.", "",
             "| Upstream | Integration | Evaluated | Latest | Status |", "| --- | --- | --- | --- | --- |"]
    for entry in report["upstreams"]:
        evaluated = entry["evaluated"]
        latest = entry["latest"]
        latest_cell = f"[{_markdown_text(latest['tag'])}]({latest['url']})" if latest else "Unverified"
        lines.append(f"| {_markdown_text(entry['name'])} | {_markdown_text(entry['integration'])} | [{_markdown_text(evaluated['tag'])}]({evaluated['url']}) | {latest_cell} | {_markdown_text(entry['status'])} |")
    for entry in report["upstreams"]:
        lines.extend(["", "## " + _markdown_text(entry["name"]), "", "Evaluated commit: `" + entry["evaluated"]["commit"] + "`", ""])
        lines.extend("- " + _markdown_text(note) for note in entry["notes"] or ["The latest published release and evaluated tag resolve to the recorded commit."])
    lines.extend(["", "Review is required." if report["review_required"] else "No release or tag change was observed.", ""])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=ROOT / "upstreams.json")
    parser.add_argument("--json", type=Path, dest="json_path", help="Write a JSON review report.")
    parser.add_argument("--markdown", type=Path, dest="markdown_path", help="Write a Markdown review report.")
    parser.add_argument("--fail-on-update", action="store_true", help="Return 1 if review is required; lookup errors always return 2.")
    parser.add_argument("--github-token-env", metavar="NAME", help="Explicitly use this environment variable as an API token; no token is read by default.")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        token = None
        if args.github_token_env:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.github_token_env):
                raise UpstreamCheckError("The token environment-variable name is invalid.")
            token = os.environ.get(args.github_token_env)
            if not token:
                raise UpstreamCheckError("The explicitly requested GitHub token environment variable is empty.")
        output_paths = [path.resolve() for path in (args.json_path, args.markdown_path) if path is not None]
        if args.manifest.resolve() in output_paths or len(set(output_paths)) != len(output_paths):
            raise UpstreamCheckError("Reports need distinct output paths separate from the input manifest.")
        report = check_upstreams(manifest, fetch=lambda url: fetch_github_json(url, token=token))
        rendered = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
        if args.json_path:
            args.json_path.parent.mkdir(parents=True, exist_ok=True)
            args.json_path.write_text(rendered, encoding="utf-8")
        if args.markdown_path:
            args.markdown_path.parent.mkdir(parents=True, exist_ok=True)
            args.markdown_path.write_text(markdown_report(report), encoding="utf-8")
        if not args.json_path and not args.markdown_path:
            print(rendered, end="")
        if report["errors"]:
            return 2
        return 1 if args.fail_on_update and report["review_required"] else 0
    except (UpstreamCheckError, OSError, ValueError) as exc:
        print("Upstream check failed: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
