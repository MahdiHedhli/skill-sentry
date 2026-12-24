"""Bounded, non-executing bundle inventory and baseline analysis."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import __version__


@dataclass(frozen=True)
class Limits:
    max_files: int = 2000
    max_file_bytes: int = 2 * 1024 * 1024
    max_total_bytes: int = 50 * 1024 * 1024
    max_archive_depth: int = 3
    max_archive_entries: int = 5000
    max_compression_ratio: int = 100
    max_findings: int = 2000
    max_directory_depth: int = 64

    def __post_init__(self):
        for name, value in asdict(self).items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


def safe_member_name(name: str) -> str:
    """Reject ambiguous names rather than normalizing attacker-selected paths."""
    if (
        not name or "\x00" in name or "\\" in name or name.startswith("/")
        or any(ord(c) < 32 or ord(c) == 127 for c in name)
        or ":" in name
    ):
        raise ValueError("unsafe or ambiguous member path")
    parts = name.rstrip("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("unsafe or ambiguous member path")
    return "/".join(parts)


def load_rules(path: Path | None = None) -> dict:
    location = path or Path(__file__).parent / "data" / "baseline.json"
    value = json.loads(location.read_text(encoding="utf-8"))
    if value.get("schema_version") != 1 or not isinstance(value.get("rules"), list) or not value["rules"]:
        raise ValueError("invalid or empty baseline rules")
    ids = set()
    for rule in value["rules"]:
        if not isinstance(rule, dict) or not all(isinstance(rule.get(k), str) and rule[k] for k in ("id", "title", "pattern", "severity")):
            raise ValueError("invalid baseline rule")
        if rule["id"] in ids or rule["severity"] not in ("critical", "high", "medium", "low", "info"):
            raise ValueError("duplicate rule or invalid severity")
        ids.add(rule["id"])
        if any(flag not in "im" for flag in rule.get("flags", "")):
            raise ValueError("unsupported regex flag")
        re.compile(rule["pattern"], re.I if "i" in rule.get("flags", "") else 0)
    return value


class ScanSession:
    def __init__(self, source: dict | None = None, limits: Limits | None = None, rules: dict | None = None):
        self.limits = limits or Limits()
        self.rules = rules if rules is not None else load_rules()
        self.inventory: list[dict] = []
        self.findings: list[dict] = []
        self.gaps: list[dict] = []
        self.engines: list[dict] = []
        self.source = source or {"kind": "local"}
        self.total_bytes = 0
        self.archive_entries = 0
        self.seen: set[str] = set()
        self.bundle_blobs: dict[str, bytes] = {}
        self.scope_exclusions: list[dict] = []
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._compiled = [
            (r, re.compile(r["pattern"], (re.I if "i" in r.get("flags", "") else 0) |
                           (re.M if "m" in r.get("flags", "") else 0)))
            for r in self.rules["rules"]
        ]

    def gap(self, code: str, path: str, message: str):
        value = {"code": code, "path": path, "message": message}
        if value not in self.gaps:
            if len(self.gaps) < self.limits.max_files + 100:
                self.gaps.append(value)

    def can_add(self, path: str) -> bool:
        if len(self.inventory) >= self.limits.max_files:
            self.gap("FILE_LIMIT", path, "File inventory limit reached; additional entries were not inspected.")
            return False
        return True

    def uninspected(self, path: str, reason: str, message: str, *, size: int = 0, kind: str = "other"):
        if not self.can_add(path):
            return
        self.inventory.append({"path": path, "size": size, "kind": kind, "status": "uninspected", "reason": reason})
        self.gap(reason, path, message)

    def add_blob(self, path: str, data: bytes, *, depth: int = 0):
        if not self.can_add(path):
            return
        if path in self.seen:
            self.gap("DUPLICATE_PATH", path, "More than one entry uses this path.")
            return
        self.seen.add(path)
        entry = {"path": path, "size": len(data), "kind": "other", "status": "uninspected",
                 "sha256": hashlib.sha256(data).hexdigest()}
        self.inventory.append(entry)
        if len(data) > self.limits.max_file_bytes:
            entry["reason"] = "FILE_SIZE_LIMIT"
            self.gap("FILE_SIZE_LIMIT", path, "File exceeds the per-file inspection limit.")
            return
        if self.total_bytes + len(data) > self.limits.max_total_bytes:
            entry["reason"] = "TOTAL_SIZE_LIMIT"
            self.gap("TOTAL_SIZE_LIMIT", path, "Total inspection byte budget exhausted.")
            return
        self.total_bytes += len(data)
        if depth == 0:
            self.bundle_blobs[path] = data
        lower = path.lower()
        is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")) or lower.endswith((".zip", ".whl", ".jar"))
        is_tar = lower.endswith(".tar") or (len(data) > 262 and data[257:262] == b"ustar")
        if is_zip or is_tar:
            entry["kind"] = "archive"
            if depth >= self.limits.max_archive_depth:
                entry["reason"] = "ARCHIVE_DEPTH_LIMIT"
                self.gap("ARCHIVE_DEPTH_LIMIT", path, "Nested archive depth limit reached.")
                return
            try:
                if is_zip:
                    self._zip(path, data, depth + 1)
                else:
                    self._tar(path, data, depth + 1)
                entry["status"] = "inspected"
            except (OSError, ValueError, EOFError, RuntimeError, zipfile.BadZipFile, tarfile.TarError, zlib.error) as exc:
                entry["reason"] = "ARCHIVE_ERROR"
                self.gap("ARCHIVE_ERROR", path, f"Archive could not be fully inspected ({type(exc).__name__}).")
            return
        if data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"7z\xbc\xaf\x27\x1c", b"Rar!")):
            entry["kind"] = "archive"
            entry["reason"] = "UNSUPPORTED_ARCHIVE"
            self.gap("UNSUPPORTED_ARCHIVE", path, "This compressed format is inventoried but not unpacked by the baseline.")
            return
        try:
            text = data.decode("utf-8-sig")
            if "\x00" in text or (text and sum(ord(c) < 32 and c not in "\r\n\t" for c in text) / len(text) > 0.02):
                raise UnicodeDecodeError("utf-8", data, 0, min(1, len(data)), "binary control bytes")
        except UnicodeDecodeError:
            entry["kind"] = "binary"
            entry["reason"] = "BINARY_UNINSPECTED"
            self.gap("BINARY_UNINSPECTED", path, "Bytes were inventoried and hashed; binary semantics were not analyzed.")
            return
        entry["kind"] = "text"
        entry["status"] = "inspected"
        if text.startswith("version https://git-lfs.github.com/spec/v1"):
            self.gap("LFS_POINTER", path, "Git LFS object bytes are not present in this input.")
        self._text(path, text)

    def _text(self, path: str, text: str):
        for rule, pattern in self._compiled:
            if rule.get("extensions") and not any(path.lower().endswith(e.lower()) for e in rule["extensions"]):
                continue
            for match in pattern.finditer(text):
                if len(self.findings) >= self.limits.max_findings:
                    self.gap("FINDING_LIMIT", path, "Finding limit reached; matching stopped.")
                    return
                start = text.rfind("\n", 0, match.start()) + 1
                # Evidence is deliberately small. It may still contain sensitive target text.
                excerpt = text[start:text.find("\n", start) if "\n" in text[start:] else len(text)][:240]
                self.findings.append({
                    "rule_id": rule["id"], "severity": rule["severity"],
                    "title": rule["title"], "category": rule.get("category", "behavior"),
                    "path": path, "line": text.count("\n", 0, match.start()) + 1,
                    "column": match.start() - start + 1, "excerpt": excerpt,
                    "remediation": rule.get("remediation", "Review this behavior and its execution context."),
                })

    def _archive_path(self, outer: str, name: str, is_directory: bool, names: dict[str, bool]) -> str | None:
        self.archive_entries += 1
        if self.archive_entries > self.limits.max_archive_entries:
            self.gap("ARCHIVE_ENTRY_LIMIT", outer, "Archive entry budget exhausted.")
            return None
        try:
            clean = safe_member_name(name)
        except ValueError:
            self.gap("UNSAFE_ARCHIVE_PATH", outer, "Archive contains an unsafe or ambiguous member name.")
            return None
        path = outer + "!/" + clean
        key = unicodedata.normalize("NFC", clean).casefold()
        prefixes = ["/".join(key.split("/")[:i]) for i in range(1, len(key.split("/")))]
        if key in names or any(p in names and not names[p] for p in prefixes) or (
            not is_directory and any(p.startswith(key + "/") for p in names)
        ):
            self.gap("DUPLICATE_ARCHIVE_PATH", path, "Archive has duplicate, colliding, or conflicting paths.")
            return None
        names[key] = is_directory
        return path

    def _archive_member(self, path: str, size: int, *, kind: str = "file") -> str | None:
        if kind != "file":
            self.uninspected(path, "ARCHIVE_SPECIAL_ENTRY", "Archive link or special file was not followed.", size=size, kind=kind)
            return None
        if size < 0 or size > self.limits.max_file_bytes or self.total_bytes + size > self.limits.max_total_bytes:
            self.uninspected(path, "ARCHIVE_SIZE_LIMIT", "Archive member exceeds an inspection budget.", size=max(0, size))
            return None
        if not self.can_add(path):
            return None
        return path

    def _zip(self, outer: str, data: bytes, depth: int):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > self.limits.max_archive_entries:
                self.gap("ARCHIVE_ENTRY_LIMIT", outer, "Archive has too many entries; only the bounded prefix can be inspected.")
            names: dict[str, bool] = {}
            for info in members[:self.limits.max_archive_entries]:
                if self.archive_entries >= self.limits.max_archive_entries or not self.can_add(outer):
                    self.gap("ARCHIVE_ENTRY_LIMIT", outer, "Archive inventory stopped at a configured limit.")
                    break
                path = self._archive_path(outer, info.filename, info.is_dir(), names)
                if path is None:
                    continue
                if info.is_dir():
                    continue
                mode = stat.S_IFMT(info.external_attr >> 16)
                kind = "file" if mode in (0, stat.S_IFREG) else ("symlink" if mode == stat.S_IFLNK else "other")
                path = self._archive_member(path, info.file_size, kind=kind)
                if path is None:
                    continue
                if info.flag_bits & 1:
                    self.uninspected(path, "ENCRYPTED_ARCHIVE", "Encrypted member was not opened.", size=info.file_size, kind="archive")
                    continue
                if info.file_size / max(1, info.compress_size) > self.limits.max_compression_ratio:
                    self.uninspected(path, "ARCHIVE_RATIO_LIMIT", "Archive member exceeds the decompression ratio limit.", size=info.file_size)
                    continue
                with archive.open(info) as stream:
                    content = stream.read(self.limits.max_file_bytes + 1)
                if len(content) != info.file_size:
                    self.gap("ARCHIVE_SIZE_MISMATCH", path, "Member size did not match archive metadata.")
                self.add_blob(path, content, depth=depth)

    def _tar(self, outer: str, data: bytes, depth: int):
        # Uncompressed tar only. No extraction, links, devices, or implicit decompression.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            names: dict[str, bool] = {}
            for member in archive:
                if self.archive_entries >= self.limits.max_archive_entries or not self.can_add(outer):
                    self.gap("ARCHIVE_ENTRY_LIMIT", outer, "Archive inventory stopped at a configured limit.")
                    break
                path = self._archive_path(outer, member.name, member.isdir(), names)
                if path is None:
                    continue
                if member.isdir():
                    continue
                kind = "file" if member.isfile() else ("symlink" if member.issym() or member.islnk() else "other")
                path = self._archive_member(path, member.size, kind=kind)
                if path is None:
                    continue
                if member.sparse is not None:
                    self.gap("AMBIGUOUS_ARCHIVE_MEMBER", path, "Duplicate or sparse tar member was not inspected.")
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    self.gap("ARCHIVE_READ_ERROR", path, "Regular member could not be read.")
                    continue
                with stream:
                    content = stream.read(self.limits.max_file_bytes + 1)
                if len(content) != member.size:
                    self.gap("ARCHIVE_SIZE_MISMATCH", path, "Member size did not match archive metadata.")
                self.add_blob(path, content, depth=depth)

    def report(self) -> dict:
        findings = self.findings + [f for engine in self.engines for f in engine.get("findings", [])]
        gaps = self.gaps + [g for engine in self.engines for g in engine.get("gaps", [])]
        if not self.inventory:
            gaps = gaps + [{"code": "EMPTY_INPUT", "path": "", "message": "No files were available for inspection."}]
        incomplete = bool(gaps) or any(e.get("status") in ("failed", "incomplete") for e in self.engines)
        blocked = any(str(f.get("severity", "")).lower() in ("critical", "high") for f in findings)
        verdict = "block" if blocked else ("review" if incomplete or findings else "no-baseline-findings")
        inspected = [f for f in self.inventory if f["status"] == "inspected"]
        return {
            "schema_version": 1,
            "engine": {"id": "skill-sentry-native", "kind": "native-baseline", "version": __version__,
                       "rules_version": self.rules.get("rules_version", "unknown")},
            "engines": self.engines, "source": self.source,
            "status": "incomplete" if incomplete else "complete", "verdict": verdict,
            "inventory": self.inventory, "findings": findings, "gaps": gaps,
            "scope_exclusions": self.scope_exclusions,
            "summary": {"discovered_files": len(self.inventory), "inspected_files": len(inspected),
                        "uninspected_files": len(self.inventory) - len(inspected),
                        "inspected_bytes": sum(f["size"] for f in inspected), "findings": len(findings)},
            "limits": asdict(self.limits), "started_at": self.started_at,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "limitations": [
                "Complete means the stated baseline inspection completed, not that the bundle is safe.",
                "External dependencies and runtime downloads are not fetched.",
                "No target code, installer, package hook, or skill instruction is executed.",
            ],
        }


def _read_regular(session: ScanSession, path: str, *, directory_fd: int | None = None, name: str | None = None, absolute_path: str | None = None):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = None
    try:
        open_path = absolute_path or name or path
        expected = os.stat(open_path, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(expected.st_mode):
            session.uninspected(path, "SPECIAL_FILE", "Non-regular file was not opened.")
            return
        fd = os.open(open_path, flags, dir_fd=directory_fd)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            session.uninspected(path, "SPECIAL_FILE", "Non-regular file was not read.")
            return
        if not expected.st_ino or (expected.st_dev, expected.st_ino) != (before.st_dev, before.st_ino):
            session.uninspected(path, "FILE_CHANGED", "File identity changed or could not be established before reading.")
            return
        if before.st_size > session.limits.max_file_bytes:
            session.uninspected(path, "FILE_SIZE_LIMIT", "File exceeds per-file limit.", size=before.st_size)
            return
        if session.total_bytes + before.st_size > session.limits.max_total_bytes:
            session.uninspected(path, "TOTAL_SIZE_LIMIT", "Total inspection byte budget exhausted.", size=before.st_size)
            return
        chunks = []
        remaining = session.limits.max_file_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            session.gap("FILE_CHANGED", path, "File changed while it was being read.")
        session.add_blob(path, b"".join(chunks))
    except OSError as exc:
        session.uninspected(path, "FILE_READ_ERROR", f"File could not be read safely ({type(exc).__name__}).")
    finally:
        if fd is not None:
            os.close(fd)


def scan_path(target: str | Path, *, limits: Limits | None = None) -> ScanSession:
    root = Path(target).absolute()
    session = ScanSession({"kind": "local", "path": str(root)}, limits)
    if root.is_symlink():
        session.uninspected(root.name, "SYMLINK", "Target symlink was not followed.", kind="symlink")
        return session
    if not root.exists():
        session.gap("MISSING_INPUT", root.name, "Input does not exist.")
        return session
    if root.is_file():
        _read_regular(session, root.name, absolute_path=str(root))
        return session
    if not root.is_dir():
        session.uninspected(root.name, "SPECIAL_FILE", "Input is not a regular file or directory.")
        return session
    if not hasattr(os, "fwalk") or os.open not in os.supports_dir_fd:
        session.gap("PLATFORM_UNSUPPORTED", root.name, "Secure directory traversal is unavailable; scan an archive or GitHub URL instead.")
        return session
    def onerror(error):
        session.gap("DIRECTORY_READ_ERROR", "", f"A directory could not be enumerated ({type(error).__name__}).")
    visited_directories = 0
    for directory, dirs, files, directory_fd in os.fwalk(root, topdown=True, follow_symlinks=False, onerror=onerror):
        visited_directories += 1
        if visited_directories > session.limits.max_files * 4:
            session.gap("DIRECTORY_LIMIT", "", "Directory inventory limit reached.")
            break
        rel = Path(directory).relative_to(root)
        prefix = "" if str(rel) == "." else rel.as_posix() + "/"
        if len(rel.parts) >= session.limits.max_directory_depth and dirs:
            session.gap("DIRECTORY_DEPTH_LIMIT", prefix, "Directory depth limit reached.")
            dirs.clear()
        for dirname in list(dirs):
            try:
                mode = os.stat(dirname, dir_fd=directory_fd, follow_symlinks=False).st_mode
            except OSError:
                session.gap("DIRECTORY_READ_ERROR", prefix + dirname, "Directory metadata unavailable.")
                dirs.remove(dirname)
                continue
            if stat.S_ISLNK(mode):
                dirs.remove(dirname)
                session.uninspected(prefix + dirname, "SYMLINK", "Directory symlink was not followed.", kind="symlink")
        for filename in sorted(files):
            path = prefix + filename
            if not session.can_add(path):
                return session
            try:
                info = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    session.uninspected(path, "SYMLINK", "File symlink was not followed.", size=info.st_size, kind="symlink")
                    continue
                if not stat.S_ISREG(info.st_mode):
                    session.uninspected(path, "SPECIAL_FILE", "Special file was not opened.", kind="other")
                    continue
            except OSError:
                session.uninspected(path, "FILE_READ_ERROR", "File metadata unavailable.")
                continue
            _read_regular(session, path, directory_fd=directory_fd, name=filename)
    return session
