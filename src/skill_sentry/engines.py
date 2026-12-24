"""Optional, local scanner adapters.

The adapter never installs an engine or runs a skill.  A scanner executable is a
separate, trusted dependency.  Process time and captured output are bounded;
this module is not an operating-system sandbox or a network firewall.
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CISCO_PINNED_VERSION = "2.3.4"
CISCO_PINNED_COMMIT = "737309ac2981a3e6a33f917273a65883b6da7041"
NVIDIA_PINNED_VERSION = "2.14.0"
NVIDIA_PINNED_COMMIT = "507556b02a3025923859f9e6bc3b539d46ef8c4e"

# These are get_name() values, not the labels in the upstream CLI help table.
CISCO_CORE_ANALYZERS = frozenset({"static_analyzer", "bytecode", "pipeline", "correlation"})
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_VERSION = re.compile(r"(?:skill-scanner\s+)?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?)")
_COVERAGE_RULES = frozenset({
    "SYMLINK_NOT_SCANNED", "LLM_ANALYSIS_FAILED", "LLM_CONTEXT_BUDGET_EXCEEDED",
    "UNANALYZABLE_BINARY", "LOW_ANALYZABILITY", "ARCHIVE_NESTED_TOO_DEEP",
    "SKILL_LOAD_FALLBACK_USED", "SKILL_METADATA_SIZE_LIMIT_EXCEEDED",
    "SKILL_LOAD_FAILED", "SKILL_LOAD_REJECTED_LIMIT",
})
_COVERAGE_MARKERS = ("NOT_SCANNED", "BUDGET_EXCEEDED", "INCOMPLETE", "LIMIT_EXCEEDED", "ANALYSIS_FAILED")
_REMOTE_ANALYZER_MARKERS = ("llm", "virustotal", "aidefense", "ai_defense", "osv", "adjudicat", "meta_analyzer")
_MAX_FINDINGS = 10_000
_MAX_RAW_CHARS = 32_768


def _text(value: Any, limit: int = 2048) -> str:
    """Bound and neutralize terminal control characters from engine output."""
    if value is None:
        return ""
    return _CONTROL.sub("", str(value))[:limit]


def _result(name: str = "cisco", *, required: bool = True, version: str | None = None) -> dict:
    expected = CISCO_PINNED_VERSION if name == "cisco" else NVIDIA_PINNED_VERSION if name == "nvidia" else None
    return {
        "name": name, "version": version, "expected_version": expected,
        "required": required, "status": "incomplete", "findings": [], "gaps": [],
    }


def _gap(result: dict, code: str, message: str, path: str | None = None) -> None:
    entry = {"code": _text(code, 128), "message": _text(message)}
    if path is not None:
        entry["path"] = _text(path, 2048)
    if entry not in result["gaps"]:
        result["gaps"].append(entry)


def _raw(result: dict, value: Any) -> None:
    """Keep raw data opt-in and bounded independently of the subprocess cap."""
    try:
        rendered = json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        rendered = _text(value, _MAX_RAW_CHARS + 1)
    result["raw"] = {"text": rendered[:_MAX_RAW_CHARS], "truncated": len(rendered) > _MAX_RAW_CHARS}


def _positive_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _load_report(payload: bytes) -> Any:
    def no_constants(value: str):
        raise ValueError("Non-finite JSON value")

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("Non-finite JSON value")
        return number

    def unique_keys(pairs):
        output = {}
        for key, value in pairs:
            if key in output:
                raise ValueError("Duplicate JSON object key")
            output[key] = value
        return output

    return json.loads(payload.decode("utf-8"), parse_constant=no_constants,
                      parse_float=finite_float, object_pairs_hook=unique_keys)


def _reported_path(value: Any, root: Path | None, result: dict) -> str:
    if not isinstance(value, str) or not value:
        return ""
    value = _text(value, 2048)
    path = Path(value)
    if root is not None and path.is_absolute():
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            _gap(result, "ENGINE_PATH_OUTSIDE_SNAPSHOT", "An engine finding names a path outside the supplied snapshot.", value)
    if ".." in path.parts:
        _gap(result, "ENGINE_PATH_OUTSIDE_SNAPSHOT", "An engine finding contains a parent-directory path.", value)
    return value


def _metadata_gaps(value: Any, result: dict, *, depth: int = 0) -> None:
    """Recognize explicit coverage failures without interpreting arbitrary prose.

    Findings and analyzers_failed remain the primary upstream contract.  This
    conservative pass also catches explicit omission counters/flags in metadata.
    It does not infer that unreported parser limitations have been eliminated.
    """
    if depth > 10:
        _gap(result, "ENGINE_METADATA_DEPTH", "Engine metadata exceeded the adapter's inspection depth.")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            lowered = key.lower()
            if lowered in {"complete", "is_complete", "coverage_complete"} and item is False:
                _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"Engine metadata reports {key}=false.")
            if lowered in {"truncated", "budget_exceeded", "timed_out", "incomplete", "analysis_incomplete"} and item is True:
                _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"Engine metadata reports {key}=true.")
            if lowered in {"files_skipped", "skipped_files", "omitted_files", "skills_skipped", "analyzers_failed", "budget_omissions"} and item:
                _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"Engine metadata reports {key}.")
            if isinstance(item, (dict, list)):
                _metadata_gaps(item, result, depth=depth + 1)
    elif isinstance(value, list):
        for item in value[:_MAX_FINDINGS]:
            if isinstance(item, (dict, list)):
                _metadata_gaps(item, result, depth=depth + 1)
        if len(value) > _MAX_FINDINGS:
            _gap(result, "ENGINE_METADATA_LIMIT", "Engine metadata exceeded the adapter's item limit.")


def normalize_cisco_report(
    report: Any, *, version: str = CISCO_PINNED_VERSION, required: bool = True,
    expected_analyzers: Iterable[str] | None = None, snapshot_root: str | os.PathLike | None = None,
    include_raw: bool = False,
) -> dict:
    """Normalize Cisco 2.3.4 JSON, with explicit completeness checks.

    Upstream's is_safe field concerns finding severity and is deliberately not
    used to decide whether analysis completed.  INFO coverage findings count.
    """
    result = _result(required=required, version=version)
    if include_raw:
        _raw(result, report)
    if version != CISCO_PINNED_VERSION:
        _gap(result, "ENGINE_VERSION_MISMATCH", f"Expected Cisco {CISCO_PINNED_VERSION}; observed {_text(version, 80)}.")
    if not isinstance(report, dict):
        _gap(result, "ENGINE_REPORT_INVALID", "Expected a single Cisco scan-result JSON object.")
        result["status"] = "failed"
        return result

    root = Path(snapshot_root).absolute() if snapshot_root is not None else None
    expected = set(CISCO_CORE_ANALYZERS if expected_analyzers is None else expected_analyzers)
    used = report.get("analyzers_used")
    if not isinstance(used, list) or any(not isinstance(name, str) for name in used):
        _gap(result, "ENGINE_ANALYZERS_UNREPORTED", "The engine did not report a valid analyzers_used list.")
        used = []
    missing = sorted(expected.difference(used))
    if missing:
        _gap(result, "ENGINE_ANALYZERS_MISSING", "Required local analyzers were not reported: " + ", ".join(missing) + ".")
    unexpected = [name for name in used if any(marker in name.lower() for marker in _REMOTE_ANALYZER_MARKERS)]
    if unexpected:
        _gap(result, "ENGINE_UNEXPECTED_ANALYZER", "The local-only profile reported an unrequested analyzer: " + ", ".join(unexpected) + ".")
    failed = report.get("analyzers_failed", [])
    if not isinstance(failed, list):
        _gap(result, "ENGINE_REPORT_INVALID", "analyzers_failed must be a list when present.")
    elif failed:
        names = [_text(item.get("analyzer", "unknown"), 100) if isinstance(item, dict) else "unknown" for item in failed[:20]]
        _gap(result, "ENGINE_ANALYZER_FAILED", "The engine reported failed analyzers: " + ", ".join(names) + ".")

    findings = report.get("findings")
    if not isinstance(findings, list):
        _gap(result, "ENGINE_REPORT_INVALID", "The engine did not report a findings list.")
        findings = []
    if len(findings) > _MAX_FINDINGS:
        _gap(result, "ENGINE_FINDINGS_LIMIT", "The engine report exceeded the adapter's findings limit.")
    reported_count = report.get("findings_count")
    if not isinstance(reported_count, int) or isinstance(reported_count, bool) or reported_count != len(findings):
        _gap(result, "ENGINE_FINDINGS_COUNT_MISMATCH", "The engine findings_count is missing or disagrees with the findings list.")
    for item in findings[:_MAX_FINDINGS]:
        if not isinstance(item, dict):
            _gap(result, "ENGINE_REPORT_INVALID", "An engine finding was not a JSON object.")
            continue
        rule_id = _text(item.get("rule_id", ""), 256)
        title = _text(item.get("title", ""), 512)
        severity = _text(item.get("severity", ""), 40).lower()
        if not rule_id or not title or severity not in _SEVERITIES:
            _gap(result, "ENGINE_FINDING_INVALID", "A finding lacks a rule, title, or recognized severity.")
        if severity not in _SEVERITIES:
            severity = "info"
        path = _reported_path(item.get("file_path", item.get("path", "")), root, result)
        normalized = {
            "rule_id": rule_id or "CISCO_UNCLASSIFIED", "severity": severity,
            "title": title or "Unclassified Cisco finding",
            "category": _text(item.get("category", ""), 128), "path": path,
            "line": _positive_int(item.get("line_number", item.get("line"))),
            "column": _positive_int(item.get("column_number", item.get("column"))),
            "excerpt": _text(item.get("snippet", item.get("excerpt", "")), 2000),
            "remediation": _text(item.get("remediation", ""), 2048),
        }
        result["findings"].append(normalized)
        if rule_id in _COVERAGE_RULES or any(marker in rule_id.upper() for marker in _COVERAGE_MARKERS):
            _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"Upstream coverage finding: {rule_id}.", path)
        _metadata_gaps(item.get("metadata", {}), result)

    metadata = report.get("scan_metadata", {})
    if not isinstance(metadata, dict):
        _gap(result, "ENGINE_REPORT_INVALID", "scan_metadata must be a JSON object when present.")
    else:
        _metadata_gaps(metadata, result)
    suppressed = report.get("suppressed_findings", [])
    if not isinstance(suppressed, list):
        _gap(result, "ENGINE_REPORT_INVALID", "suppressed_findings must be a list when present.")
    else:
        for item in suppressed[:_MAX_FINDINGS]:
            if not isinstance(item, dict):
                _gap(result, "ENGINE_REPORT_INVALID", "A suppressed finding was not a JSON object.")
                continue
            rule = _text(item.get("rule_id", ""), 256)
            if rule in _COVERAGE_RULES or any(marker in rule.upper() for marker in _COVERAGE_MARKERS):
                _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"A suppressed upstream finding reports incomplete coverage: {rule}.")
            _metadata_gaps(item.get("metadata", {}), result)
        if len(suppressed) > _MAX_FINDINGS:
            _gap(result, "ENGINE_FINDINGS_LIMIT", "Suppressed findings exceeded the adapter's inspection limit.")
    # Future upstream schemas may move omission flags to the result itself.
    for key in ("files_skipped", "skipped_files", "omitted_files", "skills_skipped", "budget_omissions"):
        if report.get(key):
            _gap(result, "ENGINE_COVERAGE_INCOMPLETE", f"Engine result reports {key}.")
    result["status"] = "incomplete" if result["gaps"] else "findings" if result["findings"] else "ok"
    return result


@dataclass
class _ProcessResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    problem: str | None = None


def _kill_process(process: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (OSError, ProcessLookupError):
        pass


def _run_bounded(argv: list[str], *, cwd: Path, env: dict[str, str], timeout: float, max_bytes: int) -> _ProcessResult:
    """Drain both pipes while enforcing a combined retention and time budget."""
    try:
        process = subprocess.Popen(
            argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=cwd, env=env, start_new_session=os.name == "posix",
        )
    except (OSError, ValueError) as exc:
        return _ProcessResult(None, b"", b"", f"start_failed:{type(exc).__name__}")
    buffers = [bytearray(), bytearray()]
    overflow = threading.Event()
    read_failure = threading.Event()
    lock = threading.Lock()
    retained = 0

    def drain(stream: Any, index: int) -> None:
        nonlocal retained
        try:
            while True:
                chunk = os.read(stream.fileno(), 8192)
                if not chunk:
                    break
                with lock:
                    available = max(0, max_bytes - retained)
                    kept = chunk[:available]
                    buffers[index].extend(kept)
                    retained += len(kept)
                    if len(chunk) > available:
                        overflow.set()
                        break
        except (OSError, ValueError):
            read_failure.set()

    threads = [threading.Thread(target=drain, args=(stream, index), daemon=True)
               for index, stream in enumerate((process.stdout, process.stderr))]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + timeout
    problem = None
    while process.poll() is None or any(thread.is_alive() for thread in threads):
        if overflow.is_set():
            problem = "output_limit"
            break
        if time.monotonic() >= deadline:
            problem = "timeout"
            break
        time.sleep(0.01)
    if problem is not None:
        _kill_process(process)
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        _kill_process(process)
        problem = problem or "timeout"
    for thread in threads:
        thread.join(timeout=0.2)
    # A descendant holding a pipe open is also incomplete, even after parent exit.
    if any(thread.is_alive() for thread in threads):
        problem = problem or "pipe_incomplete"
    if overflow.is_set():
        problem = "output_limit"
    if read_failure.is_set():
        problem = problem or "output_read_failed"
    for stream in (process.stdout, process.stderr):
        try:
            stream.close()
        except OSError:
            pass
    return _ProcessResult(process.returncode, bytes(buffers[0]), bytes(buffers[1]), problem)


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _trusted_path(target: Path, forbidden_roots: tuple[Path, ...] = ()) -> str:
    """Drop relative PATH entries and directories supplied by any input root."""
    entries = []
    for value in os.environ.get("PATH", os.defpath).split(os.pathsep):
        candidate = Path(value)
        if not value or not candidate.is_absolute():
            continue
        try:
            candidate = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if (candidate.is_dir() and not any(_inside(candidate, root) for root in (target, *forbidden_roots))
                and str(candidate) not in entries):
            entries.append(str(candidate))
    return os.pathsep.join(entries)


def _executable(executable: str | os.PathLike | None, target: Path, forbidden_roots: tuple[Path, ...] = ()) -> Path | None:
    if executable is None:
        value = shutil.which("skill-scanner", path=_trusted_path(target, forbidden_roots))
        if value is None:
            return None
        candidate = Path(value)
    else:
        candidate = Path(executable)
        if not candidate.is_absolute():
            raise ValueError("Use an absolute path for the installed skill-scanner executable.")
    if candidate.name.lower() not in {"skill-scanner", "skill-scanner.exe"}:
        raise ValueError("The configured executable must be the installed skill-scanner CLI.")
    resolved = candidate.resolve(strict=True)
    if any(_inside(resolved, root) or _inside(candidate.absolute(), root) for root in (target, *forbidden_roots)):
        raise ValueError("The engine executable must be outside the snapshot and original input roots.")
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError("The configured skill-scanner is not an executable regular file.")
    return resolved


def _environment(work: Path, executable: Path, target: Path, forbidden_roots: tuple[Path, ...] = ()) -> dict[str, str]:
    # Starting from an empty mapping prevents tokens, proxy credentials, custom
    # rule/config paths, PYTHONPATH, and preload variables being inherited.
    environment = {
        "PATH": os.pathsep.join(filter(None, (str(executable.parent), _trusted_path(target, forbidden_roots)))),
        "HOME": str(work), "USERPROFILE": str(work),
        "XDG_CONFIG_HOME": str(work / "config"), "XDG_CACHE_HOME": str(work / "cache"),
        "XDG_DATA_HOME": str(work / "data"), "APPDATA": str(work / "config"),
        "LOCALAPPDATA": str(work / "data"), "TMPDIR": str(work), "TMP": str(work), "TEMP": str(work),
        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONSAFEPATH": "1",
        "NO_COLOR": "1", "TERM": "dumb", "DO_NOT_TRACK": "1", "OTEL_SDK_DISABLED": "true",
        "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
    }
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                environment[key] = os.environ[key]
    return environment


def _process_gap(result: dict, process: _ProcessResult, phase: str, include_raw: bool) -> bool:
    if process.problem or process.returncode != 0:
        code = {
            "timeout": "ENGINE_TIMEOUT", "output_limit": "ENGINE_OUTPUT_LIMIT",
            "pipe_incomplete": "ENGINE_OUTPUT_INCOMPLETE", "output_read_failed": "ENGINE_OUTPUT_INCOMPLETE",
        }.get(process.problem, "ENGINE_PROCESS_FAILED")
        _gap(result, code, f"Cisco {phase} did not complete successfully ({process.problem or 'exit ' + str(process.returncode)}).")
        result["status"] = "incomplete" if process.problem in {"timeout", "output_limit", "pipe_incomplete", "output_read_failed"} else "failed"
        if include_raw:
            _raw(result, {"stdout": process.stdout.decode("utf-8", "replace"), "stderr": process.stderr.decode("utf-8", "replace")})
        return True
    return False


def run_cisco(
    skill_path: str | os.PathLike, *, executable: str | os.PathLike | None = None,
    timeout_seconds: float = 60.0, max_output_bytes: int = 2_000_000,
    required: bool = True, include_raw: bool = False,
    use_behavioral: bool = True, policy: str = "strict",
    forbidden_roots: Iterable[str | os.PathLike] = (),
) -> dict:
    """Run an already installed Cisco scanner on a controlled, read-only snapshot.

    Only two subprocess operations are possible: --version and a fixed local
    scan profile.  No target-dependent flags, configuration files, shell command,
    network analyzer, LLM, package install, or target program is invoked.
    The caller must acquire a stable snapshot and reconcile its own coverage.
    Pass original source directories in forbidden_roots so neither the engine
    nor child PATH helpers can be supplied by the input before it was copied.
    """
    result = _result(required=required)
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive finite number.")
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not 256 <= max_output_bytes <= 64 * 1024 * 1024:
        raise ValueError("max_output_bytes must be between 256 bytes and 64 MiB.")
    if policy not in {"strict", "balanced"}:
        raise ValueError("Only the built-in strict and balanced policies are supported.")
    if not isinstance(use_behavioral, bool):
        raise ValueError("use_behavioral must be boolean.")
    try:
        if isinstance(forbidden_roots, (str, bytes, os.PathLike)):
            raise ValueError("forbidden_roots must be an iterable of absolute directory paths.")
        excluded = []
        for value in forbidden_roots:
            root = Path(value)
            if not root.is_absolute():
                raise ValueError("forbidden_roots must contain absolute directory paths.")
            root = root.resolve(strict=True)
            if not root.is_dir():
                raise ValueError("forbidden_roots must contain existing directories.")
            if root not in excluded:
                excluded.append(root)
        excluded_roots = tuple(excluded)
        supplied = Path(skill_path).absolute()
        if supplied.is_symlink():
            raise ValueError("The target snapshot must not be a symlink.")
        target = supplied.resolve(strict=True)
        if not target.is_dir():
            raise ValueError("Cisco requires a skill-directory snapshot.")
        binary = _executable(executable, target, excluded_roots)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        _gap(result, "ENGINE_INPUT_INVALID", _text(exc))
        return result
    if binary is None:
        _gap(result, "ENGINE_NOT_INSTALLED", "The requested local skill-scanner executable was not found outside the target. Install the pinned optional dependency separately.")
        return result

    # Explicitly avoid a TMPDIR located inside a scanned directory.
    temporary_parent = Path(tempfile.gettempdir()).resolve()
    if _inside(temporary_parent, target):
        temporary_parent = target.parent
    try:
        with tempfile.TemporaryDirectory(prefix="skill-sentry-cisco-", dir=temporary_parent) as directory:
            work = Path(directory)
            if _inside(work.resolve(), target):
                _gap(result, "ENGINE_WORKDIR_UNSAFE", "A private working directory outside the snapshot could not be established.")
                return result
            environment = _environment(work, binary, target, excluded_roots)
            version_check = _run_bounded([str(binary), "--version"], cwd=work, env=environment,
                                         timeout=min(float(timeout_seconds), 10.0), max_bytes=min(max_output_bytes, 65_536))
            if _process_gap(result, version_check, "version check", include_raw):
                return result
            version_text = version_check.stdout.decode("utf-8", "replace").strip()
            match = _VERSION.fullmatch(version_text)
            if match is None:
                _gap(result, "ENGINE_VERSION_UNKNOWN", "The local CLI did not report a recognized version string.")
                return result
            version = match.group(1)
            result["version"] = version
            if version != CISCO_PINNED_VERSION:
                _gap(result, "ENGINE_VERSION_MISMATCH", f"Expected Cisco {CISCO_PINNED_VERSION}; observed {version}. This version has not been evaluated by the adapter.")
                return result
            argv = [str(binary), "scan", str(target), "--format", "json", "--compact", "--policy", policy]
            expected = set(CISCO_CORE_ANALYZERS)
            if use_behavioral:
                argv.append("--use-behavioral")
                expected.add("behavioral_analyzer")
            process = _run_bounded(argv, cwd=work, env=environment, timeout=float(timeout_seconds), max_bytes=max_output_bytes)
            if _process_gap(result, process, "scan", include_raw):
                return result
            try:
                report = _load_report(process.stdout)
            except (UnicodeDecodeError, ValueError, RecursionError):
                _gap(result, "ENGINE_REPORT_INVALID", "The engine did not emit a valid finite JSON report on stdout.")
                result["status"] = "failed"
                if include_raw:
                    _raw(result, process.stdout.decode("utf-8", "replace"))
                return result
            return normalize_cisco_report(report, version=version, required=required,
                                          expected_analyzers=expected, snapshot_root=target, include_raw=include_raw)
    except OSError as exc:
        _gap(result, "ENGINE_PROCESS_FAILED", f"The private engine process could not be prepared ({type(exc).__name__}).")
        result["status"] = "failed"
        return result


def planned_engine(name: str = "nvidia", *, required: bool = True) -> dict:
    """Represent a tracked engine without pretending that an adapter ran."""
    result = _result(name, required=required)
    _gap(result, "ENGINE_NOT_IMPLEMENTED", f"The {_text(name, 80)} adapter is planned; no engine analysis was performed.")
    return result
