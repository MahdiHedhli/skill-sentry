"""Command line interface. Exit zero is not an installation certificate."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from . import __version__
from .acquisition import scan_github
from .core import ScanSession, scan_path, safe_member_name


def _text_report(report: dict) -> str:
    def display(value):
        return json.dumps(str(value), ensure_ascii=True)[1:-1]
    summary = report["summary"]
    lines = [
        "Skill Sentry " + __version__,
        f"Result: {report['verdict']} | Coverage: {report['status']}",
        f"Files: {summary['inspected_files']}/{summary['discovered_files']} inspected | Findings: {summary['findings']} | Gaps: {len(report['gaps'])}",
    ]
    for finding in report["findings"][:100]:
        lines.append(f"{display(finding.get('severity', 'info')).upper()} {display(finding.get('rule_id', ''))} {display(finding.get('path', ''))}:{display(finding.get('line', 0))} {display(finding.get('title', ''))}")
    for gap in report["gaps"][:100]:
        lines.append(f"COVERAGE {display(gap.get('code', ''))} {display(gap.get('path', ''))}: {display(gap.get('message', ''))}")
    lines.append("No findings describes this inspection, not proof that a skill is safe or has never executed.")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="skill-sentry", description="Inspect complete agent skill bundles without executing target code.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="Scan a directory, file, ZIP, uncompressed TAR, or public GitHub URL.")
    scan.add_argument("target")
    scan.add_argument("--format", choices=("text", "json"), default="text")
    scan.add_argument("--engine", choices=("native", "cisco"), default="native")
    scan.add_argument("--ref", help="Branch, tag, or commit for a GitHub repository root URL.")
    scan.add_argument("--output", type=Path, help="Write the report outside the scanned input.")
    args = parser.parse_args(argv)
    remote = args.target.startswith(("https://", "http://"))
    try:
        if args.output and not remote:
            target = Path(args.target).resolve()
            output = args.output.resolve()
            if output == target or (target.is_dir() and output.is_relative_to(target)):
                args.output = None
                raise ValueError("Write the report outside the scanned target.")
        if args.ref and not remote:
            raise ValueError("--ref applies only to GitHub URLs.")
        if remote:
            session, blobs = scan_github(args.target, ref=args.ref)
        else:
            session = scan_path(args.target)
            blobs = session.bundle_blobs
        if args.engine == "cisco":
            from .engines import run_cisco
            with tempfile.TemporaryDirectory(prefix="skill-sentry-engine-") as temporary:
                snapshot = Path(temporary)
                for relative, content in blobs.items():
                    safe_member_name(relative)
                    path = snapshot / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                acquisition_gaps = {
                    "FILE_LIMIT", "FILE_SIZE_LIMIT", "TOTAL_SIZE_LIMIT", "FILE_READ_ERROR",
                    "DIRECTORY_READ_ERROR", "DIRECTORY_LIMIT", "DIRECTORY_DEPTH_LIMIT", "FILE_CHANGED", "SYMLINK",
                    "SPECIAL_FILE", "MISSING_INPUT", "PLATFORM_UNSUPPORTED", "ACQUISITION_FAILED",
                    "REQUEST_LIMIT", "TRUNCATED_TREE", "SUBMODULE_UNINSPECTED", "UNSUPPORTED_GIT_ENTRY",
                    "EMPTY_SCOPE", "SINGLE_FILE_SCOPE", "LFS_POINTER",
                }
                if any(g["code"] in acquisition_gaps for g in session.gaps) or not blobs:
                    session.engines.append({
                        "name": "cisco", "version": None, "status": "incomplete", "findings": [],
                        "gaps": [{"code": "ENGINE_INPUT_INCOMPLETE", "path": "", "message": "Cisco was not run because a complete acquired snapshot could not be established."}],
                    })
                else:
                    source_roots = []
                    if not remote:
                        original = Path(args.target).absolute()
                        source_roots = [original if original.is_dir() else original.parent]
                    session.engines.append(run_cisco(snapshot, forbidden_roots=source_roots))
        report = session.report()
    except (ValueError, OSError) as exc:
        session = ScanSession({"kind": "github" if remote else "local", "target": args.target})
        session.gap("INPUT_ERROR", "", str(exc))
        report = session.report()
    output = json.dumps(report, indent=2, ensure_ascii=True) + "\n" if args.format == "json" else _text_report(report)
    if args.output:
        try:
            # Exclusive creation avoids replacing existing artifacts or following output links.
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(output)
        except OSError as exc:
            parser.exit(2, f"Report could not be written: {type(exc).__name__}\n")
    else:
        print(output, end="")
    return 2 if report["status"] != "complete" else (1 if report["findings"] else 0)
