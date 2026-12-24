"""Contract tests use harmless local CLI stubs, never installed target skills."""

import json
import os
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from skill_sentry.engines import (
    CISCO_CORE_ANALYZERS, CISCO_PINNED_VERSION, normalize_cisco_report,
    planned_engine, run_cisco,
)


def complete_report(findings=None, behavioral=True):
    findings = [] if findings is None else findings
    return {
        "skill_name": "fixture", "skill_path": "/snapshot", "is_safe": True,
        "findings": findings, "findings_count": len(findings),
        "analyzers_used": sorted(CISCO_CORE_ANALYZERS) + (["behavioral_analyzer"] if behavioral else []),
        "scan_metadata": {},
    }


def finding(**overrides):
    result = {
        "rule_id": "TEST_REVIEW", "severity": "MEDIUM", "title": "Review this fixture",
        "category": "policy_violation", "file_path": "SKILL.md", "line_number": 4,
        "snippet": "inert fixture text", "remediation": "Review the source.",
    }
    result.update(overrides)
    return result


class NormalizationTests(unittest.TestCase):
    def test_empty_complete_report_is_ok(self):
        result = normalize_cisco_report(complete_report())
        self.assertEqual(result["status"], "ok")
        self.assertNotIn("raw", result)

    def test_normalized_finding_and_snapshot_path(self):
        report = complete_report([finding(file_path="/snapshot/node_modules/example/index.js", column_number=7)])
        result = normalize_cisco_report(report, snapshot_root="/snapshot")
        self.assertEqual(result["status"], "findings")
        self.assertEqual(result["findings"][0], {
            "rule_id": "TEST_REVIEW", "severity": "medium", "title": "Review this fixture",
            "category": "policy_violation", "path": "node_modules/example/index.js",
            "line": 4, "column": 7, "excerpt": "inert fixture text", "remediation": "Review the source.",
        })

    def test_failed_analyzer_overrides_is_safe(self):
        report = complete_report()
        report["analyzers_failed"] = [{"analyzer": "correlation", "error": "fixture"}]
        result = normalize_cisco_report(report)
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("ENGINE_ANALYZER_FAILED", [gap["code"] for gap in result["gaps"]])

    def test_missing_core_analyzer_cannot_be_clean(self):
        report = complete_report()
        report["analyzers_used"].remove("correlation")
        self.assertEqual(normalize_cisco_report(report)["status"], "incomplete")

    def test_budget_omission_is_incomplete_at_info_severity(self):
        report = complete_report([finding(rule_id="LLM_CONTEXT_BUDGET_EXCEEDED", severity="INFO")])
        result = normalize_cisco_report(report)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["findings"][0]["severity"], "info")

    def test_explicit_metadata_omissions_are_incomplete(self):
        for metadata in ({"files_skipped": 1}, {"nested": {"complete": False}}, {"budget_omissions": ["a"]}):
            with self.subTest(metadata=metadata):
                report = complete_report()
                report["scan_metadata"] = metadata
                self.assertEqual(normalize_cisco_report(report)["status"], "incomplete")
        report = complete_report([finding(metadata={"analysis_incomplete": True})])
        self.assertEqual(normalize_cisco_report(report)["status"], "incomplete")

    def test_unknown_schema_or_count_never_ok(self):
        for report in ([], {}, {"findings": [], "findings_count": 1, "analyzers_used": sorted(CISCO_CORE_ANALYZERS)},
                       complete_report(["invalid"])):
            with self.subTest(report=report):
                self.assertIn(normalize_cisco_report(report)["status"], {"failed", "incomplete"})

    def test_suppressed_coverage_failure_is_still_incomplete(self):
        report = complete_report()
        report["suppressed_findings"] = [finding(rule_id="PROMPT_INJECTION_ANALYSIS_INCOMPLETE")]
        self.assertEqual(normalize_cisco_report(report)["status"], "incomplete")

    def test_remote_analyzer_is_not_silently_accepted(self):
        report = complete_report()
        report["analyzers_used"].append("llm_analyzer")
        self.assertEqual(normalize_cisco_report(report)["status"], "incomplete")

    def test_unknown_severity_is_preserved_as_review(self):
        result = normalize_cisco_report(complete_report([finding(severity="banana")]))
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(len(result["findings"]), 1)

    def test_raw_output_and_fields_are_bounded(self):
        report = complete_report([finding(snippet="x" * 100_000, title="\x1b[2J" + "x" * 1000)])
        result = normalize_cisco_report(report, include_raw=True)
        self.assertLessEqual(len(result["raw"]["text"]), 32_768)
        self.assertTrue(result["raw"]["truncated"])
        self.assertLessEqual(len(result["findings"][0]["excerpt"]), 2000)
        self.assertNotIn("\x1b", result["findings"][0]["title"])

    def test_paths_outside_snapshot_are_gaps(self):
        for path in ("/elsewhere/file.py", "../../file.py"):
            with self.subTest(path=path):
                result = normalize_cisco_report(complete_report([finding(file_path=path)]), snapshot_root="/snapshot")
                self.assertEqual(result["status"], "incomplete")

    def test_planned_nvidia_is_never_a_fake_scan(self):
        result = planned_engine("nvidia")
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["version"])
        self.assertEqual(result["expected_version"], "2.14.0")
        self.assertEqual(result["findings"], [])


@unittest.skipUnless(os.name == "posix", "Executable shebang stub tests require POSIX.")
class ProcessBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sentry-engine-tests-")
        self.base = Path(self.temporary.name)
        self.target = self.base / "snapshot space $(touch SENTINEL);"
        self.target.mkdir()
        (self.target / "SKILL.md").write_text("# Harmless fixture\n", encoding="utf-8")
        # Neither target import side effects nor an executable should run.
        (self.target / "sitecustomize.py").write_text("raise RuntimeError('TARGET IMPORTED')\n", encoding="utf-8")
        (self.target / "sample.py").write_text("raise RuntimeError('TARGET EXECUTED')\n", encoding="utf-8")
        self.tools = self.base / "tools"
        self.tools.mkdir()
        self.binary = self.tools / "skill-scanner"

    def tearDown(self):
        self.temporary.cleanup()

    def stub(self, scan_body=None, version_body=None):
        if scan_body is None:
            scan_body = "print(" + repr(json.dumps(complete_report())) + ")"
        if version_body is None:
            version_body = "print('skill-scanner " + CISCO_PINNED_VERSION + "')"
        script = "#!" + sys.executable + "\nimport os, sys, json, time\nfrom pathlib import Path\n"
        script += "if sys.argv[1:] == ['--version']:\n" + textwrap.indent(version_body, "    ") + "\n"
        script += "else:\n" + textwrap.indent(scan_body, "    ") + "\n"
        self.binary.write_text(script, encoding="utf-8")
        self.binary.chmod(0o700)
        return self.binary

    def test_fixed_argv_safe_cwd_and_no_inherited_secrets(self):
        record = self.tools / "record.json"
        body = (
            f"Path({str(record)!r}).write_text(json.dumps({{'argv':sys.argv[1:], 'cwd':os.getcwd(), 'env':dict(os.environ)}}))\n"
            "assert sys.stdin.read() == ''\n"
            "print(" + repr(json.dumps(complete_report())) + ")"
        )
        self.stub(body)
        with mock.patch.dict(os.environ, {
            "OPENAI_API_KEY": "test-secret", "AWS_SECRET_ACCESS_KEY": "test-secret",
            "GITHUB_TOKEN": "test-secret", "PYTHONPATH": str(self.target),
            "SKILL_SCANNER_CONFIG": str(self.target / "rules.yaml"),
        }):
            result = run_cisco(self.target, executable=self.binary)
        self.assertEqual(result["status"], "ok", result)
        observed = json.loads(record.read_text())
        self.assertEqual(observed["argv"], ["scan", str(self.target), "--format", "json", "--compact", "--policy", "strict", "--use-behavioral"])
        self.assertFalse(Path(observed["cwd"]).is_relative_to(self.target))
        self.assertEqual(observed["env"]["HOME"], observed["cwd"])
        for key in ("OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "PYTHONPATH", "SKILL_SCANNER_CONFIG"):
            self.assertNotIn(key, observed["env"])
        self.assertFalse((self.base / "SENTINEL").exists())
        self.assertFalse((self.target / "SENTINEL").exists())

    def test_missing_engine_is_explicit_even_if_optional(self):
        with mock.patch.dict(os.environ, {"PATH": ""}):
            for required in (True, False):
                result = run_cisco(self.target, required=required)
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["required"], required)
                self.assertEqual(result["gaps"][0]["code"], "ENGINE_NOT_INSTALLED")

    def test_target_local_executable_is_rejected(self):
        self.stub()
        candidate = self.target / "skill-scanner"
        candidate.write_bytes(self.binary.read_bytes())
        candidate.chmod(0o700)
        result = run_cisco(self.target, executable=candidate)
        self.assertEqual(result["status"], "incomplete")
        with mock.patch.dict(os.environ, {"PATH": str(self.target)}):
            self.assertEqual(run_cisco(self.target)["gaps"][0]["code"], "ENGINE_NOT_INSTALLED")

    def test_original_source_path_and_helpers_are_excluded(self):
        original = self.base / "original source"
        original.mkdir()
        source_tools = original / "bin"
        source_tools.mkdir()
        self.stub()
        source_binary = source_tools / "skill-scanner"
        source_binary.write_bytes(self.binary.read_bytes())
        source_binary.chmod(0o700)
        alias = self.base / "source-tools-alias"
        alias.symlink_to(source_tools, target_is_directory=True)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join((str(source_tools), str(alias)))}):
            result = run_cisco(self.target, forbidden_roots=[original])
            self.assertEqual(result["gaps"][0]["code"], "ENGINE_NOT_INSTALLED")
        record = self.tools / "path-record.json"
        self.stub(f"Path({str(record)!r}).write_text(json.dumps(os.environ['PATH']))\n"
                  "print(" + repr(json.dumps(complete_report())) + ")")
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join((str(source_tools), str(alias)))}):
            result = run_cisco(self.target, executable=self.binary, forbidden_roots=[original])
        self.assertEqual(result["status"], "ok", result)
        child_path = json.loads(record.read_text()).split(os.pathsep)
        self.assertNotIn(str(source_tools), child_path)
        self.assertNotIn(str(alias), child_path)

    def test_original_source_executable_and_invalid_roots_are_rejected(self):
        original = self.base / "original source"
        original.mkdir()
        self.stub()
        source_binary = original / "skill-scanner"
        source_binary.write_bytes(self.binary.read_bytes())
        source_binary.chmod(0o700)
        result = run_cisco(self.target, executable=source_binary, forbidden_roots=[original])
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["gaps"][0]["code"], "ENGINE_INPUT_INVALID")
        for roots in (["relative-source"], [original / "missing"], [source_binary], str(original)):
            with self.subTest(roots=roots):
                result = run_cisco(self.target, executable=self.binary, forbidden_roots=roots)
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["gaps"][0]["code"], "ENGINE_INPUT_INVALID")

    def test_symlink_engine_into_target_is_rejected(self):
        target_binary = self.target / "skill-scanner"
        target_binary.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        target_binary.chmod(0o700)
        self.binary.symlink_to(target_binary)
        self.assertEqual(run_cisco(self.target, executable=self.binary)["status"], "incomplete")

    def test_version_mismatch_prevents_scan(self):
        sentinel = self.base / "scan-ran"
        self.stub(f"Path({str(sentinel)!r}).write_text('wrong')", "print('skill-scanner 99.0.0')")
        result = run_cisco(self.target, executable=self.binary)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["version"], "99.0.0")
        self.assertEqual(result["gaps"][0]["code"], "ENGINE_VERSION_MISMATCH")
        self.assertFalse(sentinel.exists())

    def test_version_subprocess_is_bounded(self):
        self.stub(version_body="print('x' * 100_000)")
        result = run_cisco(self.target, executable=self.binary, max_output_bytes=1024)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["gaps"][0]["code"], "ENGINE_OUTPUT_LIMIT")

    def test_scan_output_is_bounded_including_stderr(self):
        self.stub("sys.stderr.write('x' * 100_000)\nsys.stderr.flush()\nprint('x' * 100_000)")
        result = run_cisco(self.target, executable=self.binary, max_output_bytes=1024, include_raw=True)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["gaps"][0]["code"], "ENGINE_OUTPUT_LIMIT")
        self.assertLess(len(result["raw"]["text"]), 2000)

    def test_timeout_is_incomplete_and_returns_promptly(self):
        self.stub("time.sleep(4)")
        start = time.monotonic()
        result = run_cisco(self.target, executable=self.binary, timeout_seconds=0.15)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["gaps"][0]["code"], "ENGINE_TIMEOUT")

    def test_invalid_json_and_nonzero_exit_never_ok(self):
        for body in ("print('not json')", "print('{}'); sys.exit(2)", "print('{\"findings\": NaN}')",
                     "print('{\"a\": 1, \"a\": 2}')", "print('{\"a\": 1e999}')"):
            with self.subTest(body=body):
                self.stub(body)
                self.assertEqual(run_cisco(self.target, executable=self.binary)["status"], "failed")

    def test_behavioral_must_be_reported_if_requested(self):
        self.stub("print(" + repr(json.dumps(complete_report(behavioral=False))) + ")")
        self.assertEqual(run_cisco(self.target, executable=self.binary)["status"], "incomplete")
        self.assertEqual(run_cisco(self.target, executable=self.binary, use_behavioral=False)["status"], "ok")

    def test_cli_findings_exit_zero_still_report_findings(self):
        self.stub("print(" + repr(json.dumps(complete_report([finding()]))) + ")")
        self.assertEqual(run_cisco(self.target, executable=self.binary)["status"], "findings")

    def test_unbounded_or_target_config_options_rejected(self):
        for options in ({"timeout_seconds": float("inf")}, {"timeout_seconds": 0},
                        {"max_output_bytes": 0}, {"policy": str(self.target / "policy.yaml")}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                run_cisco(self.target, **options)


if __name__ == "__main__":
    unittest.main()
