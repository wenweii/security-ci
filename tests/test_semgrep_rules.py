import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORTING = ROOT / ".github/actions/laravel-security/reporting"
FIXTURES = ROOT / "tests/fixtures/semgrep"
sys.path.insert(0, str(REPORTING))
from capture import command
from source_reports import parse_semgrep


@unittest.skipUnless(shutil.which("semgrep"), "Install the CI-pinned Semgrep to run rule fixtures.")
class SemgrepRuleTest(unittest.TestCase):
    def test_warning_fixtures_through_ci_scan_and_reporting(self):
        expected = set()
        safe = set()
        fixtures = set()
        for fixture in FIXTURES.rglob("*.php"):
            path = fixture.relative_to(FIXTURES).as_posix()
            fixtures.add(path)
            for line, text in enumerate(fixture.read_text().splitlines(), start=1):
                annotation = re.match(r"\s*(?://|\{\{--)\s*(ruleid|ok): ([\w-]+)", text)
                if annotation:
                    cases = expected if annotation[1] == "ruleid" else safe
                    cases.add((path, line + 1, annotation[2]))
        self.assertTrue(expected)
        self.assertEqual({case[2] for case in expected}, {case[2] for case in safe})

        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            caller = shutil.copytree(FIXTURES, scratch / "caller")
            env = dict(os.environ, SEMGREP_ENABLE_VERSION_CHECK="0",
                       SEMGREP_SETTINGS_FILE=str(scratch / "settings.yml"),
                       SEMGREP_LOG_FILE=str(scratch / "semgrep.log"))
            for severity in ("warning", "error"):
                with self.subTest(severity=severity):
                    source = f"semgrep-{severity}"
                    scan = subprocess.run(command(source), cwd=caller, env=env, capture_output=True,
                                          text=True, timeout=60)
                    self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
                    raw = json.loads(scan.stdout)
                    self.assertEqual(raw["errors"], [])
                    if severity == "error":
                        self.assertEqual(raw["results"], [])
                        continue

                    self.assertEqual(set(raw["paths"]["scanned"]), fixtures)
                    findings, complete, _ = parse_semgrep({"source": source, "exit_code": scan.returncode}, raw)
                    self.assertTrue(complete)
                    cases = {(item["location"]["path"], item["location"]["start_line"], item["rule"])
                             for item in findings}
                    self.assertFalse(cases & safe)
                    self.assertEqual(cases, expected)
                    self.assertEqual(len(findings), len(expected))
                    for item in findings:
                        self.assertEqual(item["original_severity"], "WARNING")
                        self.assertFalse(item["scan_metadata"]["blocking"])
                        self.assertNotEqual(item["risk_level"], "Unknown")
                        self.assertTrue(item["before"] and item["after"] and item["references"])
