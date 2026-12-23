import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/laravel-security"
sys.path.insert(0, str(ACTION / "reporting"))
from advisories import Verification
from composer_report import parse_composer
from model import CONFIG, POLICIES, apply_status, dump, load
from report import build_report, emit_annotations, escape_command, publish, render
from source_reports import CATALOG, parse_semgrep, report_gitleaks

PUBLIC_ID = "CVE-2024-50345"
FAKE = "SECURITY_CI_TEST_TOKEN_" + "Z" * 24
SUCCESS = dict.fromkeys((*POLICIES, "semgrep-info"), "success")


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.raw = self.path / "private"
        self.raw.mkdir()
        self.env = {"GITHUB_REPOSITORY": "wenweii/laravel-security-demo", "GITHUB_REF_NAME": "main",
                    "GITHUB_SHA": "a" * 40, "CENTRAL_WORKFLOW_SHA": "b" * 40, "GITHUB_RUN_ID": "101",
                    "ARTIFACT_RETENTION": "90", "ARTIFACT_RETENTION_REQUESTED": "90"}

    def fixtures(self):
        (self.path / "composer.json").write_text('{"require": {\n  "example/direct": "^1"\n}, "require-dev": {"example/dev": "^1"}}')
        dump(self.path / "composer.lock", {
            "packages": [{"name": "example/direct", "version": "1.0.0", "require": {"example/indirect": "^1"}},
                         {"name": "example/indirect", "version": "1.2.0"}],
            "packages-dev": [{"name": "example/dev", "version": "1.0.0"}],
        })
        for name in SUCCESS:
            if name == "composer":
                self.store(name, 0, {"advisories": [], "abandoned": []})
            else:
                self.store(name, 0, {"results": [], "errors": [], "paths": {"scanned": [], "skipped": []}})
        dump(self.raw / "gitleaks-tree.json", [])
        (self.raw / "gitleaks-tree.state").write_text("0")
        (self.raw / "gitleaks-history.state").write_text("not-applicable")

    def store(self, source, code, data):
        dump(self.raw / f"{source}.run.json", {"source": source, "exit_code": code, "version": "1.2.3"})
        dump(self.raw / f"{source}.json", data)

    def build(self, outcomes=None):
        return build_report(self.raw, self.path, SUCCESS if outcomes is None else outcomes,
                            self.env, Verification(False))

    def semgrep(self, name, severity, path="app/a.php", start=30):
        return {"check_id": f"some.prefix.{name}", "path": path, "start": {"line": start},
                "end": {"line": start + 1}, "extra": {"severity": severity, "message": FAKE, "lines": FAKE}}

    def test_gate_truth_table_uses_original_shell(self):
        source = (ACTION / "action.yml").read_text()
        gate = source.split("    - name: Final Security Gate\n")[1].split("      run: |\n")[1].split("\n\n    - name:")[0]
        script = "\n".join(row[8:] for row in gate.splitlines())
        names = ("COMPOSER_RESULT", "GITLEAKS_RESULT", "SEMGREP_ERROR_RESULT", "SEMGREP_WARNING_RESULT")
        for results in itertools.product(("success", "failure", "skipped", ""), repeat=4):
            env = dict(os.environ, **dict(zip(names, results)), REPORT_RESULT="failure",
                       ARTIFACT_RESULT="failure", GITHUB_STEP_SUMMARY=os.devnull)
            check = subprocess.run(["bash", "-c", script], env=env, capture_output=True)
            self.assertEqual(check.returncode, int(not all(value == "success" for value in results)), results)
        self.assertIn("name: security-gate", (ROOT / ".github/workflows/laravel-security-required.yml").read_text())

    def test_composer_classification_and_dependency_locations(self):
        self.fixtures()
        scan = {"source": "composer", "exit_code": 1}
        audit = {"advisories": {
            "example/direct": [{"affectedVersions": "<1.5", "cve": PUBLIC_ID}],
            "example/indirect": [{"affectedVersions": "<1.5"}],
        }, "abandoned": {"example/dev": "example/replacement"}}
        entries, complete, _ = parse_composer(scan, audit, self.path, Verification(False))
        self.assertTrue(complete)
        first, second, third = entries
        self.assertEqual(first["location"]["path"], "composer.json")
        self.assertEqual(first["location"]["start_line"], 2)
        self.assertEqual(second["location"]["path"], "composer.lock")
        self.assertTrue(second["location"]["start_line"])
        self.assertEqual(second["dependency_type"], "Transitive")
        self.assertEqual(second["dependency_chains"]["require"], ["example/direct", "example/indirect"])
        self.assertEqual(third["dependency_scope"], "Development")
        self.assertFalse(third["scan_metadata"]["blocking"])
        for stderr, expected in [
            ("Your requirements could not be resolved " + FAKE, "dependency_conflict"),
            ("schema error " + FAKE, "configuration_error"),
            ("curl error 28 " + FAKE, "execution_error")]:
            errors, complete, _ = parse_composer(dict(scan, _stderr=stderr), None, self.path, Verification(False))
            self.assertFalse(complete)
            self.assertEqual(errors[0]["category"], expected)
            self.assertNotIn(FAKE, json.dumps(errors))
        scan["missing_inputs"] = ["composer.lock"]
        errors, complete, _ = parse_composer(scan, None, self.path, Verification(False))
        self.assertFalse(complete)
        self.assertEqual(errors[0]["category"], "configuration_error")

    def test_public_sources_are_bounded_and_reconciled(self):
        calls = []
        def fetch(url, timeout):
            calls.append((url, timeout))
            return [{
                "cve_id": PUBLIC_ID, "vulnerabilities": [{"package": {"ecosystem": "composer", "name": "example/direct"},
                    "vulnerable_version_range": "< 1.5", "first_patched_version": "1.5.0"}],
                "cvss_severities": {"cvss_v3": {"score": 7.1, "vector_string": "CVSS:3.1/AV:N/AC:L"}},
            }], None

        verifier = Verification(fetch=fetch)
        self.assertEqual(verifier.enrich([PUBLIC_ID], "example/direct", "<1.5")["minimum_patched_version"], "1.5.0")
        conflict = verifier.enrich([PUBLIC_ID], "example/direct", "<2")
        self.assertIsNone(conflict["minimum_patched_version"])
        self.assertTrue(conflict["source_differences"])
        self.assertEqual(conflict["cvss"][0]["version"], "3.1")
        self.assertEqual(len(calls), 1)
        self.assertNotIn("example", calls[0][0])
        self.assertLessEqual(calls[0][1], 3)
        for failure in ("Timeout", "DNS 解析失敗", "HTTP 錯誤"):
            verify = Verification(fetch=lambda *args: (None, failure))
            info = verify.enrich([PUBLIC_ID], "example/direct", "<1.5")
            self.assertIsNone(info["minimum_patched_version"])
            self.assertEqual(info["verification_reason"], failure)
            self.assertEqual(verify.records[0]["attempts"], 1 if failure == "HTTP 錯誤" else 2)

    def test_semgrep_all_rules_and_missing_coverage(self):
        for name, recipe in CATALOG.items():
            self.assertTrue(all(recipe.get(key) for key in ("before", "after", "references", "verification")))
            level = "WARNING" if "review" in name else "ERROR"
            source = "semgrep-" + level.lower()
            code = int(level == "ERROR")
            found, complete, _ = parse_semgrep({"source": source, "exit_code": code},
                {"results": [self.semgrep(name, level)], "errors": [], "paths": {"scanned": ["app/a.php"]}})
            self.assertTrue(complete)
            self.assertEqual(found[0]["scan_metadata"]["blocking"], bool(code))
            self.assertNotIn(FAKE, json.dumps(found))
        issues, complete, coverage = parse_semgrep({"source": "semgrep-warning", "exit_code": 2},
            {"results": [], "errors": [{"type": "Timeout", "path": "app/a.php"},
              {"type": ["PartialParsing", []], "path": "app/b.php"}], "paths": {"scanned": []}})
        self.assertFalse(complete)
        self.assertEqual([item["category"] for item in issues], ["timeout", "parser_error"])
        self.assertEqual(coverage["failed_paths"], ["app/a.php", "app/b.php"])
        self.fixtures()
        for payload in ("", "{"):
            (self.raw / "semgrep-error.json").write_text(payload)
            result = self.build(dict(SUCCESS, **{"semgrep-error": "failure"}))
            self.assertEqual(result["scans"]["semgrep-error"]["integrity"], "Incomplete")
            self.assertIn("掃描資料不完整", render(result))

    def test_semgrep_keeps_catalog_rule_when_runner_prefix_is_too_long_to_publish(self):
        name = "laravel-review-route-csrf-middleware-removal"
        prefix = "home.runner.work.laravel-security-demo.laravel-security-demo.security-ci-source..github.actions.laravel-security.config."
        match = self.semgrep(name, "WARNING", "routes/web.php")
        match["check_id"] = prefix + name
        self.assertGreater(len(match["check_id"]), 160)
        unknown = dict(match, check_id=prefix + FAKE)
        findings, complete, _ = parse_semgrep({"source": "semgrep-warning", "exit_code": 0},
            {"results": [match, unknown], "errors": [], "paths": {"scanned": ["routes/web.php"]}})

        self.assertTrue(complete)
        known, unrecognized = findings
        self.assertEqual(known["rule"], name)
        self.assertEqual(known["recommendation"], CATALOG[name]["recommendation"])
        self.assertIsNone(known["original_rule_id"])
        self.assertIsNone(unrecognized["rule"])
        self.assertIsNone(unrecognized["original_rule_id"])
        self.assertNotIn(FAKE, json.dumps(findings))

    def test_secret_coverage_status_and_safe_publication(self):
        self.fixtures()
        record = {"File": "app/a,%.php", "StartLine": 2, "EndLine": 2, "RuleID": "security-ci-fake-test-token",
                  "Secret": FAKE, "Match": FAKE, "Description": FAKE, "Email": FAKE}
        for phase in ("tree", "history"):
            dump(self.raw / f"gitleaks-{phase}.json", [record])
            (self.raw / f"gitleaks-{phase}.state").write_text("1")
        result = self.build(dict(SUCCESS, gitleaks="failure"))
        self.assertEqual(result["counts"]["expected"], 2)
        first, second = result["findings"]
        self.assertEqual(first["id"], second["id"])
        self.assertNotEqual(first["scan_scope"], second["scan_scope"])
        registry = {"expected": [], "findings": {first["id"]: {"status": "Fixed"}}}
        self.assertEqual(apply_status([first], "org/repo", registry, "2026-12-22"), [first["id"]])
        for state in ({"status": "Accepted Risk", "reviewer": "owner", "reason": "reason", "approved_at": "2026-12-01",
                       "expires": "2026-12-21"}, {"status": "False Positive", "reason": "missing reviewer"}):
            registry["findings"][first["id"]] = state
            self.assertEqual(apply_status([first], "org/repo", registry, "2026-12-22"), [first["id"]])
        output = self.path / "published"
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            publish(result, output, self.path / "summary.md")
        self.assertIn("file=app/a%2C%25.php,line=2", stream.getvalue())
        self.assertIn("app/a%2C%25.php#L2", (self.path / "summary.md").read_text())
        for text in [stream.getvalue(), (self.path / "summary.md").read_text(), *[p.read_text() for p in output.iterdir()]]:
            self.assertNotIn(FAKE, text)
        self.assertEqual(escape_command("a,:\n\r%", True), "a%2C%3A%0A%0D%25")
        self.assertEqual(result["gate"]["result"], "FAIL")
        self.assertEqual(result["scans"]["gitleaks"]["integrity"], "Complete")

    def test_summary_overflow_keeps_full_evidence(self):
        self.fixtures()
        records = [self.semgrep("php-review-unserialize", "WARNING", f"app/{index}.php") for index in range(520)]
        records += [self.semgrep("unknown<script>", "INFO", "../../forged\n::error::bad")]
        self.store("semgrep-warning", 0, {"results": records[:-1], "errors": [], "paths": {"scanned": []}})
        self.store("semgrep-info", 0, {"results": records[-1:], "errors": [], "paths": {"scanned": []}})
        result = self.build()
        short, full = render(result, 30_000), render(result)
        self.assertEqual(result["counts"]["total"], 521)
        self.assertLessEqual(len(short.encode()), 30_000)
        self.assertIn("筆未顯示", short)
        self.assertIn("actions/runs/101", short)
        self.assertIn("<details>", short)
        self.assertEqual(full.count("#### [SEM-"), 521)
        self.assertNotIn("<script>", full)
        self.assertNotIn("::error::bad", full)
        self.assertEqual(result["gate"]["result"], "PASS")

    def test_schema_and_invalid_merge_base(self):
        self.fixtures()
        (self.raw / "gitleaks-history.state").write_text("unresolved-merge-base")
        findings, complete, coverage = report_gitleaks({"exit_code": 2}, self.raw)
        self.assertFalse(complete)
        self.assertEqual(findings[0]["category"], "unresolved-merge-base")
        self.assertEqual(coverage["phases"]["tree"]["exit_code"], 0)
        try:
            import jsonschema
        except ImportError:
            self.skipTest("Install jsonschema to validate the artifact schema.")
        jsonschema.validate(self.build(), load(CONFIG / "findings.schema.json"))


if __name__ == "__main__":
    unittest.main()
