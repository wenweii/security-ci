from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/actions/laravel-security/reporting"))
from composer_policy import review
from composer_report import Dependencies
from monthly_review import package_health, scan_history, semgrep_metrics


def package(name="psr/log", repository="php-fig/log"):
    return {"name": name, "version": "3.0.2", "source": {"url": f"https://github.com/{repository}.git"},
            "dist": {"url": f"https://api.github.com/repos/{repository}/zipball/ref"}}


class SupplyChainReviewTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.date = datetime(2026, 12, 23, tzinfo=timezone.utc)

    def save(self, manifest, packages):
        (self.path / "composer.json").write_text(json.dumps(manifest))
        (self.path / "composer.lock").write_text(json.dumps({"packages": packages, "packages-dev": []}))
        return Dependencies(self.path)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.path), *args], stderr=subprocess.PIPE, text=True).strip()

    def test_pr_origin_change_and_plugin_remain_advisory_and_redacted(self):
        self.save({"require": {"psr/log": "^3.0"}}, [package()])
        self.git("init")
        self.git("add", "composer.json", "composer.lock")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-m", "Base fixture")
        revision = self.git("rev-parse", "HEAD")
        self.save({"require": {"psr/log": "^3.0", "example/plugin": "^3.0"},
                   "repositories": [{"type": "composer", "url": "https://name:private-value@example.test"}],
                   "config": {"allow-plugins": True}},
                  [package(repository="example/log"), dict(package("example/plugin", "example/plugin"), type="composer-plugin")])
        findings, coverage = review({"source": "composer", "exit_code": 0}, Dependencies(self.path), self.path, revision)
        self.assertTrue(coverage["complete"])
        self.assertEqual(coverage["base_sha"], revision)
        self.assertEqual({item["policy_category"] for item in findings},
                         {"repository", "plugin", "source", "origin_change", "unconfirmed"})
        self.assertTrue(all(not item["scan_metadata"]["blocking"] for item in findings))
        self.assertNotIn("private-value", json.dumps(findings))

    def test_monthly_only_queries_approved_public_maintenance(self):
        inventory = self.save({"require": {"psr/log": "^3.0", "example/private": "^3.0"}},
                              [package(), package("example/private", "example/private")])
        queried = []

        def metadata(name):
            queried.append(name)
            return {"repository": "https://github.com/php-fig/log", "versions": {
                "3.0.2": {"version": "3.0.2", "version_normalized": "3.0.2.0", "time": "2024-09-11T13:17:53+00:00"}}}

        def api(endpoint):
            queried.append(endpoint)
            return b'{"archived": false}'

        rows = {item["package"]: item for item in package_health(inventory, self.date, api, metadata)}
        self.assertEqual(queried, ["psr/log", "repos/php-fig/log"])
        self.assertEqual(rows["psr/log"]["latest_stable"], "3.0.2")
        self.assertEqual(rows["psr/log"]["signals"], ["距最近穩定版發佈已達複查門檻"])
        self.assertIsNone(rows["example/private"]["archived"])

    def test_monthly_rejects_mismatched_artifacts_and_reports_gaps(self):
        repo = "owner/demo"
        run = {"event": "push", "status": "completed", "head_branch": "main", "head_sha": "a" * 40,
               "head_repository": {"full_name": repo}, "run_attempt": 1}
        entry = {"name": "security-ci-report", "expired": False, "size_in_bytes": 1200}
        report = {"schema_version": "1.0", "run": {"repository": repo, "caller_sha": run["head_sha"],
                  "run_attempt": "1", "run_id": "1"}, "scans": {key: {"integrity": "Complete", "duration_seconds": 2}
                  for key in ("semgrep-error", "semgrep-warning", "semgrep-info")}, "findings": [
                      {"scanner": "semgrep", "finding_type": "rule_match", "rule": "php-review-request-output",
                       "status": "False Positive"}]}
        archive = BytesIO()
        with ZipFile(archive, "w") as output:
            output.writestr("findings.json", json.dumps(report))
        responses = {
            f"repos/{repo}/actions/workflows/security-ci.yml/runs": json.dumps([{"workflow_runs": [
                dict(run, id=1), dict(run, id=2), dict(run, id=3, event="pull_request")]}]).encode(),
            f"repos/{repo}/actions/runs/1/artifacts": json.dumps({"artifacts": [dict(entry, id=11)]}).encode(),
            f"repos/{repo}/actions/runs/2/artifacts": json.dumps({"artifacts": [dict(entry, id=22)]}).encode(),
            f"repos/{repo}/actions/artifacts/11/zip": archive.getvalue(),
            f"repos/{repo}/actions/artifacts/22/zip": archive.getvalue(),
        }
        reports, gaps, eligible = scan_history(lambda endpoint, *_: responses[endpoint], repo, "main", self.date)
        self.assertEqual((set(reports), eligible), ({1}, 2))
        self.assertEqual([item["run"] for item in gaps], [2])
        metrics = semgrep_metrics(reports)
        self.assertEqual(metrics["p95_seconds"], 6)
        self.assertEqual(metrics["rules"]["php-review-request-output"]["false_positive"], 1)
