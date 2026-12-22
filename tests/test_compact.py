"""Exercise Compact presentation with synthetic cases and real P0 output."""
from copy import deepcopy
import contextlib
from html.parser import HTMLParser
import io
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest import TestCase
from zipfile import ZipFile

import test_reporting as p0
from compact import SUMMARY_LIMIT, read_registry, render
from model import apply_status, dump
from advisories import Verification
from report import build_report, publish


class DetailsParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.blocks = 0

    def handle_starttag(self, tag, attrs):
        if tag == "details":
            self.depth += 1
            self.blocks += 1

    def handle_endtag(self, tag):
        if tag == "details":
            self.depth -= 1
            assert self.depth >= 0


class CompactTest(TestCase):
    def setUp(self):
        self.fixture = p0.ReportTest()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.fixtures()

    def sections(self, text):
        markers = ("## 🔴 FAIL", "## 🟡 WARNING", "## 🟢 PASS", "## ⚪ NOT_APPLICABLE",
                   "## 已知問題與 Expected Finding", "<summary>執行識別與原始證據</summary>", "## 完整報告")
        offsets = [text.index(marker) for marker in markers]
        self.assertEqual(offsets, sorted(offsets))
        self.assertTrue(text.startswith("# SECURITY-CI — SECURITY SCAN\n"))
        self.assertIn("Laravel Security CI：驗證 Composer", text)
        parser = DetailsParser()
        parser.feed(text)
        self.assertEqual(parser.depth, 0)
        self.assertGreaterEqual(parser.blocks, 1)

    def store_semgrep(self, level, data=(), errors=(), code=0):
        self.fixture.store("semgrep-" + level, code, {"results": list(data), "errors": list(errors),
                                                      "paths": {"scanned": ["app/a.php"]}})
    def composer(self, vulnerability):
        return {"advisories": {"example/direct": [{"affectedVersions": "<1.5", "cve": p0.PUBLIC_ID,
                                                    "severity": "high"}]} if vulnerability else [],
                "abandoned": {"example/dev": "example/replacement"}}

    def secret(self, phase, commit=None):
        entry = {"File": "app/a,%.php", "StartLine": 8, "EndLine": 9, "RuleID": "security-ci-fake-test-token",
                 "Secret": p0.FAKE, "Match": p0.FAKE}
        if commit:
            entry["Commit"] = commit
        dump(self.fixture.raw / f"gitleaks-{phase}.json", [entry])
        (self.fixture.raw / f"gitleaks-{phase}.state").write_text("1")

    def test_clean_and_confirmed_non_pr_subcheck_only(self):
        self.fixture.env["GITHUB_EVENT_NAME"] = "push"
        report = self.fixture.build()
        text = render(report, workflow="Laravel Security CI")
        self.sections(text)
        self.assertIn("🔴 FAIL 0 · 🟡 WARNING 0 · 🟢 PASS 4 · ⚪ NOT_APPLICABLE 0", text)
        self.assertEqual(text.count("- 🟢 PASS ·"), 4)
        self.assertIn("**Security Gate：PASS**", text)
        self.assertIn("GITLEAKS／PR History 子檢查", text)
        self.assertIn("本次無 PR base；有 PR base 時掃描", text)
        self.assertIn("Workflow Name** Laravel Security CI", text)
        self.assertIn("Artifact Name／ID** security-ci-report / N/A", text)
        self.assertNotIn("/artifacts/", text)
        self.assertIn("Finding 風險統計（0 筆）", text)
        report["scans"]["composer"]["exit_code"] = 1
        inconsistent = render(report)
        self.assertIn("🔴 FAIL 1", inconsistent)
        self.assertIn("Security Gate：PASS", inconsistent)

    def test_compose_warning_failure_mixed_and_actionable_fields(self):
        self.fixture.store("composer", 0, self.composer(False))
        text = render(self.fixture.build())
        self.assertIn("🟡 WARNING（1 項檢查／1 筆 Findings）", text)
        self.assertIn("🟢 PASS（3）", text)
        self.assertIn("Security Gate：PASS", text)
        self.fixture.store("composer", 1, self.composer(True))
        report = self.fixture.build(dict(p0.SUCCESS, composer="failure"))
        text = render(report)
        self.sections(text)
        self.assertIn("🔴 FAIL（1 項檢查／2 筆 Findings）", text)
        fail = text.split("## 🟡")[0]
        self.assertEqual(fail.count("#### [COM-"), 2)
        self.assertIn("### COMPOSER-AUDIT", fail)
        self.assertIn("**預期結果**", fail)
        self.assertIn("**實際結果** failure", fail)
        card = fail.split("展開原始掃描證據與修正細節", 1)[0]
        for value in ("composer.json", "example/direct", "受影響版本範圍", p0.PUBLIC_ID, "關鍵原始訊息",
                      "建議修正", "應用程式的使用路徑", "已確認修補版本"):
            self.assertIn(value, card)
        self.assertNotIn("composer why --locked", card)
        self.assertIn("composer why --locked", fail)
        self.assertIn("查核已關閉", text)
        unavailable = build_report(self.fixture.raw, self.fixture.path, dict(p0.SUCCESS, composer="failure"),
                                   self.fixture.env, Verification(fetch=lambda *_: (None, "Timeout")))
        self.assertIn("查核限制** Timeout", render(unavailable))
        self.assertEqual(unavailable["gate"], report["gate"])

    def test_warning_error_info_and_execution_failures(self):
        sem = self.fixture.semgrep
        self.store_semgrep("warning", [sem("php-review-unserialize", "WARNING")])
        self.store_semgrep("info", [sem("info-rule", "INFO")])
        warn = render(self.fixture.build())
        self.assertIn("🟡 WARNING（1 項檢查／2 筆 Findings）", warn)
        self.assertIn("SEMGREP-INFO · 補充掃描", warn)
        self.assertIn("Security Gate：PASS", warn)
        self.assertIn("程式碼模式", warn)
        self.assertIn("Function／Method** N/A", warn)
        self.store_semgrep("warning", errors=[{"type": "Timeout"}], code=2)
        self.store_semgrep("error", [sem("php-no-eval", "ERROR")], code=1)
        self.fixture.store("composer", 2, None)
        report = self.fixture.build(dict(p0.SUCCESS, composer="failure", **{
            "semgrep-warning": "failure", "semgrep-error": "failure"}))
        text = render(report)
        self.assertIn("🔴 FAIL（3 項檢查／3 筆 Findings）", text)
        self.assertIn("掃描執行錯誤** 2", text)
        self.assertLess(text.index("掃描異常 · execution"), text.index("php-no-eval · 規則命中"))
        self.assertIn("Before／After 建議範例", text)
        self.assertIn("php-no-eval", text.split("<summary>展開原始掃描證據")[2])

    def test_missing_corrupted_and_incomplete_success_keep_gate(self):
        (self.fixture.raw / "composer.json").unlink()
        (self.fixture.raw / "semgrep-warning.json").write_text("{")
        (self.fixture.raw / "gitleaks-history.state").write_text("unresolved-ref")
        outcomes = dict(p0.SUCCESS, gitleaks="failure", **{"semgrep-warning": "skipped"})
        report = self.fixture.build(outcomes)
        text = render(report)
        self.assertIn("🔴 FAIL 3 · 🟡 WARNING 0 · 🟢 PASS 1 · ⚪ NOT_APPLICABLE 0", text)
        self.assertIn("Gate 阻擋檢查** SEMGREP-WARNING、GITLEAKS", text)
        self.assertIn("原掃描 outcome 為 success", text)
        self.assertIn("掃描資料不完整", text)
        self.assertNotIn("PR History 子檢查** · 本次無 PR base", text)
        self.assertEqual(report["gate"]["result"], "FAIL")
        text = render(self.fixture.build())
        self.assertIn("🔴 FAIL 3", text)
        self.assertIn("Security Gate：PASS", text)

    def test_secret_paths_approval_evidence_and_escaping(self):
        self.secret("tree")
        self.secret("history", "c" * 40)
        self.fixture.store("gitleaks", 1, {})
        self.fixture.env["GITHUB_EVENT_NAME"] = "pull_request"
        report = self.fixture.build(dict(p0.SUCCESS, gitleaks="failure"))
        first, second = report["findings"]
        self.assertEqual(first["id"], second["id"])
        registry = {"findings": {first["id"]: {"status": "Accepted Risk", "reviewer": "security",
                    "reason": "review <script> [link](javascript:alert(1)) " + p0.FAKE,
                    "approved_at": "2026-12-22", "expires": "2099-01-01", "known_issue_id": "RISK-1"}},
                    "expected": p0.load(p0.CONFIG / "finding-status.json")["expected"]}
        report = build_report(self.fixture.raw, self.fixture.path, dict(p0.SUCCESS, gitleaks="failure"),
                              self.fixture.env, Verification(False), registry=registry)
        first, second = report["findings"]
        first["title"] = "<script> [link](javascript:alert(1))"
        report_copy = deepcopy(report)
        text = render(report, registry=registry, lookup="已查核", artifact_id="222", artifact_outcome="success")
        self.assertEqual(report, report_copy)
        for field in ("Accepted Risk", "已確認命中 RISK-1", "2099-01-01", "Expected** 2", "Working Tree",
                      "PR History", "GITLEAKS", "blob/" + "c" * 40, "a%2C%25.php#L8-L9",
                      "actions/runs/101/artifacts/222", "命中 2 筆"):
            self.assertIn(field, text)
        self.assertNotIn("<script>", text)
        self.assertNotIn("](javascript:", text)
        self.assertNotIn(p0.FAKE, text)
        blocks = re.findall(r"^#### (EV-[a-f0-9]+) · gitleaks", text, re.M)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(text.count(blocks[0]), 3)
        missing_commit = deepcopy(report)
        historical = next(finding for finding in missing_commit["findings"] if finding["scan_scope"] == "PR History")
        historical["location"]["commit"] = None
        partial = render(missing_commit)
        self.assertIn("尚未確認此位置的 commit", partial)
        self.assertEqual(partial.count("a%2C%25.php#L8-L9"), 1)
        registry["findings"][first["id"]]["status"] = "False Positive"
        apply_status([first, second], report["run"]["repository"], registry, "2026-12-22")
        text = render(report, registry=registry, lookup="已查核")
        self.assertIn("處理狀態** False Positive", text)
        self.assertIn("Security Gate：FAIL", text)
        self.assertIn("🔴 FAIL 1", text)
        registry["findings"][first["id"]]["expires"] = "2020-01-01"
        registry["findings"][first["id"]]["status"] = "Accepted Risk"
        report["status_records_rejected"] = apply_status([first, second], "org/repo", registry, "2026-12-22")
        self.assertIn("依據不足或已過期", render(report, registry=registry, lookup="已查核"))

    def test_known_issue_lookup_distinguishes_no_match_and_failure(self):
        report = self.fixture.build()
        self.assertIn("未執行查核", render(report))
        path = self.fixture.path / "bad.json"
        path.write_text("{")
        registry, lookup = read_registry(path)
        self.assertIn("已知問題查核** 查核失敗", render(report, registry=registry, lookup=lookup))
        self.assertIn("已知問題查核** 已查核 · 命中 0 筆", render(report, lookup="已查核"))

    def test_capacity_preserves_count_and_prioritizes_runtime_and_blockers(self):
        sem = self.fixture.semgrep
        findings = [sem("php-review-unserialize", "WARNING", f"app/{n}.php") for n in range(980)]
        self.store_semgrep("warning", findings, errors=[{"type": "ParseError", "path": "app/parser.php"}], code=2)
        self.store_semgrep("error", [sem("php-no-eval", "ERROR")], code=1)
        report = self.fixture.build(dict(p0.SUCCESS, **{"semgrep-warning": "failure", "semgrep-error": "failure"}))
        full = render(report)
        self.assertEqual(full.count("#### [SEM-"), 982)
        self.assertIn("Parser Error 1", full)
        for limit in (30_000, SUMMARY_LIMIT):
            text = render(report, limit)
            self.sections(text)
            self.assertLessEqual(len(text.encode()), limit)
            shown = text.count("#### [SEM-")
            self.assertIn("容量限制：" + str(982 - shown) + " 筆未顯示", text)
            self.assertIn("app/parser.php", text)
            self.assertIn("php-no-eval · 規則命中", text)
            self.assertIn("actions/runs/101", text)
        reversed_report = {**report, "findings": list(reversed(report["findings"]))}
        self.assertEqual(render(report, 30_000), render(reversed_report, 30_000))

    def test_replay_five_p0_artifacts_json_schema_and_annotation_compatibility(self):
        import hashlib

        if find_spec("jsonschema"):
            from jsonschema import validate
        else:
            validate = None
        schema = p0.load(p0.CONFIG / "findings.schema.json")
        location = p0.ROOT / "docs/p0/remote-acceptance"
        evidence = json.loads((location / "RUN_EVIDENCE.json").read_text())
        for case in evidence["cases"]:
            with self.subTest(case=case["test"]):
                spec, = case["artifacts"]
                archive = location / spec["local_zip"]
                self.assertEqual("sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(), spec["digest"])
                with ZipFile(archive) as pack:
                    original = pack.read("findings.json")
                report = json.loads(original)
                output = self.fixture.path / case["test"]
                summary = self.fixture.path / (case["test"] + ".md")
                annotations = io.StringIO()
                with contextlib.redirect_stdout(annotations):
                    publish(report, output, summary, workflow="Laravel Security CI")
                replay = p0.load(output / "findings.json")
                if validate:
                    validate(replay, schema)
                self.assertEqual(replay, report)
                self.assertEqual((output / "findings.json").read_bytes(), original)
                self.assertIn(report["gate"]["result"], summary.read_text())
                self.assertEqual((output / "security-report.md").read_text().count("\n#### ["),
                                 report["counts"]["total"])
                for finding in report["findings"]:
                    if finding["location"]["annotation_eligible"]:
                        self.assertIn(finding["id"], annotations.getvalue())
                self.assertNotIn(p0.FAKE, annotations.getvalue())

    def test_cli_after_upload_uses_real_id_in_summary_only(self):
        report = self.fixture.build()
        output = self.fixture.path / "published"
        summary = self.fixture.path / "step-summary.md"
        publish(report, output)
        before = (output / "findings.json").read_bytes()
        command = [sys.executable, str(p0.ACTION / "reporting/report.py"),
                   str(self.fixture.raw), str(output), "--summary-only"]
        subprocess.run(command, check=True, env=dict(os.environ, GITHUB_STEP_SUMMARY=str(summary),
                       GITHUB_WORKFLOW="Laravel Security CI", SUMMARY_ARTIFACT_ID="123", SUMMARY_ARTIFACT_OUTCOME="success"))
        self.assertIn("actions/runs/101/artifacts/123", summary.read_text())
        self.assertIn("Artifact 上傳狀態** 已上傳", summary.read_text())
        failed = render(report, artifact_id="123", artifact_outcome="failure")
        self.assertIn("Artifact 上傳狀態** 上傳失敗", failed)
        self.assertNotIn("/artifacts/123", failed)
        self.assertEqual((output / "findings.json").read_bytes(), before)
