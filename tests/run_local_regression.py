"""Run the unchanged Demo fixture commits with the actual local scanners."""
import argparse
import contextlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from test_reporting import ACTION, POLICIES
from advisories import Verification
from model import dump
from report import build_report, publish

CASE_REFS = {
    "TC-01": ("tc01-safe-baseline", {}),
    "TC-02": ("tc02-fake-token", {"gitleaks": 1}),
    "TC-03": ("tc03-semgrep-error", {"semgrep-error": 1}),
    "TC-04": ("tc04-composer-audit", {"composer": 1}),
    "TC-05": ("tc05-clean-history", {}),
    "WARNING": ("policy-warning-advisory", {}),
}


def git(directory, *args):
    return subprocess.check_output(["git", "-C", str(directory), *args], stderr=subprocess.PIPE,
                                   text=True).strip()


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("demo", type=Path, help="Disposable local Demo clone with original remote-tracking fixture refs")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    results = {}
    for case, (ref, expected_failures) in CASE_REFS.items():
        ref = "refs/remotes/origin/test/" + ref
        git(args.demo, "switch", "--detach", ref)
        with tempfile.TemporaryDirectory(prefix="security-ci-local-") as private:
            raw = Path(private)
            env = dict(os.environ, PR_BASE_REF="main", GITHUB_REPOSITORY="wenweii/laravel-security-demo",
                       GITHUB_REF_NAME=f"test/{case}", GITHUB_EVENT_NAME="pull_request",
                       ARTIFACT_RETENTION="90", ARTIFACT_RETENTION_REQUESTED="90",
                       SEMGREP_LOG_FILE=str(raw / "semgrep.log"), SEMGREP_SETTINGS_FILE=str(raw / "semgrep-settings"),
                       SEMGREP_ENABLE_VERSION_CHECK="false", COMPOSER_HOME=str(raw / "composer-home"))
            ca_bundle = os.environ.get("SECURITY_CI_TEST_CA_BUNDLE")
            if ca_bundle:
                env["SSL_CERT_FILE"] = ca_bundle
            exits = {}
            for scanner in (*POLICIES, "semgrep-info"):
                result = subprocess.run([sys.executable, str(ACTION / "reporting/capture.py"), scanner, private],
                                        env=env, cwd=args.demo, capture_output=True, check=False, timeout=120)
                exits[scanner] = result.returncode
            outcomes = {scanner: ("success" if code == 0 else "failure") for scanner, code in exits.items()}
            report = build_report(raw, args.demo, outcomes, env, Verification())
            public = args.output / case
            public.mkdir(exist_ok=True)
            with (public / "annotations.txt").open("w", encoding="utf-8") as annotation_log:
                summary = public / "summary.md"
                summary.write_text("", encoding="utf-8")
                with contextlib.redirect_stdout(annotation_log):
                    publish(report, public, summary)
            expected = {name: expected_failures.get(name, 0) for name in POLICIES}
            pass_gate = all(exits[name] == code for name, code in expected.items())
            findings = report["findings"]
            matched = {
                "TC-02": {entry.get("scan_scope") for entry in findings if entry["finding_type"] == "secret"}
                         == {"Working Tree", "PR History"},
                "TC-03": any(entry.get("rule") == "php-no-eval" for entry in findings),
                "TC-04": any(entry["finding_type"] == "vulnerability" for entry in findings),
                "WARNING": any(entry["original_severity"] == "WARNING" and entry["finding_type"] == "rule_match"
                               for entry in findings),
            }.get(case, not findings)
            results[case] = {"passed": pass_gate and matched, "exit_codes": exits, "gate": report["gate"]["result"],
                             "caller_sha": report["run"]["caller_sha"], "counts": report["counts"],
                             "integrity": {name: scan["integrity"] for name, scan in report["scans"].items()}}
            print(case, results[case], flush=True)
    git(args.demo, "switch", "--detach", "refs/remotes/origin/test/tc01-safe-baseline")
    tree = git(args.demo, "rev-parse", "HEAD^{tree}")
    unrelated = git(args.demo, "-c", "user.name=Security CI local test", "-c", "user.email=ci@example.invalid",
                    "commit-tree", tree, "-m", "Local unrelated fixture")
    git(args.demo, "update-ref", "refs/remotes/origin/p0-local-unrelated", unrelated)
    gitleaks_cases = {}
    for label, base, expected, history in (
        ("no-pr", "", 0, "not-applicable"),
        ("unresolved-ref", "p0-local-missing", 1, "unresolved-ref"),
        ("unrelated", "p0-local-unrelated", 2, "unresolved-merge-base"),
    ):
        with tempfile.TemporaryDirectory(prefix="security-ci-local-") as private:
            raw = Path(private)
            executed = subprocess.run([sys.executable, str(ACTION / "reporting/capture.py"), "gitleaks", private],
                                      env=dict(os.environ, PR_BASE_REF=base), cwd=args.demo, capture_output=True,
                                      check=False, timeout=120)
            state = (raw / "gitleaks-history.state").read_text().strip()
            passed = executed.returncode == expected and state == history
            gitleaks_cases[label] = {"exit_code": executed.returncode, "history_state": state, "passed": passed}
            print("Gitleaks", label, gitleaks_cases[label], flush=True)
    git(args.demo, "update-ref", "-d", "refs/remotes/origin/p0-local-unrelated")
    dump(args.output / "gitleaks-edge-cases.json", gitleaks_cases)
    results["Gitleaks edge cases"] = {"passed": all(item["passed"] for item in gitleaks_cases.values())}
    dump(args.output / "regression.json", results)
    return int(not all(item["passed"] for item in results.values()))


if __name__ == "__main__":
    raise SystemExit(run())
