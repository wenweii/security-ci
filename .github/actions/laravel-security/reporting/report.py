"""Publish only normalized findings and safe scan evidence."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import os
from pathlib import Path
import subprocess

from advisories import Verification
from compact import SUMMARY_LIMIT, read_registry, render
from composer_policy import review
from composer_report import Dependencies, parse_composer
from model import CONFIG, POLICIES, RISKS, STATUSES, dump, load, now, path_name, scan_issue, sha, token
from model import apply_status
from source_reports import parse_semgrep, report_gitleaks

SOURCE_FILES = {
    "composer": ("composer",),
    "gitleaks": ("gitleaks",),
    "semgrep": ("semgrep-error", "semgrep-warning", "semgrep-info"),
}


def collect_scan(source, raw, workspace, verifier, outcomes):
    try:
        state = load(raw / f"{source}.run.json")
    except (ValueError, OSError):
        state = {"source": source, "exit_code": None}
    outcome = outcomes.get(source, "missing")
    state["outcome"] = outcome
    stderr = raw / f"{source}.stderr"
    state["log_policy"] = "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。"
    config = {"gitleaks": "gitleaks.toml", "semgrep": "laravel-security.yml"}.get(source.split("-")[0])
    if config:
        state["rules_sha256"] = hashlib.sha256((CONFIG / config).read_bytes()).hexdigest()
    if state["exit_code"] is None:
        error = scan_issue(state, "missing_output", "掃描未執行或沒有可驗證的執行紀錄。",
                           blocking=source in POLICIES and outcome != "success")
        return [error], dict(state, integrity="Incomplete")
    result = None
    if source != "gitleaks":
        try:
            result = load(raw / f"{source}.json")
        except (ValueError, OSError):
            pass
    try:
        if source == "composer":
            if stderr.is_file():
                with stderr.open("rb") as handle:
                    state["_stderr"] = handle.read(65536).decode("utf-8", errors="replace")
            entries, complete, coverage = parse_composer(state, result, workspace, verifier)
        elif source == "gitleaks":
            entries, complete, coverage = report_gitleaks(state, raw)
        else:
            entries, complete, coverage = parse_semgrep(state, result)
    except (TypeError, AttributeError, KeyError, ValueError, OSError):
        # Report structure must never turn a failed or malformed scan into a clean scan.
        entries = [scan_issue(state, "invalid_structure", "掃描資料格式無法辨識；原始內容未發布。",
                              blocking=source in POLICIES and outcome != "success")]
        complete, coverage = False, {}
    state.pop("_stderr", None)
    state.update(integrity="Complete" if complete else "Incomplete", coverage=coverage)
    return entries, state


def git(workspace, *args):
    try:
        result = subprocess.run(["git", "-C", str(workspace), *args], capture_output=True, timeout=5, check=False)
        return result.stdout.decode("utf-8", errors="replace").strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def build_report(raw, workspace, outcomes, env, verifier, registry=None):
    run = {
        "repository": token(env.get("GITHUB_REPOSITORY"), r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"),
        "branch": path_name(env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF_NAME")),
        "caller_sha": sha(git(workspace, "rev-parse", "HEAD")) or sha(env.get("GITHUB_SHA")),
        "central_sha": sha(env.get("CENTRAL_WORKFLOW_SHA")),
        "event": token(env.get("GITHUB_EVENT_NAME"), r"[a-z_]{1,40}"),
        "run_id": token(env.get("GITHUB_RUN_ID"), r"[0-9]+"),
        "run_attempt": token(env.get("GITHUB_RUN_ATTEMPT"), r"[0-9]+"),
        "generated_at": now(),
        "artifact_retention_requested": token(env.get("ARTIFACT_RETENTION_REQUESTED"), r"[0-9]{1,4}"),
        "artifact_retention_effective": token(env.get("ARTIFACT_RETENTION"), r"[0-9]{1,4}"),
        "platform_retention_setting": token(env.get("GITHUB_RETENTION_DAYS"), r"[0-9]{1,4}"),
    }
    outcomes = {name: value if value in ("success", "failure", "skipped", "cancelled") else "missing"
                for name, value in outcomes.items()}
    if run["repository"] and run["run_id"]:
        run["artifact_url"] = f'https://github.com/{run["repository"]}/actions/runs/{run["run_id"]}'
    entries, scans = [], {}
    for source in (*POLICIES, "semgrep-info"):
        found, scans[source] = collect_scan(source, raw, workspace, verifier, outcomes)
        entries.extend(found)
    if revision := env.get("COMPOSER_POLICY_BASE_SHA"):
        try:
            policy_findings, policy_coverage = review(scans["composer"], Dependencies(workspace), workspace, revision)
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            policy_findings = []
            policy_coverage = {"scope": "locked inventory", "complete": False}
        entries.extend(policy_findings)
        scans["composer"]["source_policy"] = policy_coverage
    # A history location links to the scanned commit. Annotate the checkout only
    # when the blob is the same at both revisions.
    origin_blobs = {}
    for item in entries:
        loc = item["location"]
        loc["annotation_eligible"] = bool(loc["path"] and loc["start_line"] and run["caller_sha"])
        old = loc["commit"]
        if loc["annotation_eligible"] and old and old != run["caller_sha"]:
            for commit in (old, run["caller_sha"]):
                key = (commit, loc["path"])
                if key not in origin_blobs:
                    origin_blobs[key] = sha(git(workspace, "rev-parse", "--verify", f"{commit}:{loc['path']}"))
            loc["annotation_eligible"] = bool(origin_blobs[(old, loc["path"])] and
                origin_blobs[(old, loc["path"])] == origin_blobs[(run["caller_sha"], loc["path"])])
    if registry is None:
        registry, _ = read_registry()
    states = apply_status(entries, run["repository"], registry, run["generated_at"][:10])
    for item in entries:
        if item["finding_type"] == "scan_error":
            source = item["scan_metadata"]["source"]
            key = "gitleaks" if source in ("tree", "history") else source
            item["scan_metadata"]["blocking"] = key in POLICIES and outcomes.get(key) != "success"
    entries.sort(key=lambda item: (not priority(item), not item["scan_metadata"]["blocking"],
                                   RISKS.index(item["risk_level"]), item["id"]))
    started = [value["started_at"] for value in scans.values() if value.get("started_at")]
    finished = [value["finished_at"] for value in scans.values() if value.get("finished_at")]
    if started and finished:
        run.update(started_at=min(started), finished_at=max(finished), elapsed_seconds=(
            datetime.fromisoformat(max(finished)) - datetime.fromisoformat(min(started))).total_seconds())
    risk_totals = Counter(item["risk_level"] for item in entries)
    status_totals = Counter(item["status"] for item in entries)
    maintenance = load(CONFIG / "maintenance.json")
    for item in maintenance["records"]:
        for key, value in maintenance["record_defaults"].items():
            item.setdefault(key, value)
    return {
        "schema_version": "1.0", "run": run,
        "gate": {"result": "PASS" if all(outcomes.get(key) == "success" for key in POLICIES) else "FAIL",
                 "outcomes": {name: outcomes.get(name, "missing") for name in POLICIES}},
        "scans": scans, "findings": entries, "verification": verifier.records,
        "maintenance": maintenance, "status_records_rejected": states,
        "counts": {"risk": {key: risk_totals[key] for key in RISKS},
                   "status": {key: status_totals[key] for key in STATUSES},
                   "errors": sum(item["finding_type"] == "scan_error" for item in entries),
                   "expected": sum(item["expected_finding"] for item in entries), "total": len(entries)},
    }


def priority(item):
    return (item["scan_metadata"]["blocking"] or item["finding_type"] == "scan_error"
            or item["risk_level"] in ("Critical", "High"))


def escape_command(value, property_value=False):
    escaped = str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return escaped.replace(":", "%3A").replace(",", "%2C") if property_value else escaped


def emit_annotations(findings):
    for item in findings:
        loc = item["location"]
        if not loc["annotation_eligible"]:
            continue
        props = {"file": loc["path"], "line": loc["start_line"], "endLine": loc["end_line"],
                 "title": f'{item["id"]} · {item["title"]}'}
        properties = ",".join(f"{key}={escape_command(value, True)}" for key, value in props.items())
        level = "error" if item["scan_metadata"]["blocking"] else "warning"
        print(f'::{level} {properties}::{escape_command(item["recommendation"])}')


def publish(report, output, summary_path=None, *, registry=None, lookup=None, workflow=None):
    if registry is None:
        registry, lookup = read_registry()
    output.mkdir(parents=True, exist_ok=True)
    dump(output / "findings.json", report)
    dump(output / "advisory-verification.json", report["verification"])
    dump(output / "execution-and-coverage.json", report["scans"])
    for scanner, sources in SOURCE_FILES.items():
        dump(output / f"{scanner}-safe.json", {
            "scanner": scanner, "scans": {key: report["scans"][key] for key in sources},
            "findings": [item for item in report["findings"] if item["scanner"] == scanner],
        })
    (output / "security-report.md").write_text(
        render(report, registry=registry, lookup=lookup, workflow=workflow), encoding="utf-8")
    if summary_path:
        write_summary(report, summary_path, registry, lookup, workflow=workflow)
    emit_annotations(report["findings"])


def write_summary(report, path, registry, lookup, **metadata):
    summary = render(report, SUMMARY_LIMIT, registry=registry, lookup=lookup, **metadata)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(summary)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("raw", type=Path)
    cli.add_argument("output", type=Path)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--defer-summary", action="store_true")
    mode.add_argument("--summary-only", action="store_true")
    cli.add_argument("--offline", action="store_true")
    args = cli.parse_args()
    names = {"composer": "COMPOSER_RESULT", "gitleaks": "GITLEAKS_RESULT",
             "semgrep-error": "SEMGREP_ERROR_RESULT", "semgrep-warning": "SEMGREP_WARNING_RESULT",
             "semgrep-info": "SEMGREP_INFO_RESULT"}
    outcomes = {key: os.environ.get(value) for key, value in names.items()}
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    registry, lookup = read_registry()
    workflow = os.environ.get("GITHUB_WORKFLOW")
    if args.summary_only:
        write_summary(load(args.output / "findings.json"), Path(summary), registry, lookup, workflow=workflow,
                      artifact_id=os.environ.get("SUMMARY_ARTIFACT_ID"),
                      artifact_outcome=os.environ.get("SUMMARY_ARTIFACT_OUTCOME"))
        return
    report = build_report(args.raw, Path.cwd(), outcomes, os.environ, Verification(enabled=not args.offline),
                          registry=registry)
    publish(report, args.output, Path(summary) if summary and not args.defer_summary else None,
            registry=registry, lookup=lookup, workflow=workflow)


if __name__ == "__main__":
    main()
