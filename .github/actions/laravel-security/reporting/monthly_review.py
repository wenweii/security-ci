"""Summarize validated caller scan artifacts and approved public package health."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import math
import os
from pathlib import Path
import re
import subprocess
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile

from compact import md
from composer_policy import POLICY_FILE, github_origin, https_url
from composer_report import Dependencies
from model import dump, load
from source_reports import CATALOG

SCANS = ("semgrep-error", "semgrep-warning", "semgrep-info")
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_REPORT = 8 * 1024 * 1024
EVENTS = ("push", "schedule", "workflow_dispatch")


def github(endpoint, *args):
    return subprocess.check_output(["gh", "api", "--method", "GET", endpoint, *args],
                                   stderr=subprocess.DEVNULL, timeout=20)


def report_for(api, repo, run):
    listing = json.loads(api(f"repos/{repo}/actions/runs/{run['id']}/artifacts", "-f", "name=security-ci-report"))
    artifacts = [entry for entry in listing["artifacts"] if entry["name"] == "security-ci-report"
                 and not entry["expired"] and 0 < entry["size_in_bytes"] <= MAX_ARCHIVE]
    if len(artifacts) != 1:
        raise ValueError("Missing or ambiguous report")
    artifact = artifacts[0]
    payload = api(f"repos/{repo}/actions/artifacts/{artifact['id']}/zip")
    if len(payload) > MAX_ARCHIVE:
        raise ValueError("Oversized archive")
    with ZipFile(BytesIO(payload)) as archive:
        if archive.namelist().count("findings.json") != 1 or archive.getinfo("findings.json").file_size > MAX_REPORT:
            raise ValueError("Invalid report member")
        report = json.loads(archive.read("findings.json"))
    if (report["schema_version"] != "1.0" or report["run"]["repository"] != repo
            or str(report["run"]["run_id"]) != str(run["id"]) or report["run"]["caller_sha"] != run["head_sha"]
            or str(report["run"]["run_attempt"]) != str(run["run_attempt"])
            or not isinstance(report["scans"], dict) or not isinstance(report["findings"], list)
            or not all(isinstance(item, dict) for item in report["findings"])):
        raise ValueError("Report identity mismatch")
    return report


def scan_history(api, repo, branch, date):
    cutoff = (date - timedelta(days=30)).isoformat(timespec="seconds")
    listing = json.loads(api(f"repos/{repo}/actions/workflows/security-ci.yml/runs", "--paginate", "--slurp",
                             "-f", f"branch={branch}", "-f", f"created=>={cutoff}", "-f", "per_page=100"))
    runs = [run for page in listing for run in page["workflow_runs"] if run["event"] in EVENTS
            and run["status"] == "completed" and run.get("head_branch") == branch
            and (run.get("head_repository") or {}).get("full_name") == repo]
    returned = {}
    gaps = []
    for run in runs[:45]:
        try:
            report = report_for(api, repo, run)
            scans = report["scans"]
            if any(scans.get(name, {}).get("integrity") != "Complete" for name in SCANS):
                gaps.append({"run": run["id"], "reason": "Semgrep 掃描資料不完整"})
            returned[run["id"]] = report
        except (AttributeError, BadZipFile, KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError):
            gaps.append({"run": run["id"], "reason": "報告缺失、無法讀取或版本無法核對"})
    return returned, gaps, len(runs)


def semgrep_metrics(reports):
    totals = defaultdict(Counter)
    runtimes = []
    errors = Counter()
    skips = 0
    for report in reports.values():
        durations = [report["scans"].get(name, {}).get("duration_seconds") for name in SCANS]
        if all(type(d) in (int, float) and math.isfinite(d) and d >= 0 for d in durations):
            runtimes.append(sum(durations))
        skips += sum(len(report["scans"].get(name, {}).get("coverage", {}).get("skipped_paths") or [])
                     for name in SCANS)
        for item in report["findings"]:
            if item.get("scanner") != "semgrep":
                continue
            if item.get("finding_type") == "scan_error":
                errors[item.get("category") if item.get("category") in ("parser_error", "timeout") else "other"] += 1
            elif item.get("finding_type") == "rule_match":
                name = item.get("rule") if item.get("rule") in CATALOG else "unknown"
                totals[name]["findings"] += 1
                totals[name]["false_positive"] += item.get("status") == "False Positive"
                totals[name]["accepted_risk"] += item.get("status") == "Accepted Risk"
    sample = sorted(runtimes)
    return {"rules": {name: dict(totals[name]) for name in (*CATALOG, "unknown")},
            "runtime_samples": len(sample), "p95_seconds": round(sample[math.ceil(len(sample) * 0.95) - 1], 2) if sample else None,
            "skipped_paths": skips, "scan_errors": dict(errors)}


def public_metadata(name):
    with urlopen(f"https://packagist.org/packages/{name}.json", timeout=8) as response:
        return json.loads(response.read(2 * 1024 * 1024))["package"]


def package_health(inventory, date, api=github, metadata=public_metadata):
    policy = load(POLICY_FILE)
    rows = []
    for name, (locked, scope) in sorted(inventory.packages.items()):
        _, details = inventory.details(name)
        if details["dependency_type"] != "Direct" and locked.get("type") != "composer-plugin":
            continue
        approval = policy["approved_public_packages"].get(name, {})
        known = approval.get("repository")
        row = {"package": name, "locked_version": details["locked_version"], "scope": scope,
               "latest_stable": None, "release_date": None, "archived": None, "abandoned": None,
               "support_end": approval.get("support_end"), "signals": []}
        rows.append(row)
        if not known or github_origin(https_url((locked.get("source") or {}).get("url"))) != known:
            row["signals"].append("來源或公開維護狀態未確認")
            continue
        try:
            data = metadata(name)
            if github_origin(https_url(data.get("repository"))) != known:
                raise ValueError("Repository metadata mismatch")
            releases = []
            for release in data["versions"].values():
                normal = release.get("version_normalized", "")
                if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", normal):
                    published = datetime.fromisoformat(release["time"])
                    releases.append((published, tuple(map(int, normal.split("."))), release["version"]))
            if releases:
                published = max(releases)[0]
                version = max(releases, key=lambda entry: entry[1])[2]
                if re.fullmatch(r"v?[0-9][0-9.]{0,30}", version):
                    row["latest_stable"] = version
                row["release_date"] = published.date().isoformat()
                if (date - published).days >= policy["stale_release_days"]:
                    row["signals"].append("距最近穩定版發佈已達複查門檻")
            row["abandoned"] = bool(data.get("abandoned"))
            if row["abandoned"]:
                row["signals"].append("Packagist 標記停止維護")
        except (KeyError, TypeError, ValueError, AttributeError, OSError):
            row["signals"].append("Packagist 資料未確認")
        try:
            upstream = json.loads(api(f"repos/{known.removeprefix('github.com/')}"))
            row["archived"] = upstream["archived"]
            if row["archived"]:
                row["signals"].append("上游儲存庫已封存")
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            row["signals"].append("儲存庫封存狀態未確認")
        if row["support_end"] and row["support_end"] <= date.date().isoformat():
            row["signals"].append("已達紀錄的官方支援截止日")
    return rows


def render(review, repo):
    metrics = review["semgrep"]
    lines = ["# 每月資安規則複查", "", f"- 維護窗口 @{repo.split('/')[0]}",
             f'- UTC 複查日期 {review["date"]} · 過去 30 天已讀取 {review["reports"]} 份／找到 {review["eligible"]} 次執行',
             f'- 報告或覆蓋缺口 {len(review["gaps"])} · 已回報的跳過路徑 {metrics["skipped_paths"]}',
             f'- Semgrep 三階段合計耗時 P95 {md(metrics["p95_seconds"])} 秒（樣本 {metrics["runtime_samples"]}）',
             f'- 解析錯誤 {metrics["scan_errors"].get("parser_error", 0)} · 逾時 {metrics["scan_errors"].get("timeout", 0)}', "",
             "## Semgrep 規則觀察", "", "| 規則 | 命中筆數 | 已標註誤判 | 已接受風險 |", "| --- | ---: | ---: | ---: |"]
    for name, data in metrics["rules"].items():
        lines.append(f'| {md(name)} | {data.get("findings", 0)} | {data.get("false_positive", 0)} | {data.get("accepted_risk", 0)} |')
    if review["gaps"]:
        lines += ["", "## 資料缺口", ""]
        for gap in review["gaps"]:
            lines.append(f'- [Run {gap["run"]}](https://github.com/{repo}/actions/runs/{gap["run"]}) · {gap["reason"]}')
    lines += ["", "## Composer 維護狀態", "",
              "| 套件 | 鎖定版本 | 最新穩定版 | 最近穩定發版 | 官方支援截止 | 提示 |", "| --- | --- | --- | --- | --- | --- |"]
    for row in review["packages"]:
        fields = (row["package"], row["locked_version"], row["latest_stable"], row["release_date"], row["support_end"],
                  "、".join(row["signals"]) or "依資料複查")
        lines.append("| " + " | ".join(md(value) for value in fields) + " |")
    if not review["packages"]:
        lines.append("| — | — | — | — | — | 無直接套件或 plugin 資料，請檢查鎖檔 |")
    lines += ["", "## 維護者複查", "",
              "1. 以 OWASP ASVS 與 CWE 核對規則覆蓋，檢視 Laravel／PHP 公告、Packagist、GHSA 與 Semgrep release notes。",
              "2. 將人工發現的漏報與樣本、誤判判定、掃描耗時與失敗證據對照。記錄維護者、日期、決策與期限。",
              "3. 規則調整經中央 PR 審查和命中／不命中測試。經試點證實後再調整阻擋層級。",
              "", "命中數為各次掃描的觀察筆數。漏報需以人工查核或功能測試確認。重大公告即時處理。", "",
              "[OWASP ASVS](https://asvs.owasp.org/) · [CWE](https://cwe.mitre.org/) · [Laravel 公告](https://github.com/laravel/framework/security/advisories) · [Packagist 公告](https://packagist.org/security-advisories/) · [GHSA](https://github.com/advisories) · [Semgrep Releases](https://github.com/semgrep/semgrep/releases)"]
    if review["eligible"] > 45:
        lines += ["", "本次彙整最新 45 次執行，較舊的執行需另行人工複查。"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    repo, branch = os.environ["GITHUB_REPOSITORY"], os.environ["REVIEW_BRANCH"]
    date = datetime.now(timezone.utc)
    reports, gaps, eligible = scan_history(github, repo, branch, date)
    review = {"date": date.date().isoformat(), "eligible": eligible, "reports": len(reports), "gaps": gaps,
              "semgrep": semgrep_metrics(reports), "packages": package_health(Dependencies(args.workspace), date)}
    args.output.mkdir(parents=True, exist_ok=True)
    dump(args.output / "monthly-security-review.json", review)
    summary = render(review, repo)
    (args.output / "monthly-security-review.md").write_text(summary, encoding="utf-8")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
        stream.write(summary)


if __name__ == "__main__":
    main()
