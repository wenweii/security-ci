"""Publish only normalized findings and safe scan evidence."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from advisories import Verification
from composer_report import parse_composer
from model import CONFIG, NA, POLICIES, RISKS, STATUSES, dump, load, now, path_name, scan_issue, sha, token
from model import apply_status
from source_reports import parse_semgrep, report_gitleaks

SUMMARY_LIMIT = 950_000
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


def build_report(raw, workspace, outcomes, env, verifier):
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
    states = apply_status(entries, run["repository"], load(CONFIG / "finding-status.json"), run["generated_at"][:10])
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


def md(value):
    if value is None or value == "":
        value = NA
    text = html.escape(str(value), quote=True).replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\|`*_\[\]()!~])", r"\\\1", text)


def render_location(loc, run):
    path = loc["path"]
    if not path:
        return md(loc["reason"] or NA)
    label = md(path)
    commit = loc["commit"] or run["caller_sha"]
    if loc["start_line"]:
        label += f':{loc["start_line"]}'
        if loc["end_line"] != loc["start_line"]:
            label += f'-{loc["end_line"]}'
    if commit and run["repository"]:
        anchor = ""
        if loc["start_line"]:
            anchor = f'#L{loc["start_line"]}'
            if loc["end_line"] != loc["start_line"]:
                anchor += f'-L{loc["end_line"]}'
        label = f'[{label}](https://github.com/{run["repository"]}/blob/{commit}/{quote(path)}{anchor})'
    return label + (f' · {md(loc["reason"])}' if loc["reason"] else "")


def render_entry(item, run):
    loc = item["location"]
    rows = [
        f'### [{item["id"]}] [{item["risk_level"]}] {md(item["title"])}',
        f'- **Scanner** {item["scanner"]} / {md(item["scan_metadata"]["source"])} · **Severity** {md(item["original_severity"])} · **Confidence** {md(item["confidence"])}',
        f'- **狀態** {item["status"]} · **Expected Finding** {"是" if item["expected_finding"] else "否"} · **阻擋** {"是" if item["scan_metadata"]["blocking"] else "否"}',
        f'- **檔案／行數** {render_location(loc, run)}',
        f'- **套件／規則** {md(item.get("package") or item.get("rule") or "N/A（執行異常）")}',
    ]
    if item.get("package"):
        rows += [
            f'- **鎖定版本** {md(item.get("locked_version"))} · **受影響範圍** {md(item.get("affected_version_range"))} · **最早確認的修補版本** {md(item.get("minimum_patched_version"))}',
            f'- **相依性** {md(item["dependency_type"])} / {md(item["dependency_scope"])}',
            f'- **依賴鏈** {md(" / ".join(scope + " → " + " → ".join(chain) for scope, chain in item["dependency_chains"].items()) or item["chain_note"])}',
            f'- **公告識別** {md(", ".join(item.get("identifiers", [])) or None)}',
            f'- **CVSS** {md(", ".join(str(cvss["score"]) + " v" + cvss["version"] + " · " + cvss["source"] for cvss in item.get("cvss", [])) or None)}',
            f'- **適用條件／查核** {md(item.get("applicability"))} · {md(item.get("checked_at"))}',
        ]
        reason = item.get("verification_reason")
        if reason:
            rows.append(f'- **查核限制** {md(reason)}')
        for difference in item.get("source_differences", []):
            rows.append(f'- **資料差異** {md(difference)}')
        for candidate in item.get("advisory_candidates", []):
            rows.append(f'- **GitHub 修補候選** {md(candidate["patched"])}，範圍 {md(candidate["range"])}')
    if item.get("cwe") or item.get("owasp"):
        rows.append(f'- **CWE / OWASP** {md(item.get("cwe"))} / {md(item.get("owasp"))}')
    if item.get("scan_scope"):
        rows.append(f'- **範圍／Commit** {md(item["scan_scope"])} / {md(loc["commit"] or run.get("caller_sha"))}')
    for label, key in (("原始訊息", "original_message"), ("問題原因", "description"), ("可能影響", "impact"),
                       ("建議修正", "recommendation"), ("驗證方式", "verification")):
        rows.append(f'- **{label}** {md(item[key])}')
    rows.append("- **佐證** " + "；".join(f'<{value}>' for value in item["references"]))
    if item.get("snippet"):
        rows.append(f'- **來源片段** {md(item["snippet"])}')
    if item.get("before") and item.get("after"):
        rows.extend(["", "**修改前／建議修改後**（示例，需在 Caller 專案驗證）", "",
                     "```php", item["before"], "```", "", "```php", item["after"], "```"])
    else:
        rows.append("- **修改前／修改後** N/A（無適用的固定程式碼範例）")
    if item.get("commands"):
        rows.extend(["", "**相依性與驗證指令**", "", "```bash", *item["commands"], "```"])
    else:
        rows.append("- **修正指令** N/A（依專案或憑證服務執行上列修正步驟）")
    return "\n".join(rows) + "\n\n"


def overview(report):
    run, gate, counts = report["run"], report["gate"], report["counts"]
    lines = [
        "# Security CI P0", "", f'## 1. Security Gate Overview · {gate["result"]}', "",
        f'- **Repository / Branch** {md(run["repository"])} / {md(run["branch"])}',
        f'- **Caller SHA / 中央 SHA** {md(run["caller_sha"])} / {md(run["central_sha"])}',
        f'- **掃描時間／耗時（秒）** {md(run.get("started_at"))} / {md(run.get("elapsed_seconds"))}',
        f'- **報告時間** {md(run["generated_at"])}', "",
        "| Scanner | Outcome | 完整性 | 阻擋政策 |", "| --- | --- | --- | --- |",
    ]
    for name, outcome in gate["outcomes"].items():
        lines.append(f'| {name} | {outcome} | {report["scans"][name]["integrity"]} | {POLICIES[name]} |')
    if any(item["integrity"] != "Complete" for item in report["scans"].values()):
        lines += ["", "**掃描資料不完整。統計僅涵蓋可確認的發現與執行異常。**"]
    lines += ["", "## 2. Risk Summary", "",
              "| " + " | ".join(RISKS) + " | 掃描異常 | Expected | 合計 |",
              "| " + " | ".join(["---"] * (len(RISKS) + 3)) + " |",
              "| " + " | ".join(map(str, [*counts["risk"].values(), counts["errors"], counts["expected"],
                                          counts["total"]])) + " |", "",
              "**狀態** " + " · ".join(f"{key} {value}" for key, value in counts["status"].items()), ""]
    return "\n".join(lines) + "\n"


def footer(report, full, omitted):
    run = report["run"]
    lines = ["## 5. Scan Coverage", "", "| Scanner | Scope | 檔案數 | 失敗路徑 | 排除 |",
             "| --- | --- | --- | --- | --- |"]
    for source, scan in report["scans"].items():
        coverage = scan.get("coverage", {})
        failures = coverage.get("failed_paths", [])
        skipped = coverage.get("skipped_paths")
        excludes = ", ".join(coverage.get("configured_exclusions", []))
        lines.append(f'| {source} | {md(coverage.get("scope"))} | {md(coverage.get("scanned_count"))} | '
                     f'{md(", ".join(failures[:10]) or "未取得或無回報")} | {md(excludes)} |')
        if skipped is not None:
            lines.append(f'| ↳ | 工具列出 {len(skipped)} 個略過項目 | | | |')
        for phase, metadata in coverage.get("phases", {}).items():
            lines.append(f'| ↳ {phase} | {md(metadata["state"])} | | | exit {md(metadata["exit_code"])} |')
    lines += ["", "## 6. Maintenance Information", "",
              "**維護設定日期** " + report["maintenance"]["policy_date"], ""]
    for name, cycle in report["maintenance"]["schedule"]:
        lines.append(f'- **{md(name)}** {md(cycle)}')
    for source, scan in report["scans"].items():
        lines.append(f'- **{source}** {md(scan.get("version"))} · 規則 SHA-256 {md(scan.get("rules_sha256"))}')
    if report["verification"]:
        latest = max(record["checked_at"] for record in report["verification"])
        lines.append(f'- **最近查核嘗試** {md(latest)}（結果及限制見 advisory-verification.json）')
    if report["status_records_rejected"]:
        lines.append("- **需補齊狀態證據** " + ", ".join(report["status_records_rejected"]))
    lines += ["", "## 7. Reports and Evidence", ""]
    if omitted:
        lines.append(f"**受 Summary 容量限制，尚有 {omitted} 筆未顯示。完整報告保留所有 Finding。**")
    if run.get("artifact_url"):
        lines.append(f'[至此 Run 的 Artifacts 下載 security-ci-report]({run["artifact_url"]})')
    lines += [
        f'Artifact 申請保留 {md(run["artifact_retention_requested"])} 天。上傳設定 {md(run["artifact_retention_effective"])} 天，Runner 回報保留設定 {md(run["platform_retention_setting"])} 天。',
        "",
        "完整 Markdown、Finding JSON、各掃描器的安全化資料、執行／覆蓋紀錄和查核紀錄均在 Artifact。"
        "若 Runner 中斷或取消，上傳可能未完成。", "",
    ]
    if full:
        lines += ["### 7.1 掃描範圍與維護明細", "", "```json",
                  json.dumps({"scans": report["scans"], "maintenance": report["maintenance"]}, ensure_ascii=False,
                             indent=2), "```", ""]
    return "\n".join(lines)


def render(report, limit=None):
    intro = overview(report)
    prior_header = "## 3. Priority Action Items\n\n"
    other_header = "## 4. Complete Findings\n\n"
    final = footer(report, limit is None, 0)
    preferred, groups = [], defaultdict(list)
    omitted = 0
    budget = float("inf") if limit is None else limit - len((intro + final + prior_header + other_header).encode()) - 1400
    for item in report["findings"]:
        block = render_entry(item, report["run"])
        size = len(block.encode()) + 120
        if size > budget:
            omitted += 1
            continue
        budget -= size
        if priority(item):
            preferred.append(block)
        else:
            groups[(item["scanner"], item["risk_level"])].append(block)
    sections = [intro, prior_header, "".join(preferred) or "無已確認的優先事項。\n\n", other_header]
    for (scanner, risk), blocks in groups.items():
        sections += [f"<details><summary>{scanner} · {risk}（{len(blocks)}）</summary>\n\n",
                     "".join(blocks), "</details>\n\n"]
    if not groups:
        sections.append("本區沒有可顯示的其他項目。\n\n")
    return "".join(sections) + (footer(report, False, omitted) if omitted else final)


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


def publish(report, output, summary_path=None):
    output.mkdir(parents=True, exist_ok=True)
    dump(output / "findings.json", report)
    dump(output / "advisory-verification.json", report["verification"])
    dump(output / "execution-and-coverage.json", report["scans"])
    for scanner, sources in SOURCE_FILES.items():
        dump(output / f"{scanner}-safe.json", {
            "scanner": scanner, "scans": {key: report["scans"][key] for key in sources},
            "findings": [item for item in report["findings"] if item["scanner"] == scanner],
        })
    (output / "security-report.md").write_text(render(report), encoding="utf-8")
    summary = render(report, SUMMARY_LIMIT)
    if len(summary.encode()) > SUMMARY_LIMIT:
        summary = overview(report) + footer(report, False, report["counts"]["total"])
    if summary_path:
        with summary_path.open("a", encoding="utf-8") as handle:
            handle.write(summary)
    emit_annotations(report["findings"])


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("raw", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--offline", action="store_true")
    args = cli.parse_args()
    names = {"composer": "COMPOSER_RESULT", "gitleaks": "GITLEAKS_RESULT",
             "semgrep-error": "SEMGREP_ERROR_RESULT", "semgrep-warning": "SEMGREP_WARNING_RESULT",
             "semgrep-info": "SEMGREP_INFO_RESULT"}
    outcomes = {key: os.environ.get(value) for key, value in names.items()}
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    report = build_report(args.raw, Path.cwd(), outcomes, os.environ, Verification(enabled=not args.offline))
    publish(report, args.output, Path(summary) if summary else None)


if __name__ == "__main__":
    main()
