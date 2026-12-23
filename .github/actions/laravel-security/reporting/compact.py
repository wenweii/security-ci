"""Render P0 evidence without changing the stored findings or gate decision."""
from collections import Counter, defaultdict
import hashlib
import html
import json
import re
from urllib.parse import quote, urlsplit

from model import CONFIG, NA, RISKS, SENSITIVE, line, load, path_name, sha, token

SUMMARY_LIMIT = 950_000
ARTIFACT_NAME = "security-ci-report"
CHECKS = {
    "composer": ("COMPOSER-AUDIT", "驗證鎖定套件是否命中已知漏洞", "無阻擋型公告且取得有效 Audit 結果"),
    "semgrep-error": ("SEMGREP-ERROR", "驗證程式碼是否命中 ERROR 規則", "規則未命中且掃描完成"),
    "semgrep-warning": ("SEMGREP-WARNING", "檢查 WARNING 規則並列出提醒", "掃描完成；命中列為提醒"),
    "gitleaks": ("GITLEAKS", "驗證工作樹及適用的 PR 歷史是否暴露憑證", "受檢範圍無憑證命中且掃描完成"),
}
CLASSES = {"FAIL": "🔴", "WARNING": "🟡", "PASS": "🟢", "NOT_APPLICABLE": "⚪"}
OUTCOMES = {"success": "success", "failure": "failure", "skipped": "skipped（檢查未執行）",
            "cancelled": "cancelled（檢查取消）", "missing": "未取得 outcome"}
LIMITS = {
    "vulnerability": "套件宣告或鎖定行可用於定位相依項目。應用程式的使用路徑、適用條件及實際可利用性待人工確認。",
    "abandoned": "套件標記由 Audit 提供。遷移範圍、替代套件及相容性待人工確認。",
    "rule_match": "靜態分析確認符合規則的程式碼模式。資料流、根本原因及實際可利用性待人工確認。",
    "secret": "已確認規則命中。憑證是否有效、權限和實際使用情形待人工確認，原始機密已遮蔽。",
    "scan_error": "本筆記錄執行或資料缺口。依工具結果及覆蓋範圍確認，人工複查後重跑。",
}


def read_registry(path=CONFIG / "finding-status.json"):
    try:
        data = load(path)
        if (data.get("schema_version") != "1.0" or not isinstance(data["findings"], dict)
                or not isinstance(data["expected"], list)
                or not all(isinstance(item, dict) for item in data["expected"])
                or not all(isinstance(item, dict) and isinstance(item.get("evidence", {}), dict)
                           for item in data["findings"].values())):
            raise ValueError
        return data, "已查核"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"findings": {}, "expected": []}, "查核失敗（已知問題紀錄缺失或格式無效）"


def scrub(value):
    return SENSITIVE.sub("[已遮蔽]", str(value))


def md(value, *, limit=None):
    raw = scrub(value if value is not None and value != "" else NA)
    if limit and len(raw) > limit:
        raw = raw[:limit] + "…（全文見折疊證據或完整報告）"
    escaped = html.escape(" ".join(raw.splitlines()), quote=True)
    return re.sub(r"([\\|`*_\[\]()!~])", r"\\\1", escaped)


def https_link(value):
    if not isinstance(value, str) or re.search(r"[\x00-\x20<>]", value):
        return None
    try:
        url = urlsplit(value)
        if (url.scheme == "https" and url.hostname and not url.username and not url.password
                and not any(SENSITIVE.search(part) for part in re.split(r"[/&?]", value))):
            return quote(value, safe=":/%?&=#+;@,~.-_")
    except ValueError:
        pass
    return None


def fenced(value, language):
    # Select a fence longer than any sequence in the content.
    longest = max((len(part) for part in re.findall(r"`+", value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{value}\n{fence}\n"


def details(title, content):
    return f"<details>\n<summary>{title}</summary>\n\n{content.rstrip()}\n\n</details>\n\n"


def field(label, value, *, limit=None):
    return f"- **{label}** {md(value, limit=limit)}"


def finding_source(item):
    value = item["scan_metadata"]["source"]
    return "gitleaks" if value in ("tree", "history") else value


def finding_order(item):
    loc = item["location"]
    return (item["finding_type"] != "scan_error", RISKS.index(item["risk_level"]),
            item["id"], loc.get("path") or "", loc.get("commit") or "",
            loc.get("start_line") or 0, item["scan_metadata"]["source"])


def classify(report, groups):
    results = {}
    for key in CHECKS:
        outcome = report["gate"]["outcomes"].get(key, "missing")
        scan = report["scans"].get(key, {})
        items = groups[key]
        if (outcome != "success" or scan.get("integrity") != "Complete" or scan.get("exit_code") != 0
                or any(item["scan_metadata"]["blocking"] or item["finding_type"] == "scan_error" for item in items)):
            results[key] = "FAIL"
        elif items:
            results[key] = "WARNING"
        else:
            results[key] = "PASS"
    return results


def render_location(item, run):
    loc = item["location"]
    path = path_name(loc.get("path"))
    historical = item["scan_metadata"]["source"] == "history"
    commit = sha(loc.get("commit")) or (None if historical else sha(run.get("caller_sha")))
    if not path:
        return md(loc.get("reason") or "找不到可確認的 Repository 相對路徑"), commit
    label = md(path)
    start = line(loc.get("start_line"))
    end = line(loc.get("end_line"))
    anchor = ""
    if start:
        label += f":{start}"
        anchor = f"#L{start}"
        if end and end > start:
            label += f"-{end}"
            anchor += f"-L{end}"
    repository = token(run.get("repository"), r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
    if commit and repository:
        label = f"[{label}](https://github.com/{repository}/blob/{commit}/{quote(path)}{anchor})"
    if not commit:
        label += " · 尚未確認此位置的 commit"
    if not start:
        label += " · " + md(loc.get("reason") or "未取得可確認行號")
    return label, commit


def review_text(item, registry, lookup, rejected):
    record = registry.get(item["id"])
    if record is None:
        return "未命中既有紀錄；未見人工審核資料" if lookup == "已查核" else lookup
    record_id = token(record.get("known_issue_id"), r"[A-Za-z0-9._-]+") or item["id"]
    if item["id"] in rejected:
        return f"已確認命中 {record_id}；核准或驗證依據不足或已過期；待人工複查"
    approved = all(record.get(key) for key in ("reviewer", "reason", "approved_at"))
    if approved:
        timing = f"；審核日期 {record['approved_at']}"
        if record.get("expires"):
            timing += f"；到期日 {record['expires']}"
        return f"已確認命中 {record_id}；已有人工審核；核准依據 {record['reason']}{timing}"
    return f"已確認命中 {record_id}；未取得人工核准紀錄"


class Evidence:
    def __init__(self):
        self.blocks = {}

    def add(self, title, rows, identity=()):
        content = "\n".join(rows)
        digest = json.dumps([title, content, identity], ensure_ascii=False).encode()
        identifier = "EV-" + hashlib.sha256(digest).hexdigest()[:20]
        self.blocks.setdefault(identifier, f"#### {identifier} · {title}\n\n{content.rstrip()}\n\n")
        return identifier


def stable_json(data):
    # These are published P0 allowlisted structures. Never take input from the raw scan directory.
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)


def scanner_evidence(index, report, source, scanner):
    name = {"composer": "composer-safe.json", "semgrep": "semgrep-safe.json",
            "gitleaks": "gitleaks-safe.json"}[scanner]
    return index.add(f"{source} 掃描與執行資料", [
        f"- 安全處理後工具資料 `{name}`",
        "- 完整時間、版本、無法掃描的路徑與 Gitleaks 階段資料見 `execution-and-coverage.json`。",
        field("掃描完整性", report["scans"].get(source, {}).get("integrity")),
    ], identity=tuple(report["run"].get(key) for key in ("caller_sha", "run_id", "run_attempt")))


def card(report, item, index, registry, lookup, *, compact):
    run = report["run"]
    source = finding_source(item)
    kind = item["finding_type"]
    status = item["status"]
    risk = item["risk_level"]
    location, commit = render_location(item, run)
    expected = "是" if item["expected_finding"] else "否"
    blocking = "是" if item["scan_metadata"]["blocking"] else "否"
    review = review_text(item, registry, lookup, report.get("status_records_rejected", []))
    cap = 280 if compact else None
    rows = [
        f'#### [{md(item["id"])}] [{risk}] {md(item["title"], limit=cap)}', "",
        f"- **處理狀態** {md(status)} · **Expected Finding** {expected} · **阻擋 Gate** {blocking}",
        f"- **錯誤位置** {location} · **受檢 SHA** {commit or '尚未確認'}",
        field("類型／套件或規則", " / ".join(filter(None, (kind, item.get("package") or item.get("rule"))))),
    ]
    if risk == "Unknown":
        rows.append("- **風險** 尚未完成判定。")
    if item.get("package"):
        rows += [field("鎖定版本", item.get("locked_version")),
                 field("受影響版本範圍", item.get("affected_version_range"), limit=cap),
                 field("已確認修補版本", item.get("minimum_patched_version")),
                 field("Advisory ID", " · ".join(item.get("identifiers", ())) or None)]
    if kind == "rule_match":
        rows += [field("Original Severity／Confidence", f'{item["original_severity"]} / {item["confidence"]}'),
                 field("Function／Method", item.get("function") or "N/A（掃描輸出未確認函式位置）")]
    if item.get("scan_scope"):
        rows.append(field("掃描範圍", item["scan_scope"]))
    rows += [
        field("失敗原因" if item["scan_metadata"]["blocking"] or kind == "scan_error" else "問題原因",
              item["description"], limit=cap),
        field("關鍵原始訊息", item["original_message"], limit=cap),
        field("可能影響", item["impact"], limit=cap),
        field("定位限制", LIMITS.get(kind, "適用範圍與風險待人工確認。")),
        field("建議修正", item["recommendation"], limit=cap),
        field("驗證方式", item["verification"], limit=cap), field("已知問題／核准", review, limit=cap),
    ]
    evidence = [scanner_evidence(index, report, source, item["scanner"])]
    if item.get("package"):
        chains = item.get("dependency_chains", {})
        rows_chain = [field("套件", item["package"]), field("鎖定版本", item.get("locked_version")),
                      field("Direct／Transitive", item.get("dependency_type")),
                      field("Production／Development", item.get("dependency_scope"))]
        rows_chain.extend(field(scope, " → ".join(chain)) for scope, chain in sorted(chains.items()))
        rows_chain.append(field("依賴鏈限制", item.get("chain_note")))
        evidence.append(index.add("相依鏈與範圍", rows_chain))
    rows.append("- **共用證據** " + " · ".join(evidence) + "（完整報告依 ID 查找）")
    expanded = [field("完整原始訊息（安全化）", item["original_message"]),
                field("判定依據", item["description"]), field("適用條件", item.get("applicability"))]
    if kind != "rule_match":
        expanded.append(field("Original Severity／Confidence", f'{item["original_severity"]} / {item["confidence"]}'))
    if item.get("package"):
        expanded += [field("完整受影響版本範圍", item.get("affected_version_range")),
                     field("CVSS／版本／來源", " · ".join(
                         f'{entry["score"]} v{entry["version"]} / {entry["source"]}'
                         for entry in item.get("cvss", ())) or None),
                     field("公告查核日期", item.get("checked_at"))]
        for key, label in (("verification_reason", "查核限制"), ("osv_verification_reason", "OSV 查核"),
                           ("replacement", "建議替代套件")):
            if item.get(key):
                expanded.append(field(label, item[key]))
        for difference in item.get("source_differences", ()):
            expanded.append(field("來源差異", difference))
        for candidate in item.get("advisory_candidates", ()):
            expanded.append(field("GitHub 修補候選", f'{candidate["patched"] or NA} / {candidate["range"] or NA}'))
        if item.get("osv_patched_candidates"):
            expanded.append(field("OSV 修補候選", ", ".join(item["osv_patched_candidates"])))
    if kind == "rule_match":
        expanded += [field("原始 Rule ID", item.get("original_rule_id")),
                     field("CWE／OWASP", f'{item.get("cwe") or NA} / {item.get("owasp") or NA}'),
                     field("來源片段", item.get("snippet"))]
    links = [url for ref in item["references"] if (url := https_link(ref))]
    expanded.append("- **第三方佐證** " + (" · ".join(f"[權威來源 {i}]({url})" for i, url in enumerate(links, 1))
                                         or NA))
    if item.get("commands"):
        expanded += ["", "**修正、相容性與驗證指令**", "", fenced(scrub("\n".join(item["commands"])), "bash")]
    if item.get("before") and item.get("after"):
        expanded += ["", "**Before／After 建議範例（須在 Caller 專案重新驗證）**", "",
                     fenced(scrub(item["before"]), "php"), fenced(scrub(item["after"]), "php")]
    main = "\n".join(rows) + "\n\n"
    return main + details("展開原始掃描證據與修正細節", "\n".join(expanded)), main, evidence


def check_note(key, outcome, scan, items):
    check_id, goal, expected = CHECKS[key]
    findings = sum(item["finding_type"] != "scan_error" for item in items)
    errors = len(items) - findings
    actual = (f'{OUTCOMES.get(outcome, OUTCOMES["missing"])} · exit {md(scan.get("exit_code"))}'
              f' · {md(scan.get("integrity"))} · 命中 {findings} · 執行／資料異常 {errors}')
    blocking = "阻擋（依原掃描 outcome）" if outcome != "success" else "不阻擋（原掃描 outcome 為 success）"
    return (f"### {check_id}\n\n{goal}。\n\n"
            f"- **預期結果** {expected}。\n- **實際結果** {actual}\n- **Security Gate** {blocking}\n\n")


def shared_scan_inventory(report):
    inventory = defaultdict(list)
    for key, scan in report["scans"].items():
        version = token(scan.get("version"), r"[0-9.]+") or NA
        fingerprint = scan.get("rules_sha256") or ""
        rules = fingerprint if re.fullmatch(r"[0-9a-f]{64}", fingerprint) else "N/A（未取得規則雜湊）"
        inventory[(version, rules)].append(key)
    return [f"- **{', '.join(keys)}** {version} · 規則 SHA-256 {rules}"
            for (version, rules), keys in inventory.items()]


def execution(report, shared, *, full, workflow, artifact_id, artifact_status):
    run = report["run"]
    metadata = [
        field("Repository", run.get("repository")), field("Workflow Name", workflow),
        field("Run ID／Attempt", f'{run.get("run_id") or NA} / {run.get("run_attempt") or NA}'),
        field("Event Type／Branch", f'{run.get("event") or NA} / {run.get("branch") or NA}'),
        field("Caller Checkout SHA", run.get("caller_sha")), field("中央 Security CI SHA", run.get("central_sha")),
        field("Composite Action 版本", run.get("central_sha") or "N/A（尚未取得中央 checkout SHA）"),
        field("掃描開始", run.get("started_at")), field("掃描結束", run.get("finished_at")),
        field("掃描耗時（秒）", run.get("elapsed_seconds")), field("報告時間", run.get("generated_at")),
        field("Artifact Name／ID", f"{ARTIFACT_NAME} / {artifact_id or NA}"),
        field("Artifact 上傳狀態", artifact_status),
        field("保留天數（申請／上傳／Runner）", " / ".join(
            str(run.get(key) or NA) for key in ("artifact_retention_requested", "artifact_retention_effective",
                                                "platform_retention_setting"))),
        "", "### 工具與規則版本", "", *shared_scan_inventory(report),
        "", "### 掃描完整性與覆蓋", "",
    ]
    for key, scan in report["scans"].items():
        coverage = scan.get("coverage", {})
        parser = sum(item.get("category") == "parser_error" and finding_source(item) == key
                     for item in report["findings"]) if key.startswith("semgrep") else None
        failures = coverage.get("failed_paths")
        skipped = coverage.get("skipped_paths")
        if scan.get("integrity") != "Complete" and parser == 0:
            parser = None
        metadata.append(
            f'- **{key}** {md(scan.get("integrity"))} · {md(coverage.get("scope"))} · '
            f'受掃檔案 {md(coverage.get("scanned_count"))} · 失敗路徑 {md(len(failures) if failures is not None else None)} · '
            f'Parser Error {md(parser)} · 略過 {md(len(skipped) if skipped is not None else None)} · '
            f'排除 {md(", ".join(coverage.get("configured_exclusions", ())) or None)}'
        )
        if failures:
            preview = failures if full else failures[:5]
            metadata.append("  - **已記錄失敗路徑** " + md(", ".join(preview)))
        for phase, info in coverage.get("phases", {}).items():
            metadata.append(f'  - {md(phase)} · {md(info.get("state"))} · exit {md(info.get("exit_code"))}')
    maintenance = report["maintenance"]
    metadata.extend(["", "### 維護資訊", "", field("維護設定日期", maintenance.get("policy_date"))])
    for record in maintenance.get("records", ()):
        metadata.append(f'- **{md(record["name"])}** 最近維護 {md(record.get("last_maintenance"))} · '
                        f'下次維護 {md(record.get("next_maintenance"))}')
    metadata.extend(field(name, frequency) for name, frequency in maintenance.get("schedule", ()))
    checked = max((item["checked_at"] for item in report["verification"] if item.get("checked_at")), default=None)
    metadata += [field("第三方資料查核日期", checked),
                 "- 安全化原始工具資料、執行／覆蓋及公告查核見 Artifact。"]
    if shared:
        metadata += ["", "### 共用證據", "", "".join(shared)]
    if full:
        metadata += ["", "### 完整執行與維護紀錄", "",
                     fenced(stable_json({"scans": report["scans"], "maintenance": maintenance}), "json"),
                     "### 完整第三方查核紀錄", "", fenced(stable_json(report["verification"]), "json")]
    return details("執行識別與原始證據", "\n".join(metadata))


def render(report, limit=None, *, registry=None, lookup="未執行查核", workflow=None, artifact_id=None,
           artifact_outcome=None):
    groups = defaultdict(list)
    for item in report["findings"]:
        groups[finding_source(item)].append(item)
    results = classify(report, groups)
    check_counts = Counter(results.values())
    counts, run, gate = (report[key] for key in ("counts", "run", "gate"))
    registry = (registry or {}).get("findings", {})
    gate_failed = [values[0] for key, values in CHECKS.items() if gate["outcomes"].get(key) != "success"]
    gate_cause = "、".join(gate_failed) or "無阻擋型掃描 outcome"
    if gate["result"] == "FAIL" and not gate_failed:
        gate_cause = "請查閱原 Gate outcome"
    intro = [
        "# SECURITY-CI — SECURITY SCAN", "",
        "Laravel Security CI：驗證 Composer 套件漏洞、Semgrep 程式碼安全弱點及 Gitleaks 敏感資訊暴露情形。", "",
        f'**Security Gate：{gate["result"]}** · **阻擋合併（適用此 Required Check 時）** '
        + ("是" if gate["result"] == "FAIL" else "否"), "",
        f"- **Gate 阻擋檢查** {gate_cause}",
        f'- **Repository／Caller Checkout SHA** {md(run.get("repository"))} / {md(run.get("caller_sha"))}', "",
        "**檢查結果（4 項）** " + " · ".join(f"{icon} {result} {check_counts[result]}" for result, icon in CLASSES.items()),
        "", f'**Finding 風險統計（{counts["total"]} 筆）** ' +
        " · ".join(f'{risk} {counts["risk"][risk]}' for risk in RISKS),
        "", f'**Expected** {counts["expected"]} · **非預期** {counts["total"] - counts["expected"]} · '
        f'**掃描執行錯誤** {counts["errors"]}（已含於總數，屬執行／資料事件）', "",
    ]
    if any(scan.get("integrity") != "Complete" for scan in report["scans"].values()):
        intro += ["**掃描資料不完整。檢查分類與原 Security Gate outcome 分開呈現。**", ""]
    if policy := report["scans"].get("composer", {}).get("source_policy"):
        state = "已完成" if policy.get("complete") else "資料不完整，需人工查核"
        intro += [f'**Composer 來源政策** {state} · {md(policy.get("scope"))} · {md(policy.get("advisories"))} 筆提醒', ""]
    intro = "\n".join(intro) + "\n"
    grouped = {name: [key for key in CHECKS if results[key] == name] for name in CLASSES}
    for category in ("FAIL", "WARNING"):
        grouped[category].sort(key=lambda key: min(map(finding_order, groups[key]), default=(False, 0, key)))
    auxiliary = defaultdict(list)
    for item in groups.get("semgrep-info", ()):
        auxiliary["FAIL" if item["finding_type"] == "scan_error" else "WARNING"].append(item)
    known = sum(item["id"] in registry for item in report["findings"])
    known_text = f"{lookup} · 命中 {known} 筆" if lookup == "已查核" else lookup
    if lookup == "已查核" and known < counts["total"]:
        known_text += f' · 未命中既有紀錄 {counts["total"] - known} 筆'
    known_block = (
        "## 已知問題與 Expected Finding\n\n"
        f"- **已知問題查核** {known_text}\n"
        f'- **Expected Finding** {counts["expected"]} 筆，保留各自狀態、風險及原有 Gate 判定。\n'
        "- **處理狀態** " + " · ".join(f"{key} {value}" for key, value in counts["status"].items()) + "\n\n"
    )
    artifact_id = token(artifact_id, r"[1-9][0-9]*") if artifact_outcome == "success" else None
    artifact_status = {"success": "已上傳" if artifact_id else "已上傳；未取得 Artifact ID",
                       "failure": "上傳失敗", "skipped": "上傳步驟未執行",
                       "cancelled": "上傳步驟取消"}.get(artifact_outcome, "產出本報告時尚未取得上傳結果")
    artifact_url = https_link(run.get("artifact_url"))
    # The run URL derives from normalized caller identifiers, including for historical reports.
    archive_link = ""
    if artifact_url:
        suffix = f"/artifacts/{artifact_id}" if artifact_id else ""
        label = "下載 security-ci-report" if artifact_id else "開啟 Run 的 Artifacts（security-ci-report）"
        archive_link = f"[{label}]({artifact_url}{suffix})\n\n"
    finish = ("## 完整報告\n\n" + archive_link
              + "Artifact 內含 `security-report.md`、`findings.json` 與安全化掃描證據。"
              + " Runner 中斷或取消時可能無法上傳。\n")

    def sections(cards, omitted):
        parts = [intro]
        for category in ("FAIL", "WARNING"):
            keys, info = grouped[category], auxiliary[category]
            total = sum(len(groups[key]) for key in keys) + len(info)
            parts.append(f"## {CLASSES[category]} {category}（{len(keys)} 項檢查／{total} 筆 Findings）\n\n")
            if not keys and not info:
                parts.append("本次無相關項目。\n\n")
            for key in keys:
                parts.append(check_note(key, gate["outcomes"].get(key), report["scans"].get(key, {}), groups[key]))
                parts.extend(cards.get((category, key), ()))
            if info:
                parts.append("### SEMGREP-INFO · 補充掃描（不計入四項檢查，僅供報告）\n\n")
                parts.extend(cards.get((category, "semgrep-info"), ()))
        parts.append(f'## 🟢 PASS（{check_counts["PASS"]}）\n\n')
        for key in grouped["PASS"]:
            parts.append(f"- 🟢 PASS · **{CHECKS[key][0]}** · 已完成受檢範圍掃描，未發現符合規則的問題。\n")
        if not grouped["PASS"]:
            parts.append("本次無相關項目。\n")
        parts.append(f'\n## ⚪ NOT_APPLICABLE（{check_counts["NOT_APPLICABLE"]}）\n\n本次無不適用的主要檢查。\n\n')
        hist = report["scans"].get("gitleaks", {}).get("coverage", {}).get("phases", {}).get("history", {})
        if hist.get("state") == "not-applicable" and run.get("event") not in ("pull_request", "pull_request_target"):
            parts.append("- ⚪ NOT_APPLICABLE · **GITLEAKS／PR History 子檢查** · 本次無 PR base；有 PR base 時掃描。"
                         " 這是事件條件，未涉及上游錯誤，工作樹仍依原政策計入 Gate。\n\n")
        parts.append(known_block)
        if omitted:
            parts.append(f"**容量限制：{omitted} 筆未顯示；完整報告保留所有 Finding。**\n\n")
        return "".join(parts)

    index, cards = Evidence(), defaultdict(list)
    empty_execution = execution(report, (), full=limit is None, workflow=workflow, artifact_id=artifact_id,
                                artifact_status=artifact_status)
    base = sections(cards, counts["total"]) + empty_execution + finish
    budget = float("inf") if limit is None else limit - len(base.encode())
    placed, shared_ids = 0, set()
    candidates = []
    for category in ("FAIL", "WARNING"):
        for key in grouped[category]:
            candidates.extend((category, key, item) for item in groups[key])
        candidates.extend((category, "semgrep-info", item) for item in auxiliary[category])
    candidates.sort(key=lambda entry: (entry[2]["finding_type"] != "scan_error",
                                       entry[0] != "FAIL", finding_order(entry[2])))
    for category, key, item in candidates:
        complete, lean, ids = card(report, item, index, registry, lookup, compact=limit is not None)
        if len(complete.encode()) > budget:
            complete = lean
        size = len(complete.encode())
        if size > budget:
            continue
        cards[(category, key)].append(complete)
        placed += 1
        budget -= size
        shared_ids.update(ids)

    shared = []
    for identifier in sorted(shared_ids):
        block = index.blocks[identifier]
        size = len(block.encode()) + 42  # Reserve the shared-evidence subheading and separators.
        if size <= budget:
            shared.append(block)
            budget -= size
    body = sections(cards, counts["total"] - placed)
    tail = execution(report, shared, full=limit is None, workflow=workflow, artifact_id=artifact_id,
                     artifact_status=artifact_status)
    return body + tail + finish
