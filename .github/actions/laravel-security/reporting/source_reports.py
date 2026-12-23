"""Allowlist Semgrep and Gitleaks fields for publication."""
import re

from model import CONFIG, EXCLUDES, NA, finding, load, location, path_name, scan_issue, sha, token

SEMGREP = "https://semgrep.dev/docs/cli-reference"
GITLEAKS = "https://github.com/gitleaks/gitleaks"
RULE_ID = r"[A-Za-z0-9_.-]{1,160}"
CATALOG = load(CONFIG / "remediation.json")


def semgrep_error(entry):
    kind = entry.get("type", "")
    if isinstance(kind, list):
        kind = kind[0] if kind else ""
    if not isinstance(kind, str):
        kind = ""
    text = f"{kind} {entry.get('message', '')}".lower()
    if "timeout" in text or "timed out" in text:
        return "timeout", "Semgrep 回報掃描超時；工具動態訊息已遮蔽。"
    if "parse" in text or "parsing" in text or "syntax" in text or "lexical" in text:
        return "parser_error", "Semgrep 回報剖析錯誤；工具動態訊息已遮蔽。"
    return "scan_failure", "Semgrep 回報執行錯誤；工具動態訊息已遮蔽。"


def parse_semgrep(scan, raw):
    source = scan["source"]
    findings = []
    coverage = {"configured_exclusions": EXCLUDES, "scanned_paths": None, "skipped_paths": None,
                "failed_paths": [], "scope": "Caller 工作樹", "engine": NA}
    blocking = source != "semgrep-info"
    if not isinstance(raw, dict) or not all(isinstance(raw.get(k), list) for k in ("results", "errors")):
        issue = scan_issue(scan, "timeout" if scan.get("timeout") else "invalid_output",
                           "Semgrep 報告掃描逾時。" if scan.get("timeout") else "Semgrep JSON 缺失、損壞或格式不完整。",
                           blocking=blocking)
        return [issue], False, coverage
    paths = raw.get("paths") or {}
    if isinstance(paths, dict):
        scanned = paths.get("scanned")
        if isinstance(scanned, list):
            coverage["scanned_paths"] = sorted({path for item in scanned if (path := path_name(item))})
            coverage["scanned_count"] = len(scanned)
            coverage["withheld_scanned_count"] = len(scanned) - len(coverage["scanned_paths"])
        skipped = paths.get("skipped")
        if isinstance(skipped, list):
            coverage["skipped_paths"] = [{"path": path_name(item.get("path")),
                                           "reason": token(item.get("reason"), r"[a-z_]{1,40}")}
                                          for item in skipped if isinstance(item, dict)]
    coverage["engine"] = token(raw.get("engine_requested"), r"OSS|PRO|PRO_LANG|PRO_INTRAFILE|PRO_INTERFILE") or NA
    partial = False
    invalid = False
    for match in raw["results"]:
        if not isinstance(match, dict) or not isinstance(match.get("extra"), dict):
            invalid = True
            continue
        extra = match["extra"]
        path = path_name(match.get("path"))
        reported_rule = match.get("check_id")
        full_rule = token(reported_rule, RULE_ID)
        name = full_rule.rsplit(".", 1)[-1] if full_rule else None
        if name is None and isinstance(reported_rule, str):
            # A runner's config path can exceed the public field's length limit.
            suffix = reported_rule.rsplit(".", 1)[-1]
            if suffix in CATALOG:
                name = suffix
        severity = token(extra.get("severity"), r"ERROR|WARNING|INFO|INVENTORY|EXPERIMENT")
        loc = location(path, (match.get("start") or {}).get("line"), (match.get("end") or {}).get("line"))
        recipe = CATALOG.get(name, {})
        metadata = extra.get("metadata") or {}
        cwes = metadata.get("cwe", [])
        cwes = cwes if isinstance(cwes, list) else [cwes]
        fingerprints = extra.get("fingerprint")
        fingerprint = token(fingerprints, r"[0-9a-f]{32,64}(?:_[0-9]{1,8})?")
        findings.append(finding(
            scan, "rule_match", [name, path, fingerprint], f"{name or 'Semgrep'} · 規則命中",
            loc=loc, original=recipe.get("message", "N/A（未知規則的動態訊息未發布）"),
            severity=severity or NA, risk=recipe.get("risk", "Unknown"),
            confidence=recipe.get("confidence") or token(metadata.get("confidence"), r"HIGH|MEDIUM|LOW") or NA,
            description=recipe.get("description", "人工檢查規則定義、資料來源及命中位置。"),
            impact=recipe.get("impact", "需依實際程式目的及輸入來源確認。"),
            recommendation=recipe.get("recommendation", "比對中央規則與 Caller 程式碼，追蹤外部輸入及執行條件。"),
            verification=recipe.get("verification", "審查適用條件並重新執行同一條規則。"),
            references=recipe.get("references", [SEMGREP]), blocking=source == "semgrep-error",
            rule=name, original_rule_id=full_rule, cwe=recipe.get("cwe") or
            next((value for item in cwes if (value := token(item, r"CWE-[0-9]+"))), None),
            owasp=recipe.get("owasp"), snippet="N/A（來源片段可能含機密，已整段遮蔽）",
            before=recipe.get("before"), after=recipe.get("after"),
        ))
    for entry in raw["errors"]:
        if not isinstance(entry, dict):
            invalid = True
            continue
        code, message = semgrep_error(entry)
        path = path_name(entry.get("path"))
        if path:
            coverage["failed_paths"].append(path)
        findings.append(scan_issue(scan, code, message, path, blocking and scan["exit_code"] != 0))
        partial = True
    skipped = coverage["skipped_paths"] or []
    skipped_failures = {"analysis_failed", "parse_error", "timeout", "too_many_timeouts", "semgrep_error"}
    for entry in skipped:
        if entry["reason"] in skipped_failures:
            partial = True
            if entry["path"]:
                coverage["failed_paths"].append(entry["path"])
            findings.append(scan_issue(scan, "skipped_scan_failure", "Semgrep 目標掃描未完成。",
                                       entry["path"], blocking and scan["exit_code"] != 0))
    coverage["failed_paths"] = sorted(set(coverage["failed_paths"]))
    expected = {0, 1} if source == "semgrep-error" and any(item["finding_type"] == "rule_match"
                                                         for item in findings) else {0}
    if invalid or scan["exit_code"] not in expected and not partial:
        findings.append(scan_issue(scan, "execution_error", "Semgrep 執行失敗或部分結構化資料無法讀取。",
                                   blocking=blocking and scan["exit_code"] != 0))
        partial = True
    if coverage["scanned_paths"] is None:
        findings.append(scan_issue(scan, "coverage_unavailable", "Semgrep 未回傳可檢查的掃描路徑清單。", blocking=False))
        partial = True
    return findings, not partial, coverage


def report_gitleaks(scan, raw_dir):
    entries = []
    coverage = {"scope": "Caller 工作樹及 PR merge-base..HEAD",
                "configured_exclusions": ["vendor", "node_modules", "coverage", "public/build",
                                          "storage/framework/{cache,views,sessions}"], "phases": {}}
    complete = True
    for phase in ("tree", "history"):
        prefix = raw_dir / ("gitleaks-" + phase)
        try:
            state = prefix.with_suffix(".state").read_text(encoding="utf-8").strip()
        except OSError:
            state = "missing"
        exit_code = int(state) if re.fullmatch(r"-?[0-9]{1,3}", state) else None
        coverage["phases"][phase] = stage = {
            "exit_code": exit_code, "state": state if state in ("not-applicable", "unresolved-ref",
            "unresolved-merge-base") else "ran" if exit_code is not None else "missing",
            "scope": "Working Tree" if phase == "tree" else "PR History",
        }
        if phase == "history" and prefix.with_suffix(".base").is_file():
            stage["merge_base"] = sha(prefix.with_suffix(".base").read_text(encoding="utf-8").strip())
        if phase == "history" and state == "not-applicable":
            stage["complete"] = None
            continue
        try:
            raw = load(prefix.with_suffix(".json"))
        except (OSError, ValueError):
            raw = None
        stage["complete"] = (isinstance(raw, list) and exit_code in (0, 1) and
                             (bool(raw) == bool(exit_code)))
        scoped = {"source": phase, "exit_code": exit_code}
        for record in raw if isinstance(raw, list) else ():
            if not isinstance(record, dict):
                stage["complete"] = False
                continue
            path = path_name(record.get("File"))
            rule = token(record.get("RuleID"), RULE_ID)
            loc = location(path, record.get("StartLine"), record.get("EndLine"), record.get("Commit"))
            entries.append(finding(
                scoped, "secret", [rule, path], f"{rule or 'Gitleaks'} · 疑似憑證暴露", loc=loc, risk="High",
                original="Gitleaks 命中憑證偵測規則；原始內容已遮蔽。",
                description="Gitleaks 在指定範圍命中可能包含憑證的內容。",
                impact="若憑證有效，具備該憑證的人可能取得其權限。",
                recommendation="確認憑證範圍並撤銷或輪替；清理暴露位置，與維護者評估歷史清理需求。",
                verification="確認舊憑證已撤銷，重掃工作樹與適用 PR 歷史。",
                references=[GITLEAKS, "https://docs.github.com/en/code-security/secret-scanning"],
                blocking=True, rule=rule, scan_scope=stage["scope"],
            ))
        if not stage["complete"]:
            entries.append(scan_issue(scoped, stage["state"] if exit_code is None else "invalid_output",
                                      "Gitleaks 未提供完整的結構化結果，請檢查工具、PR ref 與 merge base。",
                                      blocking=scan["exit_code"] != 0))
            complete = False
    return entries, complete, coverage
