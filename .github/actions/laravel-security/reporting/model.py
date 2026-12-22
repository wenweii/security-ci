"""Normalize scanner metadata at the publication boundary."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

CONFIG = Path(__file__).resolve().parents[1] / "config"
NA = "N/A（資料未提供或無法安全確認）"
RISKS = ("Critical", "High", "Medium", "Low", "Informational", "Unknown")
STATUSES = ("New", "Triage", "Confirmed", "In Progress", "Fixed", "False Positive", "Accepted Risk")
POLICIES = {
    "composer": "漏洞與執行錯誤阻擋；停止維護套件列為 Advisory",
    "gitleaks": "工作樹或 PR 歷史命中及執行錯誤阻擋",
    "semgrep-error": "ERROR Finding 與執行錯誤阻擋",
    "semgrep-warning": "WARNING Finding 列為 Advisory；執行錯誤阻擋",
}
EXCLUDES = ("vendor", "node_modules", "coverage", "public/build", "storage/framework",
            "storage/logs", "bootstrap/cache")
SENSITIVE = re.compile(
    r"SECURITY_CI_TEST_TOKEN_[A-Z0-9]+|(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|"
    r"sk_(?:test|live)_|sk-(?:proj-)?|AKIA|ASIA)[A-Za-z0-9_-]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:Bearer\s+\S+)|"
    r"(?i:(?:password|secret|api[-_]?key|token)\s*[:=]\s*\S+)|"
    r"[A-Za-z0-9_+/=-]{48,}"
)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def token(value, pattern):
    if isinstance(value, str) and len(value) <= 240 and re.fullmatch(pattern, value) and not SENSITIVE.search(value):
        return value
    return None


def sha(value):
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) else None


def path_name(value):
    if not isinstance(value, str):
        return None
    value = value.removeprefix("./")
    if not value or len(value) > 320 or SENSITIVE.search(value):
        return None
    if any(not (char.isalnum() or char in "/._-,% =+@()[]") for char in value):
        return None
    if value.startswith("/") or any(part in ("", ".", "..", ".git") for part in value.split("/")):
        return None
    return PurePosixPath(value).as_posix()


def line(value):
    return value if type(value) is int and 0 < value < 2**31 else None


def location(path=None, start=None, end=None, commit=None):
    start = line(start) if path else None
    end = line(end) if start else None
    reason = None if start else "工具未提供可驗證行數" if path else "工具未提供安全可定位的檔案"
    return {"path": path, "start_line": start, "end_line": max(start, end or start) if start else None,
            "commit": sha(commit), "reason": reason}


def finding(scan, kind, key, title, *, loc=None, original=NA, severity=NA, risk="Unknown",
            confidence=NA, description=NA, impact=NA, recommendation=NA, verification=NA,
            references=(), blocking=False, **details):
    scanner = scan["source"].split("-")[0]
    if scan["source"] in ("tree", "history"):
        scanner = "gitleaks"
    identifier = hashlib.sha256(json.dumps([scanner, kind, key], sort_keys=True).encode()).hexdigest()[:24]
    return {
        "id": f"{scanner[:3].upper()}-{identifier}", "scanner": scanner, "finding_type": kind,
        "original_severity": severity, "risk_level": risk, "confidence": confidence, "title": title,
        "location": loc or location(), "original_message": original, "description": description,
        "impact": impact, "recommendation": recommendation, "verification": verification,
        "references": list(references), "status": "New", "expected_finding": False,
        "scan_metadata": {"source": scan["source"], "exit_code": scan.get("exit_code"), "blocking": blocking},
        **details,
    }


def scan_issue(scan, code, message, path=None, blocking=True):
    return finding(
        scan, "scan_error", [scan["source"], code, path], f"掃描異常 · {code}", loc=location(path),
        original=message, description=message, impact="可用結果可能不完整，無法據此判定掃描範圍內風險。",
        recommendation="依執行紀錄檢查輸入檔、工具版本、設定與執行環境，再重跑相同掃描。",
        verification="確認 JSON 可解析、掃描範圍完整，並核對掃描器 outcome。",
        references=[{
            "composer": "https://getcomposer.org/doc/03-cli.md#audit",
            "gitleaks": "https://github.com/gitleaks/gitleaks",
        }.get(scan["source"].split("-")[0], "https://semgrep.dev/docs/cli-reference")]
        if scan["source"] not in ("tree", "history") else ["https://github.com/gitleaks/gitleaks"],
        blocking=blocking, category=code,
    )


def apply_status(entries, repository, registry, today):
    rejected = set()
    for item in entries:
        record = registry["findings"].get(item["id"], {})
        status = record.get("status", "New")
        evidence = record.get("evidence", {})
        approval = all(record.get(field) for field in ("reviewer", "reason", "approved_at"))
        accepted = status == "Accepted Risk" and approval and valid_expiry(record.get("expires"), today)
        if (status in STATUSES[:4] or accepted
                or status == "Fixed" and evidence.get("rescan") and evidence.get("regression")
                or status == "False Positive" and approval):
            item["status"] = status
        else:
            rejected.add(item["id"])
        item["expected_finding"] = any(
            all({"repository": repository, "scanner": item["scanner"], "rule": item.get("rule"),
                 "path": item["location"]["path"], "package": item.get("package"),
                 "version": item.get("locked_version"), "identifier": match.get("identifier") if
                 match.get("identifier") in item.get("identifiers", []) else None}.get(key) == value
                for key, value in match.items())
            for match in registry["expected"]
        )
    return sorted(rejected)


def valid_expiry(value, today):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date().isoformat() >= today
    except (TypeError, ValueError):
        return False
