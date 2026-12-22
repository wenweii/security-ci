"""Translate Composer audit and its lock graph into public findings."""
from collections import deque
import json
import re

from advisories import CVE, GHSA, PACKAGIST, PKSA, constraint
from model import NA, RISKS, finding, location, scan_issue, token

PACKAGE = r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*"
AUDIT = "https://getcomposer.org/doc/03-cli.md#audit"


class Dependencies:
    def __init__(self, workspace):
        self.files = {}
        for name in ("composer.json", "composer.lock"):
            try:
                text = (workspace / name).read_text(encoding="utf-8")
                data = json.loads(text)
                if isinstance(data, dict):
                    self.files[name] = text, data
            except (OSError, ValueError):
                pass
        root = self.files.get("composer.json", ("", {}))[1]
        locked = self.files.get("composer.lock", ("", {}))[1]
        self.roots = {field: set(root.get(field, {})) for field in ("require", "require-dev")}
        self.packages = {}
        for field in ("packages-dev", "packages"):
            for package in locked.get(field, []):
                name = token(package.get("name"), PACKAGE)
                if name:
                    self.packages[name] = package, "Development" if field == "packages-dev" else "Production"
        self.chains = {}
        for scope, roots in self.roots.items():
            queue = deque((name,) for name in sorted(roots & self.packages.keys()))
            seen = set()
            while queue:
                chain = queue.popleft()
                name = chain[-1]
                if name in seen:
                    continue
                seen.add(name)
                self.chains.setdefault(name, {})[scope] = list(chain)
                requires = self.packages[name][0].get("require", {})
                queue.extend(chain + (item,) for item in sorted(self.packages.keys() & requires.keys() - seen))

    def details(self, name):
        package, scope = self.packages.get(name, ({}, NA))
        direct = any(name in roots for roots in self.roots.values())
        source = "composer.json" if direct else "composer.lock" if package else None
        text = self.files.get(source, ("", {}))[0]
        key = re.escape(name)
        expression = rf'^\s*"{key}"\s*:' if direct else rf'^\s*"name"\s*:\s*"{key}"\s*,?\s*$'
        found = [number for number, value in enumerate(text.splitlines(), 1) if re.search(expression, value)]
        loc = location(source, found[0] if len(found) == 1 else None)
        if source == "composer.lock" and not loc["start_line"]:
            loc["reason"] = "鎖定資料存在；無法確認唯一的套件宣告行"
        version = token(package.get("version"), r"[A-Za-z0-9._+-]{1,55}")
        return loc, {"package": name, "locked_version": version, "dependency_scope": scope,
                     "dependency_type": ("Direct" if direct else "Transitive") if self.files.get("composer.json") and package else NA,
                     "dependency_chains": self.chains.get(name, {}),
                     "chain_note": "每個根相依範圍顯示一條最短鏈；無法證實的虛擬套件或替代關係交由 composer why 查核。"}

def classify(stderr):
    if re.search(r"requirements could not be resolved|dependency conflict|conflicts with", stderr, re.I):
        return "dependency_conflict", "Your requirements could not be resolved（相依衝突訊息類型）"
    if re.search(r"does not contain valid JSON|could not parse|is not valid JSON|COMPOSER_AUTH|schema", stderr, re.I):
        return "configuration_error", "Composer 回報 JSON／設定無效；動態 stderr 已遮蔽。"
    if re.search(r"curl error 28|timed? out", stderr, re.I):
        return "execution_error", "Composer 網路請求超時；動態 stderr 已遮蔽。"
    return "execution_error", "Composer 執行失敗；動態 stderr 已遮蔽。"


def parse_composer(scan, raw, workspace, verifier):
    findings = []
    inventory = Dependencies(workspace)
    if scan.get("missing_inputs"):
        return [scan_issue(scan, "configuration_error", f"{name} missing", None)
                for name in ("composer.json", "composer.lock") if name in scan["missing_inputs"]], False, {}
    invalid = not isinstance(raw, dict) or not isinstance(raw.get("advisories"), (dict, list))
    if invalid:
        category, message = classify(scan.get("_stderr", ""))
        return [scan_issue(scan, category, message + " Audit JSON 缺失、損壞或格式不完整。")], False, {}
    advisories = raw["advisories"]
    abandoned = raw.get("abandoned", [])
    if (isinstance(advisories, list) and advisories
            or not isinstance(abandoned, (dict, list)) or isinstance(abandoned, list) and abandoned):
        invalid = True
    for name, records in advisories.items() if isinstance(advisories, dict) else ():
        name = token(name, PACKAGE)
        if not name or not isinstance(records, list):
            invalid = True
            continue
        loc, details = inventory.details(name)
        for advisory in records:
            if not isinstance(advisory, dict):
                invalid = True
                continue
            advisory_id = token(advisory.get("advisoryId"), rf"(?:{PKSA}|{GHSA}|{CVE})")
            ids = sorted({match.group() for key in ("advisoryId", "cve", "link", "sources")
                          for match in re.finditer(rf"\b(?:{PKSA}|{GHSA}|{CVE})\b", str(advisory.get(key, "")))})
            affected = constraint(advisory.get("affectedVersions"))
            severity = token(advisory.get("severity"), r"(?i:critical|high|medium|low|moderate|unknown)")
            risk = "Medium" if severity == "moderate" else (severity or "").title()
            info = verifier.enrich(ids, name, affected, details["locked_version"])
            patched = info["minimum_patched_version"]
            references = [PACKAGIST + name, AUDIT, *info["vendor_references"]]
            for item in ids:
                if re.fullmatch(CVE, item):
                    references += [f"https://www.cve.org/CVERecord?id={item}", f"https://nvd.nist.gov/vuln/detail/{item}"]
                if re.fullmatch(GHSA, item):
                    references.append(f"https://github.com/advisories/{item}")
            commands = [f"composer why --locked --tree {name}"]
            if patched:
                commands.append(f"composer why-not --locked --tree {name} {patched}")
            commands += [f"composer update {name} --with-all-dependencies --dry-run", "composer audit --locked --abandoned=report"]
            findings.append(finding(
                scan, "vulnerability", [name, advisory_id or (ids[0] if ids else affected)],
                f"{name} · 已知套件漏洞", loc=loc, original=info["public_title"] or "Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。",
                severity=severity or NA, risk=risk if risk in RISKS else "Unknown",
                description=("鎖定版本落在 Composer 公告的受影響範圍。"
                             + (info["public_title"] or "漏洞成因須依各公告查核。")),
                impact="依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。",
                recommendation="以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。",
                verification="審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。",
                references=references, blocking=True, identifiers=ids, affected_version_range=affected,
                applicability="Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。",
                commands=commands, **details, **info,
            ))
    for name, replacement in abandoned.items() if isinstance(abandoned, dict) else ():
        name = token(name, PACKAGE)
        if not name:
            invalid = True
            continue
        replacement = token(replacement, PACKAGE)
        loc, details = inventory.details(name)
        findings.append(finding(
            scan, "abandoned", name, f"{name} · 套件停止維護", loc=loc, risk="Informational",
            original="Composer Audit 回報 abandoned 套件。", description="套件已標記停止維護。",
            impact="後續問題可能缺少維護者修正。", recommendation=(
                f"評估替代套件 {replacement} 的相容性與遷移成本。" if replacement else "盤點使用情形並評估仍受維護的替代套件。"),
            verification="以 composer why 確認依賴來源，並對遷移結果重跑 Audit 與回歸測試。",
            references=[PACKAGIST + name, AUDIT], commands=[f"composer why --locked --tree {name}"],
            replacement=replacement, **details,
        ))
    additional = [key for key in ("filter", "malware", "policies") if raw.get(key)]
    if additional:
        scan["additional_policy_keys"] = additional
        findings.append(scan_issue(scan, "additional_policy", "Composer 回報額外的套件政策；須檢查專案政策設定。",
                                   blocking=scan["exit_code"] != 0))
        invalid = True
    if re.search(r"could not be fully loaded|failed to download|using cached information", scan.get("_stderr", ""), re.I):
        findings.append(scan_issue(scan, "advisory_source_unreachable", "Composer 公告來源未能完整讀取。",
                                   blocking=scan["exit_code"] != 0))
        invalid = True
    known_vulnerabilities = any(item["finding_type"] == "vulnerability" for item in findings)
    if invalid or scan["exit_code"] not in (0, 1) or scan["exit_code"] and not known_vulnerabilities:
        category, message = classify(scan.get("_stderr", ""))
        findings.append(scan_issue(scan, category, message + " 安全政策或原始輸出需查核。"))
        invalid = True
    return findings, not invalid, {
        "scope": "composer.lock production + development",
        "advisory_packages": sum(item["finding_type"] == "vulnerability" for item in findings),
        "abandoned_count": sum(item["finding_type"] == "abandoned" for item in findings),
    }
