"""Look up public advisory IDs only. Network lookups are report-only."""
import json
import re
import subprocess
import time

from model import SENSITIVE, now, token

CVE = r"CVE-[0-9]{4}-[0-9]{4,}"
GHSA = r"GHSA-(?:[23456789cfghjmpqrvwx]{4}-){2}[23456789cfghjmpqrvwx]{4}"
PKSA = r"PKSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}"
VERSION = r"v?[0-9][A-Za-z0-9._+-]{0,54}"
CONSTRAINT = r"[v0-9A-Za-z.*^~<>=!,| +_-]{1,2048}"
OPERATORS = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
             ">": lambda a, b: a > b, ">=": lambda a, b: a >= b,
             "=": lambda a, b: a == b, "==": lambda a, b: a == b}


def constraint(value):
    if isinstance(value, str) and re.fullmatch(CONSTRAINT, value) and not SENSITIVE.search(value):
        return value
    return None


def release(value):
    match = re.fullmatch(r"v?([0-9]{1,8})\.([0-9]{1,8})\.([0-9]{1,8})", value or "")
    return tuple(map(int, match.groups())) if match else None


def contains(bounds, value):
    """Return None when audit syntax needs manual Composer verification."""
    revision = release(value)
    if not bounds or revision is None:
        return None
    groups = []
    for group in re.split(r"\|\|?", bounds):
        terms = []
        for clause in re.split(r",\s*|\s+(?=[<>])", group.strip()):
            match = re.fullmatch(r"(<=|>=|==|=|<|>)?\s*(v?\d+\.\d+\.\d+)", clause)
            if not match or release(match[2]) is None:
                return None
            terms.append(OPERATORS[match[1] or "="](revision, release(match[2])))
        groups.append(all(terms))
    return any(groups)

PACKAGIST = "https://packagist.org/packages/"


def read_public(url, remaining):
    try:
        result = subprocess.run(
            ["curl", "-q", "--silent", "--fail", "--proto", "=https", "--connect-timeout", "2",
             "--max-time", str(remaining), "--max-filesize", "524288",
             "--write-out", "\n%{http_code}", url],
            capture_output=True, timeout=remaining + 0.5, check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "Timeout"
    except OSError:
        return None, "curl 無法啟動"
    body, _, http_status = result.stdout.rpartition(b"\n")
    if re.fullmatch(rb"[45][0-9]{2}", http_status):
        return None, f"HTTP {http_status.decode()}"
    if result.returncode:
        return None, {6: "DNS 解析失敗", 7: "連線失敗", 22: "HTTP 錯誤",
                      28: "Timeout", 35: "TLS 交握失敗", 56: "傳輸中斷", 60: "TLS 憑證驗證失敗",
                      63: "回應超出上限"}.get(result.returncode, f"curl exit {result.returncode}")
    if not re.fullmatch(rb"2[0-9]{2}", http_status):
        return None, "未取得有效 HTTPS 2xx 回應"
    try:
        return json.loads(body), None
    except ValueError:
        return None, "回應 JSON 無法解析"


class Verification:
    def __init__(self, enabled=True, fetch=read_public):
        self.enabled = enabled
        self.fetch = fetch
        self.deadline = time.monotonic() + 18
        self.cache = {}
        self.records = []

    def query(self, url, source, identifier):
        if url in self.cache:
            return self.cache[url]
        data, reason = None, "查核已關閉"
        attempts = 0
        if self.enabled:
            reason = "超出查核預算"
            for _ in range(2):
                budget = self.deadline - time.monotonic()
                if budget < 1 or len(self.cache) >= 24:
                    break
                attempts += 1
                data, reason = self.fetch(url, round(min(budget, 3), 2))
                if reason not in ("DNS 解析失敗", "連線失敗", "Timeout"):
                    break
        record = {"source": source, "url": url, "identifier": identifier, "checked_at": now(),
                  "attempts": attempts, "status": "Retrieved" if reason is None else "Unverified", "reason": reason}
        self.records.append(record)
        self.cache[url] = data, record
        return data, record

    def enrich(self, identifiers, package, affected, locked=None):
        canonical = lambda value: re.sub(r"[\s,]", "", value or "")
        ghsa = next((value for value in identifiers if re.fullmatch(GHSA, value)), None)
        cve = next((value for value in identifiers if re.fullmatch(CVE, value)), None)
        output = {"minimum_patched_version": None, "cvss": [], "source_differences": [],
                  "advisory_candidates": [], "checked_at": None, "public_title": None, "vendor_references": []}
        identifier = ghsa or cve
        if not identifier:
            output["verification_reason"] = "無可供 GitHub Advisory Database 或 OSV 查核的公開 GHSA／CVE"
            return output
        query = "/" + ghsa if ghsa else "?ecosystem=composer&cve_id=" + cve
        data, record = self.query("https://api.github.com/advisories" + query, "GitHub Advisory Database", identifier)
        output["checked_at"] = record["checked_at"]
        output["verification_reason"] = record["reason"]
        matches = []
        advisories = data if isinstance(data, list) else [data]
        for advisory in advisories:
            if not isinstance(advisory, dict):
                continue
            if (ghsa and advisory.get("ghsa_id") != ghsa) or (cve and not ghsa and advisory.get("cve_id") != cve):
                continue
            for entry in advisory.get("vulnerabilities", []):
                target = entry.get("package") or {}
                if target.get("ecosystem") != "composer" or target.get("name") != package:
                    continue
                version = token(entry.get("first_patched_version"), VERSION)
                source_range = constraint(entry.get("vulnerable_version_range"))
                matches.append((source_range, version))
            if not any((item.get("package") or {}).get("name") == package and
                       (item.get("package") or {}).get("ecosystem") == "composer"
                       for item in advisory.get("vulnerabilities", [])):
                continue
            title = advisory.get("summary")
            if (isinstance(title, str) and 0 < len(title) <= 200 and title.isprintable()
                    and not SENSITIVE.search(title)):
                output["public_title"] = title
            for url in advisory.get("references", []):
                if isinstance(url, str) and re.fullmatch(
                    rf"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories/{GHSA}"
                    r"|https://symfony\.com/blog/[A-Za-z0-9_-]{1,180}", url
                ):
                    output["vendor_references"].append(url)
            for data_point in (advisory.get("cvss_severities") or {}).values():
                if not isinstance(data_point, dict):
                    continue
                vector = token(data_point.get("vector_string"), r"CVSS:[34]\.[01]/[A-Z0-9:/._-]+")
                score = data_point.get("score")
                if vector and type(score) in (int, float) and 0 <= score <= 10:
                    output["cvss"].append({"score": score, "version": vector[5:8],
                                           "vector": vector, "source": "GitHub Advisory Database"})
        if matches:
            unique = sorted(set(matches), key=lambda pair: (pair[0] or "", pair[1] or ""))
            output["advisory_candidates"] = [{"range": bounds, "patched": version} for bounds, version in unique]
            if len(unique) == 1 and affected and canonical(affected) == canonical(unique[0][0]):
                output["minimum_patched_version"] = unique[0][1]
            else:
                output["source_differences"].append("Composer 與 GitHub 的範圍表示不同或包含多個 release 分支。")
                compatible = {patched for bounds, patched in unique if
                              contains(bounds, locked) is True and contains(affected, locked) is True
                              and contains(affected, patched) is False and contains(bounds, patched) is False
                              and release(patched) > release(locked)}
                if len(compatible) == 1:
                    output["minimum_patched_version"] = compatible.pop()
                else:
                    output["source_differences"].append("無法確認本鎖定版本的唯一修補候選，請查核適用 release 分支。")
        else:
            if data is not None:
                output["verification_reason"] = "GitHub 公告未找到相符的 Composer 套件"
            osv, evidence = self.query("https://api.osv.dev/v1/vulns/" + identifier, "OSV", identifier)
            if isinstance(osv, dict) and (osv.get("id") == identifier or identifier in osv.get("aliases", [])):
                candidates = []
                for entry in osv.get("affected", []):
                    target = entry.get("package", {})
                    if target.get("ecosystem") != "Packagist" or target.get("name") != package:
                        continue
                    for bounds in entry.get("ranges", []):
                        for event in bounds.get("events", []):
                            version = token(event.get("fixed"), VERSION)
                            if version:
                                candidates.append(version)
                output["osv_patched_candidates"] = sorted(set(candidates))
                if candidates:
                    output["source_differences"].append("OSV 提供修補候選；尚未與 Composer 受影響範圍核對。")
            output["osv_verification_reason"] = evidence["reason"] or "已取得資料；請核對套件與受影響版本"
        return output
