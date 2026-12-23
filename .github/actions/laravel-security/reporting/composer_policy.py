"""Review declared Composer sources without fetching URLs from dependency files."""
import json
import subprocess
from urllib.parse import urlsplit

from model import CONFIG, finding, load, location, sha

POLICY_FILE = CONFIG / "composer-policy.json"
POLICY_REFERENCE = "https://getcomposer.org/doc/articles/repository-priorities.md"
ADVICE = {
    "repository": ("自訂套件來源需審查", "確認 registry、套件範圍與 canonical 設定，並由維護者更新中央核准清單。"),
    "transport": ("Composer 傳輸設定需審查", "啟用 HTTPS 與 TLS 驗證，並以可信任的 CA 設定企業來源。"),
    "plugin": ("Composer plugin 需審查", "確認執行必要性與上游來源，將 allow-plugins 限定為逐一核准的套件。"),
    "source": ("鎖定套件來源需審查", "核對來源與下載儲存庫、鎖定參考及核准的上游專案。"),
    "origin_change": ("鎖定套件來源已變更", "對照 PR 基準與鎖檔的來源欄位，再確認新上游是否經核准。"),
    "unconfirmed": ("套件來源尚未確認", "人工確認來源與套件擁有者，將核准的公開套件登錄至中央政策。"),
    "unavailable": ("套件來源審查資料不完整", "確認 composer.json、composer.lock 與 PR 基準 SHA 可讀，再重跑審查。"),
}


def https_url(value):
    if not isinstance(value, str) or len(value) > 2048 or any(c.isspace() for c in value):
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme == "https" and parsed.hostname and parsed.netloc == parsed.hostname
                and not parsed.query and not parsed.fragment and "\\" not in parsed.path):
            return parsed
    except ValueError:
        pass
    return None


def github_origin(url):
    if not url:
        return None
    parts = url.path.strip("/").split("/")
    if url.hostname == "api.github.com" and len(parts) >= 5 and parts[0] == "repos":
        parts = parts[1:3]
    if url.hostname == "codeload.github.com" and len(parts) >= 4:
        parts = parts[:2]
    if url.hostname in ("github.com", "api.github.com", "codeload.github.com") and len(parts) == 2:
        owner, repo = parts
        if owner and repo:
            return f"github.com/{owner}/{repo.removesuffix('.git')}".lower()
    return None


def origin(part):
    url = https_url(part.get("url"))
    if not url:
        # Retain comparison of private/unsupported origins without publishing their strings.
        return part.get("url")
    return github_origin(url) or url.hostname + url.path.rstrip("/").removesuffix(".git")


def read_base(workspace, revision):
    if not sha(revision):
        return None
    packages = {}
    try:
        for filename in ("composer.json", "composer.lock"):
            result = subprocess.run(["git", "show", f"{revision}:{filename}"], cwd=workspace,
                                    capture_output=True, timeout=5, check=True)
            packages[filename] = json.loads(result.stdout)
        lock = packages["composer.lock"]
        locked = {package["name"]: package for key in ("packages", "packages-dev") for package in lock.get(key, [])}
        return locked, packages["composer.json"].get("require", {})
    except (ValueError, TypeError, AttributeError, KeyError, OSError, subprocess.SubprocessError):
        return None


def review(scan, inventory, workspace, revision):
    policy = load(POLICY_FILE)
    base = read_base(workspace, revision) if revision != "full" else None
    coverage = {"scope": "PR base comparison + locked inventory" if base is not None else "locked inventory",
                "base_sha": sha(revision), "complete": False}
    findings = []

    def note(category, key, loc, **details):
        title, remedy = ADVICE[category]
        findings.append(finding(
            scan, "composer_policy", [category, key], title, loc=loc, severity="Advisory",
            risk="Unknown" if category in ("unavailable", "unconfirmed") else "Medium", confidence="Medium",
            original=title, description=title, impact="供應鏈來源、維護與核准狀態待確認。",
            recommendation=remedy, verification="核對中央政策、相依清單與鎖檔後重掃。",
            references=[POLICY_REFERENCE], policy_category=category, **details,
        ))

    if len(inventory.files) != 2:
        note("unavailable", "inputs", location())
        return findings, coverage
    if revision != "full" and base is None:
        note("unavailable", "base", location())
    previous_packages, previous_direct = base if base is not None else ({}, {})
    manifest = inventory.files["composer.json"][1]
    config = manifest.get("config", {})
    root = location("composer.json")
    if config.get("secure-http") is False or config.get("disable-tls") is True:
        note("transport", "root", root)
    repositories = manifest.get("repositories", [])
    for index, entry in enumerate(repositories.values() if isinstance(repositories, dict) else repositories):
        if isinstance(entry, dict) and entry != {"packagist.org": False}:
            if entry.get("url") not in policy["approved_repositories"] or entry.get("canonical") is False:
                note("repository", index, root)

    plugins = config.get("allow-plugins", {})
    if plugins is True or (isinstance(plugins, dict) and any(
            allowed and name not in policy["approved_plugins"] for name, allowed in plugins.items())):
        note("plugin", "config", root)
    for name, (package, scope) in sorted(inventory.packages.items()):
        loc, details = inventory.details(name)
        plugin = package.get("type") == "composer-plugin"
        if plugin and name not in policy["approved_plugins"]:
            note("plugin", name, loc, **details)
        parts = [package.get(field) or {} for field in ("source", "dist")]
        urls = [https_url(part.get("url")) for part in parts]
        trusted = policy["approved_public_packages"].get(name, {}).get("repository")
        identities = [origin(part) for part in parts]
        repositories = [github_origin(url) for url in urls]
        if (any(part and (not url or url.hostname not in policy[f"public_{field}_hosts"])
                for field, part, url in zip(("source", "dist"), parts, urls))
                or trusted and any(part and identity != trusted for part, identity in zip(parts, identities))
                or all(repositories) and repositories[0] != repositories[1]
                or all(part.get("reference") for part in parts) and parts[0]["reference"] != parts[1]["reference"]):
            note("source", name, loc, **details)
        previous = previous_packages.get(name)
        changed = previous is not None and [origin(previous.get(field) or {}) for field in ("source", "dist")] != identities
        if changed:
            note("origin_change", name, loc, **details)
        if (not trusted and package.get("type") != "metapackage"
                and ((scope == "Production" and details["dependency_type"] == "Direct") or plugin)
                and (previous is None or changed or scope == "Production" and name not in previous_direct)):
            note("unconfirmed", name, loc, **details)
    coverage.update(complete=revision == "full" or base is not None, packages=len(inventory.packages), advisories=len(findings))
    return findings, coverage
