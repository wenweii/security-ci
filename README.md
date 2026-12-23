# 1. Laravel Security CI

P0.1 · 2026-12-22。中央 reusable workflow 提供 Composer Audit、Gitleaks、Semgrep 及可操作的 GitHub Actions Summary。GitHub Free 公開 Caller 可使用個別 branch protection，Required Check 名稱為 `security-gate / security-gate`。

## 1.1 接入 Caller

```yaml
name: Laravel Security CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
  schedule:
    - cron: '23 21 * * *'
  workflow_dispatch:
permissions:
  contents: read
jobs:
  security-gate:
    uses: wenweii/security-ci/.github/workflows/laravel-security-required.yml@main
    with:
      artifact-retention-days: 90
```

發布驗收時把 Caller 的 ref 換成本次核准發布的中央 commit SHA。Workflow 透過 `job.workflow_sha` 從同一修訂版載入 Composite Action。每日 21:23 UTC 為台北次日 05:23，完整掃描涵蓋每週需求。排程由 Caller 預設分支執行。

## 1.2 掃描政策與報告

| 檢查 | Finding | 執行異常 |
| --- | --- | --- |
| Composer Audit | 已知漏洞阻擋，Abandoned 與來源政策列為提醒 | 阻擋 |
| Gitleaks | 工作樹及 PR 歷史命中即阻擋 | 阻擋 |
| Semgrep ERROR | 阻擋 | 阻擋 |
| Semgrep WARNING | Advisory | 阻擋 |

四項 outcome 全部為 success 時 Gate 通過。Semgrep INFO 只供報告。報告完整性及上傳結果獨立記錄。

Summary 依 FAIL、WARNING、PASS、NOT_APPLICABLE 呈現，四項檢查與 Finding 風險分開統計。阻擋原因、位置、套件版本、定位限制和修正方向直接顯示；範例、指令和共用證據可展開。到「完整報告」下載 `security-ci-report`，內含 Markdown、Finding JSON、安全化掃描資料、覆蓋、執行與第三方查核資料。預設保存 90 天，依 Repository 保存政策生效。原始秘密、Match 與 stderr 不發佈。

## 1.3 設定與驗證

- [.github/actions/laravel-security/config/findings.schema.json](.github/actions/laravel-security/config/findings.schema.json) 定義 Finding 格式。
- [.github/actions/laravel-security/config/remediation.json](.github/actions/laravel-security/config/remediation.json) 收錄 Semgrep 規則的修正建議。
- [.github/actions/laravel-security/config/finding-status.json](.github/actions/laravel-security/config/finding-status.json) 記錄人工審查與 Demo 預期案例。
- [.github/actions/laravel-security/config/maintenance.json](.github/actions/laravel-security/config/maintenance.json) 記錄查核週期、工具與人工作業。
- [P0.1 格式規格](COMPACT_SUMMARY_SPEC.md)、[修改前](COMPACT_SUMMARY_BEFORE.md)、[修改後](COMPACT_SUMMARY_AFTER.md)及[獨立驗收](COMPACT_SUMMARY_VERIFICATION.md)。
- [P0 驗收](VERIFICATION_REPORT.md) 與 [2026-11-16 歷史驗收](ACCEPTANCE_RECORD.md) 各有獨立證據。

```bash
python3 -m unittest discover -s tests -v
git diff --check
```

### 1.3.1 新增的 Semgrep WARNING 規則

| 規則 | 提示範圍 |
| --- | --- |
| `php-review-request-output` | 同一函式內可辨識的 HTTP 輸入流向 PHP `echo` 或 `print` |
| `laravel-review-blade-unescaped-output` | `.blade.php` 中的未轉義輸出，用途及資料來源需人工確認 |
| `laravel-review-csrf-catch-all-exclusion` | Laravel 啟動設定或 CSRF 中介層的全域萬用字元排除 |
| `laravel-review-route-csrf-middleware-removal` | `routes/` 下明確移除 Laravel CSRF 中介層的路由 |
| `laravel-review-request-in-raw-sql` | 同一函式內可辨識的 HTTP 輸入流入 Laravel Facade 或 Query Builder 的原始 SQL 參數 |

將 CI 使用的 Semgrep `1.182.0` 放入 `PATH`，從中央 Repository 執行 `python3 -m unittest discover -s tests -p test_semgrep_rules.py -v`。測試使用與 CI 相同的掃描參數，檢查應命中及不應命中的位置，並驗證報告的修正指引及 `WARNING` 命中後的 exit code。樣本只供靜態掃描。

## 1.4 Composer 來源與維護狀態

Composer Audit 使用鎖定版本比對已知公告，停用 plugin 與腳本執行。來源審查讀取 `composer.json`、`composer.lock` 及 GitHub 提供的 PR base SHA。非 PR 掃描會檢視目前鎖定清單。提醒涵蓋自訂 registry、傳輸設定、Composer plugin、來源與下載儲存庫不符，以及 PR 造成的來源變更。來源政策保留在中央 `config/composer-policy.json`，由維護者逐一審核來源及 plugin 後更新。未取得私有 registry 資料時，由維護者查核合法性與套件範圍。報告中的來源政策結果不影響四項必要掃描的 Gate。

每月複查從核准的公開套件查詢 Packagist 發版與停止維護資訊，並讀取上游儲存庫的封存狀態。官方 EOL 依中央政策登錄的上游日期顯示。距最近穩定版達 730 天列為人工複查提示。其他來源資料標為未確認。健康訊號可供審查，套件來源准入仍需核准。

## 1.5 每月規則複查

Demo 的 `Laravel Security Monthly Review` 於每月 1 日 02:17 UTC（台北 10:17）觸發，也可從 Actions 手動觸發。Caller 呼叫中央 `laravel-security-monthly.yml`，需要 `contents: read` 和 `actions: read`。每月工作會彙整預設分支近 30 天最多 45 次完整掃描的 `security-ci-report`，在 Summary 與 `monthly-security-review` Artifact 提供規則命中、已標註的誤判／接受風險、耗時、掃描缺口及 Composer 維護資訊。

Caller 維護者依 OWASP ASVS、CWE、上游公告、人工漏報與實跑證據複查，將決策、負責人、期限及驗證樣本記入中央規則 PR 或維護紀錄。當月缺資料時補跑手動掃描並標記無法驗證的範圍。每月複查是獨立工作流程，重大公告仍即時處理。
