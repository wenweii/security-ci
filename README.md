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
| Composer Audit | 已知漏洞阻擋，Abandoned 僅報告 | 阻擋 |
| Gitleaks | 工作樹及 PR 歷史命中即阻擋 | 阻擋 |
| Semgrep ERROR | 阻擋 | 阻擋 |
| Semgrep WARNING | Advisory | 阻擋 |

四項 outcome 全部為 success 時 Gate 通過。Semgrep INFO 只供報告。報告完整性及上傳結果獨立記錄。

Summary 依 FAIL、WARNING、PASS、NOT_APPLICABLE 呈現，四項檢查與 Finding 風險分開統計。阻擋原因、位置、套件版本、定位限制和修正方向直接顯示；範例、指令和共用證據可展開。到「完整報告」下載 `security-ci-report`，內含 Markdown、Finding JSON、安全化掃描資料、覆蓋、執行與第三方查核資料。預設保存 90 天，依 Repository 保存政策生效。原始秘密、Match 與 stderr 不發佈。

## 1.3 設定與驗證

- [.github/actions/laravel-security/config/findings.schema.json](.github/actions/laravel-security/config/findings.schema.json) 定義 Finding 格式。
- [.github/actions/laravel-security/config/remediation.json](.github/actions/laravel-security/config/remediation.json) 收錄現有五條規則的修正建議。
- [.github/actions/laravel-security/config/finding-status.json](.github/actions/laravel-security/config/finding-status.json) 記錄人工審查與 Demo 預期案例。
- [.github/actions/laravel-security/config/maintenance.json](.github/actions/laravel-security/config/maintenance.json) 記錄查核週期、工具與人工作業。
- [P0.1 格式規格](COMPACT_SUMMARY_SPEC.md)、[修改前](COMPACT_SUMMARY_BEFORE.md)、[修改後](COMPACT_SUMMARY_AFTER.md)及[獨立驗收](COMPACT_SUMMARY_VERIFICATION.md)。
- [P0 驗收](VERIFICATION_REPORT.md) 與 [2026-11-16 歷史驗收](ACCEPTANCE_RECORD.md) 各有獨立證據。

```bash
python3 -m unittest discover -s tests -v
git diff --check
```
