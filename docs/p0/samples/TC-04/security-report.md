# Security CI P0

## 1. Security Gate Overview · FAIL

- **Repository / Branch** wenweii/laravel-security-demo / test/TC-04
- **Caller SHA / 中央 SHA** fa3822918677de21d3dc5a1643e45af786fe3ee4 / 787261fa5441c8cfcfbaafacf2db1e6d03cd20d7
- **掃描時間／耗時（秒）** 2026-12-22T05:05:55+00:00 / 6.0
- **報告時間** 2026-12-22T05:06:01+00:00

| Scanner | Outcome | 完整性 | 阻擋政策 |
| --- | --- | --- | --- |
| composer | failure | Complete | 漏洞與執行錯誤阻擋；停止維護套件列為 Advisory |
| gitleaks | success | Complete | 工作樹或 PR 歷史命中及執行錯誤阻擋 |
| semgrep-error | success | Complete | ERROR Finding 與執行錯誤阻擋 |
| semgrep-warning | success | Complete | WARNING Finding 列為 Advisory；執行錯誤阻擋 |

## 2. Risk Summary

| Critical | High | Medium | Low | Informational | Unknown | 掃描異常 | Expected | 合計 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 3 | 7 | 2 | 0 | 0 | 0 | 1 | 12 |

**狀態** New 12 · Triage 0 · Confirmed 0 · In Progress 0 · Fixed 0 · False Positive 0 · Accepted Risk 0

## 3. Priority Action Items

### [COM-8acf22e09a3a0eb9155f4fcd] [High] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** high · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-149603, GHSA-6gx6-v73q-47p5, PKSA-pvfq-js7f-y1vd
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:04+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-149603>；<https://nvd.nist.gov/vuln/detail/CVE-2026-149603>；<https://github.com/advisories/GHSA-6gx6-v73q-47p5>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-98acf18b2821fadc3316dba7] [High] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** high · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.50\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.29\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.3.7 · **最早確認的修補版本** 5.4.50
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2025-64500, GHSA-3rg7-wf37-54rm, PKSA-365x-2zjk-pt47
- **CVSS** 7.3 v3.1 · GitHub Advisory Database
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:09+00:00
- **資料差異** Composer 與 GitHub 的範圍表示不同或包含多個 release 分支。
- **GitHub 修補候選** 5.4.50，範圍 &lt; 5.4.50
- **GitHub 修補候選** 6.4.29，範圍 &gt;= 6.0.0, &lt; 6.4.29
- **GitHub 修補候選** 7.3.7，範圍 &gt;= 7.0.0, &lt; 7.3.7
- **原始訊息** Symfony&#x27;s incorrect parsing of PATH\_INFO can lead to limited authorization bypass
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。Symfony&#x27;s incorrect parsing of PATH\_INFO can lead to limited authorization bypass
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://github.com/symfony/symfony/security/advisories/GHSA-3rg7-wf37-54rm>；<https://symfony.com/blog/cve-2025-64500-incorrect-parsing-of-path-info-can-lead-to-limited-authorization-bypass>；<https://www.cve.org/CVERecord?id=CVE-2025-64500>；<https://nvd.nist.gov/vuln/detail/CVE-2025-64500>；<https://github.com/advisories/GHSA-3rg7-wf37-54rm>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer why-not --locked --tree symfony/http-foundation 5.4.50
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-fed4566bba30341683bd8702] [High] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** high · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=3.4.5,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-151726, GHSA-h97q-4pp5-xh9v, PKSA-zpmq-mjc2-6kzv
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:01+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-151726>；<https://nvd.nist.gov/vuln/detail/CVE-2026-151726>；<https://github.com/advisories/GHSA-h97q-4pp5-xh9v>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-0093b91df776bdbb0082dcef] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=4.1.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-149602, GHSA-m4pr-6pc7-mv3m, PKSA-mz8x-xq3c-5zzg
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:05+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-149602>；<https://nvd.nist.gov/vuln/detail/CVE-2026-149602>；<https://github.com/advisories/GHSA-m4pr-6pc7-mv3m>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-3e2fe14f31f6ada32cac83d7] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.57\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.50\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.23\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.11 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-133748, GHSA-4q4p-2q78-phfx, PKSA-7b9s-mkdg-qfhs
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:06+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-133748>；<https://nvd.nist.gov/vuln/detail/CVE-2026-133748>；<https://github.com/advisories/GHSA-4q4p-2q78-phfx>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-43a527ee9124488606ffcd41] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;2.1.0\|&gt;=2.1.0,&lt;2.2.0\|&gt;=2.2.0,&lt;2.3.0\|&gt;=2.3.0,&lt;2.4.0\|&gt;=2.4.0,&lt;2.5.0\|&gt;=2.5.0,&lt;2.6.0\|&gt;=2.6.0,&lt;2.7.0\|&gt;=2.7.0,&lt;2.8.0\|&gt;=2.8.0,&lt;3.0.0\|&gt;=3.0.0,&lt;3.1.0\|&gt;=3.1.0,&lt;3.2.0\|&gt;=3.2.0,&lt;3.3.0\|&gt;=3.3.0,&lt;3.4.0\|&gt;=3.4.0,&lt;4.0.0\|&gt;=4.0.0,&lt;4.1.0\|&gt;=4.1.0,&lt;4.2.0\|&gt;=4.2.0,&lt;4.3.0\|&gt;=4.3.0,&lt;4.4.0\|&gt;=4.4.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.56\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.50\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.23\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.11 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-135802, GHSA-5mx8-mwrp-5693, PKSA-qgp8-6q73-5w6n
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:07+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-135802>；<https://nvd.nist.gov/vuln/detail/CVE-2026-135802>；<https://github.com/advisories/GHSA-5mx8-mwrp-5693>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-632efbdb92d8126d3228726a] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-149622, GHSA-qv5c-256r-43qx, PKSA-n8ny-bp75-h811
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:04+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-149622>；<https://nvd.nist.gov/vuln/detail/CVE-2026-149622>；<https://github.com/advisories/GHSA-qv5c-256r-43qx>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-6352ae88f7e701e3b1f1a15d] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.56\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.50\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.23\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.11 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-118514, GHSA-jrf8-gvm4-7cgh, PKSA-24ph-xkrh-y79j
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:08+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-118514>；<https://nvd.nist.gov/vuln/detail/CVE-2026-118514>；<https://github.com/advisories/GHSA-jrf8-gvm4-7cgh>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-992b57e471aee636a886a64e] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-151222, GHSA-f6gg-v967-vm35, PKSA-8swz-ssf5-k5gj
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:02+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-151222>；<https://nvd.nist.gov/vuln/detail/CVE-2026-151222>；<https://github.com/advisories/GHSA-f6gg-v967-vm35>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-ebc4b2ab24a1c802b0a02bfb] [Medium] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** medium · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-149601, GHSA-x5cx-7px6-whv4, PKSA-9324-b785-svmw
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:03+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-149601>；<https://nvd.nist.gov/vuln/detail/CVE-2026-149601>；<https://github.com/advisories/GHSA-x5cx-7px6-whv4>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-296582eed70f971536bd332a] [Low] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** low · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 是 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=2.0.0,&lt;3.0.0\|&gt;=3.0.0,&lt;4.0.0\|&gt;=4.0.0,&lt;5.0.0\|&gt;=5.0.0,&lt;5.1.0\|&gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.46\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.14\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.1.7 · **最早確認的修補版本** 5.4.46
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2024-50345, GHSA-mrqx-rp3w-jpjp, PKSA-b35n-565h-rs4q
- **CVSS** 3.1 v3.1 · GitHub Advisory Database, 2.3 v4.0 · GitHub Advisory Database
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:09+00:00
- **資料差異** Composer 與 GitHub 的範圍表示不同或包含多個 release 分支。
- **GitHub 修補候選** 5.4.46，範圍 &lt; 5.4.46
- **GitHub 修補候選** 6.4.14，範圍 &gt;= 6.0.0, &lt; 6.4.14
- **GitHub 修補候選** 7.1.7，範圍 &gt;= 7.0.0, &lt; 7.1.7
- **原始訊息** Symfony vulnerable to open redirect via browser-sanitized URLs
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。Symfony vulnerable to open redirect via browser-sanitized URLs
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://github.com/symfony/symfony/security/advisories/GHSA-mrqx-rp3w-jpjp>；<https://www.cve.org/CVERecord?id=CVE-2024-50345>；<https://nvd.nist.gov/vuln/detail/CVE-2024-50345>；<https://github.com/advisories/GHSA-mrqx-rp3w-jpjp>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer why-not --locked --tree symfony/http-foundation 5.4.46
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

### [COM-cf7a767372de7c50eb05401a] [Low] symfony/http-foundation · 已知套件漏洞
- **Scanner** composer / composer · **Severity** low · **Confidence** N/A（資料未提供或無法安全確認）
- **狀態** New · **Expected Finding** 否 · **阻擋** 是
- **檔案／行數** [composer.json:8](https://github.com/wenweii/laravel-security-demo/blob/fa3822918677de21d3dc5a1643e45af786fe3ee4/composer.json#L8)
- **套件／規則** symfony/http-foundation
- **鎖定版本** v5.4.0 · **受影響範圍** &gt;=5.1.0,&lt;5.2.0\|&gt;=5.2.0,&lt;5.3.0\|&gt;=5.3.0,&lt;5.4.0\|&gt;=5.4.0,&lt;5.4.59\|&gt;=6.0.0,&lt;6.1.0\|&gt;=6.1.0,&lt;6.2.0\|&gt;=6.2.0,&lt;6.3.0\|&gt;=6.3.0,&lt;6.4.0\|&gt;=6.4.0,&lt;6.4.53\|&gt;=7.0.0,&lt;7.1.0\|&gt;=7.1.0,&lt;7.2.0\|&gt;=7.2.0,&lt;7.3.0\|&gt;=7.3.0,&lt;7.4.0\|&gt;=7.4.0,&lt;7.4.27\|&gt;=8.0.0,&lt;8.1.0\|&gt;=8.1.0,&lt;8.1.15\|&gt;=8.2.0,&lt;8.2.2 · **最早確認的修補版本** N/A（資料未提供或無法安全確認）
- **相依性** Direct / Production
- **依賴鏈** require → symfony/http-foundation
- **公告識別** CVE-2026-150267, GHSA-x8q7-mw72-xcc7, PKSA-1yx7-9v6p-cqt6
- **CVSS** N/A（資料未提供或無法安全確認）
- **適用條件／查核** Composer 已比對鎖定版本；應用程式是否使用受影響功能仍需確認。 · 2026-12-22T05:06:02+00:00
- **查核限制** HTTP 404
- **原始訊息** Composer Audit 回報已鎖定套件命中公開公告；公告原文見來源連結。
- **問題原因** 鎖定版本落在 Composer 公告的受影響範圍。漏洞成因須依各公告查核。
- **可能影響** 依公告與應用程式實際使用情形確認；CVSS 為公告來源的分數。
- **建議修正** 以公告核對目前 release 分支的修補版本，檢查相依性並審查 dry run；若無已確認修補版本，人工評估替代套件或暫時緩解措施。
- **驗證方式** 審核 composer.lock 變更，重新執行 Composer Audit 與應用程式回歸測試。
- **佐證** <https://packagist.org/packages/symfony/http-foundation>；<https://getcomposer.org/doc/03-cli.md#audit>；<https://www.cve.org/CVERecord?id=CVE-2026-150267>；<https://nvd.nist.gov/vuln/detail/CVE-2026-150267>；<https://github.com/advisories/GHSA-x8q7-mw72-xcc7>
- **修改前／修改後** N/A（無適用的固定程式碼範例）

**相依性與驗證指令**

```bash
composer why --locked --tree symfony/http-foundation
composer update symfony/http-foundation --with-all-dependencies --dry-run
composer audit --locked --abandoned=report
```

## 4. Complete Findings

本區沒有可顯示的其他項目。

## 5. Scan Coverage

| Scanner | Scope | 檔案數 | 失敗路徑 | 排除 |
| --- | --- | --- | --- | --- |
| composer | composer.lock production + development | N/A（資料未提供或無法安全確認） | 未取得或無回報 | N/A（資料未提供或無法安全確認） |
| gitleaks | Caller 工作樹及 PR merge-base..HEAD | N/A（資料未提供或無法安全確認） | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework/{cache,views,sessions} |
| ↳ tree | ran | | | exit 0 |
| ↳ history | ran | | | exit 0 |
| semgrep-error | Caller 工作樹 | 1 | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache |
| ↳ | 工具列出 0 個略過項目 | | | |
| semgrep-warning | Caller 工作樹 | 1 | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache |
| ↳ | 工具列出 0 個略過項目 | | | |
| semgrep-info | Caller 工作樹 | 0 | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache |
| ↳ | 工具列出 0 個略過項目 | | | |

## 6. Maintenance Information

**維護設定日期** 2026-12-22

- **Composer Audit** 每次 PR、main push、每日
- **Semgrep** 每次 PR、main push；每日完整掃描亦包含
- **完整資安掃描** 每日 21:23 UTC（台北次日 05:23），涵蓋每週完整掃描
- **套件版本及 EOL** 每月
- **CI 工具及規則** 每月
- **報告與誤判** 每月
- **資安政策** 每季
- **重大漏洞** 發現後立即評估
- **composer** 2.10.3 · 規則 SHA-256 N/A（資料未提供或無法安全確認）
- **gitleaks** 8.30.1 · 規則 SHA-256 8008343d97dd326b500376b7dd5c5aff5fffa9d2463400b2374abf91012992ca
- **semgrep-error** 1.182.0 · 規則 SHA-256 c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67
- **semgrep-warning** 1.182.0 · 規則 SHA-256 c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67
- **semgrep-info** 1.182.0 · 規則 SHA-256 c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67
- **最近查核嘗試** 2026-12-22T05:06:09+00:00（結果及限制見 advisory-verification.json）

## 7. Reports and Evidence

Artifact 申請保留 90 天。上傳設定 90 天，Runner 回報保留設定 N/A（資料未提供或無法安全確認） 天。

完整 Markdown、Finding JSON、各掃描器的安全化資料、執行／覆蓋紀錄和查核紀錄均在 Artifact。若 Runner 中斷或取消，上傳可能未完成。

### 7.1 掃描範圍與維護明細

```json
{
  "scans": {
    "composer": {
      "source": "composer",
      "version": "2.10.3",
      "started_at": "2026-12-22T05:05:55+00:00",
      "php_version": "8.5.12",
      "exit_code": 1,
      "finished_at": "2026-12-22T05:05:57+00:00",
      "duration_seconds": 1.289,
      "stderr_bytes": 0,
      "outcome": "failure",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "integrity": "Complete",
      "coverage": {
        "scope": "composer.lock production + development",
        "advisory_packages": 12,
        "abandoned_count": 0
      }
    },
    "gitleaks": {
      "source": "gitleaks",
      "version": "8.30.1",
      "started_at": "2026-12-22T05:05:57+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:57+00:00",
      "duration_seconds": 0.517,
      "stderr_bytes": 399,
      "outcome": "success",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "rules_sha256": "8008343d97dd326b500376b7dd5c5aff5fffa9d2463400b2374abf91012992ca",
      "integrity": "Complete",
      "coverage": {
        "scope": "Caller 工作樹及 PR merge-base..HEAD",
        "configured_exclusions": [
          "vendor",
          "node_modules",
          "coverage",
          "public/build",
          "storage/framework/{cache,views,sessions}"
        ],
        "phases": {
          "tree": {
            "exit_code": 0,
            "state": "ran",
            "scope": "Working Tree",
            "complete": true
          },
          "history": {
            "exit_code": 0,
            "state": "ran",
            "scope": "PR History",
            "merge_base": "90dd3d805bb48e668565dff89e020619b7084f74",
            "complete": true
          }
        }
      }
    },
    "semgrep-error": {
      "source": "semgrep-error",
      "version": "1.182.0",
      "started_at": "2026-12-22T05:05:57+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:58+00:00",
      "duration_seconds": 1.207,
      "stderr_bytes": 2066,
      "outcome": "success",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "integrity": "Complete",
      "coverage": {
        "configured_exclusions": [
          "vendor",
          "node_modules",
          "coverage",
          "public/build",
          "storage/framework",
          "storage/logs",
          "bootstrap/cache"
        ],
        "scanned_paths": [
          "app/hello.php"
        ],
        "skipped_paths": [],
        "failed_paths": [],
        "scope": "Caller 工作樹",
        "engine": "OSS",
        "scanned_count": 1,
        "withheld_scanned_count": 0
      }
    },
    "semgrep-warning": {
      "source": "semgrep-warning",
      "version": "1.182.0",
      "started_at": "2026-12-22T05:05:58+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:06:00+00:00",
      "duration_seconds": 1.254,
      "stderr_bytes": 1940,
      "outcome": "success",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "integrity": "Complete",
      "coverage": {
        "configured_exclusions": [
          "vendor",
          "node_modules",
          "coverage",
          "public/build",
          "storage/framework",
          "storage/logs",
          "bootstrap/cache"
        ],
        "scanned_paths": [
          "app/hello.php"
        ],
        "skipped_paths": [],
        "failed_paths": [],
        "scope": "Caller 工作樹",
        "engine": "OSS",
        "scanned_count": 1,
        "withheld_scanned_count": 0
      }
    },
    "semgrep-info": {
      "source": "semgrep-info",
      "version": "1.182.0",
      "started_at": "2026-12-22T05:06:00+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:06:01+00:00",
      "duration_seconds": 1.209,
      "stderr_bytes": 533,
      "outcome": "success",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "integrity": "Complete",
      "coverage": {
        "configured_exclusions": [
          "vendor",
          "node_modules",
          "coverage",
          "public/build",
          "storage/framework",
          "storage/logs",
          "bootstrap/cache"
        ],
        "scanned_paths": [],
        "skipped_paths": [],
        "failed_paths": [],
        "scope": "Caller 工作樹",
        "engine": "OSS",
        "scanned_count": 0,
        "withheld_scanned_count": 0
      }
    }
  },
  "maintenance": {
    "schema_version": "1.0",
    "policy_date": "2026-12-22",
    "unknown_reason": "尚未確認。交由維護負責人查核並更新，日期以 YYYY-MM-DD 或 ISO 8601 記載。",
    "schedule": [
      [
        "Composer Audit",
        "每次 PR、main push、每日"
      ],
      [
        "Semgrep",
        "每次 PR、main push；每日完整掃描亦包含"
      ],
      [
        "完整資安掃描",
        "每日 21:23 UTC（台北次日 05:23），涵蓋每週完整掃描"
      ],
      [
        "套件版本及 EOL",
        "每月"
      ],
      [
        "CI 工具及規則",
        "每月"
      ],
      [
        "報告與誤判",
        "每月"
      ],
      [
        "資安政策",
        "每季"
      ],
      [
        "重大漏洞",
        "發現後立即評估"
      ]
    ],
    "record_defaults": {
      "latest_version": null,
      "official_support_end": null,
      "last_maintenance": null,
      "next_maintenance": null,
      "owner": null,
      "checked_date": null,
      "first_found": null,
      "last_confirmed": null,
      "remediation_due": null,
      "remediated_date": null
    },
    "records": [
      {
        "name": "PHP",
        "current_version": "8.3",
        "reference": "https://www.php.net/supported-versions.php",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      },
      {
        "name": "Composer",
        "current_version": "v2",
        "reference": "https://getcomposer.org/download/",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      },
      {
        "name": "Python",
        "current_version": "3.12",
        "reference": "https://devguide.python.org/versions/",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      },
      {
        "name": "Semgrep",
        "current_version": "1.182.0",
        "reference": "https://github.com/semgrep/semgrep/releases",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      },
      {
        "name": "Gitleaks",
        "current_version": "8.30.1",
        "reference": "https://github.com/gitleaks/gitleaks/releases",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      },
      {
        "name": "Laravel Demo／鎖定套件",
        "current_version": null,
        "reference": "https://getcomposer.org/doc/03-cli.md#audit",
        "latest_version": null,
        "official_support_end": null,
        "last_maintenance": null,
        "next_maintenance": null,
        "owner": null,
        "checked_date": null,
        "first_found": null,
        "last_confirmed": null,
        "remediation_due": null,
        "remediated_date": null
      }
    ]
  }
}
```
