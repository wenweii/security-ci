# Security CI P0

## 1. Security Gate Overview · FAIL

- **Repository / Branch** wenweii/laravel-security-demo / test/TC-03
- **Caller SHA / 中央 SHA** 45d9702af0e87be1f7221761fc5b115f61d2810e / 787261fa5441c8cfcfbaafacf2db1e6d03cd20d7
- **掃描時間／耗時（秒）** 2026-12-22T05:05:50+00:00 / 5.0
- **報告時間** 2026-12-22T05:05:55+00:00

| Scanner | Outcome | 完整性 | 阻擋政策 |
| --- | --- | --- | --- |
| composer | success | Complete | 漏洞與執行錯誤阻擋；停止維護套件列為 Advisory |
| gitleaks | success | Complete | 工作樹或 PR 歷史命中及執行錯誤阻擋 |
| semgrep-error | failure | Complete | ERROR Finding 與執行錯誤阻擋 |
| semgrep-warning | success | Complete | WARNING Finding 列為 Advisory；執行錯誤阻擋 |

## 2. Risk Summary

| Critical | High | Medium | Low | Informational | Unknown | 掃描異常 | Expected | 合計 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 1 | 0 | 0 | 0 | 0 | 0 | 1 | 1 |

**狀態** New 1 · Triage 0 · Confirmed 0 · In Progress 0 · Fixed 0 · False Positive 0 · Accepted Risk 0

## 3. Priority Action Items

### [SEM-33ffb29acadfde7c05d82666] [High] php-no-eval · 規則命中
- **Scanner** semgrep / semgrep-error · **Severity** ERROR · **Confidence** High
- **狀態** New · **Expected Finding** 是 · **阻擋** 是
- **檔案／行數** [app/semgrep\_fail.php:4](https://github.com/wenweii/laravel-security-demo/blob/45d9702af0e87be1f7221761fc5b115f61d2810e/app/semgrep_fail.php#L4)
- **套件／規則** php-no-eval
- **CWE / OWASP** CWE-95 / A03:2021 Injection
- **原始訊息** Avoid eval\(\): executing dynamically built PHP code is dangerous.
- **問題原因** eval 將字串解讀為 PHP。若外部輸入能影響該字串，風險升高。
- **可能影響** PHP 程序可能執行超出預期的操作。
- **建議修正** 以固定允許的操作清單或函式映射處理動態需求；拒絕未知操作。
- **驗證方式** 測試允許及未知操作；確認未知操作無副作用，並重新執行 Semgrep。
- **佐證** <https://www.php.net/manual/en/function.eval.php>；<https://cwe.mitre.org/data/definitions/95.html>
- **來源片段** N/A（來源片段可能含機密，已整段遮蔽）

**修改前／建議修改後**（示例，需在 Caller 專案驗證）

```php
eval(/* 既有運算式 */);
```

```php
$operation = $operations[$key] ?? throw new InvalidArgumentException();
$result = $operation($input);
```
- **修正指令** N/A（依專案或憑證服務執行上列修正步驟）

## 4. Complete Findings

本區沒有可顯示的其他項目。

## 5. Scan Coverage

| Scanner | Scope | 檔案數 | 失敗路徑 | 排除 |
| --- | --- | --- | --- | --- |
| composer | composer.lock production + development | N/A（資料未提供或無法安全確認） | 未取得或無回報 | N/A（資料未提供或無法安全確認） |
| gitleaks | Caller 工作樹及 PR merge-base..HEAD | N/A（資料未提供或無法安全確認） | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework/{cache,views,sessions} |
| ↳ tree | ran | | | exit 0 |
| ↳ history | ran | | | exit 0 |
| semgrep-error | Caller 工作樹 | 2 | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache |
| ↳ | 工具列出 0 個略過項目 | | | |
| semgrep-warning | Caller 工作樹 | 2 | 未取得或無回報 | vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache |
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
      "started_at": "2026-12-22T05:05:50+00:00",
      "php_version": "8.5.12",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:51+00:00",
      "duration_seconds": 1.297,
      "stderr_bytes": 0,
      "outcome": "success",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "integrity": "Complete",
      "coverage": {
        "scope": "composer.lock production + development",
        "advisory_packages": 0,
        "abandoned_count": 0
      }
    },
    "gitleaks": {
      "source": "gitleaks",
      "version": "8.30.1",
      "started_at": "2026-12-22T05:05:51+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:51+00:00",
      "duration_seconds": 0.508,
      "stderr_bytes": 397,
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
      "started_at": "2026-12-22T05:05:52+00:00",
      "exit_code": 1,
      "finished_at": "2026-12-22T05:05:53+00:00",
      "duration_seconds": 1.238,
      "stderr_bytes": 2067,
      "outcome": "failure",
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
          "app/hello.php",
          "app/semgrep_fail.php"
        ],
        "skipped_paths": [],
        "failed_paths": [],
        "scope": "Caller 工作樹",
        "engine": "OSS",
        "scanned_count": 2,
        "withheld_scanned_count": 0
      }
    },
    "semgrep-warning": {
      "source": "semgrep-warning",
      "version": "1.182.0",
      "started_at": "2026-12-22T05:05:53+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:54+00:00",
      "duration_seconds": 1.246,
      "stderr_bytes": 1942,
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
          "app/hello.php",
          "app/semgrep_fail.php"
        ],
        "skipped_paths": [],
        "failed_paths": [],
        "scope": "Caller 工作樹",
        "engine": "OSS",
        "scanned_count": 2,
        "withheld_scanned_count": 0
      }
    },
    "semgrep-info": {
      "source": "semgrep-info",
      "version": "1.182.0",
      "started_at": "2026-12-22T05:05:54+00:00",
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:55+00:00",
      "duration_seconds": 1.246,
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
