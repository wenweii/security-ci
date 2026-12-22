# SECURITY-CI — SECURITY SCAN

Laravel Security CI：驗證 Composer 套件漏洞、Semgrep 程式碼安全弱點及 Gitleaks 敏感資訊暴露情形。

**Security Gate：FAIL** · **阻擋合併（適用此 Required Check 時）** 是

- **Gate 阻擋檢查** SEMGREP-ERROR
- **Repository／Caller Checkout SHA** wenweii/laravel-security-demo / 45d9702af0e87be1f7221761fc5b115f61d2810e

**檢查結果（4 項）** 🔴 FAIL 1 · 🟡 WARNING 0 · 🟢 PASS 3 · ⚪ NOT_APPLICABLE 0

**Finding 風險統計（1 筆）** Critical 0 · High 1 · Medium 0 · Low 0 · Informational 0 · Unknown 0

**Expected** 1 · **非預期** 0 · **掃描執行錯誤** 0（已含於總數，屬執行／資料事件）

## 🔴 FAIL（1 項檢查／1 筆 Findings）

### SEMGREP-ERROR

驗證程式碼是否命中 ERROR 規則。

- **預期結果** 規則未命中且掃描完成。
- **實際結果** failure · exit 1 · Complete · 命中 1 · 執行／資料異常 0
- **Security Gate** 阻擋（依原掃描 outcome）

#### [SEM-33ffb29acadfde7c05d82666] [High] php-no-eval · 規則命中

- **處理狀態** New · **Expected Finding** 是 · **阻擋 Gate** 是
- **錯誤位置** [app/semgrep\_fail.php:4](https://github.com/wenweii/laravel-security-demo/blob/45d9702af0e87be1f7221761fc5b115f61d2810e/app/semgrep_fail.php#L4) · **受檢 SHA** 45d9702af0e87be1f7221761fc5b115f61d2810e
- **類型／套件或規則** rule\_match / php-no-eval
- **Original Severity／Confidence** ERROR / High
- **Function／Method** N/A（掃描輸出未確認函式位置）
- **失敗原因** eval 將字串解讀為 PHP。若外部輸入能影響該字串，風險升高。
- **關鍵原始訊息** Avoid eval\(\): executing dynamically built PHP code is dangerous.
- **可能影響** PHP 程序可能執行超出預期的操作。
- **定位限制** 靜態分析確認符合規則的程式碼模式。資料流、根本原因及實際可利用性待人工確認。
- **建議修正** 以固定允許的操作清單或函式映射處理動態需求；拒絕未知操作。
- **驗證方式** 測試允許及未知操作；確認未知操作無副作用，並重新執行 Semgrep。
- **已知問題／核准** 未命中既有紀錄；未見人工審核資料
- **共用證據** EV-c4aa9edcf16439bec9f5（完整報告依 ID 查找）

<details>
<summary>展開原始掃描證據與修正細節</summary>

- **完整原始訊息（安全化）** Avoid eval\(\): executing dynamically built PHP code is dangerous.
- **判定依據** eval 將字串解讀為 PHP。若外部輸入能影響該字串，風險升高。
- **適用條件** N/A（資料未提供或無法安全確認）
- **原始 Rule ID** Users.reina.Desktop.Projects.SecurityCI.security-ci.security-ci..github.actions.laravel-security.config.php-no-eval
- **CWE／OWASP** CWE-95 / A03:2021 Injection
- **來源片段** N/A（來源片段可能含機密，已整段遮蔽）
- **第三方佐證** [權威來源 1](https://www.php.net/manual/en/function.eval.php) · [權威來源 2](https://cwe.mitre.org/data/definitions/95.html)

**Before／After 建議範例（須在 Caller 專案重新驗證）**

```php
eval(/* 既有運算式 */);
```

```php
$operation = $operations[$key] ?? throw new InvalidArgumentException();
$result = $operation($input);
```

</details>

## 🟡 WARNING（0 項檢查／0 筆 Findings）

本次無相關項目。

## 🟢 PASS（3）

- 🟢 PASS · **COMPOSER-AUDIT** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **SEMGREP-WARNING** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **GITLEAKS** · 已完成受檢範圍掃描，未發現符合規則的問題。

## ⚪ NOT_APPLICABLE（0）

本次無不適用的主要檢查。

## 已知問題與 Expected Finding

- **已知問題查核** 已查核 · 命中 0 筆 · 未命中既有紀錄 1 筆
- **Expected Finding** 1 筆，保留各自狀態、風險及原有 Gate 判定。
- **處理狀態** New 1 · Triage 0 · Confirmed 0 · In Progress 0 · Fixed 0 · False Positive 0 · Accepted Risk 0

<details>
<summary>執行識別與原始證據</summary>

- **Repository** wenweii/laravel-security-demo
- **Workflow Name** Laravel Security CI
- **Run ID／Attempt** N/A（資料未提供或無法安全確認） / N/A（資料未提供或無法安全確認）
- **Event Type／Branch** pull\_request / test/TC-03
- **Caller Checkout SHA** 45d9702af0e87be1f7221761fc5b115f61d2810e
- **中央 Security CI SHA** 787261fa5441c8cfcfbaafacf2db1e6d03cd20d7
- **Composite Action 版本** 787261fa5441c8cfcfbaafacf2db1e6d03cd20d7
- **掃描開始** 2026-12-22T05:05:50+00:00
- **掃描結束** 2026-12-22T05:05:55+00:00
- **掃描耗時（秒）** 5.0
- **報告時間** 2026-12-22T05:05:55+00:00
- **Artifact Name／ID** security-ci-report / N/A（資料未提供或無法安全確認）
- **Artifact 上傳狀態** 產出本報告時尚未取得上傳結果
- **保留天數（申請／上傳／Runner）** 90 / 90 / N/A（資料未提供或無法安全確認）

### 工具與規則版本

- **composer** 2.10.3 · 規則 SHA-256 N/A（未取得規則雜湊）
- **gitleaks** 8.30.1 · 規則 SHA-256 8008343d97dd326b500376b7dd5c5aff5fffa9d2463400b2374abf91012992ca
- **semgrep-error, semgrep-warning, semgrep-info** 1.182.0 · 規則 SHA-256 c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67

### 掃描完整性與覆蓋

- **composer** Complete · composer.lock production + development · 受掃檔案 N/A（資料未提供或無法安全確認） · 失敗路徑 N/A（資料未提供或無法安全確認） · Parser Error N/A（資料未提供或無法安全確認） · 略過 N/A（資料未提供或無法安全確認） · 排除 N/A（資料未提供或無法安全確認）
- **gitleaks** Complete · Caller 工作樹及 PR merge-base..HEAD · 受掃檔案 N/A（資料未提供或無法安全確認） · 失敗路徑 N/A（資料未提供或無法安全確認） · Parser Error N/A（資料未提供或無法安全確認） · 略過 N/A（資料未提供或無法安全確認） · 排除 vendor, node\_modules, coverage, public/build, storage/framework/{cache,views,sessions}
  - tree · ran · exit 0
  - history · ran · exit 0
- **semgrep-error** Complete · Caller 工作樹 · 受掃檔案 2 · 失敗路徑 0 · Parser Error 0 · 略過 0 · 排除 vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache
- **semgrep-warning** Complete · Caller 工作樹 · 受掃檔案 2 · 失敗路徑 0 · Parser Error 0 · 略過 0 · 排除 vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache
- **semgrep-info** Complete · Caller 工作樹 · 受掃檔案 0 · 失敗路徑 0 · Parser Error 0 · 略過 0 · 排除 vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache

### 維護資訊

- **維護設定日期** 2026-12-22
- **PHP** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Composer** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Python** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Semgrep** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Gitleaks** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Laravel Demo／鎖定套件** 最近維護 N/A（資料未提供或無法安全確認） · 下次維護 N/A（資料未提供或無法安全確認）
- **Composer Audit** 每次 PR、main push、每日
- **Semgrep** 每次 PR、main push；每日完整掃描亦包含
- **完整資安掃描** 每日 21:23 UTC（台北次日 05:23），涵蓋每週完整掃描
- **套件版本及 EOL** 每月
- **CI 工具及規則** 每月
- **報告與誤判** 每月
- **資安政策** 每季
- **重大漏洞** 發現後立即評估
- **第三方資料查核日期** N/A（資料未提供或無法安全確認）
- 安全化原始工具資料、執行／覆蓋及公告查核見 Artifact。

### 共用證據

#### EV-c4aa9edcf16439bec9f5 · semgrep-error 掃描與執行資料

- 安全處理後工具資料 `semgrep-safe.json`
- 完整時間、版本、無法掃描的路徑與 Gitleaks 階段資料見 `execution-and-coverage.json`。
- **掃描完整性** Complete



### 完整執行與維護紀錄

```json
{
  "maintenance": {
    "policy_date": "2026-12-22",
    "record_defaults": {
      "checked_date": null,
      "first_found": null,
      "last_confirmed": null,
      "last_maintenance": null,
      "latest_version": null,
      "next_maintenance": null,
      "official_support_end": null,
      "owner": null,
      "remediated_date": null,
      "remediation_due": null
    },
    "records": [
      {
        "checked_date": null,
        "current_version": "8.3",
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "PHP",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://www.php.net/supported-versions.php",
        "remediated_date": null,
        "remediation_due": null
      },
      {
        "checked_date": null,
        "current_version": "v2",
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "Composer",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://getcomposer.org/download/",
        "remediated_date": null,
        "remediation_due": null
      },
      {
        "checked_date": null,
        "current_version": "3.12",
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "Python",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://devguide.python.org/versions/",
        "remediated_date": null,
        "remediation_due": null
      },
      {
        "checked_date": null,
        "current_version": "1.182.0",
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "Semgrep",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://github.com/semgrep/semgrep/releases",
        "remediated_date": null,
        "remediation_due": null
      },
      {
        "checked_date": null,
        "current_version": "8.30.1",
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "Gitleaks",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://github.com/gitleaks/gitleaks/releases",
        "remediated_date": null,
        "remediation_due": null
      },
      {
        "checked_date": null,
        "current_version": null,
        "first_found": null,
        "last_confirmed": null,
        "last_maintenance": null,
        "latest_version": null,
        "name": "Laravel Demo／鎖定套件",
        "next_maintenance": null,
        "official_support_end": null,
        "owner": null,
        "reference": "https://getcomposer.org/doc/03-cli.md#audit",
        "remediated_date": null,
        "remediation_due": null
      }
    ],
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
    "schema_version": "1.0",
    "unknown_reason": "尚未確認。交由維護負責人查核並更新，日期以 YYYY-MM-DD 或 ISO 8601 記載。"
  },
  "scans": {
    "composer": {
      "coverage": {
        "abandoned_count": 0,
        "advisory_packages": 0,
        "scope": "composer.lock production + development"
      },
      "duration_seconds": 1.297,
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:51+00:00",
      "integrity": "Complete",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "outcome": "success",
      "php_version": "8.5.12",
      "source": "composer",
      "started_at": "2026-12-22T05:05:50+00:00",
      "stderr_bytes": 0,
      "version": "2.10.3"
    },
    "gitleaks": {
      "coverage": {
        "configured_exclusions": [
          "vendor",
          "node_modules",
          "coverage",
          "public/build",
          "storage/framework/{cache,views,sessions}"
        ],
        "phases": {
          "history": {
            "complete": true,
            "exit_code": 0,
            "merge_base": "90dd3d805bb48e668565dff89e020619b7084f74",
            "scope": "PR History",
            "state": "ran"
          },
          "tree": {
            "complete": true,
            "exit_code": 0,
            "scope": "Working Tree",
            "state": "ran"
          }
        },
        "scope": "Caller 工作樹及 PR merge-base..HEAD"
      },
      "duration_seconds": 0.508,
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:51+00:00",
      "integrity": "Complete",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "outcome": "success",
      "rules_sha256": "8008343d97dd326b500376b7dd5c5aff5fffa9d2463400b2374abf91012992ca",
      "source": "gitleaks",
      "started_at": "2026-12-22T05:05:51+00:00",
      "stderr_bytes": 397,
      "version": "8.30.1"
    },
    "semgrep-error": {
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
        "engine": "OSS",
        "failed_paths": [],
        "scanned_count": 2,
        "scanned_paths": [
          "app/hello.php",
          "app/semgrep_fail.php"
        ],
        "scope": "Caller 工作樹",
        "skipped_paths": [],
        "withheld_scanned_count": 0
      },
      "duration_seconds": 1.238,
      "exit_code": 1,
      "finished_at": "2026-12-22T05:05:53+00:00",
      "integrity": "Complete",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "outcome": "failure",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "source": "semgrep-error",
      "started_at": "2026-12-22T05:05:52+00:00",
      "stderr_bytes": 2067,
      "version": "1.182.0"
    },
    "semgrep-info": {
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
        "engine": "OSS",
        "failed_paths": [],
        "scanned_count": 0,
        "scanned_paths": [],
        "scope": "Caller 工作樹",
        "skipped_paths": [],
        "withheld_scanned_count": 0
      },
      "duration_seconds": 1.246,
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:55+00:00",
      "integrity": "Complete",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "outcome": "success",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "source": "semgrep-info",
      "started_at": "2026-12-22T05:05:54+00:00",
      "stderr_bytes": 533,
      "version": "1.182.0"
    },
    "semgrep-warning": {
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
        "engine": "OSS",
        "failed_paths": [],
        "scanned_count": 2,
        "scanned_paths": [
          "app/hello.php",
          "app/semgrep_fail.php"
        ],
        "scope": "Caller 工作樹",
        "skipped_paths": [],
        "withheld_scanned_count": 0
      },
      "duration_seconds": 1.246,
      "exit_code": 0,
      "finished_at": "2026-12-22T05:05:54+00:00",
      "integrity": "Complete",
      "log_policy": "執行紀錄保留分類、時間、版本、exit code 與大小；原始 stderr 未發布。",
      "outcome": "success",
      "rules_sha256": "c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67",
      "source": "semgrep-warning",
      "started_at": "2026-12-22T05:05:53+00:00",
      "stderr_bytes": 1942,
      "version": "1.182.0"
    }
  }
}
```

### 完整第三方查核紀錄

```json
[]
```

</details>

## 完整報告

Artifact 內含 `security-report.md`、`findings.json` 與安全化掃描證據。 Runner 中斷或取消時可能無法上傳。
