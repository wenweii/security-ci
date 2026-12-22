# SECURITY-CI — SECURITY SCAN

Laravel Security CI：驗證 Composer 套件漏洞、Semgrep 程式碼安全弱點及 Gitleaks 敏感資訊暴露情形。

**Security Gate：PASS** · **阻擋合併（適用此 Required Check 時）** 否

- **Gate 阻擋檢查** 無阻擋型掃描 outcome
- **Repository／Caller Checkout SHA** wenweii/laravel-security-demo / 3565309025de4ff96716d8adc24bdcd04db1b60e

**檢查結果（4 項）** 🔴 FAIL 0 · 🟡 WARNING 1 · 🟢 PASS 3 · ⚪ NOT_APPLICABLE 0

**Finding 風險統計（1 筆）** Critical 0 · High 0 · Medium 1 · Low 0 · Informational 0 · Unknown 0

**Expected** 0 · **非預期** 1 · **掃描執行錯誤** 0（已含於總數，屬執行／資料事件）

## 🔴 FAIL（0 項檢查／0 筆 Findings）

本次無相關項目。

## 🟡 WARNING（1 項檢查／1 筆 Findings）

### SEMGREP-WARNING

檢查 WARNING 規則並列出提醒。

- **預期結果** 掃描完成；命中列為提醒。
- **實際結果** success · exit 0 · Complete · 命中 1 · 執行／資料異常 0
- **Security Gate** 不阻擋（原掃描 outcome 為 success）

#### [SEM-df90a5a905167bfb73a98300] [Medium] php-review-unserialize · 規則命中

- **處理狀態** New · **Expected Finding** 否 · **阻擋 Gate** 否
- **錯誤位置** [app/warning\_advisory.php:4](https://github.com/wenweii/laravel-security-demo/blob/3565309025de4ff96716d8adc24bdcd04db1b60e/app/warning_advisory.php#L4) · **受檢 SHA** 3565309025de4ff96716d8adc24bdcd04db1b60e
- **類型／套件或規則** rule\_match / php-review-unserialize
- **Original Severity／Confidence** WARNING / Medium
- **Function／Method** N/A（掃描輸出未確認函式位置）
- **問題原因** PHP 反序列化可能建立物件。優先釐清資料來源與應用程式需要的格式。
- **關鍵原始訊息** Review unserialize\(\): untrusted data can lead to object injection.
- **可能影響** 若資料可受外部影響，可能觸發非預期的物件行為。
- **定位限制** 靜態分析確認符合規則的程式碼模式。資料流、根本原因及實際可利用性待人工確認。
- **建議修正** 資料交換改用 JSON，驗證欄位、型別與大小，並規劃舊資料遷移。
- **驗證方式** 測試既有資料遷移、無效 JSON、超大輸入及缺漏欄位。
- **已知問題／核准** 未命中既有紀錄；未見人工審核資料
- **共用證據** EV-49830f13e69014c6c043（完整報告依 ID 查找）

<details>
<summary>展開原始掃描證據與修正細節</summary>

- **完整原始訊息（安全化）** Review unserialize\(\): untrusted data can lead to object injection.
- **判定依據** PHP 反序列化可能建立物件。優先釐清資料來源與應用程式需要的格式。
- **適用條件** N/A（資料未提供或無法安全確認）
- **原始 Rule ID** home.runner.work.laravel-security-demo.laravel-security-demo.security-ci-source..github.actions.laravel-security.config.php-review-unserialize
- **CWE／OWASP** CWE-502 / A08:2021 Software and Data Integrity Failures
- **來源片段** N/A（來源片段可能含機密，已整段遮蔽）
- **第三方佐證** [權威來源 1](https://www.php.net/manual/en/function.unserialize.php) · [權威來源 2](https://cwe.mitre.org/data/definitions/502.html)

**Before／After 建議範例（須在 Caller 專案重新驗證）**

```php
unserialize(/* 既有序列化資料 */);
```

```php
$record = json_decode($payload, true, 32, JSON_THROW_ON_ERROR);
validateRecord($record);
```

</details>

## 🟢 PASS（3）

- 🟢 PASS · **COMPOSER-AUDIT** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **SEMGREP-ERROR** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **GITLEAKS** · 已完成受檢範圍掃描，未發現符合規則的問題。

## ⚪ NOT_APPLICABLE（0）

本次無不適用的主要檢查。

## 已知問題與 Expected Finding

- **已知問題查核** 已查核 · 命中 0 筆 · 未命中既有紀錄 1 筆
- **Expected Finding** 0 筆，保留各自狀態、風險及原有 Gate 判定。
- **處理狀態** New 1 · Triage 0 · Confirmed 0 · In Progress 0 · Fixed 0 · False Positive 0 · Accepted Risk 0

<details>
<summary>執行識別與原始證據</summary>

- **Repository** wenweii/laravel-security-demo
- **Workflow Name** Laravel Security CI
- **Run ID／Attempt** 50998486363 / 1
- **Event Type／Branch** pull\_request / test/policy-warning-advisory
- **Caller Checkout SHA** 3565309025de4ff96716d8adc24bdcd04db1b60e
- **中央 Security CI SHA** f22932acf72838db15d957eb89213161aec0d1cf
- **Composite Action 版本** f22932acf72838db15d957eb89213161aec0d1cf
- **掃描開始** 2026-12-22T07:17:10+00:00
- **掃描結束** 2026-12-22T07:17:21+00:00
- **掃描耗時（秒）** 11.0
- **報告時間** 2026-12-22T07:17:21+00:00
- **Artifact Name／ID** security-ci-report / 17521383710
- **Artifact 上傳狀態** 已上傳
- **保留天數（申請／上傳／Runner）** 90 / 90 / 90

### 工具與規則版本

- **composer** 2.11.4 · 規則 SHA-256 N/A（未取得規則雜湊）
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

#### EV-49830f13e69014c6c043 · semgrep-warning 掃描與執行資料

- 安全處理後工具資料 `semgrep-safe.json`
- 完整時間、版本、無法掃描的路徑與 Gitleaks 階段資料見 `execution-and-coverage.json`。
- **掃描完整性** Complete

</details>

## 完整報告

[下載 security-ci-report](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486363/artifacts/17521383710)

Artifact 內含 `security-report.md`、`findings.json` 與安全化掃描證據。 Runner 中斷或取消時可能無法上傳。
