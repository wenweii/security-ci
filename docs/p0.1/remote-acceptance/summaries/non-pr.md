# SECURITY-CI — SECURITY SCAN

Laravel Security CI：驗證 Composer 套件漏洞、Semgrep 程式碼安全弱點及 Gitleaks 敏感資訊暴露情形。

**Security Gate：PASS** · **阻擋合併（適用此 Required Check 時）** 否

- **Gate 阻擋檢查** 無阻擋型掃描 outcome
- **Repository／Caller Checkout SHA** wenweii/laravel-security-demo / 6c234e2ee2902ccc4dce4d790fecf9d513025c37

**檢查結果（4 項）** 🔴 FAIL 0 · 🟡 WARNING 0 · 🟢 PASS 4 · ⚪ NOT_APPLICABLE 0

**Finding 風險統計（0 筆）** Critical 0 · High 0 · Medium 0 · Low 0 · Informational 0 · Unknown 0

**Expected** 0 · **非預期** 0 · **掃描執行錯誤** 0（已含於總數，屬執行／資料事件）

## 🔴 FAIL（0 項檢查／0 筆 Findings）

本次無相關項目。

## 🟡 WARNING（0 項檢查／0 筆 Findings）

本次無相關項目。

## 🟢 PASS（4）

- 🟢 PASS · **COMPOSER-AUDIT** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **SEMGREP-ERROR** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **SEMGREP-WARNING** · 已完成受檢範圍掃描，未發現符合規則的問題。
- 🟢 PASS · **GITLEAKS** · 已完成受檢範圍掃描，未發現符合規則的問題。

## ⚪ NOT_APPLICABLE（0）

本次無不適用的主要檢查。

- ⚪ NOT_APPLICABLE · **GITLEAKS／PR History 子檢查** · 本次無 PR base；有 PR base 時掃描。 這是事件條件，未涉及上游錯誤，工作樹仍依原政策計入 Gate。

## 已知問題與 Expected Finding

- **已知問題查核** 已查核 · 命中 0 筆
- **Expected Finding** 0 筆，保留各自狀態、風險及原有 Gate 判定。
- **處理狀態** New 0 · Triage 0 · Confirmed 0 · In Progress 0 · Fixed 0 · False Positive 0 · Accepted Risk 0

<details>
<summary>執行識別與原始證據</summary>

- **Repository** wenweii/laravel-security-demo
- **Workflow Name** Laravel Security CI
- **Run ID／Attempt** 50998777711 / 1
- **Event Type／Branch** workflow\_dispatch / test/p0-tc05
- **Caller Checkout SHA** 6c234e2ee2902ccc4dce4d790fecf9d513025c37
- **中央 Security CI SHA** f22932acf72838db15d957eb89213161aec0d1cf
- **Composite Action 版本** f22932acf72838db15d957eb89213161aec0d1cf
- **掃描開始** 2026-12-22T07:18:56+00:00
- **掃描結束** 2026-12-22T07:19:10+00:00
- **掃描耗時（秒）** 14.0
- **報告時間** 2026-12-22T07:19:10+00:00
- **Artifact Name／ID** security-ci-report / 17521851555
- **Artifact 上傳狀態** 已上傳
- **保留天數（申請／上傳／Runner）** 7 / 7 / 90

### 工具與規則版本

- **composer** 2.11.4 · 規則 SHA-256 N/A（未取得規則雜湊）
- **gitleaks** 8.30.1 · 規則 SHA-256 8008343d97dd326b500376b7dd5c5aff5fffa9d2463400b2374abf91012992ca
- **semgrep-error, semgrep-warning, semgrep-info** 1.182.0 · 規則 SHA-256 c513dd9b0ef8e191d71f4848b0031b2109146514e6377734d34aecf5f74edb67

### 掃描完整性與覆蓋

- **composer** Complete · composer.lock production + development · 受掃檔案 N/A（資料未提供或無法安全確認） · 失敗路徑 N/A（資料未提供或無法安全確認） · Parser Error N/A（資料未提供或無法安全確認） · 略過 N/A（資料未提供或無法安全確認） · 排除 N/A（資料未提供或無法安全確認）
- **gitleaks** Complete · Caller 工作樹及 PR merge-base..HEAD · 受掃檔案 N/A（資料未提供或無法安全確認） · 失敗路徑 N/A（資料未提供或無法安全確認） · Parser Error N/A（資料未提供或無法安全確認） · 略過 N/A（資料未提供或無法安全確認） · 排除 vendor, node\_modules, coverage, public/build, storage/framework/{cache,views,sessions}
  - tree · ran · exit 0
  - history · not-applicable · exit N/A（資料未提供或無法安全確認）
- **semgrep-error** Complete · Caller 工作樹 · 受掃檔案 1 · 失敗路徑 0 · Parser Error 0 · 略過 0 · 排除 vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache
- **semgrep-warning** Complete · Caller 工作樹 · 受掃檔案 1 · 失敗路徑 0 · Parser Error 0 · 略過 0 · 排除 vendor, node\_modules, coverage, public/build, storage/framework, storage/logs, bootstrap/cache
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

</details>

## 完整報告

[下載 security-ci-report](https://github.com/wenweii/laravel-security-demo/actions/runs/50998777711/artifacts/17521851555)

Artifact 內含 `security-report.md`、`findings.json` 與安全化掃描證據。 Runner 中斷或取消時可能無法上傳。
