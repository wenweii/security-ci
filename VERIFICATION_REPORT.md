# 1. Security CI P0 驗收報告

驗收日期 2026-12-22（Asia/Taipei）。中央程式 commit `787261fa5441c8cfcfbaafacf2db1e6d03cd20d7`，Demo 排程 commit `05cd3248b5f0ce7d5acaa77dbd85f6be7ce90b44`。兩者使用本機分支 `security-ci-p0`。遠端驗收須先取得 Push 與測試 PR 的核准。

## 1.1 環境及執行指令

| 代號 | 實際指令／驗證方式 | 證據 |
| --- | --- | --- |
| UNIT | `python -m unittest discover -s tests -v`（Python 3.12，含 jsonschema） | [單元測試](docs/p0/evidence/UNIT_TESTS.txt) |
| LOCAL | `python tests/run_local_regression.py /tmp/security-ci-p0-demo /tmp/security-ci-p0-release-regression`，使用隔離的本機 Demo clone 及既有 TC refs | [實掃結果](docs/p0/evidence/regression.json)、[Gitleaks 邊界](docs/p0/evidence/gitleaks-edge-cases.json)、[樣本](docs/p0/samples/README.md) |
| STATIC | `bash -n .github/actions/laravel-security/scripts/*.sh`、`actionlint`、YAML 靜態斷言、`git diff --check` 與基準比對 | [靜態驗證](docs/p0/evidence/STATIC_CHECKS.txt)、[修改前基準](docs/p0/BASELINE.md) |
| PUBLIC | 本次實掃透過 `Verification.enrich()` 查詢固定 GitHub Advisory Database／OSV 位址，並以 UNIT 注入成功、Timeout、DNS、HTTP 與來源差異 | [TC-04 查核檔](docs/p0/samples/TC-04/advisory-verification.json)、[TC-04 報告](docs/p0/samples/TC-04/findings.json)、[報告檢查](docs/p0/evidence/REPORT_CHECKS.txt) |
| DOC | 以 LibreOffice headless 匯出，`pdfinfo`、`pdftoppm` 逐頁檢視及 pypdf 驗證字型與超連結 | [手冊驗證與 SHA-256](docs/p0/evidence/MANUALS.txt) |
| REMOTE | 核准後依第 3 節操作 | 待新增 Actions Run／PR 證據 |

LOCAL 使用 macOS arm64、PHP 8.5.12、Composer 2.10.3、Python 3.12、Semgrep 1.182.0、Gitleaks 8.30.1，並比對官方 Darwin 發行檔 checksum。GitHub Actions 設定 Ubuntu 與 PHP 8.3，需由 REMOTE 確認。actionlint 1.7.12 尚未內建新版 `job.workflow_repository` 與 `job.workflow_sha`，因此僅對這兩個已文件化的診斷使用 `-ignore 'property "workflow_(repository|sha)" is not defined'`；其餘 Workflow 檢查均執行。 [GitHub job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#example-usage-of-job-context-workflow-identity)

## 2. 逐項驗收

下表日期、中央／Demo commit SHA 共用本報告首頁。命令與證據連結由第 1.1 節對照。PASS 指相對應本機測試範圍；涉及實際 GitHub 工作的項目見 REMOTE。

| 需求 | 驗收 | 狀態 | 實際結果 | 命令／證據 | 未完成原因／後續 |
| --- | --- | --- | --- | --- | --- |
| FR-01 | AC-01 | PASS | 4⁴ 組 outcomes，僅四項均 success 時 Gate 通過。檢查名與政策一致。 | UNIT、STATIC | 遠端 Required Check 另見 AC-17 |
| FR-01、FR-03 | AC-02 | PASS | TC-04 真實 Audit 阻擋。Abandoned、缺 lockfile、相依衝突、設定及執行異常用合成資料驗證預期分類。 | LOCAL、UNIT | — |
| FR-03 | AC-03 | PASS | 實掃結果可回溯 Symfony 鎖定版本及宣告。另驗證直接／間接與 production／development 相依鏈。 | LOCAL、UNIT | 虛擬相依需以 composer why 人工核對 |
| FR-03 | AC-04 | PASS | TC-04 共 12 筆均有受影響範圍；2 筆實查取得修補版本與 CVSS。另驗證 Timeout、DNS、HTTP、範圍差異及未能確認欄位。 | PUBLIC、UNIT | 查核依 Runtime 網路及總預算 |
| FR-04 | AC-05 | PASS | 五條規則均有繁中修正目錄。TC-03 阻擋；WARNING 真實命中仍 PASS。 | LOCAL、UNIT | — |
| FR-02、FR-04 | AC-06 | PASS | Parser Error、Timeout、空／損壞 JSON 各有異常，資料不完整狀態可見。 | UNIT | — |
| FR-05 | AC-07 | PASS | 合成憑證在工作樹及 PR 歷史各一筆；無 PR、無法解析 base 及無共同祖先皆執行實測。已核對發佈內容。 | LOCAL、UNIT | — |
| FR-06 | AC-08 | PASS | Tree 與 history 共用 Finding ID 並保留各自範圍。Expected 獨立；缺證據或已過期的人工作業狀態不套用。 | UNIT、LOCAL | — |
| FR-07 | AC-09 | PASS | 正常／阻擋／提醒皆有 Summary。阻擋與高風險優先，其餘按 Scanner／風險收合。 | UNIT、LOCAL | — |
| FR-07 | AC-10 | PASS | 各 Finding 含位置或限制、原因、影響、驗證、審查狀態及佐證。固定程式範例已標示驗證要求。 | UNIT、LOCAL | 詳細適用條件仍以官方公告和 Caller 程式為準 |
| FR-07 | AC-11 | PASS | 本機驗證 caller SHA、行號、百分號、逗號、CR/LF、HTML 與 workflow command 字元處理。 | UNIT、LOCAL | GitHub 介面顯示另見 AC-17 |
| FR-07、FR-08 | AC-12 | PASS | 大量 521 筆 Finding 有省略計數及 Artifact 入口，完整報告保留 521 筆。 | UNIT | — |
| FR-08 | AC-13 | PENDING | 成功與阻擋均已產出完整本機證據包。上傳步驟使用 always，申請保留預設 90 天且可配置，報告結果獨立於 Gate。 | STATIC、LOCAL | 需 GitHub Run 實測 Artifact 成功／失敗保存與 retention 覆寫 |
| FR-09 | AC-14 | PASS | YAML 觸發與 21:23 UTC／台北次日 05:23 確認，維護欄位齊備；未知資料標示尚未確認。 | STATIC、[維護設定](.github/actions/laravel-security/config/maintenance.json) | 定期執行需 Caller 預設分支部署 |
| FR-08 | AC-15 | PASS | 繁中 Markdown、Word、PDF 同版。兩份各 2 頁，逐頁檢查中文、表格、程式碼、連結；保存舊手冊與中央歷史驗收。 | DOC、STATIC | — |
| FR-10 | AC-16 | PENDING | TC-01～TC-05 有本機實掃證據；TC-06 已靜態確認來源 SHA 鏈結。 | LOCAL、STATIC | TC-06、TC-07 需 GitHub Actions Run 與受保護分支驗證 |
| FR-10 | AC-17 | PENDING | 尚無本次新版遠端 Run。 | REMOTE | 核准 Push 和測試 PR 後執行 |
| FR-01、FR-10 | AC-18 | PASS | 基準規則、排除、工具安裝腳本、Demo 檔案、lockfile、歷史驗收及既有 Git 歷史均已比對。兩工作區已建立本機 commit。 | STATIC、[修改清單](docs/p0/CHANGED_FILES.md) | — |

## 2.1 TC-01～TC-07 明細

| 案例 | 結果 | 本次證據 |
| --- | --- | --- |
| TC-01 | 本機 PASS | 正常分支四個 outcome 為 success |
| TC-02 | 本機 PASS | 合成憑證 Tree／History 各一筆、Gitleaks exit 1、Gate FAIL |
| TC-03 | 本機 PASS | Semgrep ERROR 一筆、exit 1、Gate FAIL |
| TC-04 | 本機 PASS | Composer Audit 發現漏洞鎖定套件、exit 1、Gate FAIL |
| TC-05 | 本機 PASS | 乾淨歷史四個 outcome 為 success，Gate PASS |
| TC-06 | PENDING | 已靜態驗證使用工作定義的中央 SHA；待跨 repository Run |
| TC-07 | PENDING | 待確認 PR 顯示 Required Check 失敗且禁止合併 |

## 3. 核准後的遠端驗收

1. 由中央 repository 發布本機分支 `git push origin security-ci-p0`。驗收 ref 使用中央程式 commit 的完整 SHA。
2. 在 Demo 建立本機驗收分支 `git switch -c test/p0-validation security-ci-p0`。把 `.github/workflows/security-ci.yml` 的中央 `@main` 改為 `@787261fa5441c8cfcfbaafacf2db1e6d03cd20d7`。提交後執行 `git push -u origin test/p0-validation`，以 `main` 為 base 建立測試 PR。
3. 若需重新驗證每個測試案例，在既有 TC 分支上建立獨立的 P0 驗收分支。以 `git restore --source=test/p0-validation -- .github/workflows/security-ci.yml` 套用已固定 SHA 的 Caller，再個別提交及 Push。維持既有 Branch Protection，記錄 TC-07 的 Required Check 及 PR 合併狀態。
4. 在成功與失敗 Run 分別保存 Run URL、`referenced_workflows`、實際兩個 SHA、Annotation 位置、Summary、Artifact 名稱及到期時間。用 7 天覆寫再做一次驗收，對照 Runner 回報保留設定。檢視 `findings.json` 與 `execution-and-coverage.json`，將本次證據記錄到新的驗收條目。
5. 部署至 Caller 預設分支後確認 main push 與定期執行。核准部署前，保留現有 main 設定。

原始的 2026-11-16 驗收獨立保存於 [ACCEPTANCE_RECORD.md](ACCEPTANCE_RECORD.md)。
