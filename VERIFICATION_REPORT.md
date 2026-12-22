# 1. Security CI P0 驗收報告

驗收日期 2026-12-22（Asia/Taipei）。中央程式 commit `787261fa5441c8cfcfbaafacf2db1e6d03cd20d7`，Demo 排程 commit `05cd3248b5f0ce7d5acaa77dbd85f6be7ce90b44`。遠端驗收已獲核准，中央與 Demo 均推送 `security-ci-p0`。Demo 固定中央 SHA 的 commit 為 `6706c392572057a8712ffce6c1a4bba9506dcda5`。

## 1.1 環境及執行指令

| 代號 | 實際指令／驗證方式 | 證據 |
| --- | --- | --- |
| UNIT | `python -m unittest discover -s tests -v`（Python 3.12，含 jsonschema） | [單元測試](docs/p0/evidence/UNIT_TESTS.txt) |
| LOCAL | `python tests/run_local_regression.py /tmp/security-ci-p0-demo /tmp/security-ci-p0-release-regression`，使用隔離的本機 Demo clone 及既有 TC refs | [實掃結果](docs/p0/evidence/regression.json)、[Gitleaks 邊界](docs/p0/evidence/gitleaks-edge-cases.json)、[樣本](docs/p0/samples/README.md) |
| STATIC | `bash -n .github/actions/laravel-security/scripts/*.sh`、`actionlint`、YAML 靜態斷言、`git diff --check` 與基準比對 | [靜態驗證](docs/p0/evidence/STATIC_CHECKS.txt)、[修改前基準](docs/p0/BASELINE.md) |
| PUBLIC | 本次實掃透過 `Verification.enrich()` 查詢固定 GitHub Advisory Database／OSV 位址，並以 UNIT 注入成功、Timeout、DNS、HTTP 與來源差異 | [TC-04 查核檔](docs/p0/samples/TC-04/advisory-verification.json)、[TC-04 報告](docs/p0/samples/TC-04/findings.json)、[報告檢查](docs/p0/evidence/REPORT_CHECKS.txt) |
| DOC | 以 LibreOffice headless 匯出，`pdfinfo`、`pdftoppm` 逐頁檢視及 pypdf 驗證字型與超連結 | [手冊驗證與 SHA-256](docs/p0/evidence/MANUALS.txt) |
| REMOTE | `git push` 推送測試分支、GitHub 建立 PR，讀取 `GET /actions/runs/{id}`、`/jobs`、`/artifacts`、`GET /check-runs/{id}/annotations`、`GET /pulls/{number}`、`GET /branches/main`；下載 ZIP 並比對 SHA-256 | [遠端驗收索引](docs/p0/remote-acceptance/README.md)、[Run／合併證據](docs/p0/remote-acceptance/RUN_EVIDENCE.json)、[Artifact／Annotation 檢查](docs/p0/remote-acceptance/ARTIFACT_CHECKS.json) |

LOCAL 使用 macOS arm64、PHP 8.5.12、Composer 2.10.3、Python 3.12、Semgrep 1.182.0、Gitleaks 8.30.1，並比對官方 Darwin 發行檔 checksum。REMOTE 使用 GitHub-hosted Ubuntu、PHP 8.3.38、Composer 2.11.4、Python 3.12、Semgrep 1.182.0、Gitleaks 8.30.1。actionlint 1.7.12 尚未內建新版 `job.workflow_repository` 與 `job.workflow_sha`，因此僅對這兩個已文件化的診斷使用 `-ignore 'property "workflow_(repository|sha)" is not defined'`；其餘 Workflow 檢查均執行。 [GitHub job context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#example-usage-of-job-context-workflow-identity)

## 2. 逐項驗收

下表日期、中央／Demo commit SHA 共用本報告首頁。命令與證據連結由第 1.1 節對照。PASS 依下列指令及證據判定。本次五個 GitHub Actions Run 的完整證據見 REMOTE。

| 需求 | 驗收 | 狀態 | 實際結果 | 命令／證據 | 未完成原因／後續 |
| --- | --- | --- | --- | --- | --- |
| FR-01 | AC-01 | PASS | 4⁴ 組 outcomes，僅四項均 success 時 Gate 通過。檢查名與政策一致。 | UNIT、STATIC | 遠端 Required Check 已完成 AC-17 |
| FR-01、FR-03 | AC-02 | PASS | TC-04 真實 Audit 阻擋。Abandoned、缺 lockfile、相依衝突、設定及執行異常用合成資料驗證預期分類。 | LOCAL、UNIT | — |
| FR-03 | AC-03 | PASS | 實掃結果可回溯 Symfony 鎖定版本及宣告。另驗證直接／間接與 production／development 相依鏈。 | LOCAL、UNIT | 虛擬相依需以 composer why 人工核對 |
| FR-03 | AC-04 | PASS | TC-04 共 12 筆均有受影響範圍；2 筆實查取得修補版本與 CVSS。另驗證 Timeout、DNS、HTTP、範圍差異及未能確認欄位。 | PUBLIC、UNIT | 查核依 Runtime 網路及總預算 |
| FR-04 | AC-05 | PASS | 五條規則均有繁中修正目錄。TC-03 阻擋；WARNING 真實命中仍 PASS。 | LOCAL、UNIT | — |
| FR-02、FR-04 | AC-06 | PASS | Parser Error、Timeout、空／損壞 JSON 各有異常，資料不完整狀態可見。 | UNIT | — |
| FR-05 | AC-07 | PASS | 合成憑證在工作樹及 PR 歷史各一筆；無 PR、無法解析 base 及無共同祖先皆執行實測。已核對發佈內容。 | LOCAL、UNIT | — |
| FR-06 | AC-08 | PASS | Tree 與 history 共用 Finding ID 並保留各自範圍。Expected 獨立；缺證據或已過期的人工作業狀態不套用。 | UNIT、LOCAL | — |
| FR-07 | AC-09 | PASS | 正常／阻擋／提醒皆有 Summary。阻擋與高風險優先，其餘按 Scanner／風險收合。 | UNIT、LOCAL | — |
| FR-07 | AC-10 | PASS | 各 Finding 含位置或限制、原因、影響、驗證、審查狀態及佐證。固定程式範例已標示驗證要求。 | UNIT、LOCAL | 詳細適用條件仍以官方公告和 Caller 程式為準 |
| FR-07 | AC-11 | PASS | 本機驗證 caller SHA、行號、百分號、逗號、CR/LF、HTML 與 workflow command 字元處理。 | UNIT、LOCAL | 遠端已見 Gitleaks、Semgrep、Composer 的定位註解 |
| FR-07、FR-08 | AC-12 | PASS | 大量 521 筆 Finding 有省略計數及 Artifact 入口，完整報告保留 521 筆。 | UNIT | — |
| FR-08 | AC-13 | PASS | 成功與阻擋在 GitHub 均保存 Artifact。TC-01～04 為預設 90 天，TC-05 為 7 天。五份 ZIP 均已下載，SHA-256 與 GitHub digest 相符。 | REMOTE | — |
| FR-09 | AC-14 | PASS | YAML 觸發與 21:23 UTC／台北次日 05:23 確認，維護欄位齊備；未知資料標示尚未確認。 | STATIC、[維護設定](.github/actions/laravel-security/config/maintenance.json) | 定期執行需 Caller 預設分支部署 |
| FR-08 | AC-15 | PASS | 繁中 Markdown、Word、PDF 同版。兩份各 2 頁，逐頁檢查中文、表格、程式碼、連結；保存舊手冊與中央歷史驗收。 | DOC、STATIC | — |
| FR-10 | AC-16 | PASS | TC-01～TC-05 已於新版 GitHub Actions 回歸；TC-06 確認中央 SHA；TC-07 在 PR #11 確認 Required Check 失敗與合併按鈕停用。 | LOCAL、REMOTE | — |
| FR-10 | AC-17 | PASS | 五個新版 Run 均核對 Caller checkout SHA、中央 SHA、Summary、Gate、Artifact 及適用 Annotations。Composer 的 Check Run 回傳 9 筆 Finding 註解，完整 Artifact 保留 12 筆。 | REMOTE | — |
| FR-01、FR-10 | AC-18 | PASS | 基準規則、排除、工具安裝腳本、Demo 檔案、lockfile、歷史驗收及既有 Git 歷史均已比對。兩工作區已建立本機 commit。 | STATIC、[修改清單](docs/p0/CHANGED_FILES.md) | — |

## 2.1 TC-01～TC-07 明細

| 案例 | 結果 | GitHub 證據 |
| --- | --- | --- |
| TC-01 | PASS | PR #10、Run 50978940455，四項 success，Gate PASS |
| TC-02 | PASS | PR #11、Run 50979014692，Gitleaks exit 1，工作樹與 PR history 各一筆，Gate FAIL |
| TC-03 | PASS | PR #12、Run 50979031145，Semgrep ERROR 一筆，exit 1，Gate FAIL |
| TC-04 | PASS | PR #13、Run 50979044347，Composer Audit exit 1，12 筆 Finding，Gate FAIL |
| TC-05 | PASS | PR #14、Run 50979055746，四項 success，Gate PASS，Artifact 保存 7 天 |
| TC-06 | PASS | 五個 Run 的 referenced_workflows、中央 checkout 日誌與 Artifact 均指向 `787261fa5441c8cfcfbaafacf2db1e6d03cd20d7` |
| TC-07 | PASS | PR #11 顯示失敗的 Required Check 與停用合併按鈕。PR API 為 blocked；成功對照 PR #10、#14 為 clean |

## 3. 遠端驗收與證據

以 Repo 現行受保護的 `main` 為基準，將原測試素材帶到五個獨立的 `test/p0-tc01` 至 `test/p0-tc05` 分支。全部固定中央驗收 SHA，TC-05 額外使用 7 天保留設定。GitHub 的 PR head 與實際掃描的測試合併 commit 在證據中各自記錄。

[證據索引](docs/p0/remote-acceptance/README.md) 包含五組 PR、Summary、Artifact 及本機 ZIP。ZIP 的 SHA-256 均比對 GitHub digest，Finding JSON 均通過 Schema，並逐檔確認合成憑證原值未公開。遠端驗收期間沒有執行合併或修改 Branch Protection，前後讀取的 `main` SHA 和保護資訊一致。

2026-11-16 的歷史驗收保存在 [ACCEPTANCE_RECORD.md](ACCEPTANCE_RECORD.md)。
