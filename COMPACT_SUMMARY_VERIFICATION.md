# Security CI P0.1 獨立驗收

| 項目 | 紀錄 |
| --- | --- |
| 版本／日期 | P0.1 · 2026-12-22（Asia/Taipei） |
| Repository／分支 | wenweii/security-ci · security-ci-p0 |
| P0 基準／遠端 PR #5 head | fa6c3bcb9ca5165db22a3e270efe15a3743d2d17 |
| 本機程式、測試與樣本 SHA | f22932acf72838db15d957eb89213161aec0d1cf |
| 開發審查 | [中央 PR #5](https://github.com/wenweii/security-ci/pull/5) 開啟，base 為 main。已推送 P0.1 並保留待審查狀態 |
| 原始參考 | 工作區 MRMP-SETMAP-002-compact-preview.md，SHA-256 b4d11e84054db6345718020e24e7b5245f7c2de6fc142f1193bfe494ba7841c2 |
| P0.1 本機驗收 | 16 PASS、0 FAIL |
| P0.1 GitHub Actions 遠端驗收 | **7/7 PASS**（6 個 PR Run 及 1 個手動 Run） · [新版證據索引](docs/p0.1/remote-acceptance/README.md) |
| 原有 P0 驗收 | [歷史 18/18 與 TC-01～07](VERIFICATION_REPORT.md)、[P0 遠端 Run](docs/p0/remote-acceptance/README.md) |

## 1. 實際測試

| 證據 | 命令及實際輸出 |
| --- | --- |
| [TEST_OUTPUT.txt](docs/p0.1/TEST_OUTPUT.txt) | `python -m unittest discover -s tests -v`，Python 3.12 環境含 jsonschema。16 個測試均通過，包含 9 個 Compact 測試與 7 個 P0 回歸測試。 |
| [BASELINE_CHECKS.txt](docs/p0.1/BASELINE_CHECKS.txt) | `git diff --exit-code fa6c3bc --` 比對規則、掃描器、工作流程與歷史路徑。以 ruamel.yaml 檢查 Composite 步驟，再比對原 Gate shell、上傳步驟及 Annotation 程式。 |
| [SAMPLE_COMPARISON.json](docs/p0.1/SAMPLE_COMPARISON.json) | 以相同 [TC-03 實掃 Finding JSON](docs/p0/samples/TC-03/findings.json) 呼叫 compact.render 產生新版 Summary 與完整 Markdown，舊版樣本與歷史 Summary 逐位元組相同。 |
| [MANUALS_LAYOUT.txt](docs/p0.1/MANUALS_LAYOUT.txt) | 以 bundled LibreOffice 的 `--headless --convert-to pdf` 渲染 DOCX，用 `pdftoppm` 檢查全部四頁，再比對版本、表格、中文字型、等寬字型、連結及 P0 存檔雜湊。 |

遠端 P0 的五個 Artifact ZIP 以原有 SHA-256 驗證後在本機重播。每案重新執行 P0.1 renderer、核對 Schema，生成的 findings.json 逐位元組等於原始 ZIP 的 findings.json。測試也驗證可定位 Finding 仍輸出 GitHub Annotation。這五組是 P0.1 的本機重播證據。

## 2. 修改前後比較

| 量測 | [P0 舊 Summary](COMPACT_SUMMARY_BEFORE.md) | [P0.1 Compact Summary](COMPACT_SUMMARY_AFTER.md) |
| --- | ---: | ---: |
| 預設展開的非空 Markdown 行數 | 73 | 42 |
| Markdown UTF-8 bytes（含折疊） | 5,133 | 8,781 |
| 邏輯 | Gate FAIL，1 筆 Semgrep ERROR | Gate FAIL，同一 Finding ID 與同一個 Caller SHA |

P0.1 將執行與維護資訊、修正範例及共用證據移入折疊區。新增的判定依據、可追溯證據、核准查核及執行識別增加 Markdown bytes，容量測試另驗證 UTF-8 上限及完整報告保留筆數。[同輸入的完整報告](docs/p0.1/TC-03-COMPACT-REPORT.md)

## 3. AC-COMPACT-01～16

| ID | 本機結果 | 實際驗證與證據 |
| --- | --- | --- |
| AC-COMPACT-01 | PASS | 正常與阻擋報告的固定標題、情境及統計由測試驗證。見 TEST_OUTPUT、SAMPLE_COMPARISON。 |
| AC-COMPACT-02 | PASS | 驗證 FAIL → WARNING → PASS → NOT_APPLICABLE → 已知問題 → 執行證據 → 完整報告，空分類也保留標題。 |
| AC-COMPACT-03 | PASS | 正常 4 PASS；混合阻擋、WARNING、Semgrep INFO 與執行錯誤分開計數。Finding 及 Expected 計數使用原始 JSON。 |
| AC-COMPACT-04 | PASS | Composer 阻擋與 Abandoned 同組，兩筆 Finding 各自保留；多個掃描器可同時 FAIL。 |
| AC-COMPACT-05 | PASS | 在原始證據折疊區前檢查位置、關鍵訊息、定位限制、受影響版本與建議修正。 |
| AC-COMPACT-06 | PASS | details 標籤平衡；Composer 指令及 Semgrep Before／After 放在折疊區；兩個 Gitleaks 命中引用一條 EV 證據。 |
| AC-COMPACT-07 | PASS | Composer Abandoned、Semgrep WARNING 有 Finding 時顯示 WARNING；掃描成功且無命中才顯示 PASS，原 Gate outcome 判定一致。 |
| AC-COMPACT-08 | PASS | 非 PR 的 Gitleaks 歷史標為子檢查不適用，四項總數仍是四。缺 JSON、損壞 JSON、未解析 merge base 與 skipped outcome 顯示 FAIL。 |
| AC-COMPACT-09 | PASS | 驗證預期／實際 outcome、Parser Error、Timeout、第三方查核失敗、套件定位及尚待確認的可利用性。 |
| AC-COMPACT-10 | PASS | Expected 與已知問題獨立；測試命中、未命中、未查核、查核失敗、False Positive、Accepted Risk 及過期拒絕。 |
| AC-COMPACT-11 | PASS | Caller 及歷史 commit 的檔案與起訖行、缺歷史 SHA 不建立錯誤跳轉、百分號及逗號編碼、五份歷史 Artifact 的 Annotation 重播。 |
| AC-COMPACT-12 | PASS | 驗證 Workflow、Run、SHA、掃描完整性、Parser Error、版本與維護區。以本機 CLI 驗證已上傳 ID 與上傳失敗的 Summary 行為。 |
| AC-COMPACT-13 | PASS | 982 筆在 30,000 與 950,000 bytes 上限均驗證省略計數、平衡標籤、阻擋項優先及下載入口；完整報告保留 982 筆。五份 JSON 經重播逐位元組一致並通過 Schema。 |
| AC-COMPACT-14 | PASS | 256 組 Gate outcomes 實際以 bash 驗證。原 Gate shell、上傳步驟、掃描規則、Required Check 工作流程與 Demo 樹比對相同。 |
| AC-COMPACT-15 | PASS | 合成憑證、原始 Match、HTML、Markdown 連結及 workflow command 特殊字元回歸通過。 |
| AC-COMPACT-16 | PASS | P0 18/18 報告、歷史 Run 與樣本保持原狀；P0.1 有獨立樣本、測試與本報告；Word 與 PDF 完成四頁實際版面驗證。 |

## 4. 修改檔案

| 路徑 | 修改內容 |
| --- | --- |
| .github/actions/laravel-security/reporting/compact.py | 主要檢查分類、獨立統計、Compact／完整 Markdown、Evidence ID、核准狀態及 UTF-8 容量控制 |
| .github/actions/laravel-security/reporting/report.py | 沿用 P0 結果產出，支援報告上傳後的 Summary 輸出 |
| .github/actions/laravel-security/action.yml | 上傳後將實際 Artifact ID 及 outcome 提供給 Summary |
| tests/test_compact.py、tests/test_reporting.py | 新版格式與 P0 回歸 |
| COMPACT_SUMMARY_*.md、docs/p0.1/ | 規格、實際前後樣本、完整報告、驗收及證據 |
| README.md、CHANGELOG.md | P0.1 入口與版次 |
| 工作區 security-ci-docs/ | 技術及操作手冊 Markdown、DOCX、PDF，更新示範手冊相關章節。P0 原件保存在 archive/P0-v1.0/。 |

工作區另有歷史架構導入規劃 PDF。盤點未發現主管成果報告、PPTX 或名為 DEMO_GUIDE.md 的檔案。技術、操作與示範手冊位於獨立目錄，其更新雜湊收錄於中央本機驗收證據。

## 5. P0.1 GitHub Actions 遠端驗收 · PASS

已獲核准並以快進推送中央及 Demo 測試分支。Demo 的中央 ref 固定至程式 SHA `f22932acf72838db15d957eb89213161aec0d1cf`，Demo 固定版本分支 commit 為 `1f4c256ba174db24a5694543bafd3ab7fe77b6ac`。2026-12-22 已完成七個新版 Run。判定以符合案例期待為準，故預期阻擋的三個 Gate FAIL 屬驗收 PASS。

| 場景 | 觀察結果 | GitHub Run |
| --- | --- | --- |
| 正常 PASS | 四項 PASS，預設 90 天 Artifact | [50998486993](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486993) |
| Gitleaks 工作樹及 PR 歷史 | 兩筆 Expected Finding，共 1 項 FAIL，Gate FAIL | [50998484699](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484699) |
| Semgrep ERROR | 一筆 Finding，檔案行號註解存在，Gate FAIL | [50998488581](https://github.com/wenweii/laravel-security-demo/actions/runs/50998488581) |
| Composer 阻擋型 Finding | 12 筆 Finding，9 筆 GitHub Finding 註解，Gate FAIL | [50998486058](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486058) |
| 乾淨回歸及保存期限 | 四項 PASS，Artifact 保留 7 天 | [50998484710](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484710) |
| Semgrep WARNING | 1 項 WARNING、3 項 PASS、1 筆 Finding，Gate PASS | [50998486363](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486363) |
| 非 PR 子檢查不適用 | 手動 Run 的 Gitleaks PR History 標為不適用，主要檢查 4 PASS | [50998777711](https://github.com/wenweii/laravel-security-demo/actions/runs/50998777711) |

七次執行均核對 referenced_workflows、中央 checkout 日誌、Caller checkout SHA、Summary 顯示及可適用的 Annotations。成功與阻擋 Run 都取得有效 Artifact ID 與 ZIP。逐份驗證 ZIP digest、Finding JSON Schema 及安全遮蔽，並以同版 Renderer 逐位元組重現七份 Artifact 中的完整 Markdown。實際 GitHub Summary 畫面與從 Artifact 重現的 Summary 均已分別記錄。

PR #11 的新版 [Required Check](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484699/job/157445612169?pr=11) 失敗，GitHub 顯示停用合併；PR API 為 blocked。中央 PR #5 及 Demo #10～#14 保留。Demo main 的 SHA、protected 狀態及 Required Check 在執行前後一致。

以既有 PR 的 synchronize 與手動 dispatch 觸發，透過 GitHub Run、Jobs、Artifact、Check Annotations、PR 與 Branch API 取證。ZIP 以 SHA-256 和 GitHub digest 比對，Summary 以 GitHub 頁面檢視並用實際 Artifact 原料、Run ID 及 Artifact ID 重現。[遠端證據索引](docs/p0.1/remote-acceptance/README.md) · [Run 和保護證據](docs/p0.1/remote-acceptance/RUN_EVIDENCE.json) · [Annotations](docs/p0.1/remote-acceptance/ANNOTATIONS.json) · [Artifact 查核](docs/p0.1/remote-acceptance/ARTIFACT_CHECKS.json)

執行逾時、損壞或缺少 JSON、容量超限仍以本機模擬證據驗收。這些情境沒有在本次 GitHub 測試分支額外製造錯誤。
