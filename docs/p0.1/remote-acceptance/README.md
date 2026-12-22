# Security CI P0.1 GitHub Actions 遠端驗收

驗收日期 2026-12-22（Asia/Taipei）。七個 Run 都使用中央程式 SHA `f22932acf72838db15d957eb89213161aec0d1cf`。Demo 的 `security-ci-p0` 固定到此版本的 commit 為 `1f4c256ba174db24a5694543bafd3ab7fe77b6ac`。六個 PR 測試分支以新增 commit 固定中央版本，原 P0 commit 保留為祖先。

| 案例 | Demo PR | GitHub Summary | GitHub Artifact | 本機驗收證據 | 結果 |
| --- | --- | --- | --- | --- | --- |
| TC-01 正常 | [#10](https://github.com/wenweii/laravel-security-demo/pull/10) | [50998486993](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486993) | [17521413797](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486993/artifacts/17521413797) | [Summary](summaries/tc-01.md) · [ZIP](artifacts/tc-01-security-ci-report.zip) | Gate PASS，四項 PASS |
| TC-02 Gitleaks | [#11](https://github.com/wenweii/laravel-security-demo/pull/11) | [50998484699](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484699) | [17522355367](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484699/artifacts/17522355367) | [Summary](summaries/tc-02.md) · [ZIP](artifacts/tc-02-security-ci-report.zip) | Gate FAIL（預期），工作樹／PR 歷史各一筆 |
| TC-03 Semgrep ERROR | [#12](https://github.com/wenweii/laravel-security-demo/pull/12) | [50998488581](https://github.com/wenweii/laravel-security-demo/actions/runs/50998488581) | [17521123224](https://github.com/wenweii/laravel-security-demo/actions/runs/50998488581/artifacts/17521123224) | [Summary](summaries/tc-03.md) · [ZIP](artifacts/tc-03-security-ci-report.zip) | Gate FAIL（預期），1 筆 Finding |
| TC-04 Composer | [#13](https://github.com/wenweii/laravel-security-demo/pull/13) | [50998486058](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486058) | [17520099629](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486058/artifacts/17520099629) | [Summary](summaries/tc-04.md) · [ZIP](artifacts/tc-04-security-ci-report.zip) | Gate FAIL（預期），12 筆 Finding |
| TC-05 乾淨回歸 | [#14](https://github.com/wenweii/laravel-security-demo/pull/14) | [50998484710](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484710) | [17521837294](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484710/artifacts/17521837294) | [Summary](summaries/tc-05.md) · [ZIP](artifacts/tc-05-security-ci-report.zip) | Gate PASS，Artifact 7 天 |
| Semgrep WARNING | [#7](https://github.com/wenweii/laravel-security-demo/pull/7) | [50998486363](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486363) | [17521383710](https://github.com/wenweii/laravel-security-demo/actions/runs/50998486363/artifacts/17521383710) | [Summary](summaries/warning.md) · [ZIP](artifacts/warning-security-ci-report.zip) | Gate PASS，1 項 WARNING 及 1 筆提醒 |
| 非 PR 手動執行 | — | [50998777711](https://github.com/wenweii/laravel-security-demo/actions/runs/50998777711) | [17521851555](https://github.com/wenweii/laravel-security-demo/actions/runs/50998777711/artifacts/17521851555) | [Summary](summaries/non-pr.md) · [ZIP](artifacts/non-pr-security-ci-report.zip) | Gate PASS，PR History 子檢查不適用 |

本機 Summary Markdown 以該 Run 的 Artifact、相同版本 Renderer、GitHub 確認的 Artifact ID 及上傳 outcome 重現。另逐一從 GitHub 頁面確認實際顯示，見下方節錄。七份完整 Markdown 均可逐位元組重現。七份 ZIP 的 SHA-256、Finding JSON Schema、檢查及 Finding 計數、資料遮蔽及保存期限均已驗證。預設保存 90 天，TC-05 的 PR 與非 PR Run 均為 7 天。

- [RUN_EVIDENCE.json](RUN_EVIDENCE.json) 保存 Run／Job／PR API、Caller 及中央 SHA、Artifact 資訊、前後保護資訊，以及中央 checkout 和 post-upload Summary 的日誌節錄。
- [ANNOTATIONS.json](ANNOTATIONS.json) 保存 GitHub 檢查回傳的定位註解。Composer 回傳 9 筆 Finding Annotations，Summary 與完整報告均保留 12 筆。
- [ARTIFACT_CHECKS.json](ARTIFACT_CHECKS.json) 保存每組分類計數、Gate、digest、JSON Schema、遮蔽及 Markdown 重現檢查。

## 1. GitHub Summary 畫面節錄

| 案例 | 檢查數（FAIL / WARNING / PASS / NOT_APPLICABLE） | Finding 數 | 畫面確認 |
| --- | --- | --- | --- |
| TC-01 | 0 / 0 / 4 / 0 | 0 | 四區塊依序顯示，下載連結含 Artifact ID。 |
| TC-02 | 1 / 0 / 3 / 0 | 2 | 兩筆 Expected Finding 顯示同一 Finding ID 與各自範圍。Annotation 位置為 `TC02_fake_token.txt:2`。 |
| TC-03 | 1 / 0 / 3 / 0 | 1 | FAIL 顯示 `php-no-eval`，Annotation 位置為 `app/semgrep_fail.php:4`。 |
| TC-04 | 1 / 0 / 3 / 0 | 12 | 風險計數 High 3、Medium 7、Low 2，Composer 註解定位 `composer.json:8`。 |
| TC-05 | 0 / 0 / 4 / 0 | 0 | 全數 PASS，下載連結含 Artifact ID。 |
| Semgrep WARNING | 0 / 1 / 3 / 0 | 1 | WARNING 顯示 `php-review-unserialize`，Annotation 位置為 `app/warning_advisory.php:4`，Gate 通過。 |
| 非 PR 手動執行 | 0 / 0 / 4 / 0 | 0 | `GITLEAKS／PR History 子檢查` 顯示本次無 PR base，工作樹依原政策計入 Gate。 |

## 2. 合併阻擋與歷史保留

[Demo PR #11](https://github.com/wenweii/laravel-security-demo/pull/11) 的新 Run 顯示「1 failing check」、`security-gate / security-gate` 標為 Required，Merge pull request 按鈕停用。[對應的失敗 Job](https://github.com/wenweii/laravel-security-demo/actions/runs/50998484699/job/157445612169?pr=11) 與 PR API 的 `mergeable_state=blocked` 一致。PR #10、#14 的成功對照為 `clean`。Demo `main` 的 SHA、protected 狀態、必要檢查名稱及 App ID 在驗收前後一致。

中央 [PR #5](https://github.com/wenweii/security-ci/pull/5) 與 Demo PR #10～#14 仍開啟。[P0 歷史 Run 與 Artifact](../../p0/remote-acceptance/README.md) 獨立保存。損壞或缺失 JSON、runtime timeout 與容量超限仍由本機測試驗證。
