# 1. Security CI P0 遠端驗收證據

GitHub-hosted Ubuntu，2026-12-22（Asia/Taipei）。固定的中央程式 SHA 為 `787261fa5441c8cfcfbaafacf2db1e6d03cd20d7`。GitHub REST 的 `head_sha` 是 PR head，Summary 與 Artifact 的 Caller SHA 是該次真正 checkout 的 GitHub 測試合併 commit，已逐案與 PR API 的 `merge_commit_sha` 核對。

| 案例 | PR | Actions Summary | GitHub Artifact | 本機 ZIP | Gate |
| --- | --- | --- | --- | --- | --- |
| TC-01 | [#10](https://github.com/wenweii/laravel-security-demo/pull/10) | [Run 50978940455](https://github.com/wenweii/laravel-security-demo/actions/runs/50978940455) | [17512384736](https://github.com/wenweii/laravel-security-demo/actions/runs/50978940455/artifacts/17512384736) | [TC-01](tc-01-security-ci-report.zip) | PASS |
| TC-02 | [#11](https://github.com/wenweii/laravel-security-demo/pull/11) | [Run 50979014692](https://github.com/wenweii/laravel-security-demo/actions/runs/50979014692) | [17514141086](https://github.com/wenweii/laravel-security-demo/actions/runs/50979014692/artifacts/17514141086) | [TC-02](tc-02-security-ci-report.zip) | FAIL（預期） |
| TC-03 | [#12](https://github.com/wenweii/laravel-security-demo/pull/12) | [Run 50979031145](https://github.com/wenweii/laravel-security-demo/actions/runs/50979031145) | [17514271619](https://github.com/wenweii/laravel-security-demo/actions/runs/50979031145/artifacts/17514271619) | [TC-03](tc-03-security-ci-report.zip) | FAIL（預期） |
| TC-04 | [#13](https://github.com/wenweii/laravel-security-demo/pull/13) | [Run 50979044347](https://github.com/wenweii/laravel-security-demo/actions/runs/50979044347) | [17514126025](https://github.com/wenweii/laravel-security-demo/actions/runs/50979044347/artifacts/17514126025) | [TC-04](tc-04-security-ci-report.zip) | FAIL（預期） |
| TC-05 | [#14](https://github.com/wenweii/laravel-security-demo/pull/14) | [Run 50979055746](https://github.com/wenweii/laravel-security-demo/actions/runs/50979055746) | [17513637676](https://github.com/wenweii/laravel-security-demo/actions/runs/50979055746/artifacts/17513637676) | [TC-05](tc-05-security-ci-report.zip) | PASS |

[RUN_EVIDENCE.json](RUN_EVIDENCE.json) 保存 Actions、Job、Artifact 與 PR API 欄位、相關安全日誌節錄，以及執行前後的 `main` 保護資訊。[ARTIFACT_CHECKS.json](ARTIFACT_CHECKS.json) 保存確認過的 ZIP digest、成員、Schema、掃描 exit code、版號、保留期限及 GitHub Check Run 的定位註解。

## 2. GitHub 介面取證節錄

### 2.1 Summary 及 Annotations

- TC-01「1. Security Gate Overview · PASS」。畫面顯示 Artifact 申請與上傳設定 90 天。
- TC-02「1. Security Gate Overview · FAIL」。Annotations 顯示兩筆同一 Finding ID `GIT-a04b2c709714ec676ed74101`，位置 `TC02_fake_token.txt:2`；Artifact 保存工作樹與 PR 歷史範圍。
- TC-03「1. Security Gate Overview · FAIL」。Priority Action Items 與 Annotations 均顯示 `SEM-33ffb29acadfde7c05d82666`，位置 `app/semgrep_fail.php:4`。
- TC-04「1. Security Gate Overview · FAIL」。GitHub Check Run 回傳 9 筆可定位的 Composer Finding Annotations，Artifact 保存全部 12 筆 Finding。
- TC-05「1. Security Gate Overview · PASS」。「Artifact 申請保留 7 天。上傳設定 7 天，Runner 回報保留設定 90 天。」Artifact API 到期時間為 `2026-12-29T05:14:35Z`，對照 TC-01 的 `2027-03-22T05:13:21Z`。

### 2.2 TC-07 合併阻擋

[PR #11](https://github.com/wenweii/laravel-security-demo/pull/11) Conversation 畫面顯示「1 failing check」，其中「Laravel Security CI / security-gate / security-gate (pull_request)」標為 **Required**，**Merge pull request** 按鈕已停用。[失敗檢查](https://github.com/wenweii/laravel-security-demo/actions/runs/50979014692/job/157382326175?pr=11) 的結論為 failure。PR API 回傳 `mergeable=true`、`mergeable_state=blocked`、`merged=false`；前者代表可合併的 Git 內容，後者反映目前合併限制。成功對照 PR #10 與 #14 回傳 `mergeable_state=clean`。執行前後 `main` 的 SHA、protected 狀態、Required Check 與 App ID 皆相同。
