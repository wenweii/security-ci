# Security CI P0.1 Compact Summary 規格

版本 P0.1 · 2026-12-22。採用工作區的 `MRMP-SETMAP-002-compact-preview.md`。對照其情境說明、結果統計、FAIL 優先、逐項定位與限制、PASS 單行、條件式 NOT_APPLICABLE、折疊執行證據及共用證據引用。以下規格將這些形式套用至 Laravel Security CI。

## 1. 固定區塊與判定

`SECURITY-CI — SECURITY SCAN` 依序呈現情境、原 Security Gate、四項檢查統計、Finding 風險統計、FAIL、WARNING、PASS、NOT_APPLICABLE、已知問題與 Expected Finding、執行識別與原始證據、完整報告。

| 檢查 | PASS 條件 | WARNING | FAIL |
| --- | --- | --- | --- |
| COMPOSER-AUDIT | Audit 有效，受檢範圍未命中 | 僅 Abandoned | 已知漏洞、原 outcome 失敗或執行資料不完整 |
| SEMGREP-ERROR | 掃描成功且無命中 | — | ERROR 命中、原 outcome 失敗或執行資料不完整 |
| SEMGREP-WARNING | 掃描成功且無命中 | WARNING 命中且掃描成功 | 執行失敗、缺少 outcome 或資料不完整 |
| GITLEAKS | 工作樹及適用 PR 歷史皆完成且無命中 | — | 工作樹或 PR 歷史命中、執行失敗或資料不完整 |

上述分類用於呈現。原 Gate 仍要求四個 outcome 皆為 success。若 outcome 為 success 但採集結果不完整，該檢查在報告列為 FAIL 並清楚顯示 outcome 與 Gate。混合阻擋及提醒項目的主檢查只計一次，各 Finding 保留本身的阻擋標記。Semgrep INFO 為補充，資料異常仍顯示於對應區塊。非 PR 的 Gitleaks 歷史不適用是子檢查，四項主要檢查計數維持四。

Finding 統計讀取 Schema 1.0 的原有計數。Unknown 含尚未分級的風險及資料事件。Expected 是已有 Finding 的獨立標記。掃描執行錯誤包含於報告總數，顯示為執行／資料事件。

## 2. Finding 與證據

- 依 Scanner 分組，同組先列執行異常，再依風險、Finding ID、路徑與位置排序。容量分配先照顧執行異常、FAIL 及高風險。
- 報告直接呈現關鍵原始訊息、位置及掃描 SHA、定位限制、影響、修正及驗證方式。只有已取得的掃描位置才建立連結。歷史 Finding 使用已確認的歷史 commit。
- 詳細指令、Before／After 建議、公告佐證與依賴鏈以折疊資料呈現。EV ID 由呈現層從安全化證據的內容及必要來源識別產生，同一份相依鏈或掃描佐證只列一次。完整報告可依 EV ID 回查。
- Known Issue 使用版本控制內的 Finding 狀態紀錄。顯示已命中、未命中、未執行、查核失敗、審核紀錄與有效期限。原有狀態驗證及 Expected 規則沿用 P0。個別狀態或核准資訊不參與 Gate。
- Summary 在 Artifact 上傳步驟之後讀取 upload outcome 與 ID。已有 ID 時顯示下載連結，否則提供真實 Run 入口及上傳狀態。Artifact 內的完整 Markdown 在上傳前產生，當時 ID 未取得。
- Summary 上限沿用 950,000 UTF-8 bytes，包含折疊內容。空間不足時省略證據及低優先內容，保留計數、完整報告入口與未顯示筆數。完整 Markdown 不受該上限。原始工具資料、執行與公告查核 JSON 使用 P0 安全化 Artifact。

平台行為依 [GitHub Actions Job Summary 容量](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#step-isolation-and-limits)及 [upload-artifact v7 輸出](https://github.com/actions/upload-artifact/tree/v7#outputs)。

## 3. 同資料比較

- [P0 修改前實際 Summary](COMPACT_SUMMARY_BEFORE.md)
- [P0.1 Renderer 重播的 Summary](COMPACT_SUMMARY_AFTER.md)
- [同次輸入的完整 Markdown](docs/p0.1/TC-03-COMPACT-REPORT.md)
- [比對雜湊與行數](docs/p0.1/SAMPLE_COMPARISON.json)
- [P0.1 驗收](COMPACT_SUMMARY_VERIFICATION.md)
