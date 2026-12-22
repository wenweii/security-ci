# 1. 變更紀錄

## 1.1 P0.1 · 2026-12-22

- Compact Summary 與完整 Markdown 統一結果順序，分開統計四項檢查、各風險 Finding 與執行異常。
- 直接呈現命中位置、預期與實際結果、定位限制、修正方向及核准狀態。細節折疊並以 EV ID 指向共用證據。
- Summary 在上傳步驟後讀取 Artifact ID 與狀態。保留既有 Finding JSON 欄位、Annotations 及掃描結果判定。

## 1.2 P0 v1.0 · 2026-12-22

- 保存 Composer、Semgrep 與 Gitleaks 安全化結果，包含執行狀態、檔案覆蓋、相依鏈及公開公告查核。
- 提供可定位的 Finding、修正建議、Annotations、受容量限制的 Summary 及完整 Markdown／JSON Artifact。
- 新增版本化 Finding、維護以及人工審查設定。
- 中央 Composite Action 與 reusable workflow 使用同一個來源 SHA。Demo 增加 main push 與每日完整掃描。
- 保留四項 outcome 的 Gate 政策、Required Check 及 2026-11-16 的驗收證據。
