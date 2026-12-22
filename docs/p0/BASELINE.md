# 1. P0 修改前基準

盤點日 2026-12-22。兩個 repository 的工作樹原先乾淨，已各自建立本機分支 `security-ci-p0`。

| 工作區 | 原分支 | 基準 SHA |
| --- | --- | --- |
| 中央 CI | main | 20dbca8dfdedaba01c0b93f4b55a43a7f4f7b408 |
| Laravel Demo | demo/live-security-ci-02 | 1c4faae70ce6ab704dc3d0015e4dae7a9151cabd |
| 手冊工作區 | 獨立目錄 | N/A，無 Git |

`security-gate / security-gate` 基準是四個 step outcome 皆為 success 才通過，任一 failure、skipped、cancelled 或缺少即失敗。Composer 使用 locked 與 abandoned report。Gitleaks 掃工作樹與 PR merge-base 到 HEAD。Semgrep 分 ERROR 與 WARNING，兩者開 strict，僅 ERROR 開 error。中央 GitHub runner 25 分鐘，權限 contents: read。歷史七項案例見 [2026-11-16 驗收紀錄](../../ACCEPTANCE_RECORD.md)。
