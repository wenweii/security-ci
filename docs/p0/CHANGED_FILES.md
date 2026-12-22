# 1. P0 修改檔案

## 1.1 中央 security-ci

| 路徑 | 內容 |
| --- | --- |
| `.github/workflows/laravel-security-required.yml` | 同 SHA 取得中央原始碼、Caller 工作區隔離、保留輸入與 Required Check |
| `.github/actions/laravel-security/action.yml` | 私有收集、掃描與報告整合、上傳及原四個 outcome |
| `.github/actions/laravel-security/scripts/scan-gitleaks.sh` | 分別記錄 Working Tree、PR History 與 merge base |
| `.github/actions/laravel-security/config/findings.schema.json` | 最小版本化 JSON Schema |
| `.github/actions/laravel-security/config/finding-status.json` | Demo Expected Finding 與人工審查紀錄 |
| `.github/actions/laravel-security/config/remediation.json` | 五條 Semgrep 規則的繁中修正目錄 |
| `.github/actions/laravel-security/config/maintenance.json` | 維護週期、責任資料及查核欄位 |
| `.github/actions/laravel-security/reporting/capture.py` | 掃描命令、exit code 與私有原始資料 |
| `.github/actions/laravel-security/reporting/model.py` | Finding 模型、白名單及狀態證據 |
| `.github/actions/laravel-security/reporting/composer_report.py` | Composer 分類、定位與相依鏈 |
| `.github/actions/laravel-security/reporting/advisories.py` | 公開公告查核、差異、修補候選及 CVSS |
| `.github/actions/laravel-security/reporting/source_reports.py` | Semgrep 與 Gitleaks 結果及覆蓋範圍 |
| `.github/actions/laravel-security/reporting/report.py` | Summary、Annotations、完整 Markdown 及 JSON |
| `tests/test_reporting.py`、`tests/run_local_regression.py` | 單元測試、實際掃描回歸及安全化樣本產生 |
| `.gitignore` | 忽略 Python 快取 |
| `README.md`、`CHANGELOG.md`、`VERIFICATION_REPORT.md` | 接入、版本與驗收 |
| `docs/p0/BASELINE.md`、`docs/p0/CHANGED_FILES.md` | 基準及修改清單 |
| `docs/p0/evidence/` | 實掃、邊界案例、靜態、單元、報告與排版驗證 |
| `docs/p0/samples/` | TC-01～04 的 Summary、完整 Markdown、Finding JSON、三工具安全資料、執行／覆蓋、查核與 Annotation |

## 1.2 Caller laravel-security-demo

- `.github/workflows/security-ci.yml` 增加 main push 與每日 21:23 UTC。
- `README.md` 補充新版驗收與 Artifact 路徑。

## 1.3 同層 security-ci-docs 工作區

- `Laravel_Security_CI_技術手冊.md`、`Laravel_Security_CI_技術手冊.docx`、`Laravel_Security_CI_技術手冊.pdf`。
- `Laravel_Security_CI_操作手冊.md`、`Laravel_Security_CI_操作手冊.docx`、`Laravel_Security_CI_操作手冊.pdf`。
- `Laravel_Security_CI_示範手冊.md` 補上 P0 使用入口。
- `archive/` 保存本次更新前的技術與操作手冊原件。
