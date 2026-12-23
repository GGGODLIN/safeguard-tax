# Safeguard Tax

可重跑的工程任務護欄評測與黑客松交件專案。核心使用 Python 3 標準函式庫，題庫採 `tasks/<id>/task.json` 與 `verify.py`，收據預設存於 `results/<run-id>.jsonl`。

- 審查側只使用 BazaarLink 預付 API，累計收據成本加下一筆最壞預估超過 US$30.00 時停止該供應商的請求。Lyber 使用活動額度，實扣未知。
- 金鑰從各供應商環境變數或本機金鑰檔讀取，禁止提交或輸出金鑰，禁止使用個人訂閱主帳。
- 模型程式碼以清空環境的獨立程序群組及臨時目錄執行，預設 15 秒硬逾時。隔離範圍僅限環境與程序群組，檔案系統及網路仍受本機 OS 權限控制。
- 測試：`python3 -m unittest discover -s tests -v`。
- CLI：`python3 -m safeguard_tax --run-id pilot --tasks <id1,id2> --models <m1,m2>`。可用 `--max-tokens` 校準本輪選定模型；正式批次前依規格檢查兩題 pilot 收據。
