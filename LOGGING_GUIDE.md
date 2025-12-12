```
輸入文本
   ↓
【階段 1 - Deliberation（推理層）】
   - Temperature: 0.7（高）
   - 生成詳細的 step-by-step 推理
   - 列出所有可疑點、安全點、推理邏輯
   - 結果存為 deliberation_result（內部文本，不返回給用戶）
   ↓
【階段 2 - Decision（決策層）】
   - Temperature: 0.1（低）
   - 基於 deliberation_result 生成最終 JSON
   - 輸出結構化的 SimplePhishingAnalysis
   - 保證 explanation 與推理結果一致
   ↓
輸出：is_potential_phishing + explanation
```






### JSONL 記錄格式

```json
{
  "timestamp": "2025-12-09T15:30:45.123456",
  "input_length": 2850,
  "input_preview": "親愛的用戶，請立即更新您的帳戶...",
  "visible_text_length": 1500,
  "urls_count": 3,
  "urls": ["https://example.com", "https://malicious.com"],
  "evidence": "（目前無工具檢測資訊）",
  "deliberation_result": "【分析】\n1. 可疑特徵：\n   - 使用緊急語氣\n   - 要求立即更新帳戶\n2. URL 特徵：...",
  "is_potential_phishing": true,
  "explanation": "緊急詐騙語氣、URL 不匹配",
  "elapsed_time": 2.15
}
```

### 欄位說明

| 欄位 | 說明 |
|------|------|
| `timestamp` | ISO 格式時間戳 |
| `input_length` | 輸入文本長度（字元） |
| `input_preview` | 輸入前 500 字（蒐證用） |
| `visible_text_length` | 提取的可見文字長度 |
| `urls_count` | 發現的 URL 數量 |
| `urls` | URL 列表（最多前 10 個） |
| `evidence` | 工具檢測結果 |
| `deliberation_result` | 第一階段推理過程（完整思考） |
| `is_potential_phishing` | 最終判斷 |
| `explanation` | 簡短理由（返回給用戶） |
| `elapsed_time` | 分析耗時（秒） |


---

核心業務邏輯
檔案    	       作用	              關鍵功能
server.py	      Flask API 伺服器	  提供 7 個 REST 端點（分析、黑名單管理等）
analyzer.py	      核心分析引擎	       雙階段 CoT + 黑名單檢查 + JSONL 日誌
html_utils.py	  HTML 處理	          萃取頁面內容、提取 URL、正規化 URL
blacklist.py	  黑名單管理	       載入官方黑名單、管理使用者自訂黑名單
models.py	      資料模型	定義 3 個  Pydantic 模型（SimplePhishingAnalysis 等）
tools.py	      LangChain 工具定義	已完全註解（不使用）
view_cot_logs.py	CoT 日誌查看工具	7種查看命令（統計、搜尋、匯出等）