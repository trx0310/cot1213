# analyzer.py — LangChain + Tools （ 弱白名單 / 工具驅動理由 / 繁體）

import time
import re
import json
import os
from datetime import datetime
from typing import List, Dict
from functools import lru_cache
from urllib.parse import urlparse

from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

from models import SimplePhishingAnalysis
# from tools import (
#     check_url_safety,
#     analyze_domain_age,
#     check_url_patterns,
#     extract_contact_info,
#     detect_language_anomaly,
# )

MODEL = "qwen3:8b"
BASE_URL = "http://127.0.0.1:11434/v1"
API_KEY = "ollama"

# ★ CoT 日誌設定
LOG_DIR = "logs/cot"
os.makedirs(LOG_DIR, exist_ok=True)

# ★ 弱白名單（不跳過分析，但限制理由）
SAFE_DOMAINS = [
    "google.com", "google.com.tw", "gstatic.com",
    "facebook.com", "microsoft.com", "github.com",
    "edu.tw", "gov.tw",
    "niu.edu.tw",
]

def is_safe_domain(url):
    host = urlparse(url).netloc.lower()
    return any(sd in host for sd in SAFE_DOMAINS)


# ============ JSONL 日誌系統 ============

def _get_log_filename() -> str:
    """
    根據日期生成日誌檔名。
    格式：logs/cot/cot_analysis_YYYY-MM-DD.jsonl
    """
    today = datetime.now().strftime("%Y-%m-%d")
    return os.path.join(LOG_DIR, f"cot_analysis_{today}.jsonl")


def _append_cot_log(log_entry: dict) -> None:
    """
    將分析過程以 JSONL 格式追加到日誌檔案。
    
    Args:
        log_entry: 包含完整分析資訊的字典
    """
    try:
        log_file = _get_log_filename()
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[LOG ERROR] 日誌寫入失敗：{e}")


def _save_cot_result(
    input_text: str,
    visible_text: str,
    urls: List[str],
    evidence: str,
    deliberation_result: str,
    is_potential_phishing: bool,
    explanation: str,
    elapsed_time: float
) -> None:
    """
    保存完整的 CoT 分析過程到 JSONL。
    
    包含：
    - timestamp: 分析時間
    - input_text: 原始輸入（前 500 字元用於蒐證）
    - visible_text: 提取的可見文字
    - urls: 發現的 URL 列表
    - evidence: 工具檢測結果
    - deliberation_result: 第一階段（推理層）輸出
    - is_potential_phishing: 最終判斷
    - explanation: 最終理由
    - elapsed_time: 耗時（秒）
    """
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "input_length": len(input_text),
        "input_preview": input_text[:500],  # 前 500 字用於蒐證
        "visible_text_length": len(visible_text),
        "urls_count": len(urls),
        "urls": urls[:10],  # 最多記錄前 10 個 URL
        "evidence": evidence,
        "deliberation_result": deliberation_result,
        "is_potential_phishing": is_potential_phishing,
        "explanation": explanation,
        "elapsed_time": elapsed_time,
    }
    
    _append_cot_log(log_entry)

# 工具結果 → Evidence Block
# def collect_tool_evidence(urls: List[str], visible: str) -> Dict[str, str]:
#     evidence = {}
#
#     # --------------------
#     # 1. 白名單提示（不直接判安全）
#     # --------------------
#     if urls and is_safe_domain(urls[0]):
#         evidence["白名單檢查"] = "官方安全域名（低風險）"
#
#     # --- URL 安全檢查 ---
#     if urls:
#         safety = check_url_safety.invoke({"url": urls[0]})
#         if safety:
#             evidence["URL 安全檢查"] = str(safety)
#
#     # --- 網域年齡（需傳 domain） ---
#     if urls:
#         domain = urlparse(urls[0]).netloc
#         age = analyze_domain_age.invoke({"domain": domain})
#         if age:
#             evidence["網域年齡檢查"] = str(age)
#
#     # --- URL 結構檢查 ---
#     patt = check_url_patterns.invoke({"urls": urls})
#     if patt:
#         evidence["可疑結構檢查"] = str(patt)
#
#     # --- 聯絡資訊提取 ---
#     cinfo = extract_contact_info.invoke({"text": visible})
#     if cinfo:
#         evidence["聯絡方式檢查"] = str(cinfo)
#
#     # --- 語言異常檢查 ---
#     lang = detect_language_anomaly.invoke({"text": visible})
#     if lang:
#         evidence["語言異常檢查"] = str(lang)
#
#     return evidence

def collect_tool_evidence(urls: List[str], visible: str) -> Dict[str, str]:
    # 已停用 tools，回傳空 evidence
    return {}

#  HTML 處理
def _extract_visible_text(html: str) -> str:
    html = re.sub(
        r"<(script|style|meta|link|noscript)[^>]*>.*?</\1>",
        "",
        html,
        flags=re.DOTALL
    )
    blocks = re.findall(r">(.*?)<", html)
    return "\n".join(x.strip() for x in blocks if x.strip())


def _find_urls(text: str) -> List[str]:
    return [m.group(1) for m in re.finditer(
        r"(?i)\b((?:https?://|www\.)\S+)", text
    )]

# ============ 雙階段 CoT（Chain of Thought）架構 ============

# 階段 1：高溫度 Deliberation（詳細推理，保存為內部文本）
@lru_cache(maxsize=4)
def _build_deliberation_chain():
    """
    第一階段：使用較高 temperature（0.7）生成詳細的 step-by-step 推理。
    模型會深入思考，列出所有可疑點、安全點，以及推理過程。
    """
    llm = ChatOpenAI(
        model=MODEL,
        base_url=BASE_URL,
        api_key=API_KEY,
        temperature=0.7,  # 高溫度：鼓勵多樣化推理
        max_tokens=512,
    )

    prompt = ChatPromptTemplate.from_messages([
        ("system",
         """
你是一個資安分析 AI。現在進行【第一階段：詳細推理】。

你的任務是深入分析以下內容，列出：
1. 所有可疑特徵（若有）
2. 所有安全特徵（若有）
3. 詳細的推理過程（為何可疑／為何安全）
4. 最終判斷（是否為釣魚）

請逐點思考，不要簡短回答。
"""),

        ("human",
         """
=== 可見文字 ===
{visible_text}

=== URL ===
{urls}

=== 初步檢測結果 (Evidence) ===
{evidence}

請進行詳細的推理分析，列出所有理由和推理過程。
""")
    ])

    return prompt | llm


# 階段 2：低溫度決策（結構化輸出，使用第一階段推理結果）
@lru_cache(maxsize=4)
def _build_decision_chain():
    """
    第二階段：使用較低 temperature（0.1）基於第一階段推理生成最終 JSON。
    輸入包含：原始 evidence + 第一階段的推理結果。
    輸出：SimplePhishingAnalysis JSON。
    """
    llm = ChatOpenAI(
        model=MODEL,
        base_url=BASE_URL,
        api_key=API_KEY,
        temperature=0.1,  # 低溫度：確保輸出一致性
        max_tokens=256,
    )

    prompt = ChatPromptTemplate.from_messages([
        ("system",
         """
你是一個資安分析 AI。現在進行【第二階段：最終決策】。

你已經完成了詳細推理（見下方「推理結果」），現在需要輸出最終的 JSON 判斷。

【輸出規則】
1. is_potential_phishing: true/false（是否釣魚）
2. explanation: 短理由（繁體中文）
   - 每點 ≤ 12 字
   - 最多三個理由，用「、」連接
   - 必須基於下方「推理結果」
   - 不得編造新資訊

【推理指引】
- 若推理結果傾向「有多個可疑特徵」→ is_potential_phishing = true
- 若推理結果傾向「特徵正常」或「官方安全域名」→ is_potential_phishing = false
- explanation 必須與推理結果一致
"""),

        ("human",
         """
=== 推理結果（第一階段） ===
{deliberation_result}

=== 原始 Evidence ===
{evidence}

=== 可見文字 ===
{visible_text}

=== URL ===
{urls}

請根據上述推理結果，輸出最終的 JSON 判斷。
""")
    ])

    return prompt | llm.with_structured_output(SimplePhishingAnalysis)

# 主分析流程：雙階段 CoT
def analyze_deep(text: str) -> dict:
    start = time.time()

    visible = _extract_visible_text(text)
    urls = _find_urls(text)
    urls_str = "\n".join(urls[:10]) if urls else "（無網址）"

    # Collect Evidence（目前為空，因為 tools 已停用）
    evidence_dict = collect_tool_evidence(urls, visible)
    evidence_text = (
        "\n".join(f"{k}: {v}" for k, v in evidence_dict.items())
        if evidence_dict else
        "（目前無工具檢測資訊）"
    )

    # ============ 階段 1：詳細推理（Deliberation） ============
    deliberation_chain = _build_deliberation_chain()
    
    try:
        deliberation_response = deliberation_chain.invoke({
            "visible_text": visible[:3000],
            "urls": urls_str,
            "evidence": evidence_text,
        })
        # 提取推理結果（可能是 AIMessage 或其他格式）
        deliberation_result = (
            deliberation_response.content
            if hasattr(deliberation_response, "content")
            else str(deliberation_response)
        )
    except Exception as e:
        deliberation_result = f"[推理失敗] {str(e)}"

    # ============ 階段 2：最終決策（Decision） ============
    decision_chain = _build_decision_chain()
    
    try:
        decision_response = decision_chain.invoke({
            "deliberation_result": deliberation_result,
            "evidence": evidence_text,
            "visible_text": visible[:3000],
            "urls": urls_str,
        })
        parsed = (
            decision_response.model_dump()
            if hasattr(decision_response, "model_dump")
            else dict(decision_response)
        )
    except Exception as e:
        parsed = {
            "is_potential_phishing": False,
            "explanation": f"分析失敗：{str(e)}"
        }

    # --- explanation：拆解 → 去雜訊 → 三項 → 以「、」合併 ---
    raw = parsed.get("explanation", "")
    parts = re.split(r"[\n、,，]+", raw)
    parts = [p.strip("- ").strip() for p in parts if p.strip()]
    parts = parts[:3]
    explanation_final = "、".join(parts) if parts else "未發現可疑特徵"

    elapsed = round(time.time() - start, 2)

    # ============ 落盤日誌：保存完整 CoT 過程 ============
    _save_cot_result(
        input_text=text,
        visible_text=visible,
        urls=urls,
        evidence=evidence_text,
        deliberation_result=deliberation_result,
        is_potential_phishing=parsed.get("is_potential_phishing", False),
        explanation=explanation_final,
        elapsed_time=elapsed,
    )

    return {
        "is_potential_phishing": parsed.get("is_potential_phishing", False),
        "explanation": explanation_final,
        "elapsed_time": elapsed,
        # 可選：返回推理過程（用於調試）
        # "deliberation": deliberation_result,
    }
