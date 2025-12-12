"""
cot_graph.py

將 CoT JSONL 紀錄轉成語意/推理圖 (networkx)，並提供 JSON / pyvis HTML 匯出工具。

簡單 heuristics：
- 將 `deliberation_result` 按行拆成節點
- 每行視為一個 statement node，依序連成邊（表示推理流程）
- 偵測行內 URL，建立 URL 節點並建立關聯
"""
from __future__ import annotations
import re
import json
import tempfile
from typing import List, Dict, Tuple, Optional
import networkx as nx
from pyvis.network import Network


def load_jsonl(path: str) -> List[Dict]:
    records = []
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except Exception:
                    # 跳過格式錯誤的行
                    continue
    except Exception:
        return []
    return records


_URL_RE = re.compile(r"(?i)\b((?:https?://|www\.)[^\s'\"]+)")


def _split_lines(text: str) -> List[str]:
    if not text:
        return []
    # 移除多餘的空白行
    lines = [l.strip() for l in re.split(r'\r?\n', text) if l.strip()]
    # 若整段文字沒有換行，嘗試用句點/頓號分割
    if len(lines) == 1 and ('.' in lines[0] or '。' in lines[0] or '；' in lines[0]):
        parts = re.split(r'[。.;；]+\s*', lines[0])
        parts = [p.strip() for p in parts if p.strip()]
        if len(parts) > 1:
            return parts
    return lines


def build_graph_from_record(record: Dict, record_id: Optional[int] = None) -> nx.DiGraph:
    """根據單筆 CoT 紀錄建立有向圖。

    節點屬性：label, type (root/statement/url), record_id, is_potential_phishing
    """
    G = nx.DiGraph()

    root_id = f"record:{record_id or record.get('timestamp','unknown')}"
    G.add_node(root_id, label=f"record\n{record.get('timestamp','')}", type='root',
               is_potential_phishing=record.get('is_potential_phishing', False),
               explanation=record.get('explanation',''))

    deliberation = record.get('deliberation_result') or ''
    lines = _split_lines(deliberation)

    prev_node = None
    for i, line in enumerate(lines):
        nid = f"r{record_id}:s{i}"
        label = line if len(line) < 200 else (line[:197] + '...')
        G.add_node(nid, label=label, type='statement', full_text=line, record_id=record_id)

        # 連接順序（推理流程）
        if prev_node is None:
            G.add_edge(root_id, nid, relation='contains')
        else:
            G.add_edge(prev_node, nid, relation='next')

        # 若此行包含 URL，為每個 URL 建節點並連結
        for um in _URL_RE.finditer(line):
            url = um.group(1).rstrip('.,;')
            uid = f"r{record_id}:url:{len(G)}"
            G.add_node(uid, label=url, type='url', url=url, record_id=record_id)
            G.add_edge(nid, uid, relation='mentions')

        prev_node = nid

    # 若沒有分句／節點，則以 explanation 或 visible text 建立單一 statement
    if not lines:
        expl = record.get('explanation') or record.get('visible_text') or ''
        nid = f"r{record_id}:s0"
        G.add_node(nid, label=expl, type='statement', full_text=expl, record_id=record_id)
        G.add_edge(root_id, nid, relation='contains')

    return G


def build_graph_from_records(records: List[Dict], index: Optional[int] = None) -> nx.DiGraph:
    """若 index 為 None，使用最後一筆紀錄；否則使用指定 index（0-based）。"""
    if not records:
        return nx.DiGraph()
    if index is None:
        index = len(records) - 1
    index = max(0, min(index, len(records)-1))
    record = records[index]
    return build_graph_from_record(record, record_id=index)


def graph_to_json(G: nx.DiGraph) -> Dict:
    nodes = []
    for n, attrs in G.nodes(data=True):
        node = {'id': n, 'label': attrs.get('label',''), 'type': attrs.get('type','')}
        # 合併剩餘屬性
        for k, v in attrs.items():
            if k in ('label','type'):
                continue
            node[k] = v
        nodes.append(node)

    edges = []
    for u, v, attrs in G.edges(data=True):
        edges.append({'source': u, 'target': v, 'relation': attrs.get('relation','')})

    return {'nodes': nodes, 'edges': edges}


def export_pyvis_html(G: nx.DiGraph, output_path: Optional[str] = None) -> str:
    """將 NetworkX 圖匯出成 pyvis HTML；若 output_path 給定則寫檔並回傳檔案路徑，否則回傳 HTML 字串。"""
    net = Network(height='750px', width='100%', directed=True)

    for n, attrs in G.nodes(data=True):
        label = attrs.get('label','')
        ntype = attrs.get('type','')
        title = attrs.get('full_text') or label
        color = '#ff6666' if attrs.get('is_potential_phishing') else ('#ffd27f' if ntype=='url' else '#97c2fc')
        net.add_node(n, label=label, title=title, color=color)

    for u, v, attrs in G.edges(data=True):
        net.add_edge(u, v, title=attrs.get('relation',''))

    if output_path:
        net.write_html(output_path)
        return output_path
    # 否則寫入暫存檔並回傳內容
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix='.html')
    net.write_html(tmp.name)
    with open(tmp.name, 'r', encoding='utf-8') as f:
        html = f.read()
    return html
