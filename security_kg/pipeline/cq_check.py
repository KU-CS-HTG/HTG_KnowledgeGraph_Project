"""역량 질문(CQ)을 Cypher로 바꾸고, 그래프의 답을 정답표(`fact_check/answer_key_draft.csv`)와 대조한다(8단계).

질문 틀 (a)(b)(c)와 참고 정보(공격자 유형, 침해된 자산)를 칸마다 질의 하나로 만든다. 질의는 `consts.ANSWER_SLOTS`와 `CONTEXT_FIELDS`의
관계 목록에서 만들어서 질의와 설정이 어긋나지 않는다.
  - `cq.cypher`: Neo4j에서 실행하는 질의(그래프를 만든 뒤 사람이 돌려 볼 수 있다).
  - 같은 질의를 내보낸 CSV에서 파이썬으로도 돌려서(`run_cq`) 정답표와 대조한다. 이 환경에는 Neo4j가 없어 Cypher는 실행해 보지 못했으므로,
    파이썬 결과의 행 수(`cq_report.md`)와 Neo4j 결과의 행 수가 같은지 보면 Cypher가 맞게 쓰였는지 확인할 수 있다.

대조는 세 가지를 본다.
  1. 칸 상태: 정답표가 `answered`면 그래프에 그 칸의 답이 있어야 하고, `not_confirmed`나 `not_mentioned_in_sources`면 **확정된** 답이 없어야 한다.
  2. 확정 구분: 정답표의 assertion_status(confirmed, claimed)와 그래프에서 가장 강한 구분이 같은가.
  3. 표준 번호(`standard_candidates`): CVE, 소프트웨어 번호, ATT&CK 기법, ActorOrigin은 그래프에 있는지 보고, CWE는 RootCause와 CWE 대응표를 거쳐서 본다.
정답표의 서술문은 자동으로 비교하지 않는다. 그래프의 항목을 나란히 보여 주고 `사람 확인`으로 표시한다.
이 도구는 판정하지 않는다. 일치하지 않는 것이 그래프의 오류인지 정답표의 오류인지는 사람이 본다.

사용: python cq_check.py --graph <graph_export 출력 폴더> --out <폴더> [--key <정답표 CSV>]
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from _paths import ROOT, consts

KEY = ROOT / "fact_check" / "answer_key_draft.csv"
# 정답표의 사건 이름 → 그래프 사건의 침해 조직(`breached_org`). 금융권은 은행별 사건과 조직 미상 캠페인 사건을 모두 본다.
INCIDENT_ORGS = {"레벨인피니트": ["레벨인피니트"], "SK텔레콤": ["SK텔레콤"], "쿠팡": ["쿠팡"],
                 "2026 금융권": ["신한은행", "KB국민은행", "하나은행", "unknown-org"]}
# 정답표 행 하나가 은행 한 곳이나 캠페인처럼 사건 묶음의 일부만 묻는 경우의 범위(행 단위로 INCIDENT_ORGS를 덮어쓴다).
# 범위가 없으면 같은 칸의 다른 은행 항목이 섞여 '확정된 답이 없어야 한다'가 잘못 걸린다.
ROW_SCOPE = {"AK-F04": ["unknown-org"], "AK-F05": ["KB국민은행", "하나은행"], "AK-F06": ["신한은행"], "AK-F07": ["신한은행"],
             "AK-F08": ["신한은행"], "AK-F09": ["하나은행"], "AK-F10": ["신한은행"]}
SLOT_OF = {"a": "a_vulnerability", "b": "b_weakness_or_failure", "c": "c_technique"}
CONTEXT_OF = {"ref": ["actor_origin", "attribution", "account_owner_origin"], "asset": ["affected_asset"]}


def slot_relations(slot: str) -> list[str]:
    """정답표의 칸 이름(a, b, c, ref, asset)에 해당하는 관계 목록."""
    if slot in SLOT_OF:
        return list(consts.ANSWER_SLOTS[SLOT_OF[slot]])
    return [r for f in CONTEXT_OF[slot] for r in consts.CONTEXT_FIELDS[f]]


# ── Cypher ────────────────────────────────────────────────────────────────
def cypher_for(slot: str) -> str:
    rels = "|".join(slot_relations(slot))
    q = [f"// 칸 {slot}: {rels}",
         f"MATCH (i:Incident)-[r:{rels}]->(t)",
         "RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,",
         "       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type",
         "ORDER BY org, relation, target;"]
    if slot == "c":
        q += ["", "// 칸 c의 기법 매핑: 서술형 행동 → ATT&CK 기법 (사람이 확인한 것은 counted=true)",
              "MATCH (i:Incident)-[:USED_BEHAVIOR]->(b)-[m:MAPPED_TO_TECHNIQUE]->(t:Technique)",
              "RETURN i.node_id AS incident, i.breached_org AS org, 'MAPPED_TO_TECHNIQUE' AS relation, t.node_id AS target_id, t.name AS target,",
              "       m.assertion_status AS status, b.name AS behavior, m.counted AS counted",
              "ORDER BY org, target;"]
    return "\n".join(q)


def cypher_file() -> str:
    parts = ["// 이 파일은 cq_check.py가 만들었다. 그래프를 적재한 뒤 Neo4j에서 질의마다 실행하고 행 수를 cq_report.md와 비교한다."]
    for slot in ("a", "b", "c", "ref", "asset"):
        parts.append("\n" + cypher_for(slot))
    return "\n".join(parts) + "\n"


# ── 내보낸 그래프 읽기와 같은 질의를 파이썬으로 ────────────────────────────────
def load_graph(graph_dir: Path) -> tuple[dict, list]:
    nodes, edges = {}, []
    for p in sorted(Path(graph_dir).glob("nodes_*.csv")):
        for r in csv.DictReader(open(p, encoding="utf-8", newline="")):
            r["label"] = p.stem.removeprefix("nodes_")
            nodes[r["node_id"]] = r
    for p in sorted(Path(graph_dir).glob("edges_*.csv")):
        edges += list(csv.DictReader(open(p, encoding="utf-8", newline="")))
    return nodes, edges


def run_cq(nodes: dict, edges: list, slot: str) -> list[dict]:
    """`cypher_for(slot)`과 같은 질의를 내보낸 그래프에서 돌린다. 반환 행: incident, org, relation, target_id, target, status, doc, source_type(+기법 매핑은 behavior, counted)."""
    rels = set(slot_relations(slot))
    out = []
    for e in edges:
        s, t = nodes.get(e["source_id"]), nodes.get(e["target_id"])
        if s and t and s["label"] == "Incident" and e["relation"] in rels:
            out.append({"incident": s["node_id"], "org": s.get("breached_org", ""), "relation": e["relation"], "target_id": t["node_id"], "target": t["name"],
                        "status": e["assertion_status"], "doc": e["doc_id"], "source_type": e["source_type"], "behavior": "", "counted": ""})
    if slot == "c":
        beh = defaultdict(list)                     # 사건 → 행동 노드
        for e in edges:
            if e["relation"] == "USED_BEHAVIOR" and nodes.get(e["source_id"], {}).get("label") == "Incident":
                beh[e["target_id"]].append(e["source_id"])
        for e in edges:
            t = nodes.get(e["target_id"])
            if e["relation"] == "MAPPED_TO_TECHNIQUE" and t and t["label"] == "Technique":
                for inc in beh.get(e["source_id"], []):
                    out.append({"incident": inc, "org": nodes[inc].get("breached_org", ""), "relation": "MAPPED_TO_TECHNIQUE", "target_id": t["node_id"],
                                "target": t["name"], "status": e["assertion_status"], "doc": e["doc_id"], "source_type": "",
                                "behavior": nodes[e["source_id"]]["name"], "counted": e["counted"]})
    return sorted(out, key=lambda r: (r["org"], r["relation"], r["target"]))


# ── 정답표 대조 ───────────────────────────────────────────────────────────
MAX_CWE_DEPTH = 2          # 상위 항목은 두 단계까지만 같다고 본다. 더 올라가면 CWE-284 같은 아주 넓은 항목에 닿아 무엇이든 맞게 된다
BROAD_USAGE = ("Discouraged", "Prohibited")


def _ancestors(cwe_id: str, cwe: dict, max_depth: int = MAX_CWE_DEPTH) -> set[str]:
    """CWE 번호의 상위 항목 집합. 가까운 상위(한 단계)는 모두, 두 단계 위는 MITRE가 매핑에 권하지 않는(Discouraged, Prohibited) 넓은 항목이면 뺀다.
    너비 우선으로 단계를 센다."""
    w = cwe.get("weaknesses", {})
    seen, frontier, out = {cwe_id.replace("CWE-", "")}, [cwe_id.replace("CWE-", "")], set()
    for depth in range(1, max_depth + 1):
        nxt = []
        for c in frontier:
            for p in w.get(c, {}).get("parents", []):
                if p in seen:
                    continue
                seen.add(p)
                nxt.append(p)
                if depth == 1 or w.get(p, {}).get("usage") not in BROAD_USAGE:
                    out.add(f"CWE-{p}")
        frontier = nxt
    return out


CONFIRMED = ("confirmed", "human_confirmed")


def check_ids(ids: list[str], all_rows: dict, cwe: dict) -> list[dict]:
    """정답표의 표준 번호가 그래프에 있는지. 반환: 번호마다 {id, hit(설명 또는 None), confirmed(확정된 항목이 있는가)}.
    all_rows는 사건 묶음 전체의 모든 칸 결과(칸 이름 → 행 목록)."""
    out = []
    flat = [r for rs in all_rows.values() for r in rs]
    for i in (x.strip() for x in ids):
        if not i:
            continue
        hits = []
        if i.startswith("CWE-"):
            acc = {i} | _ancestors(i, cwe)
            for r in flat:
                if r["relation"] == "EXPLOITED_WEAKNESS" and r["target_id"].split(":", 1)[1] == i:
                    hits.append(("EXPLOITED_WEAKNESS", r))
                elif r["relation"] == "HAS_ROOT_CAUSE":
                    rc = r["target_id"].split(":", 1)[1]
                    if acc & set(consts.ROOT_CAUSE_CWE_MAP.get(rc, {}).get("cwe_verified", [])):
                        hits.append((f"RootCause {rc}(대응표의 CWE와 같거나 {MAX_CWE_DEPTH}단계 이내 상위)", r))
        elif i.startswith("T"):
            hits = [(r["relation"], r) for r in flat if r["target_id"] == f"Technique:{i}" and r["relation"] in ("USED_TECHNIQUE", "MAPPED_TO_TECHNIQUE")]
        else:
            hits = [(r["relation"], r) for r in flat if r["target_id"].split(":", 1)[-1] == i or r["target"] == i]
        conf = any(r["status"] in CONFIRMED for _, r in hits)
        desc = None
        if hits:
            how, r = hits[0]
            desc = f"{how}({r['status']}{', 확인됨' if r.get('counted') == 'true' else ''})" + (f" 외 {len(hits) - 1}건" if len(hits) > 1 else "")
        out.append({"id": i, "hit": desc, "confirmed": conf})
    return out


def compare(key_rows: list[dict], nodes: dict, edges: list, cwe: dict) -> list[dict]:
    results = {s: run_cq(nodes, edges, s) for s in ("a", "b", "c", "ref", "asset")}
    out = []
    for k in key_rows:
        orgs = set(ROW_SCOPE.get(k["answer_id"]) or INCIDENT_ORGS.get(k["incident"], [k["incident"]]))
        mine = {s: [r for r in rs if r["org"] in orgs] for s, rs in results.items()}
        rows = mine[k["slot"]]
        # 확정 구분: 같은 답을 여러 문서가 말하면 가장 강한 것
        statuses = {r["status"] for r in rows}
        best = min(statuses, key=lambda x: consts.ASSERTION_RANK.get(x, 99)) if statuses else ""
        state, exp = k["slot_state"], k["assertion_status"]
        has_confirmed = bool(statuses & set(CONFIRMED))
        has_claim = bool(statuses & {"claimed", "inferred"})        # AI가 제안한 기법(ai_suggested)은 출처의 주장이 아니다
        ids = check_ids((k.get("standard_candidates") or "").split(";"), mine, cwe) if (k.get("standard_candidates") or "").strip() else []
        if state == "answered":
            state_ok = bool(rows)
        else:
            state_ok = not has_confirmed                           # 확정된 답이 없어야 한다(주장이나 추정만 있는 것은 괜찮다)
        if not state_ok:
            verdict = "불일치(칸 상태)"
        elif any(not x["hit"] for x in ids):
            verdict = "불일치(표준 번호)"
        elif state == "answered" and exp == "confirmed" and not (all(x["confirmed"] for x in ids) if ids else has_confirmed):
            verdict = "확정 구분 다름(그래프에 확정이 없음)"
        elif state == "answered" and exp == "claimed" and not has_claim:
            verdict = "주장 항목이 그래프에 없음"
        elif ids:
            verdict = "일치(번호 확인됨)"
        elif state != "answered":
            verdict = "일치(확정된 답 없음)"
        else:
            verdict = "상태 일치, 내용과 확정 구분은 사람 확인"
        items = "; ".join(f"{r['relation']}→{(r['behavior'] + ' ⇒ ') if r['behavior'] else ''}{r['target']}[{r['status']}]({r['doc']})" for r in rows[:6])
        out.append({"answer_id": k["answer_id"], "incident": k["incident"], "slot": k["slot"], "expected_state": state, "expected_status": exp,
                    "answer": k["answer"], "standard_candidates": k.get("standard_candidates", ""), "graph_rows": len(rows), "graph_best_status": best,
                    "graph_items": items + (f" …외 {len(rows) - 6}건" if len(rows) > 6 else ""), "id_check": " | ".join(f"{x['id']}: {x['hit'] or '없음'}" for x in ids), "verdict": verdict})
    return out


COLS = ["answer_id", "incident", "slot", "expected_state", "expected_status", "answer", "standard_candidates", "graph_rows", "graph_best_status",
        "graph_items", "id_check", "verdict"]


def summary(results: list[dict]) -> dict:
    from collections import Counter
    c = Counter(r["verdict"] for r in results)
    ans = [r for r in results if r["expected_state"] == "answered"]
    ids = [r for r in results if r["id_check"]]
    return {"rows": len(results), "verdicts": dict(c),
            "answered_rows_with_graph_answer": f"{sum(1 for r in ans if r['graph_rows'])}/{len(ans)}",
            "rows_with_ids_all_found": f"{sum(1 for r in ids if not any(x.endswith('없음') for x in r['id_check'].split(' | ')))}/{len(ids)}"}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", type=Path, required=True, help="graph_export.py의 출력 폴더")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--key", type=Path, default=KEY)
    a = ap.parse_args()
    nodes, edges = load_graph(a.graph)
    cwe = json.load(open(ROOT / "data" / "cwe_catalog.json", encoding="utf-8"))
    key_rows = list(csv.DictReader(open(a.key, encoding="utf-8-sig", newline="")))
    res = compare(key_rows, nodes, edges, cwe)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "cq.cypher").write_text(cypher_file(), encoding="utf-8")
    with open(a.out / "cq_vs_answer_key.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\r\n")
        w.writeheader()
        w.writerows(res)
    counts = {s: len(run_cq(nodes, edges, s)) for s in ("a", "b", "c", "ref", "asset")}
    s = summary(res)
    lines = ["# 역량 질문 대 정답표 대조", "", f"정답표 {s['rows']}행. 그래프: 노드 {len(nodes)}개, 관계 {len(edges)}개.", "",
             "## 결과", ""] + [f"- {k}: {v}" for k, v in sorted(s["verdicts"].items())] + [
             "", f"- 정답이 있는(`answered`) 행 중 그래프에도 답이 있는 행: {s['answered_rows_with_graph_answer']}",
             f"- 표준 번호가 적힌 행 중 번호가 모두 그래프에 있는 행: {s['rows_with_ids_all_found']}", "",
             "## Neo4j에서 `cq.cypher`를 실행했을 때 나와야 하는 행 수(칸 c는 질의 두 개의 합)", ""] + [f"- 칸 {k}: {v}행" for k, v in counts.items()]
    (a.out / "cq_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(s, ensure_ascii=False))


if __name__ == "__main__":
    main()
