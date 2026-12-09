"""수치 정답표(`fact_check/measurement_answer_key.csv`)와 그래프의 수치 노드를 대조한다(수치 평가 A안, 2026-12-09).

입력: graph_export.py의 출력 폴더(`nodes_Measurement.csv`, `edges_HAS_MEASUREMENT.csv`, `nodes_Incident.csv`)와
      entity_linking.py의 출력 폴더(사건 밖 수치를 읽기 위해서만 쓴다).
행마다 보는 것(이 도구는 판정하지 않고 어긋난 곳을 보여 준다. 그래프와 정답표 중 어느 쪽이 틀렸는지는 사람이 본다):
  1. 같은 지표(metric)에서 정답 값이 있는가(눈금 안의 차이는 같은 값으로 본다: 원문이 '3,367만'이면 눈금이 1만이라 33,673,817과 같은 값)
  2. 있다면 집단(group)과 기준(basis)이 맞는가(정답표가 비워 둔 항목은 보지 않는다)
  3. 가장 강한 확정 구분(confirmed > claimed)이 정답표와 같은가
판정 값:
  일치 | 확정 구분 다름 | 집단·기준 다름 | 값이 다름 | 없음
사용: python pipeline/measurement_check.py --graph <graph 폴더> --linked <linked 폴더> --out <폴더>
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

from _paths import ROOT, consts  # noqa: F401
import measurements as M  # noqa: E402

KEY = ROOT / "fact_check" / "measurement_answer_key.csv"
OUT_OF_INCIDENT = "(사건 밖)"
RANK = {"confirmed": 0, "claimed": 1, "inferred": 2}
VERDICTS = ["일치", "확정 구분 다름", "집단·기준 다름", "값이 다름", "없음"]


def _read(path) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def candidates_by_org(graph: Path, linked: Path | None) -> dict[str, list[dict]]:
    """침해 조직 이름 → 그 조직 사건에 붙은 수치 목록. 사건 밖 수치는 `(사건 밖)`."""
    inc_org = {n["node_id"]: n.get("breached_org", "") for n in _read(graph / "nodes_Incident.csv")}
    meas = {n["node_id"]: n for n in _read(graph / "nodes_Measurement.csv")}
    out: dict[str, list[dict]] = {}
    for e in _read(graph / "edges_HAS_MEASUREMENT.csv"):
        m = meas.get(e["target_id"])
        if m is None:
            continue
        out.setdefault(inc_org.get(e["source_id"], ""), []).append({**m, "status": e["assertion_status"], "doc": e["doc_id"],
                                                                   "source_type": e["source_type"], "graph_review": m.get("review", "")})
    if linked is not None:
        for p in sorted(linked.glob("*.json")):
            d = json.loads(p.read_text(encoding="utf-8"))
            for m in d.get("measurements", []) if isinstance(d, dict) else []:
                if not m.get("incident_id") and not (m.get("incident") or "").strip() and (m.get("scope") or "").strip():
                    out.setdefault(OUT_OF_INCIDENT, []).append({**{k: ("" if m.get(k) is None else str(m.get(k))) for k in
                                                                   ("metric", "value", "unit_kind", "currency", "qualifier", "group", "basis", "raw")},
                                                                "status": m.get("assertion_status", ""), "doc": d.get("doc_id", p.stem),
                                                                "source_type": d.get("source_type", ""), "graph_review": ";".join(m.get("review", []) or [])})
    return out


def _step(expected: float, qualifier: str) -> float:
    if qualifier != "approx":
        return 1.0
    n, z = int(round(expected)), 0
    while n and n % 10 == 0:
        n //= 10
        z += 1
    return float(10 ** z)


def value_matches(expected: float, qualifier: str, m: dict) -> bool:
    v = _num(m.get("value"))
    if v is None:
        return False
    if v == expected:
        return True
    step = max(_step(expected, qualifier), M.resolution(m.get("raw", "")))
    return step > 1.0 and abs(v - expected) <= step / 2


def _show(m: dict) -> str:
    extra = f" 집단={m['group']}" if m.get("group") else ""
    extra += f" 기준={m['basis']}" if m.get("basis") else ""
    flag = f" [사람 확인: {m['graph_review']}]" if m.get("graph_review") else ""
    return f"{m['raw']} ({m['status']}, {m['doc']}){extra}{flag}"


def compare(key_rows: list[dict], cands: dict[str, list[dict]]) -> list[dict]:
    out = []
    for k in key_rows:
        e = float(k["value"])
        pool = [m for m in cands.get(k["incident"], []) if m["metric"] == k["metric"]
                and (not k["unit_kind"] or m.get("unit_kind") == k["unit_kind"]) and (not k["currency"] or m.get("currency") == k["currency"])]
        hits = [m for m in pool if value_matches(e, k["qualifier"], m)]
        full = [m for m in hits if (not k["group"] or m.get("group") == k["group"]) and (not k["basis"] or m.get("basis") == k["basis"])]
        if full:
            best = min((m["status"] for m in full), key=lambda s: RANK.get(s, 9))
            verdict = "일치" if best == k["expected_status"] else "확정 구분 다름"
            shown, best_status = full, best
        elif hits:
            verdict, shown, best_status = "집단·기준 다름", hits, ""
        elif pool:
            verdict, shown, best_status = "값이 다름", pool, ""
        else:
            verdict, shown, best_status = "없음", [], ""
        out.append({"answer_id": k["answer_id"], "incident": k["incident"], "metric": k["metric"], "group": k["group"], "basis": k["basis"],
                    "expected_value": k["value"], "qualifier": k["qualifier"], "expected_status": k["expected_status"], "verdict": verdict,
                    "graph_best_status": best_status, "graph_rows": " ; ".join(_show(m) for m in shown), "note": k["note"]})
    return out


def render(rows: list[dict], n_nodes: int) -> str:
    c = Counter(r["verdict"] for r in rows)
    lines = ["# 수치 정답표 대 그래프 대조", "", f"정답표 {len(rows)}행. 그래프의 수치 노드 {n_nodes}개.", "", "## 결과", ""]
    lines += [f"- {v}: {c.get(v, 0)}" for v in VERDICTS]
    lines += ["", "이 표는 판정하지 않는다. 어긋난 행이 그래프의 오류인지 정답표의 오류인지는 사람이 본다.", ""]
    for v in VERDICTS[1:]:
        sel = [r for r in rows if r["verdict"] == v]
        if sel:
            lines += [f"## {v} ({len(sel)}행)", ""]
            for r in sel:
                lines.append(f"- {r['answer_id']} {r['incident']} {r['metric']} {r['group'] or '-'}/{r['basis'] or '-'}: 정답 {float(r['expected_value']):,.0f}"
                             f" ({r['qualifier']}, {r['expected_status']}) → 그래프: {r['graph_rows'] or '(없음)'}")
            lines.append("")
    return "\n".join(lines) + "\n"


COLS = ["answer_id", "incident", "metric", "group", "basis", "expected_value", "qualifier", "expected_status", "verdict", "graph_best_status", "graph_rows", "note"]


def self_test():
    rec = lambda **kw: {"metric": "affected_people", "value": "99", "raw": "99명", "unit_kind": "people", "currency": "", "group": "고객", "basis": "total",
                        "status": "confirmed", "doc": "D1", "source_type": "affected_organization", "graph_review": "", **kw}
    key = lambda **kw: {"answer_id": "A", "incident": "X", "metric": "affected_people", "group": "고객", "basis": "total", "unit_kind": "people", "currency": "",
                        "value": "99", "qualifier": "exact", "expected_status": "confirmed", "fact_rows": "F1", "note": "", **kw}
    v = lambda k, ms: compare([k], {"X": ms})[0]["verdict"]
    assert v(key(), [rec()]) == "일치"
    assert v(key(), [rec(status="claimed")]) == "확정 구분 다름"
    assert v(key(), [rec(status="claimed"), rec()]) == "일치"                       # 가장 강한 것을 본다
    assert v(key(), [rec(group="임직원")]) == "집단·기준 다름"
    assert v(key(), [rec(basis="increment")]) == "집단·기준 다름"
    assert v(key(group="", basis=""), [rec(group="임직원", basis="increment")]) == "일치"       # 비워 둔 항목은 보지 않는다
    assert v(key(), [rec(value="119", raw="119명")]) == "값이 다름"
    assert v(key(), []) == "없음" and v(key(), [rec(metric="affected_records", unit_kind="records")]) == "없음"
    # 눈금 안의 차이: 원문이 만 단위로 반올림한 값은 정확한 값과 같은 값
    assert v(key(value="33673817", group=""), [rec(value="33670000", raw="3,367만 건", group="", basis="total")]) == "일치"
    assert value_matches(33673817, "exact", {"value": "33670000", "raw": "3,367만 건"})
    assert not value_matches(33673817, "exact", {"value": "33000000", "raw": "3,300만 건"})
    assert value_matches(26960000, "approx", {"value": "26957749", "raw": "26,957,749件"})        # 약 2,696만 ↔ 정확한 값
    assert not value_matches(26960000, "approx", {"value": "26900000", "raw": "26,900,000"})
    assert _step(25000, "approx") == 1000.0 and _step(99, "exact") == 1.0
    assert "집단=고객" in _show(rec())
    print("자체 시험 통과")


def main():
    import sys
    if "--self-test" in sys.argv:
        return self_test()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", type=Path, required=True)
    ap.add_argument("--linked", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--key", type=Path, default=KEY)
    a = ap.parse_args()
    key_rows = _read(a.key)
    cands = candidates_by_org(a.graph, a.linked)
    rows = compare(key_rows, cands)
    a.out.mkdir(parents=True, exist_ok=True)
    with open(a.out / "measurement_vs_answer_key.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\r\n")
        w.writeheader()
        w.writerows([{c: r[c] for c in COLS} for r in rows])
    n = len(_read(a.graph / "nodes_Measurement.csv"))
    (a.out / "measurement_check_report.md").write_text(render(rows, n), encoding="utf-8")
    print(json.dumps({"rows": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows))}, ensure_ascii=False))


if __name__ == "__main__":
    main()
