"""개체 연결 검토표(`entity_review.csv`)의 사람 판정을 읽어 결정 파일(`data/link_decisions.json`)에 반영한다.

흐름: entity_linking.py가 `entity_review.csv`를 만든다 → 사람이 `judge`(와 필요하면 `judge_id`, `judge_note`)를 채운다
      → 이 스크립트가 검사해서 `data/link_decisions.json`에 기록한다 → entity_linking.py를 다시 돌리면 결정이 자동 규칙보다 앞서 적용된다.

judge 값:
  연결     → 이 이름을 기존 노드에 잇는다. 대상은 `judge_id`, 비어 있으면 `suggested_id`. 대상 ID가 실제 목록에 있어야 한다
  새 노드  → 새 노드로 확정한다. 문서에서 새 노드를 만들 수 있는 종류만 가능(닫힌 목록인 CVE, CWE, 기법, 전술은 불가)
  제외     → 이 종류의 개체가 아니라서 버린다. `judge_note`에 이유가 있어야 한다
  판단 불가 → 결정을 기록하지 않고 계속 대기. `judge_note`에 이유가 있어야 한다
이 스크립트는 판정하지 않는다. 사람이 내린 판정을 검사하고 옮길 뿐이다.

사용: python link_review.py --sheet entity_review.csv --by Taegyu [--dry-run]
      python link_review.py --self-test        (test_pipeline.py가 시험한다)
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
from collections import Counter
from pathlib import Path

import entity_linking as L
import link_decisions as LD
from _paths import consts

JUDGE = {"연결": "link", "새 노드": "new", "제외": "exclude", "판단 불가": None}
NEEDS_NOTE = {"제외", "판단 불가"}


def read_sheet(path: Path) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def apply_sheet(rows: list[dict], decisions: dict, bb: L.Backbone, by: str, today: str | None = None) -> dict:
    """판정된 행을 검사하고 `decisions`에 기록한다. 문제가 있는 행은 건너뛰고 이유를 돌려준다."""
    today = today or dt.date.today().isoformat()
    report = {"applied": [], "unchanged": [], "pending": [], "problems": [], "counts": Counter()}
    seen = {}
    for r in rows:
        n = r.get("행", "?")
        judge = (r.get("judge") or "").strip()
        etype, inst = (r.get("entity_type") or "").strip(), (r.get("instance") or "").strip()
        if not judge:
            report["pending"].append(n)
            continue
        if judge not in JUDGE:
            report["problems"].append(f"행 {n}: 인식하지 못한 판정 값 '{judge}' (연결, 새 노드, 제외, 판단 불가 중 하나)")
            continue
        report["counts"][judge] += 1
        if etype not in consts.ENTITY_TYPES or not inst:
            report["problems"].append(f"행 {n}: 개체 종류나 이름이 올바르지 않음 ({etype}, {inst})")
            continue
        note = (r.get("judge_note") or "").strip()
        if judge in NEEDS_NOTE and not note:
            report["problems"].append(f"행 {n}: '{judge}'는 judge_note에 이유가 필요함")
            continue
        k = LD.key(etype, inst)
        if k in seen and seen[k][0] != judge:
            report["problems"].append(f"행 {n}: 같은 이름({inst})에 행 {seen[k][1]}과 다른 판정이 있음")
            continue
        seen[k] = (judge, n)
        decision = JUDGE[judge]
        if decision is None:
            report["pending"].append(n)
            continue
        node_id = node_name = ""
        if decision == "link" and etype == "Campaign":                   # 캠페인은 같은 행의 후보 이름 중 하나에만 합칠 수 있다
            target = (r.get("judge_id") or "").strip()
            try:
                names = {LD.norm(c.get("name", "")): c["name"] for c in json.loads(r.get("candidates") or "[]")}
            except ValueError:
                names = {}
            if LD.norm(target) not in names:
                report["problems"].append(f"행 {n}: judge_id에 후보 캠페인 이름 중 하나를 적어야 함 ({', '.join(names.values()) or '후보 없음'})")
                continue
            node_id = node_name = names[LD.norm(target)]
            prev = LD.lookup(decisions, "Campaign", node_id)
            if prev and prev["decision"] == "link":
                report["problems"].append(f"행 {n}: 대상 캠페인 '{node_id}'이(가) 이미 다른 캠페인에 합쳐져 있음")
                continue
            if LD.norm(node_id) == LD.norm(inst):
                report["problems"].append(f"행 {n}: 자기 자신에는 합칠 수 없음")
                continue
            changed = LD.record(decisions, etype, inst, decision, node_id, node_name, by, today, note)
            report["applied" if changed else "unchanged"].append(n)
            continue
        if decision == "link":
            target = (r.get("judge_id") or "").strip() or (r.get("suggested_id") or "").strip()
            ok, info = LD.validate_target(etype, target, bb)
            if not ok:
                report["problems"].append(f"행 {n}: {info}")
                continue
            node_id, node_name = (target.upper() if etype in ("Vulnerability", "Weakness", "Technique", "MalwareFamily", "ThreatActor") else target), info
        elif decision == "new" and not LD.can_be_new(etype):
            report["problems"].append(f"행 {n}: {etype}은(는) 닫힌 목록이라 새 노드로 만들 수 없음. '연결'이나 '제외'를 쓰세요")
            continue
        changed = LD.record(decisions, etype, inst, decision, node_id, node_name, by, today, note)
        report["applied" if changed else "unchanged"].append(n)
    report["counts"] = dict(report["counts"])
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sheet", type=Path, required=True)
    ap.add_argument("--by", required=True, help="판정한 사람(결정 파일에 기록됨)")
    ap.add_argument("--decisions", type=Path, default=LD.PATH)
    ap.add_argument("--dry-run", action="store_true", help="검사만 하고 결정 파일은 바꾸지 않는다")
    a = ap.parse_args()
    bb = L.Backbone.load()
    decisions = LD.load(a.decisions)
    rep = apply_sheet(read_sheet(a.sheet), decisions, bb, a.by)
    if not a.dry_run:
        LD.save(decisions, a.decisions)
    print(json.dumps({**{k: rep[k] for k in ("counts", "applied", "unchanged", "pending")}, "problems": rep["problems"],
                      "saved": not a.dry_run}, ensure_ascii=False, indent=1))
    if rep["problems"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
