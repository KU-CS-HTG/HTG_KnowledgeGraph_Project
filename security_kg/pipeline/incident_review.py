"""사건 확인 도구: 자동으로 합치지 못한 사건 묶음을 사람이 판정하고, 그 결정을 사건 해소에 반영한다.

`incident_resolution.resolve`는 조직, 시기, 공유 신호가 모두 맞을 때만 합치고(정밀도 우선) 나머지는 확인 대기열로 보낸다.
CVE나 악성코드 이름이 없는 사건(쿠팡, 레벨인피니트)은 같은 사건이어도 갈라지므로 사람이 한 번 판정해야 한다.

흐름: entity_linking.py가 `incident_review.csv`를 만든다 → 사람이 `judge`를 채운다
      → `python incident_review.py --sheet incident_review.csv --by 이름` → `data/incident_decisions.json` → entity_linking.py를 다시 실행한다.

표의 두 종류(`kind`):
  pair         사건 묶음 두 개. judge: `같음`(한 사건으로 합친다), `다름`(합치지 않고 다시 묻지 않는다), `판단 불가`(메모 필요)
  unknown_org  침해 조직을 밝히지 않은 문서의 사건(예: 보안 업체 보고서). `candidates`의 사건들과 비교한다.
               judge: `같음`(`judge_target`에 후보 사건 ID 하나. 나머지 후보와는 다르다고 함께 기록됨), `다름`(후보 모두와 다름), `판단 불가`(메모 필요)

결정은 사건 ID가 아니라 **언급 키**(`<문서>#<사건 이름>`)로 저장한다. 사건 ID는 실행마다 달라질 수 있기 때문이다.
이 스크립트는 판정하지 않는다. 사람이 내린 판정을 검사하고 옮길 뿐이다.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
from pathlib import Path

from _paths import ROOT  # noqa: I001  (먼저 불러와야 상위 폴더의 모듈을 찾는다)

import incident_resolution as ir  # noqa: E402

PATH = ROOT / "data" / "incident_decisions.json"
JUDGE = ("같음", "다름", "판단 불가")
COLS = ["행", "kind", "incident_a", "incident_b", "org_a", "org_b", "names_a", "names_b", "docs_a", "docs_b", "dates_a", "dates_b",
        "reasons", "members_a", "members_b", "candidates", "judge", "judge_target", "judge_note"]


def empty() -> dict:
    return {"pairs": [], "history": []}


def load(path: Path | None = None) -> dict:
    p = Path(path or PATH)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else empty()


def save(d: dict, path: Path | None = None) -> None:
    p = Path(path or PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _info(inc: dict, by_id: dict) -> dict:
    ms = [by_id[m] for m in inc["mention_ids"]]
    dates = sorted({m.get("headline_date") for m in ms if m.get("headline_date")})
    return {"incident": inc["incident_id"], "org": inc["breached_org"], "names": " / ".join(sorted({m["name"] for m in ms})),
            "docs": ", ".join(inc["doc_ids"]), "dates": " ~ ".join([dates[0], dates[-1]]) if len(dates) > 1 else (dates[0] if dates else ""),
            "members": ";".join(sorted(ir.mention_key(m) for m in ms))}


def build_rows(res: dict, mentions: list[dict]) -> list[dict]:
    """사건 해소 결과의 확인 대기열을 판정표로 바꾼다. 조직 미상 사건은 쌍마다 묻지 않고 한 줄로 모은다."""
    by_id = {m["mention_id"]: m for m in mentions}
    incs = {i["incident_id"]: _info(i, by_id) for i in res["incidents"]}
    rows, unknown = [], {}
    for q in res["review_queue"]:
        a, b = incs[q["incident_a"]], incs[q["incident_b"]]
        if "missing_breached_org" in q["reasons"]:
            u, n = (a, b) if a["org"] == "unknown-org" else (b, a)
            unknown.setdefault(u["incident"], {"u": u, "cands": []})["cands"].append(n)
            continue
        rows.append({"kind": "pair", "incident_a": a["incident"], "incident_b": b["incident"], "org_a": a["org"], "org_b": b["org"],
                     "names_a": a["names"], "names_b": b["names"], "docs_a": a["docs"], "docs_b": b["docs"], "dates_a": a["dates"],
                     "dates_b": b["dates"], "reasons": "; ".join(q["reasons"]), "members_a": a["members"], "members_b": b["members"], "candidates": ""})
    for u in unknown.values():
        a = u["u"]
        rows.append({"kind": "unknown_org", "incident_a": a["incident"], "incident_b": "", "org_a": "(미상)", "org_b": "", "names_a": a["names"],
                     "names_b": "", "docs_a": a["docs"], "docs_b": "", "dates_a": a["dates"], "dates_b": "", "reasons": "missing_breached_org",
                     "members_a": a["members"], "members_b": "",
                     "candidates": json.dumps([{"incident_id": c["incident"], "org": c["org"], "names": c["names"], "docs": c["docs"],
                                                "dates": c["dates"], "members": c["members"]} for c in u["cands"]], ensure_ascii=False)})
    return [{"행": i, **r} for i, r in enumerate(rows, 2)]


def has_judgments(path: Path) -> bool:
    if not Path(path).exists():
        return False
    with open(path, encoding="utf-8-sig", newline="") as f:
        return any((r.get("judge") or "").strip() for r in csv.DictReader(f))


def write_sheet(rows: list[dict], path: Path, force: bool = False) -> None:
    if not force and has_judgments(path):
        raise FileExistsError(f"{path}에 사람이 판정한 내용이 있어 덮어쓰지 않았음. 먼저 incident_review.py로 반영하거나 --force로만 덮어씀")
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\r\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in COLS})


def read_sheet(path: Path) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _members(cell: str) -> list[str]:
    return [x for x in (cell or "").split(";") if x]


def record(d: dict, a: str, b: str, decision: str, by: str, at: str, note: str, via: str) -> bool:
    """언급 쌍 하나의 결정을 기록한다. 같은 쌍의 이전 결정과 다르면 이전 결정은 history에 남긴다. 바뀐 것이 있으면 True."""
    key = frozenset((a, b))
    old = next((p for p in d["pairs"] if frozenset((p["a"], p["b"])) == key), None)
    if old and old["decision"] == decision:
        return False
    if old:
        d["history"].append({"replaced": old, "by": by, "at": at})
        d["pairs"].remove(old)
    d["pairs"].append({"a": min(a, b), "b": max(a, b), "decision": decision, "by": by, "at": at, "note": note, "via": via})
    return True


def apply_sheet(rows: list[dict], decisions: dict, by: str, today: str | None = None) -> dict:
    today = today or dt.date.today().isoformat()
    rep = {"applied": [], "unchanged": [], "pending": [], "problems": [], "pairs_recorded": 0}
    for r in rows:
        n, judge, kind = r.get("행", "?"), (r.get("judge") or "").strip(), (r.get("kind") or "").strip()
        note = (r.get("judge_note") or "").strip()
        if not judge:
            rep["pending"].append(n)
            continue
        if judge not in JUDGE:
            rep["problems"].append(f"행 {n}: 인식하지 못한 판정 값 '{judge}' (같음, 다름, 판단 불가 중 하나)")
            continue
        if kind not in ("pair", "unknown_org"):
            rep["problems"].append(f"행 {n}: kind가 올바르지 않음 '{kind}'")
            continue
        if judge == "판단 불가":
            if not note:
                rep["problems"].append(f"행 {n}: '판단 불가'는 judge_note에 이유가 필요함")
            else:
                rep["pending"].append(n)
            continue
        ma = _members(r.get("members_a"))
        if not ma:
            rep["problems"].append(f"행 {n}: members_a가 비어 있음(표를 고치지 않았는지 확인)")
            continue
        if kind == "pair":
            if (r.get("judge_target") or "").strip():
                rep["problems"].append(f"행 {n}: pair 행은 judge_target을 쓰지 않음")
                continue
            targets = [(_members(r.get("members_b")), f"{r.get('incident_a')} | {r.get('incident_b')}")]
            if not targets[0][0]:
                rep["problems"].append(f"행 {n}: members_b가 비어 있음")
                continue
            decision = "same" if judge == "같음" else "different"
        else:
            try:
                cands = json.loads(r.get("candidates") or "[]")
            except ValueError:
                rep["problems"].append(f"행 {n}: candidates를 읽을 수 없음(표를 고치지 않았는지 확인)")
                continue
            by_id = {c["incident_id"]: c for c in cands}
            if judge == "같음":
                t = (r.get("judge_target") or "").strip()
                if t not in by_id:
                    rep["problems"].append(f"행 {n}: '같음'은 judge_target에 후보 사건 ID 하나가 필요함(후보: {', '.join(by_id) or '없음'})")
                    continue
                targets = [(_members(by_id[t]["members"]), f"{r.get('incident_a')} | {t}")]
                decision = "same"
                # 한 사건은 서로 다른 두 사건과 같을 수 없으므로, 하나를 골랐으면 나머지 후보와는 다르다고 함께 기록한다
                others = [(_members(c["members"]), f"{r.get('incident_a')} | {c['incident_id']}") for c in cands if c["incident_id"] != t]
            else:
                targets = [(_members(c["members"]), f"{r.get('incident_a')} | {c['incident_id']}") for c in cands]
                decision = "different"
        changed = False
        if kind == "unknown_org" and judge == "같음":
            for tm, via in others:
                for x in ma:
                    for y in tm:
                        changed |= record(decisions, x, y, "different", by, today, note, via)
                        rep["pairs_recorded"] += 1
        for tm, via in targets:
            for x in ma:
                for y in tm:
                    if x == y:
                        rep["problems"].append(f"행 {n}: 같은 언급({x})이 양쪽에 있음")
                        continue
                    changed |= record(decisions, x, y, decision, by, today, note, via)
                    rep["pairs_recorded"] += 1
        rep["applied" if changed else "unchanged"].append(n)
    return rep


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sheet", type=Path, required=True)
    ap.add_argument("--by", required=True)
    ap.add_argument("--decisions", type=Path, default=PATH)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    d = load(a.decisions)
    rep = apply_sheet(read_sheet(a.sheet), d, a.by)
    if not a.dry_run and not rep["problems"]:
        save(d, a.decisions)
    print(json.dumps({**rep, "saved": not a.dry_run and not rep["problems"]}, ensure_ascii=False, indent=1))
    if rep["problems"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
