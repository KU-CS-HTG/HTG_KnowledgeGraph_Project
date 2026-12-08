"""수치 집단 이름 정규화(결정 2026-12-08, A안).

문서마다 같은 집단을 다르게 부른다(예: 'IMSI 기준'과 '휴대전화번호·IMSI 기준'). 비교는 집단 이름이 정확히 같을 때만 하므로,
이름이 갈리면 같은 숫자도 서로 비교되지 않는다. 그래서 사람이 확정한 집단 목록(`data/measurement_groups.json`)을 두고
  - 목록의 대표 이름이나 별칭과 같으면(공백·대소문자 무시) 대표 이름으로 바꾼다. 원래 표기는 `group_raw`에 남긴다.
  - 목록에 없는 이름은 그대로 두고 review 사유 `unknown_group`을 붙인다(비교를 막지는 않는다. 사람이 보고 목록에 올린다).
이 모듈은 판정하지 않는다. 사람이 내린 판정을 검사해 목록에 옮길 뿐이다.

검토표 판정(judge): 새 집단(이 이름을 대표 이름으로 등록) / 연결(대표 이름 `judge_target`의 별칭으로 등록) / 판단 불가(기록하지 않고 대기)

사용: python measurement_groups.py --extracted <폴더> --out <검토표.csv>     목록에 없는 집단을 모아 검토표를 만든다
      python measurement_groups.py --sheet <검토표.csv> --by Taegyu [--dry-run]   판정을 목록에 반영한다
      python measurement_groups.py --self-test
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PATH = ROOT / "data" / "measurement_groups.json"
SHEET_COLUMNS = ["행", "group", "개수", "docs", "metrics", "examples", "judge", "judge_target", "judge_note"]
JUDGE_VALUES = ["새 집단", "연결", "판단 불가"]
NONBLOCKING_REVIEWS = ("unknown_group",)       # 사람 확인이 필요하지만 비교는 막지 않는 사유
DESCRIPTION = ("수치 집단 이름의 확정 목록. 사람이 한 판정이므로 추적 대상인 data/에 둔다. 대표 이름(키)과 별칭만 같은 집단으로 본다. "
               "목록에 없는 이름은 비교는 하되 unknown_group으로 사람 확인을 요청한다.")


def key(name: str) -> str:
    return re.sub(r"\s+", "", name or "").lower()


def load(path: Path = PATH) -> dict:
    if not Path(path).exists():
        return {"_설명": DESCRIPTION, "groups": {}}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save(reg: dict, path: Path = PATH) -> None:
    reg["_설명"] = DESCRIPTION
    Path(path).write_text(json.dumps(reg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def lookup(reg: dict) -> dict:
    """공백·대소문자를 무시한 이름 → 대표 이름."""
    m = {}
    for canon, v in reg.get("groups", {}).items():
        for n in [canon] + list(v.get("aliases", [])):
            m[key(n)] = canon
    return m


def validate(reg: dict) -> list[str]:
    problems, seen = [], {}
    for canon, v in reg.get("groups", {}).items():
        if not v.get("reviewed_by") or not v.get("reviewed_at"):
            problems.append(f"{canon}: 검토자와 검토일이 없음")
        for n in [canon] + list(v.get("aliases", [])):
            if not key(n):
                problems.append(f"{canon}: 빈 이름")
            elif key(n) in seen and seen[key(n)] != canon:
                problems.append(f"'{n}'이(가) '{seen[key(n)]}'와 '{canon}'에 모두 있음")
            seen.setdefault(key(n), canon)
    return problems


def apply_to_measurement(m: dict, reg: dict) -> dict:
    """수치 기록 하나의 집단 이름을 정규화한다. 이미 정규화된 기록에 다시 적용해도 같은 결과다."""
    raw = m.get("group_raw", m.get("group", "")) or ""
    out = {k: v for k, v in m.items() if k != "group_raw"}
    out["review"] = [r for r in m.get("review", []) if r != "unknown_group"]
    if not raw.strip():
        out["group"] = ""
        return out
    canon = lookup(reg).get(key(raw))
    if canon is None:
        out["group"] = raw.strip()
        out["review"].append("unknown_group")
        return out
    out["group"] = canon
    if canon != raw.strip():
        out["group_raw"] = raw.strip()
    return out


def unknown_rows(docs: list[dict], reg: dict) -> list[dict]:
    """목록에 없는 집단을 이름별로 모아 검토표 행을 만든다."""
    known = lookup(reg)
    agg = defaultdict(lambda: {"n": 0, "docs": [], "metrics": [], "examples": []})
    for d in docs:
        for m in d.get("measurements", []):
            g = (m.get("group_raw", m.get("group", "")) or "").strip()
            if g and key(g) not in known:
                a = agg[g]
                a["n"] += 1
                for field, val in (("docs", d["doc_id"]), ("metrics", m["metric"])):
                    if val not in a[field]:
                        a[field].append(val)
                if len(a["examples"]) < 3:
                    a["examples"].append(f"{d['doc_id']}: {m['raw']}")
    rows = []
    for g, a in sorted(agg.items(), key=lambda kv: (-kv[1]["n"], kv[0])):
        rows.append({"행": len(rows) + 2, "group": g, "개수": a["n"], "docs": "; ".join(a["docs"]), "metrics": "; ".join(a["metrics"]),
                     "examples": " | ".join(a["examples"]), "judge": "", "judge_target": "", "judge_note": ""})
    return rows


def write_sheet(rows: list[dict], path: Path, force: bool = False) -> None:
    p = Path(path)
    if p.exists() and not force:
        with open(p, encoding="utf-8-sig", newline="") as f:
            if any((r.get("judge") or "").strip() for r in csv.DictReader(f)):
                raise FileExistsError(f"{p}에 사람이 판정한 내용이 있어 덮어쓰지 않았음(--force로만 덮어씀)")
    with open(p, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, SHEET_COLUMNS, lineterminator="\r\n")
        w.writeheader()
        w.writerows(rows)


def apply_sheet(rows: list[dict], reg: dict, by: str, today: str | None = None) -> dict:
    """판정된 행을 검사해 목록에 기록한다. 새 집단을 먼저 처리하므로 같은 검토표 안에서 새 집단에 연결해도 된다."""
    today = today or dt.date.today().isoformat()
    rep = {"applied": [], "unchanged": [], "pending": [], "problems": []}
    groups = reg.setdefault("groups", {})
    judged = []
    for r in rows:
        n, judge = r.get("행", "?"), (r.get("judge") or "").strip()
        if not judge:
            rep["pending"].append(n)
        elif judge not in JUDGE_VALUES:
            rep["problems"].append(f"행 {n}: 인식하지 못한 판정 값 '{judge}' ({', '.join(JUDGE_VALUES)} 중 하나)")
        elif judge == "판단 불가":
            if not (r.get("judge_note") or "").strip():
                rep["problems"].append(f"행 {n}: '판단 불가'는 judge_note에 이유가 필요함")
            else:
                rep["pending"].append(n)
        else:
            judged.append(r)
    for r in sorted(judged, key=lambda r: r["judge"] != "새 집단"):
        n, name = r.get("행", "?"), (r.get("group") or "").strip()
        note = (r.get("judge_note") or "").strip()
        known = lookup(reg).get(key(name))
        if r["judge"] == "새 집단":
            if known and known != name:
                rep["problems"].append(f"행 {n}: '{name}'은(는) 이미 '{known}'의 별칭임")
            elif known:
                rep["unchanged"].append(n)
            else:
                groups[name] = {"aliases": [], "reviewed_by": by, "reviewed_at": today, "note": note}
                rep["applied"].append(n)
            continue
        target = (r.get("judge_target") or "").strip()
        canon = lookup(reg).get(key(target))
        if not canon:
            rep["problems"].append(f"행 {n}: judge_target '{target}'이(가) 확정된 대표 이름이 아님(새 집단으로 먼저 등록하거나 이름을 확인)")
        elif known and known != canon:
            rep["problems"].append(f"행 {n}: '{name}'은(는) 이미 '{known}'에 속해 있음")
        elif known == canon:
            rep["unchanged"].append(n)
        else:
            groups[canon]["aliases"].append(name)
            groups[canon].setdefault("note", "")
            rep["applied"].append(n)
    rep["problems"] += validate(reg)
    return rep


def self_test():
    reg = {"groups": {"IMSI 기준": {"aliases": ["휴대전화번호·IMSI 기준"], "reviewed_by": "t", "reviewed_at": "2026-12-08"},
                      "고객": {"aliases": [], "reviewed_by": "t", "reviewed_at": "2026-12-08"}}}
    assert validate(reg) == []
    base = {"group": "휴대전화번호·IMSI 기준", "review": ["no_number"], "metric": "affected_records", "raw": "x"}
    a = apply_to_measurement(base, reg)
    assert a["group"] == "IMSI 기준" and a["group_raw"] == "휴대전화번호·IMSI 기준" and a["review"] == ["no_number"]
    assert apply_to_measurement(a, reg) == a                                   # 다시 적용해도 같다
    assert apply_to_measurement({**base, "group": " imsi기준 "}, reg)["group"] == "IMSI 기준"          # 공백·대소문자 무시
    u = apply_to_measurement({**base, "group": "계정 기준"}, reg)
    assert u["group"] == "계정 기준" and u["review"] == ["no_number", "unknown_group"] and "group_raw" not in u
    assert apply_to_measurement({**base, "group": "계정 기준"}, {"groups": {"계정 기준": {}}})["review"] == ["no_number"]
    assert apply_to_measurement({**base, "group": ""}, reg)["group"] == ""                              # 집단이 없으면 그대로
    # 목록이 비면 모두 unknown_group이고, 판정 후 반영된다
    docs = [{"doc_id": "D1", "measurements": [{**base, "group": "고객", "review": []}, {**base, "group": "고객 ", "review": []},
                                               {**base, "group": "회원", "review": []}, {**base, "group": "", "review": []}]}]
    rows = unknown_rows(docs, {"groups": {}})
    assert [r["group"] for r in rows] == ["고객", "회원"] and rows[0]["개수"] == 2
    rows[0]["judge"] = "새 집단"
    rows[1]["judge"], rows[1]["judge_target"] = "연결", "고객"
    new = {"groups": {}}
    rep = apply_sheet(rows, new, "t", "2026-12-08")
    assert not rep["problems"] and new["groups"]["고객"]["aliases"] == ["회원"] and len(rep["applied"]) == 2
    assert apply_sheet(rows, new, "t", "2026-12-08")["unchanged"]                                       # 다시 적용해도 그대로
    assert unknown_rows(docs, new) == []
    bad = [{"행": "2", "group": "x", "judge": "연결", "judge_target": "없는 집단"}, {"행": "3", "group": "y", "judge": "다름"},
           {"행": "4", "group": "z", "judge": "판단 불가", "judge_note": ""}]
    assert len(apply_sheet(bad, {"groups": {}}, "t")["problems"]) == 3
    assert validate({"groups": {"a": {"aliases": ["b"], "reviewed_by": "t", "reviewed_at": "d"}, "b": {"reviewed_by": "t", "reviewed_at": "d"}}})   # 별칭 충돌
    print("자체 시험 통과")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--extracted", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--sheet", type=Path)
    ap.add_argument("--by")
    ap.add_argument("--registry", type=Path, default=PATH)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    reg = load(a.registry)
    if a.extracted:
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(a.extracted.glob("*.json"))]
        rows = unknown_rows(docs, reg)
        try:
            write_sheet(rows, a.out, a.force)
            print(f"검토표를 만들었습니다: {a.out} ({len(rows)}행)")
        except FileExistsError as e:
            print("검토표를 만들지 않았습니다:", e)
        return
    if a.sheet:
        if not a.by:
            ap.error("--by(판정한 사람)가 필요함")
        with open(a.sheet, encoding="utf-8-sig", newline="") as f:
            rep = apply_sheet(list(csv.DictReader(f)), reg, a.by)
        if not a.dry_run and not rep["problems"]:
            save(reg, a.registry)
        print(json.dumps({**rep, "saved": not a.dry_run and not rep["problems"]}, ensure_ascii=False, indent=1))
        if rep["problems"]:
            raise SystemExit(1)
        return
    ap.error("--extracted와 --out, 또는 --sheet와 --by 중 하나가 필요함")


if __name__ == "__main__":
    main()
