"""우리가 직접 등록하는 소프트웨어(악성코드·도구) 목록(`data/local_software.json`).

왜 따로 두는가: MITRE ATT&CK 소프트웨어 목록(`data/attack_catalog.json`)은 `backbone.py`가 내려받아 만든 외부 표준이라
고치면 다시 만들 때 사라지고, 어느 번호가 표준인지 알 수 없게 된다. 문서마다 이름이 다른 같은 악성코드(예: 레벨인피니트 사건의 원격 제어
에이전트 세 이름)는 ATT&CK에 없으므로, 사람이 같다고 판단한 것을 여기에 한 항목으로 등록하고 이름들을 별칭으로 묶는다.

규칙
  - ID는 `LS0001` 형식이다. MITRE 번호(`S0001`)와 겹치지 않는다.
  - 이름과 별칭은 MITRE 소프트웨어의 이름·별칭과 겹치면 안 된다(겹치면 ATT&CK 번호로 연결해야 한다). 다른 로컬 항목과도 겹치면 안 된다.
  - 등록은 사람의 판단이다. `by`(판단한 사람), `at`, `note`(같다고 본 근거)를 남긴다. 고치면 이전 값은 `history`에 남긴다.
  - 불러올 때(`Backbone.load`) `attack["software"]`에 합쳐지고 `origin: "local"`로 구분된다. 그러면 정확한 이름·별칭 일치로 자동 연결되고,
    링크 판정표의 `연결`에도 쓸 수 있으며, 정답표 검사도 이 ID를 인식한다.

사용
  python pipeline/local_software.py list
  python pipeline/local_software.py check
  python pipeline/local_software.py add --name "이름" --alias "별칭1" --alias "별칭2" --by Taegyu --note "근거" [--id LS0001]
  python pipeline/local_software.py --self-test
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

from _paths import ROOT

PATH = ROOT / "data" / "local_software.json"
ID_RE = re.compile(r"^LS\d{4}$")
TYPES = ("malware", "tool")


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().casefold()


def empty() -> dict:
    return {"entries": {}, "history": []}


def load(path: Path | None = None) -> dict:
    p = Path(path or PATH)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else empty()


def save(d: dict, path: Path | None = None) -> None:
    p = Path(path or PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _names(e: dict) -> set:
    return {_norm(n) for n in [e.get("name", ""), *e.get("aliases", [])] if str(n).strip()}


def check(d: dict, attack_software: dict) -> list[str]:
    """규칙 위반 목록. MITRE 이름과 겹치는지는 `origin`이 없는 항목만 MITRE로 본다."""
    problems = []
    mitre = {}
    for sid, s in attack_software.items():
        if s.get("origin") == "local":
            continue
        for n in _names(s):
            mitre.setdefault(n, sid)
    seen = {}
    for lid, e in d.get("entries", {}).items():
        if not ID_RE.match(lid):
            problems.append(f"{lid}: ID는 LS0001 형식이어야 함")
        if e.get("id") != lid:
            problems.append(f"{lid}: 항목의 id 값({e.get('id')})이 키와 다름")
        if not str(e.get("name", "")).strip():
            problems.append(f"{lid}: 이름이 비어 있음")
        if e.get("type") not in TYPES:
            problems.append(f"{lid}: type은 {TYPES} 중 하나")
        for f in ("by", "at", "note"):
            if not str(e.get(f, "")).strip():
                problems.append(f"{lid}: {f}가 비어 있음(누가, 언제, 왜 같다고 봤는지를 남긴다)")
        for n in _names(e):
            if n in mitre:
                problems.append(f"{lid}: '{n}'이(가) MITRE 소프트웨어 {mitre[n]}의 이름·별칭과 겹침(그 번호로 연결할 것)")
            if n in seen and seen[n] != lid:
                problems.append(f"{lid}: '{n}'이(가) 다른 로컬 항목 {seen[n]}과 겹침")
            seen[n] = lid
    return problems


def merge(attack: dict, d: dict) -> dict:
    """`attack["software"]`에 로컬 항목을 합친다(원본 목록의 항목은 바꾸지 않는다). 같은 ID가 이미 있으면 오류."""
    sw = attack.setdefault("software", {})
    for lid, e in d.get("entries", {}).items():
        if lid in sw:
            raise ValueError(f"로컬 소프트웨어 ID {lid}가 ATT&CK 목록과 겹침")
        sw[lid] = {"name": e["name"], "type": e.get("type", "malware"), "aliases": sorted({e["name"], *e.get("aliases", [])}),
                   "techniques": list(e.get("techniques", [])), "origin": "local"}
    return attack


def next_id(d: dict) -> str:
    nums = [int(k[2:]) for k in d.get("entries", {}) if ID_RE.match(k)]
    return f"LS{(max(nums) + 1 if nums else 1):04d}"


def add(d: dict, name: str, aliases: list[str], by: str, note: str, at: str, type_: str = "malware", lid: str | None = None) -> str:
    """항목을 추가하거나(없는 ID) 고친다(있는 ID: 이전 값은 history에 남김). 돌려주는 값은 ID."""
    lid = lid or next_id(d)
    new = {"id": lid, "name": name.strip(), "type": type_, "aliases": [a.strip() for a in aliases if a.strip()], "techniques": [],
           "by": by, "at": at, "note": note}
    old = d["entries"].get(lid)
    if old:
        d["history"].append({"replaced": old, "by": by, "at": at})
    d["entries"][lid] = new
    return lid


def self_test():
    atk = {"software": {"S0001": {"name": "Mimikatz", "type": "tool", "aliases": ["Mimikatz"], "techniques": ["T1003"]}}}
    d = empty()
    lid = add(d, "원격 에이전트", ["agent-x", "에이전트 X"], "T", "근거", "2026-12-09")
    assert lid == "LS0001" and next_id(d) == "LS0002"
    assert check(d, atk["software"]) == []
    merge(atk, d)
    assert atk["software"]["LS0001"]["origin"] == "local" and "agent-x" in atk["software"]["LS0001"]["aliases"]
    assert check(d, atk["software"]) == []                       # 합친 뒤에도 자기 자신과는 겹치지 않는다
    add(d, "다른 것", ["MIMIKATZ"], "T", "근거", "2026-12-09")
    assert any("MITRE" in p for p in check(d, atk["software"]))
    d2 = empty()
    add(d2, "A", ["dup"], "T", "n", "x")
    add(d2, "B", ["DUP"], "T", "n", "x")
    assert any("다른 로컬 항목" in p for p in check(d2, {}))
    d3 = empty()
    add(d3, "A", [], "", "", "")
    assert any("by가 비어" in p for p in check(d3, {}))
    add(d3, "A2", [], "T", "n", "x", lid="LS0001")
    assert d3["history"] and d3["entries"]["LS0001"]["name"] == "A2"
    try:
        merge({"software": {"LS0001": {}}}, d3)
        raise AssertionError("ID 충돌을 못 잡음")
    except ValueError:
        pass
    print("자체 시험 통과")


def main():
    if "--self-test" in sys.argv:
        return self_test()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=["list", "check", "add"])
    ap.add_argument("--name"), ap.add_argument("--alias", action="append", default=[]), ap.add_argument("--by"), ap.add_argument("--note")
    ap.add_argument("--id"), ap.add_argument("--type", default="malware", choices=TYPES)
    a = ap.parse_args()
    d = load()
    atk = json.loads((ROOT / "data" / "attack_catalog.json").read_text(encoding="utf-8"))
    if a.cmd == "list":
        for lid, e in d["entries"].items():
            print(lid, e["name"], "|", "; ".join(e["aliases"]), "|", e["by"], e["at"])
        return
    if a.cmd == "add":
        if not (a.name and a.by and a.note):
            sys.exit("--name, --by, --note가 필요함")
        lid = add(d, a.name, a.alias, a.by, a.note, date.today().isoformat(), a.type, a.id)
        probs = check(d, atk["software"])
        if probs:
            print("저장하지 않았습니다:", *probs, sep="\n - ")
            sys.exit(1)
        save(d)
        print("등록:", lid, a.name)
        return
    probs = check(d, atk["software"])
    print("로컬 소프트웨어", len(d["entries"]), "개:", "문제 없음" if not probs else "")
    for p in probs:
        print(" -", p)
    if probs:
        sys.exit(1)


if __name__ == "__main__":
    main()
