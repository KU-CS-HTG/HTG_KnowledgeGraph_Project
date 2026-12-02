"""사람이 개체 연결에 내린 결정을 저장하는 파일(`data/link_decisions.json`)과 그 검증.
사람의 판단이므로 추적되는 `data/`에 둔다(`backbone/export/` 같은 무시되는 폴더에 두지 않는다).

결정 하나 = (개체 종류, 정규화한 이름) → {decision, node_id, node_name, by, at, note}
  decision: link(뼈대나 시드의 이 노드에 연결) | new(새 노드로 확정) | exclude(이 종류의 개체가 아님, 버림)
같은 이름에 결정을 바꾸면 이전 결정은 `history`에 남긴다. 결정은 문서와 무관하게 이름 단위로 적용된다(문서마다 달리 보려면 이름을 구분해야 한다).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from _paths import ROOT, consts

PATH = ROOT / "data" / "link_decisions.json"
DECISIONS = ("link", "new", "exclude")


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().casefold()


def key(etype: str, instance: str) -> str:
    return f"{etype}|{norm(instance)}"


def empty() -> dict:
    return {"decisions": {}, "history": []}


def load(path: Path | None = None) -> dict:
    p = Path(path or PATH)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else empty()


def save(d: dict, path: Path | None = None) -> None:
    p = Path(path or PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def lookup(d: dict, etype: str, instance: str) -> dict | None:
    return (d or {}).get("decisions", {}).get(key(etype, instance))


def validate_target(etype: str, node_id: str, bb) -> tuple[bool, str]:
    """사람이 적은 연결 대상 ID가 실제로 있는 노드인가. 돌려주는 값: (맞는가, 이름 또는 이유)."""
    nid = (node_id or "").strip()
    if not nid:
        return False, "연결 대상 ID가 비어 있음"
    if etype == "Vulnerability":
        nid = nid.upper()
        if not re.match(consts.ID_PATTERNS["Vulnerability"], nid):
            return False, f"CVE 형식이 아님: {node_id}"
        v = bb.kev["vulnerabilities"].get(nid)
        return True, (v["name"] if v else f"{nid} (KEV 목록에 없음: 전체 CVE 목록 미적재)")
    if etype == "Weakness":
        w = bb.cwe["weaknesses"].get(nid.upper().replace("CWE-", ""))
        return (True, w["name"]) if w else (False, f"CWE 목록에 없음: {node_id}")
    if etype == "Technique":
        t = bb.attack["techniques"].get(nid.upper())
        if t:
            return True, t["name"]
        new = bb.attack.get("replaced_techniques", {}).get(nid.upper())
        return False, f"폐기된 기법 ID이며 대체는 {new}" if new else f"기법 목록에 없음: {node_id}"
    if etype == "Tactic":
        t = bb.attack["tactics"].get(nid)
        return (True, t["name"]) if t else (False, f"전술 목록에 없음: {node_id}")
    if etype == "MalwareFamily":
        s = bb.attack["software"].get(nid.upper())
        return (True, s["name"]) if s else (False, f"소프트웨어 목록에 없음: {node_id}")
    if etype == "ThreatActor":
        g = bb.attack["groups"].get(nid.upper())
        return (True, g["name"]) if g else (False, f"ATT&CK 그룹 목록에 없음: {node_id}")
    if etype == "RootCause":
        return (nid in consts.ROOT_CAUSE_SEED, nid if nid in consts.ROOT_CAUSE_SEED else f"RootCause 시드에 없음: {node_id}")
    if etype == "ActorOrigin":
        return (nid in consts.ACTOR_ORIGIN_SEED, nid if nid in consts.ACTOR_ORIGIN_SEED else f"ActorOrigin 시드에 없음: {node_id}")
    if etype == "Organization":
        return (nid in consts.ORG_ALIAS_SEED, nid if nid in consts.ORG_ALIAS_SEED else f"조직 별칭 사전의 대표 이름이 아님: {node_id}")
    return False, f"{etype}은(는) 기존 노드에 연결하는 종류가 아님"


def can_be_new(etype: str) -> bool:
    return etype in consts.ENTITY_TYPES_TO_ADD_INSTANCES


def record(d: dict, etype: str, instance: str, decision: str, node_id: str, node_name: str, by: str, at: str, note: str = "") -> bool:
    """결정을 기록한다. 같은 이름의 이전 결정이 다르면 `history`에 남기고 바꾼다. 달라진 것이 있으면 True."""
    k = key(etype, instance)
    new = {"entity_type": etype, "instance": instance, "decision": decision, "node_id": node_id, "node_name": node_name,
           "by": by, "at": at, "note": note}
    old = d["decisions"].get(k)
    if old and all(old.get(f) == new[f] for f in ("decision", "node_id", "note")):
        return False
    if old:
        d["history"].append({"replaced": old, "by": by, "at": at})
    d["decisions"][k] = new
    return True
