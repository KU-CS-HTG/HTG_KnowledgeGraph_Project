"""기법 매핑 단계(결정 D5~D8): 서술형 행동(AttackBehavior) → ATT&CK 기법 후보 → 사람 확인 → 기법 층 집계.

`attack_mapping.py`가 검증과 집계를 맡고(후보 검사, 상태별 확정 규칙, 전술 집계), 이 파일은 그것을 파이프라인에 잇는다.
  1. 후보 만들기: 행동마다 ATT&CK 후보를 AI가 제안한다. 두 가지 방법이 같은 형식의 `data/technique_proposals.json`을 만든다.
       - `ClaudeProposer`: 임베딩으로 후보 목록(기본 15개)을 뽑고 Claude가 그 안에서 고른다(목록 밖 ID는 버림). API 키 필요.
       - Claude Code 세션이 직접 제안해 같은 파일에 쓴다(`proposed_by`에 기록).
  2. 검토표: 후보마다 한 줄. 사람이 `맞음`, `틀림`, `맞는 기법 없음`, `판단 불가`로 판정 → `data/technique_decisions.json`.
  3. 집계: 사람이 확인한 것만 확정으로 세고(`MAPPING_REQUIRES_HUMAN_CONFIRMATION`), AI 제안은 "확인 전"으로 따로 보인다.
이 파일은 판정하지 않는다. AI의 제안은 `ai_suggested`이며 사람이 확인하기 전에는 확정으로 세지 않는다.

사용: python technique_mapping.py --linked <entity_linking 출력 폴더> --out <폴더>          # 검토표와 기법 층 보고서
      python technique_mapping.py --apply <검토표> --by Taegyu [--dry-run]                  # 판정 반영
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
from pathlib import Path

from pydantic import BaseModel

from _paths import ROOT, consts  # noqa: I001  (먼저 불러와야 상위 폴더의 모듈을 찾는다)

import attack_mapping as AM  # noqa: E402

PROPOSALS = ROOT / "data" / "technique_proposals.json"
DECISIONS = ROOT / "data" / "technique_decisions.json"
JUDGE = ("맞음", "틀림", "맞는 기법 없음", "판단 불가")
COLS = ["행", "behavior", "doc_id", "incident", "assertion_status", "evidence", "candidate_id", "candidate_name", "tactics", "confidence",
        "evidence_strength", "ai_quote", "note", "judge", "judge_id", "judge_note"]


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().casefold()


def load_json(path: Path, default: dict) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else default


def save_json(d: dict, path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


# ── 행동 모으기 ────────────────────────────────────────────────────────────
def behaviors_from_docs(docs: list[dict]) -> list[dict]:
    """연결된 문서에서 서술형 행동을 모은다. 행동 이름이 키이며, 같은 문장이 여러 문서에 있으면 문서를 모은다."""
    out = {}
    for d in docs:
        for t in d.get("kg_extraction_triplets", []):
            if t["relation"] != "USED_BEHAVIOR" or t["target_link"]["status"] == "excluded":
                continue
            k = norm(t["target_entity_instance"])
            b = out.setdefault(k, {"key": k, "behavior": t["target_entity_instance"], "docs": [], "incident": t["source_link"].get("node_id", ""),
                                   "assertion_status": t["assertion_status"], "evidence": " ".join(t.get("evidence_quote", "").split())})
            if d["doc_id"] not in b["docs"]:
                b["docs"].append(d["doc_id"])
            if consts.ASSERTION_RANK.get(t["assertion_status"], 99) < consts.ASSERTION_RANK.get(b["assertion_status"], 99):
                b["assertion_status"] = t["assertion_status"]
    return list(out.values())


# ── 제안과 결정을 합쳐 매핑 기록으로 ────────────────────────────────────────
def merge_records(proposals: dict, decisions: dict, attack_version: str = "") -> dict:
    """{행동 이름(원문): 매핑 기록}. 사람의 결정이 AI 제안보다 앞선다. 결정이 없고 제안만 있으면 ai_suggested."""
    recs = {}
    for k, p in (proposals.get("behaviors") or {}).items():
        recs[k] = {"behavior": p["behavior"], "status": p["status"], "candidates": p.get("candidates", []), "attack_version": p.get("attack_version", attack_version),
                   "proposed_by": p.get("proposed_by", "")}
    for k, d in (decisions.get("behaviors") or {}).items():
        recs[k] = {**recs.get(k, {"behavior": d["behavior"]}), **d}
    return recs


def records_by_text(records: dict) -> dict:
    return {r["behavior"]: r for r in records.values()}


# ── Claude 제안자 ─────────────────────────────────────────────────────────
class Candidate_Model(BaseModel):
    technique_id: str
    confidence: str                    # high | medium | low
    evidence_strength: str             # direct | implied | inferred
    evidence_quote: str                # 행동을 뒷받침하는 문서 문장(받은 근거 안에서)
    specific_evidence: str = ""        # 하위 기법을 쓸 때만: 하위 기법을 말해 주는 구체적 표현


class Mapping_Proposal_Model(BaseModel):
    status: str                        # ai_suggested | no_match
    candidates: list[Candidate_Model] = []
    goal_tactic: str = ""              # 기법은 못 고르고 공격자의 목적(전술)만 분명할 때


PROPOSE_PROMPT = """An attacker behavior was extracted from a security incident document.
Behavior: {behavior}
Evidence from the document: {evidence}

Candidate ATT&CK techniques (id: name [tactics]). Choose only from this list:
{cands}

Rules:
{rules}
Return status "ai_suggested" with up to 3 candidates, or "no_match" with none. confidence is high only if the evidence clearly says the technique.
evidence_quote must be copied from the evidence above. For a sub-technique fill specific_evidence with the exact words that make it specific, otherwise leave it empty."""


class ClaudeProposer:
    """`matcher`: entity_linking.SemanticMatcher(Technique 색인 포함). `llm`: ClaudeClient 또는 FakeClient."""

    def __init__(self, matcher, llm, catalog: dict, model: str | None = None, shortlist: int = 15, proposed_by: str = "claude-api"):
        self.matcher, self.llm, self.catalog, self.model, self.shortlist, self.proposed_by = matcher, llm, catalog, model, shortlist, proposed_by

    def propose(self, behavior: str, evidence: str, english: str = "") -> dict:
        cands = self.matcher.candidates("Technique", [x for x in (behavior, english) if x], self.shortlist)
        text = "\n".join(f"- {i}: {self.catalog[i]['name']} [{', '.join(self.catalog[i]['tactics'])}]" for i, _ in cands if i in self.catalog)
        kw = {"model": self.model} if self.model else {}
        r = self.llm.structured(PROPOSE_PROMPT.format(behavior=behavior, evidence=evidence, cands=text, rules="\n".join(f"- {x}" for x in consts.ATTACK_MAPPING_RULES)),
                                evidence or behavior, Mapping_Proposal_Model, **kw)
        shortlisted = {i for i, _ in cands}
        keep = [c.model_dump() for c in r.candidates if c.technique_id in shortlisted]            # 후보 목록 밖 ID는 버린다
        status = "ai_suggested" if keep and r.status == "ai_suggested" else "no_match"
        return {"behavior": behavior, "status": status, "candidates": keep if status == "ai_suggested" else [], "goal_tactic": r.goal_tactic,
                "proposed_by": self.proposed_by}


# ── 검토표 ────────────────────────────────────────────────────────────────
def build_rows(behaviors: list[dict], records: dict, catalog: dict, replaced: dict | None = None) -> list[dict]:
    """AI가 제안했고 사람이 아직 확정하지 않은 행동의 후보를 한 줄씩. 제안이 없는 행동은 표에 넣지 않는다(보고서에 '매핑 안 됨'으로 나옴)."""
    rows = []
    for b in behaviors:
        rec = records.get(b["key"])
        if not rec or rec["status"] != "ai_suggested":
            continue
        valid, dropped = AM.validate_candidates(rec.get("candidates", []), catalog, replaced=replaced)
        for c in valid:
            t = catalog[c["technique_id"]]
            rows.append({"behavior": b["behavior"], "doc_id": ", ".join(b["docs"]), "incident": b["incident"], "assertion_status": b["assertion_status"],
                         "evidence": b["evidence"], "candidate_id": c["technique_id"], "candidate_name": t["name"], "tactics": ", ".join(t["tactics"]),
                         "confidence": c.get("confidence", ""), "evidence_strength": c.get("evidence_strength") or "", "ai_quote": c.get("evidence_quote", ""),
                         "note": c.get("note") or "", "judge": "", "judge_id": "", "judge_note": ""})
    return [{"행": i, **r} for i, r in enumerate(rows, 2)]


def has_judgments(path: Path) -> bool:
    if not Path(path).exists():
        return False
    with open(path, encoding="utf-8-sig", newline="") as f:
        return any((r.get("judge") or "").strip() for r in csv.DictReader(f))


def write_sheet(rows: list[dict], path: Path, force: bool = False) -> None:
    if not force and has_judgments(path):
        raise FileExistsError(f"{path}에 사람이 판정한 내용이 있어 덮어쓰지 않았음. 먼저 --apply로 반영하거나 --force로만 덮어씀")
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\r\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in COLS})


def read_sheet(path: Path) -> list[dict]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def apply_sheet(rows: list[dict], proposals: dict, decisions: dict, catalog: dict, by: str, today: str | None = None,
                replaced: dict | None = None, attack_version: str = "") -> dict:
    """판정을 행동 단위로 모아 결정으로 기록한다. 한 행동의 모든 후보 행이 판정되어야 결정이 된다.
    - 하나라도 `맞음` 또는 `틀림`+judge_id가 있으면 human_confirmed(확인된 후보만 남김)
    - `맞는 기법 없음`이 있으면 no_match
    - 모두 `틀림`이고 대체가 없으면 human_rejected
    - `판단 불가`나 빈 행이 남아 있으면 결정하지 않고 계속 대기"""
    today = today or dt.date.today().isoformat()
    rep = {"decided": [], "pending": [], "problems": [], "counts": {}}
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(norm(r.get("behavior", "")), []).append(r)
    for k, rs in groups.items():
        behavior = rs[0]["behavior"]
        prop = (proposals.get("behaviors") or {}).get(k)
        if not prop:
            rep["problems"].append(f"행 {rs[0].get('행')}: 제안 파일에 없는 행동(표를 고치지 않았는지 확인): {behavior[:40]}")
            continue
        confirmed, rejected, nomatch, waiting, bad = [], [], False, False, False
        for r in rs:
            n, j, note = r.get("행", "?"), (r.get("judge") or "").strip(), (r.get("judge_note") or "").strip()
            cid, jid = (r.get("candidate_id") or "").strip(), (r.get("judge_id") or "").strip()
            if not j:
                waiting = True
                continue
            if j not in JUDGE:
                rep["problems"].append(f"행 {n}: 인식하지 못한 판정 값 '{j}' (맞음, 틀림, 맞는 기법 없음, 판단 불가 중 하나)")
                bad = True
                continue
            rep["counts"][j] = rep["counts"].get(j, 0) + 1
            if j == "판단 불가" and not note:
                rep["problems"].append(f"행 {n}: '판단 불가'는 judge_note에 이유가 필요함")
                bad = True
                continue
            if j == "판단 불가":
                waiting = True
            elif j == "맞는 기법 없음":
                nomatch = True
            elif j == "맞음":
                if cid not in catalog:
                    rep["problems"].append(f"행 {n}: 후보 ID가 ATT&CK 목록에 없음: {cid}")
                    bad = True
                    continue
                confirmed.append((cid, r, note))
            else:                                                       # 틀림
                rejected.append(cid)
                if jid:
                    if jid not in catalog:
                        rep["problems"].append(f"행 {n}: judge_id가 ATT&CK 목록에 없음: {jid}" + (f" (대체는 {replaced[jid]})" if replaced and jid in replaced else ""))
                        bad = True
                        continue
                    confirmed.append((jid, r, note or "사람이 대체 기법으로 지정"))
        if bad:
            continue
        if nomatch and confirmed:
            rep["problems"].append(f"행 {rs[0].get('행')}: 같은 행동에 '맞는 기법 없음'과 '맞음'이 함께 있음: {behavior[:40]}")
            continue
        if waiting and not confirmed and not nomatch:
            rep["pending"].append(rs[0].get("행"))
            continue
        base = {"behavior": behavior, "reviewed_by": by, "reviewed_at": today, "attack_version": attack_version or prop.get("attack_version", "")}
        if nomatch:
            decisions.setdefault("behaviors", {})[k] = {**base, "status": "no_match", "candidates": []}
        elif confirmed:
            cands, seen = [], set()
            ai = {c["technique_id"]: c for c in prop.get("candidates", [])}
            for cid, r, note in confirmed:
                if cid in seen:
                    continue
                seen.add(cid)
                src = ai.get(cid, {})
                c = {"technique_id": cid, "confidence": src.get("confidence", "high"), "evidence_strength": src.get("evidence_strength") or "direct",
                     "evidence_quote": src.get("evidence_quote") or r.get("ai_quote", ""), "note": note}
                if catalog[cid]["parent"]:                              # 하위 기법은 사람이 확인했다는 것 자체를 구체성의 근거로 기록한다
                    c["specific_evidence"] = src.get("specific_evidence") or f"사람 확인({by})"
                cands.append(c)
            decisions.setdefault("behaviors", {})[k] = {**base, "status": "human_confirmed", "candidates": cands}
        else:
            decisions.setdefault("behaviors", {})[k] = {**base, "status": "human_rejected", "candidates": [{"technique_id": c} for c in rejected]}
        rep["decided"].append(rs[0].get("행"))
    return rep


# ── 기법 층 보고서 ──────────────────────────────────────────────────────────
def layer_for_incidents(docs: list[dict], records: dict, attack: dict) -> dict:
    """사건마다 `attack_mapping.summarize_attack_layer`를 돌린다. 반환: {사건 ID: 기법 층}."""
    catalog = attack["techniques"]
    sw_map = AM.software_map_from_catalog(attack["software"])
    by_text = records_by_text(records)
    per_inc: dict[str, list[dict]] = {}
    for d in docs:
        for t in d.get("kg_extraction_triplets", []):
            if t["source_link"]["entity_type"] != "Incident" or t["target_link"]["status"] == "excluded":
                continue
            inc = t["source_link"].get("node_id") or t["source_entity_instance"]
            target = t["target_link"]["node_id"] if t["relation"] == "USED_TECHNIQUE" and t["target_link"].get("node_id") else t["target_entity_instance"]
            per_inc.setdefault(inc, []).append({"relation": t["relation"], "target_entity_instance": target, "doc_id": d["doc_id"],
                                                "assertion_status": t["assertion_status"]})
    return {inc: AM.summarize_attack_layer(ts, by_text, sw_map, catalog, attack.get("replaced_techniques")) for inc, ts in sorted(per_inc.items())}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--linked", type=Path, help="entity_linking.py의 출력 폴더")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--apply", type=Path, help="판정한 검토표")
    ap.add_argument("--by")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    attack = json.load(open(ROOT / "data" / "attack_catalog.json", encoding="utf-8"))
    version = str(attack.get("version", ""))
    proposals, decisions = load_json(PROPOSALS, {"behaviors": {}}), load_json(DECISIONS, {"behaviors": {}})
    if a.apply:
        if not a.by:
            ap.error("--apply에는 --by가 필요함")
        rep = apply_sheet(read_sheet(a.apply), proposals, decisions, attack["techniques"], a.by, replaced=attack.get("replaced_techniques"), attack_version=version)
        if not a.dry_run and rep["decided"]:                        # 행동마다 독립이므로 문제 없는 행동은 저장하고 문제 있는 행동만 건너뛴다
            save_json(decisions, DECISIONS)
        print(json.dumps({**rep, "saved": not a.dry_run and bool(rep["decided"])}, ensure_ascii=False, indent=1))
        raise SystemExit(1 if rep["problems"] else 0)
    if not (a.linked and a.out):
        ap.error("--linked와 --out이 필요함")
    docs = [d for d in (json.load(open(p, encoding="utf-8")) for p in sorted(a.linked.glob("*.json"))) if "doc_id" in d]
    records = merge_records(proposals, decisions, version)
    behaviors = behaviors_from_docs(docs)
    a.out.mkdir(parents=True, exist_ok=True)
    write_sheet(build_rows(behaviors, records, attack["techniques"], attack.get("replaced_techniques")), a.out / "technique_review.csv", force=a.force)
    layers = layer_for_incidents(docs, records, attack)
    text = "\n\n".join(f"## {inc}\n{AM.render_attack_layer(layer)}" for inc, layer in layers.items())
    (a.out / "technique_layer.md").write_text(text + "\n", encoding="utf-8")
    unmapped = [b["behavior"] for b in behaviors if b["key"] not in records]
    print(json.dumps({"behaviors": len(behaviors), "with_proposal": len(behaviors) - len(unmapped), "unmapped": len(unmapped), "incidents": len(layers)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
