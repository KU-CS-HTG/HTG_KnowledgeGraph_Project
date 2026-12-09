"""개체 연결(원본 `entity_linking.py` 1,568줄의 보안 분야판). 추출 결과의 개체를 뼈대 노드나 새 노드에 잇는다.

원본은 모든 종류를 임베딩 유사도 0.8 이상이면 합치고 애매하면 LLM에게 물었다. 여기서는 종류마다 규칙이 다르다(consts.py의 결정을 따름):
  - 정확한 ID로만 잇는 종류(`EXACT_ID_ENTITIES`): CVE, CWE, ATT&CK 기법. ID 형식이 아니면 잇지 않고 이름만 남겨 사람이 본다.
  - 닫힌 시드: ActorOrigin, RootCause(시드 밖 이름은 의미 후보 → 새 노드 대기).
  - 행위자: `actors.plan_actor`(ATT&CK 정확 일치만 연결, MISP는 후보, 새 이름은 확인 대기). 이름 유사도로 합치지 않는다.
  - 조직: 별칭 사전(`ORG_ALIAS_SEED`). 없으면 새 노드(확인 대기).
  - 사건: `incident_resolution.resolve`(조직, 시간, 공유 신호). 이름 유사도로 합치지 않는다.
  - 악성코드: ATT&CK 소프트웨어 이름·별칭이 정확히 하나에 일치하면 연결.
  - 열린 종류(AttackBehavior, Asset, Campaign, Product): 새 노드.
의미 후보(임베딩 + Claude 판정)는 위에서 못 잇는 이름에만 쓰고, 점수 임계값으로 자동 연결하지 않는다
(bge-m3 시험에서 점수가 맞고 틀림을 가르지 못했다: pipeline/README.md). 파일럿 동안 Claude가 고른 후보는 `review`로 두고 사람이 확인한다.

상태: linked(연결됨), review(사람 확인), new_pending(새 노드, 확인 대기), unverified_id(형식은 맞지만 우리 목록에 없음),
      no_id(ID 형식이 아니라 이름만 남김), rejected(사람이 '행위자가 아님'으로 확정).
이 파일은 실제 LLM, 그래프, 임베딩 모델 없이 시험된다(`test_pipeline.py`). 실제 모델은 `--semantic`일 때만 불러온다.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

from pydantic import BaseModel

from _paths import ROOT, consts  # noqa: I001  (먼저 불러와야 상위 폴더의 모듈을 찾는다)

import actors  # noqa: E402
import incident_review as IR  # noqa: E402
import measurement_groups as MG  # noqa: E402
import link_decisions as LD  # noqa: E402
import local_software as LS  # noqa: E402
import incident_resolution as ir  # noqa: E402

LLM_LINK_REQUIRES_HUMAN = consts.MAPPING_REQUIRES_HUMAN_CONFIRMATION     # D6과 같은 정책: 파일럿에서는 AI가 고른 연결을 사람이 확인
TOP_K = 5


# ── 의미 후보 단계: 질의를 영어로 옮기고, 임베딩으로 후보를 찾고, Claude가 고른다 ──────────────────────
class Query_Translation_Model(BaseModel):
    english: str


class Match_Judgment_Model(BaseModel):
    match_id: str | None                # 후보 목록에 있는 ID 하나, 없으면 null
    confidence: str                     # high | medium | low
    reason: str


TRANSLATE_PROMPT = ("Translate this security term into the English term a security standard (MITRE ATT&CK, CWE) would use. "
                    "If it is already English or a proper name, return it unchanged. Term: {q}")
JUDGE_PROMPT = """A document mentions "{q}" (English: "{en}"). Entity type: {etype}.
Candidates from the standard list (id: name):
{cands}
Which candidate is the SAME thing the document means? Answer match_id with exactly one candidate id, or null if none is the same.
Close but different items (a parent vs a child, a related weakness) are NOT the same: answer null.
confidence is high only if the document's meaning and the candidate name clearly agree."""


class SemanticMatcher:
    """`index`: 종류 → [(색인할 글, ID)] (`embedding_eval.build_index`). `embedder`: encode(list[str]) → 정규화된 벡터 행렬.
    `names`: ID → 표시 이름. `llm`: `llm.ClaudeClient` 또는 `FakeClient`. 호출마다 네트워크를 쓰는 곳은 llm뿐이다."""

    def __init__(self, index: dict, embedder, llm, names: dict | None = None, model: str | None = None):
        import numpy as np
        self.np, self.llm, self.model, self.names = np, llm, model, names or {}
        self.embedder = embedder
        self.mats = {k: (np.asarray(embedder.encode([t for t, _ in v])), [i for _, i in v]) for k, v in index.items()}

    def candidates(self, etype: str, texts: list[str], k: int = TOP_K) -> list[tuple[str, float]]:
        mat, ids = self.mats[etype]
        best: dict[str, float] = {}
        for t in texts:
            q = self.np.asarray(self.embedder.encode([t]))[0]
            for i in self.np.argsort(-(mat @ q))[: k * 20]:
                s = float(mat[i] @ q)
                if s > best.get(ids[i], -1):
                    best[ids[i]] = s
        return sorted(best.items(), key=lambda x: -x[1])[:k]

    def match(self, etype: str, instance: str) -> dict:
        if etype not in self.mats:
            return {"candidates": [], "english": instance, "match_id": None, "confidence": "", "reason": "no_index"}
        kw = {"model": self.model} if self.model else {}
        en = self.llm.structured(TRANSLATE_PROMPT.format(q=instance), instance, Query_Translation_Model, **kw).english
        cands = self.candidates(etype, [instance, en])
        text = "\n".join(f"- {i}: {self.names.get(i, i)}" for i, _ in cands)
        j = self.llm.structured(JUDGE_PROMPT.format(q=instance, en=en, etype=etype, cands=text), instance, Match_Judgment_Model, **kw)
        valid = {i for i, _ in cands}
        match_id = j.match_id if j.match_id in valid else None          # 후보에 없는 ID(지어낸 것)는 버린다
        return {"candidates": [{"id": i, "score": round(s, 3), "name": self.names.get(i, i)} for i, s in cands],
                "english": en, "match_id": match_id, "confidence": j.confidence, "reason": j.reason}


# ── 뼈대 ─────────────────────────────────────────────────────────────────────
class Backbone:
    def __init__(self, attack: dict, cwe: dict, kev: dict, misp: dict, decisions: dict | None = None, link_decisions: dict | None = None,
                 incident_decisions: dict | None = None):
        self.attack, self.cwe, self.kev, self.misp = attack, cwe, kev, misp
        self.link_decisions = link_decisions or LD.empty()           # 사람이 개체 연결에 내린 결정(link_review.py가 만든다)
        self.incident_decisions = incident_decisions or IR.empty()   # 사람이 사건 묶기에 내린 결정(incident_review.py가 만든다)
        self.decisions = decisions or actors.empty_decisions()
        self.actor_idx = actors.build_index(attack, misp)
        self.software_idx = actors.build_software_index(attack)
        self.org_idx = ir.build_alias_index()
        self.tactic_names = {actors.norm(t["name"]): k for k, t in attack["tactics"].items()}
        self.tactic_names.update({actors.norm(k): k for k in attack["tactics"]})
        self.tactic_ids = {t["id"]: k for k, t in attack["tactics"].items()}
        self.cwe_names = {actors.norm(w["name"]): f"CWE-{cid}" for cid, w in cwe["weaknesses"].items()}
        self.tech_names = {}
        for tid, t in attack["techniques"].items():
            self.tech_names.setdefault(actors.norm(t["name"]), []).append(tid)

    @classmethod
    def load(cls, data_dir: Path | None = None) -> "Backbone":
        d = data_dir or ROOT / "data"
        load = lambda n: json.load(open(d / n, encoding="utf-8"))
        attack = LS.merge(load("attack_catalog.json"), LS.load(d / "local_software.json"))     # 우리가 등록한 소프트웨어(LS0001…)를 합친다
        return cls(attack, load("cwe_catalog.json"), load("kev.json"), load("misp_threat_actors.json"),
                   load("actor_decisions.json"), LD.load(d / "link_decisions.json"), IR.load(d / "incident_decisions.json"))

    def semantic_names(self) -> dict:
        names = {tid: t["name"] for tid, t in self.attack["techniques"].items()}
        names.update({k: t["name"] for k, t in self.attack["tactics"].items()})
        names.update({sid: s["name"] for sid, s in self.attack["software"].items()})
        names.update({gid: g["name"] for gid, g in self.attack["groups"].items()})
        names.update({f"CWE-{cid}": w["name"] for cid, w in self.cwe["weaknesses"].items()})
        names.update({rc: rc for rc in consts.ROOT_CAUSE_SEED})
        return names


def _link(status: str, etype: str, instance: str, method: str = "", node_id: str = "", node_name: str = "", reason: str = "", **extra) -> dict:
    return {"entity_type": etype, "instance": instance, "status": status, "method": method, "node_id": node_id,
            "node_name": node_name or instance, "reason": reason, **extra}


def _semantic(etype: str, instance: str, matcher: SemanticMatcher | None, bb: Backbone, open_type: bool) -> dict:
    """정확 일치로 못 이은 이름을 의미 후보로 처리한다. 점수가 아니라 Claude의 판정을 쓰고, 파일럿 동안은 사람이 확인한다."""
    fallback = ("new_pending", "no_exact_match") if open_type else ("review", "no_exact_match")
    if matcher is None:
        return _link(fallback[0], etype, instance, reason=fallback[1], candidates=[])
    m = matcher.match(etype, instance)
    common = {"candidates": m["candidates"], "english": m["english"], "llm_reason": m["reason"]}
    if m["match_id"] is None:
        return _link(fallback[0], etype, instance, reason="llm_no_match" if m["candidates"] else fallback[1], **common)
    name = bb.semantic_names().get(m["match_id"], m["match_id"])
    if LLM_LINK_REQUIRES_HUMAN or m["confidence"] != "high":
        return _link("review", etype, instance, method="llm_suggested", node_id=m["match_id"], node_name=name,
                     reason="llm_suggestion_needs_human" if LLM_LINK_REQUIRES_HUMAN else f"llm_confidence_{m['confidence']}",
                     suggested_id=m["match_id"], **common)
    return _link("linked", etype, instance, method="llm_confirmed", node_id=m["match_id"], node_name=name, **common)


def link_entity(etype: str, instance: str, bb: Backbone, matcher: SemanticMatcher | None = None, doc_id: str | None = None,
                incident_map: dict | None = None) -> dict:
    inst = (instance or "").strip()
    if not inst:
        return _link("review", etype, instance, reason="empty_name")
    human = LD.lookup(bb.link_decisions, etype, inst)
    if human:                                                          # 사람의 결정이 자동 규칙보다 앞선다
        return _from_decision(etype, inst, human)
    pat = consts.ID_PATTERNS.get(etype)
    if etype in consts.EXACT_ID_ENTITIES and pat and etype != "ActorOrigin":
        return _link_id_entity(etype, inst, pat, bb, matcher)
    if etype == "ActorOrigin":
        ok = inst in consts.ACTOR_ORIGIN_SEED
        return _link("linked" if ok else "review", etype, inst, "exact_seed" if ok else "", inst if ok else "", reason="" if ok else "not_in_closed_seed")
    if etype == "RootCause":
        if inst in consts.ROOT_CAUSE_SEED:
            return _link("linked", etype, inst, "exact_seed", inst)
        return _semantic(etype, inst, matcher, bb, open_type=True)
    if etype == "Tactic":
        key = bb.tactic_names.get(actors.norm(inst))
        if key:
            return _link("linked", etype, inst, "exact_name", key, bb.attack["tactics"][key]["name"])
        return _semantic(etype, inst, matcher, bb, open_type=False)
    if etype == "ThreatActor":
        return _link_actor(inst, bb, doc_id)
    if etype == "MalwareFamily":
        hits = {h["id"]: h for h in bb.software_idx.get(actors.norm(inst), [])}
        if len(hits) == 1:
            h = next(iter(hits.values()))
            return _link("linked", etype, inst, "exact_name_or_alias", h["id"], h["name"])
        if len(hits) > 1:
            return _link("review", etype, inst, reason="ambiguous_software_name", candidates=[{"id": i, "name": h["name"]} for i, h in hits.items()])
        return _semantic(etype, inst, matcher, bb, open_type=True)
    if etype == "Organization":
        canon = ir.canonical_org(inst, bb.org_idx)
        if canon in consts.ORG_ALIAS_SEED:
            return _link("linked", etype, inst, "alias_dictionary", canon, canon)
        return _link("new_pending", etype, inst, reason="not_in_alias_dictionary")
    if etype == "Incident":
        inc = (incident_map or {}).get((doc_id, actors.norm(inst)))
        if inc:
            return _link("linked", etype, inst, "incident_resolution", inc, inc)
        return _link("review", etype, inst, reason="incident_not_in_document_mentions")
    if etype in consts.ENTITY_TYPES_TO_ADD_INSTANCES:                  # Campaign, AttackBehavior, Asset, Product
        return _link("new_pending", etype, inst, reason="open_type_new_node")
    return _link("review", etype, inst, reason="unknown_entity_type")


def _from_decision(etype: str, inst: str, h: dict) -> dict:
    extra = {"decided_by": h["by"], "decided_at": h["at"], "decision_note": h.get("note", "")}
    if h["decision"] == "link" and etype == "Campaign":              # 캠페인은 뼈대가 없어 다른 캠페인 노드에 합친다. 그래프 키는 대상 이름을 따른다
        return _link("new_confirmed", etype, inst, "human_decision", node_id=h["node_id"], node_name=h.get("node_name", "") or h["node_id"],
                     reason="human_merged_into_campaign", merged_into=h["node_id"], **extra)
    if h["decision"] == "link":
        return _link("linked", etype, inst, "human_decision", h["node_id"], h.get("node_name", ""), **extra)
    if h["decision"] == "new":
        return _link("new_confirmed", etype, inst, "human_decision", reason="human_confirmed_new_node", **extra)
    return _link("excluded", etype, inst, "human_decision", reason="human_excluded", **extra)


def _link_id_entity(etype: str, inst: str, pat: str, bb: Backbone, matcher) -> dict:
    ident = inst.upper().replace(" ", "")
    if re.match(pat, ident):
        if etype == "Vulnerability":
            if ident in bb.kev["vulnerabilities"]:
                return _link("linked", etype, inst, "exact_id", ident, bb.kev["vulnerabilities"][ident]["name"])
            return _link("unverified_id", etype, inst, node_id=ident, reason="cve_not_in_kev_list_full_cve_list_not_loaded")
        if etype == "Weakness":
            w = bb.cwe["weaknesses"].get(ident.replace("CWE-", ""))
            if w:
                return _link("linked", etype, inst, "exact_id", ident, w["name"])
            return _link("review", etype, inst, node_id=ident, reason="cwe_id_not_in_catalog")
        if etype == "Technique":
            t = bb.attack["techniques"].get(ident)
            if t:
                return _link("linked", etype, inst, "exact_id", ident, t["name"])
            new = bb.attack.get("replaced_techniques", {}).get(ident)
            if new:
                return _link("review", etype, inst, node_id=ident, reason="replaced_attack_id", replaced_by=new)
            return _link("review", etype, inst, node_id=ident, reason="attack_id_not_in_catalog")
    # ID 형식이 아님: 이름으로 정확히 일치하는지만 보고, 아니면 이름만 남긴다
    if etype == "Weakness":
        cid = bb.cwe_names.get(actors.norm(inst))
        if cid:
            return _link("linked", etype, inst, "exact_name", cid, inst)
        return _semantic(etype, inst, matcher, bb, open_type=False)
    if etype == "Technique":
        ids = bb.tech_names.get(actors.norm(inst), [])
        if len(ids) == 1:
            return _link("linked", etype, inst, "exact_name", ids[0], inst)
        if not ids:
            return _semantic(etype, inst, matcher, bb, open_type=False)
        return _link("review", etype, inst, reason="ambiguous_technique_name", candidates=[{"id": i} for i in ids])
    return _link("no_id", etype, inst, reason="name_only_no_id_in_document")      # Vulnerability: 'DirtyCow'처럼 번호 없이 이름만


def _flat_actor_candidates(c: dict) -> list[dict]:
    """`actors.plan_actor`의 후보(출처별 사전)를 다른 종류와 같은 목록 모양으로 편다."""
    out = []
    for src in ("attack", "misp", "software"):
        for h in c.get(src, []):
            out.append({"id": h.get("id", ""), "name": h.get("name", ""), "source": src})
    out += [{"id": g if isinstance(g, str) else g.get("id", ""), "name": "", "source": "possible_attack_group"} for g in c.get("possible_attack_groups", [])]
    return out


def _link_actor(inst: str, bb: Backbone, doc_id: str | None) -> dict:
    plan = actors.plan_actor(inst, bb.actor_idx, bb.attack, consts.ACTOR_ALIAS_SEED, doc_id=doc_id, decisions=bb.decisions)
    cands = _flat_actor_candidates(plan["candidates"])
    if plan["action"] == "link":
        g = bb.attack["groups"][plan["link_to"]]
        return _link("linked", "ThreatActor", inst, plan["reason"], plan["link_to"], g["name"])
    if plan["action"] == "rejected":
        return _link("rejected", "ThreatActor", inst, plan["reason"], reason="human_rejected", rejection=plan.get("rejection"))
    if plan["create_node"]:
        return _link("new_pending", "ThreatActor", inst, reason=plan["reason"], node_status=plan["node"]["status"], candidates=cands)
    return _link("review", "ThreatActor", inst, reason=plan["reason"], candidates=cands)


# ── 문서 묶음 ─────────────────────────────────────────────────────────────────
def _mentions(docs: list[dict]) -> list[dict]:
    out = []
    for d in docs:
        for i, m in enumerate(d.get("incident_mentions", [])):
            sig = set(m.get("signals", []))
            sig |= set(ir.signals_from_triplets([t for t in d.get("kg_extraction_triplets", [])
                                                 if actors.norm(t["source_entity_instance"]) == actors.norm(m["name"])]))
            span = {"start": m.get("attack_span_start") or None, "end": m.get("attack_span_end") or None}
            out.append({"mention_id": f"{d['doc_id']}#{i}", "doc_id": d["doc_id"], "name": m["name"], "breached_org": m["breached_org"],
                        "headline_date": m.get("headline_date") or None, "attack_span": span if span["start"] else None,
                        "signals": sorted(sig)})
    return out


def link_documents(docs: list[dict], bb: Backbone, matcher: SemanticMatcher | None = None, group_registry: dict | None = None) -> dict:
    """추출 JSON 목록 → 연결 결과. 사건은 문서 전체를 보고 먼저 정하고, 나머지 개체는 문서별로 잇는다."""
    groups = MG.load() if group_registry is None else group_registry         # 사람이 확정한 수치 집단 목록
    mentions = _mentions(docs)
    res = ir.resolve(mentions, decisions=bb.incident_decisions) if mentions else {"incidents": [], "mention_to_incident": {}, "review_queue": [], "review_pairs": [], "inherited_pairs": []}
    for inc in res["incidents"]:                      # 문서가 침해 조직을 밝히지 않은 사건(예: 보안 업체 보고서)은 이름 있는 사건에 합치지 않고 사람이 본다
        if inc["breached_org"] == "unknown-org":
            inc["needs_review"] = True
            inc["review_reasons"] = [*inc["review_reasons"], "breached_org_unknown"]
    by_mid = {m["mention_id"]: m for m in mentions}
    incident_map = {(by_mid[mid]["doc_id"], actors.norm(by_mid[mid]["name"])): inc for mid, inc in res["mention_to_incident"].items()}
    cache: dict = {}
    linked_docs, queue, nodes = [], {}, {}

    def one(etype, inst, doc_id):
        key = (etype, actors.norm(inst), doc_id if etype == "Incident" else None)
        if key not in cache:
            cache[key] = link_entity(etype, inst, bb, matcher, doc_id, incident_map)
        return cache[key]

    for d in docs:
        out = {**d, "kg_extraction_triplets": []}
        for t in d.get("kg_extraction_triplets", []):
            s = one(t["source_entity_type"], t["source_entity_instance"], d["doc_id"])
            g = one(t["target_entity_type"], t["target_entity_instance"], d["doc_id"])
            out["kg_extraction_triplets"].append({**t, "source_link": s, "target_link": g})
            for lk in (s, g):
                _collect(lk, d["doc_id"], t.get("evidence_quote", ""), queue, nodes)
        out["entities_linked"] = [{**e, "link": one(e["entity_type"], e["entity_instance"], d["doc_id"])} for e in d.get("entities_extracted", [])]
        for e in out["entities_linked"]:
            _collect(e["link"], d["doc_id"], "", queue, nodes)
        out["measurements"] = [MG.apply_to_measurement({**m, "incident_id": (incident_map or {}).get((d["doc_id"], actors.norm(m.get("incident", ""))), "")}, groups)
                               for m in d.get("measurements", [])]
        out["link_summary"] = _summary(out)
        linked_docs.append(out)
    _campaign_candidates(linked_docs, queue)
    return {"docs": linked_docs, "incidents": res["incidents"], "incident_review_queue": res["review_queue"],
            "incident_review_rows": IR.build_rows(res, mentions) if mentions else [],
            "entity_review_queue": sorted(queue.values(), key=lambda r: (r["entity_type"], r["instance"])),
            "new_nodes": sorted(nodes.values(), key=lambda n: (n["entity_type"], n["instance"]))}


def _campaign_candidates(docs: list[dict], queue: dict) -> None:
    """캠페인은 이름이 달라도 같은 것일 수 있고 범위가 다를 수도 있어서(공격 도구 중심 작전 vs 한 해 사고 전체) 자동으로 합치지 않는다.
    같은 실행의 다른 캠페인을 후보로 붙여 사람이 보게 한다. 비교할 다른 캠페인이 없으면 줄을 만들지 않는다."""
    import difflib
    members: dict[str, set] = {}
    shown: dict[str, str] = {}
    for d in docs:
        for t in d.get("kg_extraction_triplets", []):
            if t["relation"] != "PART_OF_CAMPAIGN" or t["target_link"]["status"] == "excluded":
                continue
            tl = t["target_link"]
            k = actors.norm(tl.get("node_name") or tl["instance"]) if tl.get("merged_into") else actors.norm(tl["instance"])
            shown.setdefault(k, tl.get("node_name") or tl["instance"])
            members.setdefault(k, set()).add(t["source_link"].get("node_id") or t["source_entity_instance"])
    for key in [k for k in queue if k[0] == "Campaign"]:
        others = [k for k in shown if k != key[1]]
        if not others:
            del queue[key]                                               # 비교 대상이 없으면 물을 것이 없다
            continue
        mine = members.get(key[1], set())
        cands = [{"id": shown[o], "name": shown[o], "shared_incidents": len(mine & members[o]),
                  "name_similarity": round(difflib.SequenceMatcher(None, key[1], o).ratio(), 2)} for o in others]
        cands.sort(key=lambda c: (-c["shared_incidents"], -c["name_similarity"]))
        queue[key]["candidates"] = json.dumps(cands[:3], ensure_ascii=False)
        queue[key]["reason"] = "campaign_scope_may_differ_ask_human"


REVIEW_NEW_TYPES = {"MalwareFamily", "ThreatActor", "RootCause", "Organization", "Product", "Campaign"}     # 뼈대나 시드와 비교할 수 있는 종류의 새 노드는 사람이 본다


def _collect(lk: dict, doc_id: str, evidence: str, queue: dict, nodes: dict) -> None:
    key = (lk["entity_type"], actors.norm(lk["instance"]))
    if lk["status"] in ("review", "unverified_id", "no_id") or (lk["status"] == "new_pending" and lk["entity_type"] in REVIEW_NEW_TYPES):
        r = queue.setdefault(key, {"entity_type": lk["entity_type"], "instance": lk["instance"], "status": lk["status"],
                                   "reason": lk["reason"], "suggested_id": lk.get("suggested_id", lk.get("node_id", "")),
                                   "candidates": json.dumps(lk.get("candidates", [])[:3], ensure_ascii=False), "docs": [], "evidence": evidence})
        if doc_id not in r["docs"]:
            r["docs"].append(doc_id)
    if lk["status"] in ("new_pending", "new_confirmed"):
        n = nodes.setdefault(key, {"entity_type": lk["entity_type"], "instance": lk["instance"], "status": lk["status"], "docs": []})
        if doc_id not in n["docs"]:
            n["docs"].append(doc_id)


def _summary(doc: dict) -> dict:
    from collections import Counter
    c = Counter()
    for t in doc["kg_extraction_triplets"]:
        for k in ("source_link", "target_link"):
            c[t[k]["status"]] += 1
    return dict(c)


def has_judgments(path: Path) -> bool:
    if not Path(path).exists():
        return False
    with open(path, encoding="utf-8-sig", newline="") as f:
        return any((r.get("judge") or "").strip() for r in csv.DictReader(f))


def write_review_csv(rows: list[dict], path: Path, force: bool = False) -> None:
    if not force and has_judgments(path):
        raise FileExistsError(f"{path}에 사람이 판정한 내용이 있어 덮어쓰지 않았음. 먼저 link_review.py로 반영하거나 --force로만 덮어씀")
    cols = ["행", "entity_type", "instance", "status", "reason", "suggested_id", "candidates", "docs", "evidence", "judge", "judge_id", "judge_note"]
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, cols, lineterminator="\r\n")
        w.writeheader()
        for i, r in enumerate(rows, 2):
            w.writerow({"행": i, **r, "docs": ", ".join(r["docs"]), "judge": "", "judge_id": "", "judge_note": ""})


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--extracted", type=Path, required=True, help="extraction_agent.py의 출력 폴더")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--semantic", action="store_true", help="bge-m3와 Claude로 의미 후보를 만든다(모델 내려받기와 API 키 필요)")
    ap.add_argument("--force", action="store_true", help="판정이 들어 있는 entity_review.csv도 덮어쓴다")
    a = ap.parse_args()
    bb = Backbone.load()
    matcher = None
    if a.semantic:
        from sentence_transformers import SentenceTransformer

        import embedding_eval as E
        from llm import ClaudeClient
        matcher = SemanticMatcher(E.build_index(), SemanticEncoder(SentenceTransformer("BAAI/bge-m3", device="cpu")), ClaudeClient(), bb.semantic_names())
    docs = [json.load(open(p, encoding="utf-8")) for p in sorted(a.extracted.glob("*.json"))]
    res = link_documents(docs, bb, matcher)
    a.out.mkdir(parents=True, exist_ok=True)
    for d in res["docs"]:
        (a.out / f"{d['doc_id']}.json").write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
    for name in ("incidents", "new_nodes", "incident_review_queue"):
        (a.out / f"{name}.json").write_text(json.dumps(res[name], ensure_ascii=False, indent=2), encoding="utf-8")
    write_review_csv(res["entity_review_queue"], a.out / "entity_review.csv", force=a.force)
    IR.write_sheet(res["incident_review_rows"], a.out / "incident_review.csv", force=a.force)
    print(json.dumps({"docs": len(docs), "incidents": len(res["incidents"]), "entity_review": len(res["entity_review_queue"]),
                      "new_nodes": len(res["new_nodes"]), "incident_review": len(res["incident_review_queue"])}, ensure_ascii=False))


class SemanticEncoder:
    """SentenceTransformer를 `encode(list[str])` 한 가지 모양으로 감싼다."""
    def __init__(self, model):
        self.model = model

    def encode(self, texts):
        return self.model.encode(list(texts), batch_size=32, normalize_embeddings=True, show_progress_bar=False)


if __name__ == "__main__":
    main()
