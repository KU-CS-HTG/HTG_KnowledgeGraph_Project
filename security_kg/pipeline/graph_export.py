"""연결된 추출 결과를 그래프 파일로 내보낸다(원본 `kg_create/neo4j_v2.py`의 대체, 1번 방식: 파일로 먼저 내보내기).

입력: `entity_linking.py`의 출력 폴더(문서별 JSON, `incidents.json`).
출력(폴더):
  nodes_<종류>.csv     종류마다 하나. 열: node_id, name, status, origin, method, docs, surface_forms, decided_by (+사건은 breached_org 등)
  edges_<관계>.csv     관계마다 하나. 열: edge_id, source_id, target_id, relation, assertion_status, evidence_quote, doc_id, source_type,
                       document_date, quote_verified, origin(document 또는 backbone)
  load.cypher          Neo4j에 넣는 질의(MERGE라서 다시 실행해도 중복이 생기지 않음). CSV를 Neo4j의 import 폴더에 복사해서 쓴다
  graph_report.json    개수, 상태별 노드, 건너뛴 관계와 이유

규칙
  - 노드 키 = `<종류>:<노드 ID>`. 새 노드와 연결 못 한 이름은 `<종류>:NEW:<정규화한 이름>` 또는 `...:UNLINKED:<이름>`.
  - `excluded`(사람이 버림)는 노드와 그 노드에 걸린 관계를 모두 뺀다. `ontology_conformed`가 거짓인 관계도 뺀다.
  - 상태(`linked`, `new_confirmed`, `new_pending`, `review`, `unverified_id`, `no_id`)는 노드 속성으로 남겨 질의에서 확정된 것만 거를 수 있게 한다.
  - 관계마다 확정·주장·추정 구분, 근거 문장, 출처 문서와 출처 유형, 근거 문장 검증 여부를 붙인다. 같은 관계가 여러 문서에 있으면 문서마다 따로 둔다.
  - 뼈대에서 유도한 관계(기법 → 전술, 악성코드 → 기법, CVE → CWE)는 연결된 노드에 대해서만 만들고 `origin=backbone`으로 구분한다(결정 D8).
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from _paths import consts  # noqa: I001  (먼저 불러와야 상위 폴더의 모듈을 찾는다)

import attack_mapping as AM  # noqa: E402
import entity_linking as L  # noqa: E402
import local_software as LS  # noqa: E402
import technique_mapping as TM  # noqa: E402

LOCAL_SOFTWARE = set(LS.load().get("entries", {}))      # data/local_software.json의 ID(LS0001…)
NODE_COLS = ["node_id", "name", "status", "origin", "method", "docs", "surface_forms", "decided_by"]
INCIDENT_COLS = ["breached_org", "needs_review", "review_reasons"]
MEASUREMENT_COLS = ["metric", "raw", "value", "value_high", "unit_kind", "currency", "qualifier", "group", "basis", "as_of", "review"]
EDGE_COLS = ["edge_id", "source_id", "target_id", "relation", "assertion_status", "evidence_quote", "doc_id", "source_type",
             "document_date", "quote_verified", "origin", "confidence", "counted", "reviewed_by"]
SEP = ";"
STATUS_RANK = {"linked": 0, "new_confirmed": 1, "new_pending": 2, "unverified_id": 3, "review": 4, "no_id": 5}


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().casefold()


def node_key(lk: dict) -> str:
    """연결 결과 하나가 가리키는 노드 키."""
    et, nid = lk["entity_type"], lk.get("node_id") or ""
    if et == "Campaign" and lk.get("merged_into"):                  # 사람이 다른 캠페인에 합친 것: 대상 캠페인의 노드 키를 쓴다
        return f"Campaign:NEW:{_norm(lk['merged_into'])}"
    if lk["status"] in ("linked", "unverified_id") and nid:
        return f"{et}:{nid}"
    if nid and lk["status"] == "review":
        return f"{et}:{nid}"                       # 폐기된 기법 ID처럼 ID는 있지만 확인이 필요한 것
    tag = "UNLINKED" if lk["status"] in ("no_id", "review") else "NEW"
    return f"{et}:{tag}:{_norm(lk['instance'])}"


class Graph:
    def __init__(self, bb: L.Backbone):
        self.bb = bb
        self.nodes: dict[str, dict] = {}
        self.edges: list[dict] = []
        self.skipped = Counter()
        self.skipped_examples: dict[str, list] = defaultdict(list)

    def add_node(self, lk: dict, doc_id: str | None, origin: str | None = None) -> str:
        key = node_key(lk)
        et = lk["entity_type"]
        n = self.nodes.get(key)
        if n is None:
            is_local = et == "MalwareFamily" and key.split(":", 1)[1] in LOCAL_SOFTWARE        # 우리가 등록한 소프트웨어는 외부 표준(backbone)과 구분한다
            n = self.nodes[key] = {"node_id": key, "label": et, "name": lk.get("node_name") or lk["instance"], "status": lk["status"],
                                   "origin": origin or ("local" if is_local and lk["status"] == "linked" else
                                                        "backbone" if lk["status"] == "linked" and et in consts.BACKBONE_ENTITY_TYPES else "document"),
                                   "method": lk.get("method", ""), "docs": set(), "surface_forms": set(), "decided_by": lk.get("decided_by", "")}
        if STATUS_RANK.get(lk["status"], 9) < STATUS_RANK.get(n["status"], 9):          # 같은 노드를 가리키는 더 확실한 상태를 따른다
            n["status"], n["method"] = lk["status"], lk.get("method", "")
        if doc_id:
            n["docs"].add(doc_id)
        n["surface_forms"].add(lk["instance"])
        return key

    def skip(self, why: str, example: str) -> None:
        self.skipped[why] += 1
        if len(self.skipped_examples[why]) < 3:
            self.skipped_examples[why].append(example)

    # ── 뼈대에서 유도한 관계 ──
    def add_backbone_edges(self) -> None:
        att, cwe, kev = self.bb.attack, self.bb.cwe, self.bb.kev["vulnerabilities"]
        seen = set()

        def edge(src, rel, dst):
            if (src, rel, dst) in seen:
                return
            seen.add((src, rel, dst))
            self.edges.append({"edge_id": f"backbone:{src}|{rel}|{dst}", "source_id": src, "target_id": dst, "relation": rel,
                               "assertion_status": consts.BACKBONE_DERIVED_LABEL, "evidence_quote": "", "doc_id": "", "source_type": "backbone",
                               "document_date": "", "quote_verified": "", "origin": "backbone", "confidence": "", "counted": "", "reviewed_by": ""})

        def bnode(et, nid, name):
            return self.add_node({"entity_type": et, "instance": name, "node_id": nid, "node_name": name, "status": "linked", "method": "backbone"}, None, "backbone")

        for key, n in list(self.nodes.items()):
            if n["status"] not in ("linked",):
                continue
            et, nid = n["label"], key.split(":", 1)[1]
            if et == "Technique" and nid in att["techniques"]:
                for tac in att["techniques"][nid].get("tactics", []):
                    if tac in att["tactics"]:
                        edge(key, "PART_OF_TACTIC", bnode("Tactic", tac, att["tactics"][tac]["name"]))
            elif et == "MalwareFamily" and nid in att["software"]:
                for tid in att["software"][nid].get("techniques", []):
                    if tid in att["techniques"]:
                        tkey = bnode("Technique", tid, att["techniques"][tid]["name"])
                        edge(key, "USES_TECHNIQUE", tkey)
        for key, n in list(self.nodes.items()):                       # 위에서 새로 생긴 기법의 전술도 이어 준다
            if n["label"] == "Technique" and n["origin"] == "backbone":
                nid = key.split(":", 1)[1]
                for tac in att["techniques"].get(nid, {}).get("tactics", []):
                    if tac in att["tactics"]:
                        edge(key, "PART_OF_TACTIC", bnode("Tactic", tac, att["tactics"][tac]["name"]))
        for key, n in list(self.nodes.items()):
            if n["label"] == "Vulnerability" and n["status"] == "linked":
                for c in kev.get(key.split(":", 1)[1], {}).get("cwe_display", []):
                    if c.replace("CWE-", "") in cwe["weaknesses"]:
                        edge(key, "HAS_WEAKNESS", bnode("Weakness", c, cwe["weaknesses"][c.replace("CWE-", "")]["name"]))


def add_mapping_edges(g: Graph, records: dict) -> None:
    """행동 노드 → ATT&CK 기법 노드(`MAPPED_TO_TECHNIQUE`). 사람이 확인한 것(human_confirmed)만 확정으로 세고, AI 제안은
    `assertion_status=ai_suggested`, `counted=false`로 구분해 올린다. 기각(human_rejected)과 맞는 기법 없음(no_match)은 올리지 않는다."""
    by_text = TM.records_by_text(records)
    catalog = g.bb.attack["techniques"]
    for key, n in list(g.nodes.items()):
        if n["label"] != "AttackBehavior":
            continue
        rec = next((by_text[f] for f in n["surface_forms"] if f in by_text), None)
        if not rec:
            continue
        for i, t in enumerate(AM.effective_techniques(rec, catalog, replaced=g.bb.attack.get("replaced_techniques"))):
            if t.get("stale"):
                g.skip("ATT&CK 갱신으로 목록에서 사라진 기법", f"{n['name'][:30]}: {t['id']}")
                continue
            tkey = g.add_node({"entity_type": "Technique", "instance": t["name"], "node_id": t["id"], "node_name": t["name"], "status": "linked",
                               "method": "backbone"}, None, "backbone")
            g.edges.append({"edge_id": f"mapping:{key}|{t['id']}", "source_id": key, "target_id": tkey, "relation": "MAPPED_TO_TECHNIQUE",
                            "assertion_status": t["label"], "evidence_quote": " ".join((t.get("evidence_quote") or "").split()), "doc_id": ";".join(sorted(n["docs"])),
                            "source_type": "", "document_date": "", "quote_verified": "", "origin": "mapping", "confidence": t.get("confidence") or "",
                            "counted": str(bool(t["counted"])).lower(), "reviewed_by": t.get("reviewed_by") or ""})


def build(docs: list[dict], incidents: list[dict], bb: L.Backbone, records: dict | None = None) -> Graph:
    g = Graph(bb)
    inc_info = {i["incident_id"]: i for i in incidents}
    for d in docs:
        for idx, t in enumerate(d.get("kg_extraction_triplets", [])):
            s, o = t["source_link"], t["target_link"]
            if not t.get("ontology_conformed", True):
                g.skip("관계가 온톨로지에 맞지 않음", f"{d['doc_id']}: {t['source_entity_instance']} -{t['relation']}-> {t['target_entity_instance']}")
                continue
            if "excluded" in (s["status"], o["status"]):
                g.skip("사람이 제외한 개체에 걸린 관계", f"{d['doc_id']}: {t['source_entity_instance']} -{t['relation']}-> {t['target_entity_instance']}")
                continue
            a, b = g.add_node(s, d["doc_id"]), g.add_node(o, d["doc_id"])
            g.edges.append({"edge_id": f"{d['doc_id']}#{idx}", "source_id": a, "target_id": b, "relation": t["relation"],
                            "assertion_status": t["assertion_status"], "evidence_quote": " ".join(t.get("evidence_quote", "").split()),
                            "doc_id": d["doc_id"], "source_type": d.get("source_type", ""), "document_date": d.get("document_date", ""),
                            "quote_verified": str(bool(t.get("quote_verified"))).lower(), "origin": "document", "confidence": "", "counted": "", "reviewed_by": ""})
    for d in docs:                                                     # 수치 기록 → Measurement 노드 + Incident -HAS_MEASUREMENT-> Measurement
        for idx, m in enumerate(d.get("measurements", [])):
            if not m.get("incident_id") and not (m.get("incident") or "").strip() and (m.get("scope") or "").strip():
                continue                                                # 사건 밖 수치(예: 16개사 합계)는 노드로 만들지 않고 measurements.md에만 둔다
            if not m.get("incident_id"):
                g.skip("수치가 가리키는 사건을 문서의 사건 언급에서 찾지 못함", f"{d['doc_id']}: {m.get('incident')} / {m.get('raw')}")
                continue
            if f"Incident:{m['incident_id']}" not in g.nodes:
                g.skip("수치가 가리키는 사건 노드가 그래프에 없음", f"{d['doc_id']}: {m['incident_id']} / {m['raw']}")
                continue
            mid = f"Measurement:{d['doc_id']}#{idx}"
            g.nodes[mid] = {"node_id": mid, "label": "Measurement", "name": m["raw"], "status": "review" if m.get("review") else "document_extracted",
                            "origin": "document", "method": "rule_normalization", "docs": {d["doc_id"]}, "surface_forms": {m["raw"]}, "decided_by": "",
                            **{c: ("" if m.get(c) is None else m.get(c)) for c in MEASUREMENT_COLS if c not in ("raw", "review")},
                            "raw": m["raw"], "review": SEP.join(m.get("review", []))}
            g.edges.append({"edge_id": f"{d['doc_id']}#m{idx}", "source_id": f"Incident:{m['incident_id']}", "target_id": mid, "relation": "HAS_MEASUREMENT",
                            "assertion_status": m["assertion_status"], "evidence_quote": " ".join((m.get("evidence") or "").split()),
                            "doc_id": d["doc_id"], "source_type": d.get("source_type", ""), "document_date": d.get("document_date", ""),
                            "quote_verified": str(bool(m.get("evidence_verified"))).lower(), "origin": "document", "confidence": "", "counted": "", "reviewed_by": ""})
    for key, n in g.nodes.items():                                     # 사건 노드에 사건 해소 결과를 붙인다
        if n["label"] == "Incident" and n["status"] == "linked":
            info = inc_info.get(key.split(":", 1)[1], {})
            n["breached_org"] = info.get("breached_org", "")
            n["needs_review"] = str(bool(info.get("needs_review"))).lower()
            n["review_reasons"] = SEP.join(info.get("review_reasons", []))
    if records:
        add_mapping_edges(g, records)
    g.add_backbone_edges()
    return g


def write_measurement_report(docs: list[dict], incidents: list[dict], out: Path) -> int:
    """사건별 수치를 지표·집단·기준별로 나란히 정리한 measurements.md를 쓴다. 출처 간 차이는 조정하지 않는다."""
    import measurements as M
    recs = [{**m, "incident": m["incident_id"]} for d in docs for m in d.get("measurements", []) if m.get("incident_id")]
    mention_docs = defaultdict(set)
    for d in docs:
        for t in d.get("kg_extraction_triplets", []):
            for lk in (t["source_link"], t["target_link"]):
                if lk["entity_type"] == "Incident" and lk.get("node_id"):
                    mention_docs[lk["node_id"]].add(d["doc_id"])
    lines = ["# 사건별 수치 (measurements.py가 만든 요약)", "",
             "- 같은 지표라도 집단(고객/임직원 등)과 기준(total=누계, increment=추가분, component=합계의 한 항목)이 다르면 따로 묶는다.",
             "- 출처 간 차이는 조정하지 않는다. 사람 확인이 필요한 행은 '← 사람 확인'으로 표시한다.", ""]
    for inc in sorted(incidents, key=lambda i: i["incident_id"]):
        s = M.summarize_measurements(recs, inc["incident_id"], len(mention_docs.get(inc["incident_id"], ())))
        lines += ["```", M.render_measurements(s), "```", ""]
    unscoped = M.summarize_unscoped([{**m, "doc_id": d["doc_id"]} for d in docs for m in d.get("measurements", []) if not m.get("incident_id")])
    if unscoped:
        lines += ["# 특정 사건에 속하지 않는 수치", "", "- 여러 기관의 합계처럼 사건 하나의 피해가 아닌 수치. 그래프의 Measurement 노드로 만들지 않고 이 보고서에만 둔다.", "",
                  "```", M.render_unscoped(unscoped), "```", ""]
    (out / "measurements.md").write_text("\n".join(lines), encoding="utf-8")
    return len(recs)


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def write(g: Graph, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    for old in list(out.glob("nodes_*.csv")) + list(out.glob("edges_*.csv")):
        old.unlink()                                                  # 이전 실행의 파일이 섞이지 않게 한다
    by_label = defaultdict(list)
    for n in g.nodes.values():
        by_label[n["label"]].append(n)
    for label, ns in by_label.items():
        cols = NODE_COLS + (INCIDENT_COLS if label == "Incident" else MEASUREMENT_COLS if label == "Measurement" else [])
        with open(out / f"nodes_{_safe(label)}.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, cols, lineterminator="\n")
            w.writeheader()
            for n in sorted(ns, key=lambda x: x["node_id"]):
                row = {**n, "docs": SEP.join(sorted(n["docs"])), "surface_forms": SEP.join(sorted(n["surface_forms"]))}
                w.writerow({c: row.get(c, "") for c in cols})
    by_rel = defaultdict(list)
    for e in g.edges:
        by_rel[e["relation"]].append(e)
    for rel, es in by_rel.items():
        with open(out / f"edges_{_safe(rel)}.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, EDGE_COLS, lineterminator="\n")
            w.writeheader()
            w.writerows(es)
    (out / "load.cypher").write_text(cypher(sorted(by_label), {r: [e for e in es] for r, es in sorted(by_rel.items())}), encoding="utf-8")
    report = {"nodes": {l: len(v) for l, v in sorted(by_label.items())}, "edges": {r: len(v) for r, v in sorted(by_rel.items())},
              "nodes_by_status": dict(Counter(n["status"] for n in g.nodes.values())),
              "edges_by_origin": dict(Counter(e["origin"] for e in g.edges)),
              "skipped_edges": dict(g.skipped), "skipped_examples": dict(g.skipped_examples),
              "nodes_needing_review": sorted(k for k, n in g.nodes.items() if n["status"] in ("review", "unverified_id", "no_id", "new_pending") and n["label"] in L.REVIEW_NEW_TYPES | {"Vulnerability", "Weakness", "Technique"}
                                             and (n["label"] != "Campaign" or sum(m["label"] == "Campaign" and m["status"] == "new_pending" for m in g.nodes.values()) > 1))}
    (out / "graph_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def cypher(labels: list[str], rels: dict) -> str:
    lines = ["// 이 파일은 graph_export.py가 만들었다. MERGE를 쓰므로 다시 실행해도 중복되지 않는다.",
             "// 사용: nodes_*.csv와 edges_*.csv를 Neo4j의 import 폴더에 복사한 뒤 cypher-shell 또는 Neo4j Browser에서 실행한다.",
             "CREATE CONSTRAINT entity_node_id IF NOT EXISTS FOR (n:Entity) REQUIRE n.node_id IS UNIQUE;", ""]
    for label in labels:
        lb = _safe(label)
        extra = ("\n    n.breached_org = row.breached_org, n.needs_review = (row.needs_review = 'true'), n.review_reasons = row.review_reasons,"
                 if label == "Incident" else
                 "\n    n.metric = row.metric, n.raw = row.raw, n.value = toInteger(row.value), n.value_high = toInteger(row.value_high), n.unit_kind = row.unit_kind,"
                 "\n    n.currency = row.currency, n.qualifier = row.qualifier, n.`group` = row.group, n.basis = row.basis, n.as_of = row.as_of, n.review = row.review,"
                 if label == "Measurement" else "")
        lines += [f"// 노드: {label}",
                  f"LOAD CSV WITH HEADERS FROM 'file:///nodes_{lb}.csv' AS row",
                  f"MERGE (n:Entity {{node_id: row.node_id}})",
                  f"SET n:{lb}, n.name = row.name, n.status = row.status, n.origin = row.origin, n.method = row.method,{extra}",
                  "    n.docs = split(row.docs, ';'), n.surface_forms = split(row.surface_forms, ';'), n.decided_by = row.decided_by;", ""]
    for rel in rels:
        rb = _safe(rel)
        lines += [f"// 관계: {rel}",
                  f"LOAD CSV WITH HEADERS FROM 'file:///edges_{rb}.csv' AS row",
                  "MATCH (a:Entity {node_id: row.source_id}), (b:Entity {node_id: row.target_id})",
                  f"MERGE (a)-[r:{rb} {{edge_id: row.edge_id}}]->(b)",
                  "SET r.assertion_status = row.assertion_status, r.evidence_quote = row.evidence_quote, r.doc_id = row.doc_id,",
                  "    r.source_type = row.source_type, r.document_date = row.document_date,",
                  "    r.quote_verified = (row.quote_verified = 'true'), r.origin = row.origin,",
                  "    r.confidence = row.confidence, r.counted = (row.counted = 'true'), r.reviewed_by = row.reviewed_by;", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--linked", type=Path, required=True, help="entity_linking.py의 출력 폴더")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    docs = [json.load(open(p, encoding="utf-8")) for p in sorted(a.linked.glob("*.json")) if "doc_id" in json.load(open(p, encoding="utf-8"))]
    incidents = json.load(open(a.linked / "incidents.json", encoding="utf-8"))
    records = TM.merge_records(TM.load_json(TM.PROPOSALS, {"behaviors": {}}), TM.load_json(TM.DECISIONS, {"behaviors": {}}))
    rep = write(build(docs, incidents, L.Backbone.load(), records), a.out)
    write_measurement_report(docs, incidents, a.out)
    print(json.dumps({k: rep[k] for k in ("nodes", "edges", "nodes_by_status", "skipped_edges")}, ensure_ascii=False))


if __name__ == "__main__":
    main()
