"""키 없이 도는 시험: 가짜 LLM 응답으로 문서 → 추출 JSON → 적합성 검사까지의 흐름을 확인한다. 실행: python test_pipeline.py"""
import json
import tempfile
from pathlib import Path

from conformance import check_campaign_support, check_entity, check_triplet, quote_in_document
from doc_text import extract_text
from extraction_agent import run
from types import SimpleNamespace as NS

from llm import ClaudeClient, FakeClient, _tool_schema
from models import Kg_Extraction_Model

DOC = ("쿠팡은 2025년 12월 개인정보 유출 사고를 공지했다. " * 6 + "\n\n"
       "개인정보위는 '취약한 인증체계 설계·운영, 과도한 접근권한 부여, 관리정책 부재'로 판단했다. 전직 직원이 퇴사 후 서명키를 악용했다.\n"
       "The attacker exploited CVE-2016-5195 on the server.")


def triplet(**kw):
    t = {"source_entity_instance": "쿠팡 유출", "source_entity_type": "Incident", "relation": "HAS_ROOT_CAUSE",
         "target_entity_instance": "WEAK_ACCESS_CONTROL", "target_entity_type": "RootCause", "assertion_status": "confirmed",
         "evidence_quote": "과도한 접근권한 부여"}
    t.update(kw)
    return t

def test_entity_linking():
    """뼈대는 실제 `data/` 파일을 쓰고, 의미 후보 단계는 가짜 임베딩과 가짜 LLM으로 시험한다."""
    import numpy as np
    import entity_linking as L

    bb = L.Backbone.load()
    bb.link_decisions = __import__("link_decisions").empty()               # 실제 data/의 사람 결정에 시험이 좌우되지 않게 한다
    bb.incident_decisions = __import__("incident_review").empty()
    ln = lambda t, i, **kw: L.link_entity(t, i, bb, **kw)
    # 정확한 ID: 형식이 맞아도 우리 목록에 없으면 연결하지 않고 표시한다
    assert ln("Vulnerability", "CVE-2016-5195")["status"] == "linked"
    assert ln("Vulnerability", "cve-2016-5195")["node_id"] == "CVE-2016-5195"            # 대소문자 무시
    assert ln("Vulnerability", "CVE-2099-0001")["status"] == "unverified_id"
    assert ln("Vulnerability", "DirtyCow")["status"] == "no_id"                           # 번호 없이 이름만: 번호를 지어내지 않는다
    assert ln("Weakness", "CWE-256")["status"] == "linked" and ln("Weakness", "CWE-99999")["status"] == "review"
    assert ln("Weakness", "Plaintext Storage of a Password")["node_id"] == "CWE-256"      # 이름이 정확히 같을 때만
    assert ln("Technique", "T1505.003")["status"] == "linked" and ln("Technique", "Web Shell")["node_id"] == "T1505.003"
    old = ln("Technique", "T1066")
    assert old["status"] == "review" and old["reason"] == "replaced_attack_id" and old["replaced_by"]
    # 닫힌 시드, 행위자, 악성코드, 조직
    assert ln("ActorOrigin", "FORMER_INSIDER")["status"] == "linked" and ln("ActorOrigin", "INSIDER")["status"] == "review"
    assert ln("RootCause", "WEAK_ACCESS_CONTROL")["status"] == "linked"
    assert all(ln("RootCause", x)["status"] == "linked" for x in ("CREDENTIAL_LIFECYCLE_FAILURE", "CREDENTIAL_INSECURE_STORAGE"))     # 자격 증명 하위 시드(2026-12-08)
    import consts as _cc
    assert _cc.ROOT_CAUSE_PARENT["CREDENTIAL_LIFECYCLE_FAILURE"] == _cc.ROOT_CAUSE_PARENT["CREDENTIAL_INSECURE_STORAGE"] == "CREDENTIAL_OR_KEY_MISMANAGEMENT"
    assert ln("RootCause", "서명키를 폐기하지 않음")["status"] == "new_pending"               # 의미 후보 단계가 없으면 새 노드 대기
    assert ln("ThreatActor", "김수키")["node_id"] == "G0094" and ln("ThreatActor", "Lazarus")["node_id"] == "G0032"
    assert ln("ThreatActor", "처음 보는 그룹")["status"] == "new_pending"
    na = ln("ThreatActor", "처음 보는 그룹")
    assert isinstance(na["candidates"], list)                                  # 대기열 만들기에서 슬라이스할 수 있는 목록이어야 한다
    assert ln("MalwareFamily", "BPFDoor")["node_id"] == "S1161"
    assert ln("Organization", "Coupang")["node_id"] == "쿠팡" and ln("Organization", "어떤 회사")["status"] == "new_pending"
    assert ln("AttackBehavior", "서명키로 토큰을 위조")["status"] == "new_pending"
    assert ln("Tactic", "credential access")["node_id"] == "credential-access"
    # 의미 후보: Claude가 후보 밖 ID를 대면 버리고, 후보 안의 ID는 파일럿 동안 사람 확인으로 둔다
    class Toy:
        def encode(self, texts):
            v = np.array([[t.lower().count(c) for c in "abcdefghijklmnopqrstuvwxyz"] + [1.0] for t in texts], dtype=float)
            return v / np.linalg.norm(v, axis=1, keepdims=True)
    index = {"Technique": [("Web Shell", "T1505.003"), ("Phishing", "T1566")]}
    fake = lambda match_id, conf="high": FakeClient({"Query_Translation_Model": {"english": "web shell"},
                                                    "Match_Judgment_Model": {"match_id": match_id, "confidence": conf, "reason": "r"}})
    m = L.SemanticMatcher(index, Toy(), fake("T1505.003"), bb.semantic_names())
    r = ln("Technique", "웹쉘 설치", matcher=m)
    assert r["status"] == "review" and r["suggested_id"] == "T1505.003" and r["candidates"] and r["english"] == "web shell"
    m = L.SemanticMatcher(index, Toy(), fake("T9999"), bb.semantic_names())
    r = ln("Technique", "웹쉘 설치", matcher=m)
    assert r["status"] == "review" and r["reason"] == "llm_no_match" and "suggested_id" not in r        # 지어낸 ID는 버림
    L.LLM_LINK_REQUIRES_HUMAN = False
    try:
        assert ln("Technique", "웹쉘 설치", matcher=L.SemanticMatcher(index, Toy(), fake("T1505.003"), bb.semantic_names()))["status"] == "linked"
        assert ln("Technique", "웹쉘 설치", matcher=L.SemanticMatcher(index, Toy(), fake("T1505.003", "low"), bb.semantic_names()))["status"] == "review"
    finally:
        L.LLM_LINK_REQUIRES_HUMAN = True
    # 문서 묶음: 같은 조직과 시기의 사건 언급은 한 사건으로 합쳐지고, 트리플렛의 사건 이름이 사건 ID로 이어진다
    def doc(doc_id, name, org, date):
        return {"doc_id": doc_id, "source_type": "media", "document_date": date,
                "incident_mentions": [{"name": name, "breached_org": org, "headline_date": date, "attack_span_start": "", "attack_span_end": "", "signals": ["CVE-2016-5195"]}],
                "kg_extraction_triplets": [{"source_entity_instance": name, "source_entity_type": "Incident", "relation": "EXPLOITED_VULNERABILITY",
                                            "target_entity_instance": "CVE-2016-5195", "target_entity_type": "Vulnerability",
                                            "assertion_status": "confirmed", "evidence_quote": "q"},
                                           {"source_entity_instance": name, "source_entity_type": "Incident", "relation": "HAS_ACTOR_ORIGIN",
                                            "target_entity_instance": "FORMER_INSIDER", "target_entity_type": "ActorOrigin",
                                            "assertion_status": "claimed", "evidence_quote": "q"},
                                           {"source_entity_instance": name, "source_entity_type": "Incident", "relation": "USED_BEHAVIOR",
                                            "target_entity_instance": "알 수 없는 행동", "target_entity_type": "AttackBehavior",
                                            "assertion_status": "confirmed", "evidence_quote": "q"},
                                           {"source_entity_instance": name, "source_entity_type": "Incident", "relation": "EXPLOITED_WEAKNESS",
                                            "target_entity_instance": "CWE-99999", "target_entity_type": "Weakness",
                                            "assertion_status": "confirmed", "evidence_quote": "q"}],
                "entities_extracted": [{"entity_instance": "DirtyCow", "entity_type": "Vulnerability", "issues": []}]}
    res = L.link_documents([doc("A", "SKT 유심 유출", "SK텔레콤", "2025-04"), doc("B", "SK Telecom breach", "SKT", "2025-05"),
                            doc("C", "쿠팡 유출", "쿠팡", "2025-12")], bb)
    assert len(res["incidents"]) == 2, res["incidents"]
    anon = L.link_documents([doc("D", "무명 사건", "", "2025-06")], bb)["incidents"]
    assert anon[0]["needs_review"] and "breached_org_unknown" in anon[0]["review_reasons"]       # 조직을 밝히지 않으면 사람이 본다
    a, b = res["docs"][0], res["docs"][1]
    ia, ib = a["kg_extraction_triplets"][0]["source_link"], b["kg_extraction_triplets"][0]["source_link"]
    assert ia["status"] == "linked" and ia["node_id"] == ib["node_id"] and ia["node_id"].startswith("INC-SK텔레콤-")
    assert a["link_summary"]["linked"] >= 6
    q = {(r["entity_type"], r["instance"]): r for r in res["entity_review_queue"]}
    assert ("Weakness", "CWE-99999") in q and q[("Weakness", "CWE-99999")]["docs"] == ["A", "B", "C"]      # 같은 항목은 한 줄로 모아 문서만 나열
    assert ("Vulnerability", "DirtyCow") in q
    assert {n["instance"] for n in res["new_nodes"]} == {"알 수 없는 행동"}
    # 새 행위자 이름(후보가 출처별 사전으로 오는 종류)도 확인 대기열 만들기를 지난다
    actor_doc = {"doc_id": "Z", "source_type": "security_vendor", "document_date": "2026-10",
                 "incident_mentions": [{"name": "사건 Z", "breached_org": "", "headline_date": "2026-10", "signals": []}],
                 "kg_extraction_triplets": [{"source_entity_instance": "사건 Z", "source_entity_type": "Incident", "relation": "ATTRIBUTED_TO",
                                             "target_entity_instance": "TAG-217", "target_entity_type": "ThreatActor", "assertion_status": "confirmed",
                                             "evidence_quote": "tracked as TAG-217"}], "entities_extracted": []}
    ares = L.link_documents([actor_doc], bb)
    assert [(r["entity_type"], r["instance"], r["status"]) for r in ares["entity_review_queue"]] == [("ThreatActor", "TAG-217", "new_pending")]
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        L.write_review_csv(res["entity_review_queue"], Path(d, "q.csv"))
        rows = list(__import__("csv").DictReader(open(Path(d, "q.csv"), encoding="utf-8-sig")))
        assert rows[0]["행"] == "2" and rows[0]["judge"] == "" and "A, B, C" in rows[0]["docs"] or any("A, B, C" in r["docs"] for r in rows)

def test_link_review():
    """연결 → 검토표 → 사람 판정 → 결정 파일 → 다시 연결의 전체 흐름을 시험한다."""
    import csv as _csv
    import tempfile
    import entity_linking as L
    import link_decisions as LD
    import link_review as R

    bb = L.Backbone.load()
    bb.link_decisions = LD.empty()
    bb.incident_decisions = __import__("incident_review").empty()
    def trip(rel, ttype, inst, etype2=None):
        return {"source_entity_instance": "사건 X", "source_entity_type": "Incident", "relation": rel, "target_entity_instance": inst,
                "target_entity_type": ttype, "assertion_status": "confirmed", "evidence_quote": "q"}
    doc = {"doc_id": "D1", "source_type": "media", "document_date": "2025-06",
           "incident_mentions": [{"name": "사건 X", "breached_org": "쿠팡", "headline_date": "2025-06", "signals": []}],
           "kg_extraction_triplets": [trip("EXPLOITED_VULNERABILITY", "Vulnerability", "DirtyCow"),
                                      trip("USED_MALWARE", "MalwareFamily", "슬리버"),
                                      trip("USED_MALWARE", "MalwareFamily", "가짜 도구"),
                                      trip("EXPLOITED_WEAKNESS", "Weakness", "CWE-99999"),
                                      trip("USED_TECHNIQUE", "Technique", "웹쉘 설치"),
                                      trip("HAS_ROOT_CAUSE", "RootCause", "서명키를 폐기하지 않음")],
           "entities_extracted": []}
    res = L.link_documents([doc], bb)
    q = {r["instance"]: r for r in res["entity_review_queue"]}
    assert set(q) == {"DirtyCow", "슬리버", "가짜 도구", "CWE-99999", "웹쉘 설치", "서명키를 폐기하지 않음"}, set(q)
    assert q["슬리버"]["status"] == "new_pending"                      # 새 노드도 비교 가능한 종류면 사람이 본다
    with tempfile.TemporaryDirectory() as d:
        path = Path(d, "entity_review.csv")
        L.write_review_csv(res["entity_review_queue"], path)
        rows = R.read_sheet(path)
        by = {r["instance"]: r for r in rows}
        # 사람 판정: 올바른 것, 잘못된 것, 필요한 이유가 빠진 것을 섞는다
        by["DirtyCow"].update(judge="연결", judge_id="cve-2016-5195")
        by["슬리버"].update(judge="연결", judge_id="S0633")                 # ATT&CK 소프트웨어 Sliver
        by["가짜 도구"].update(judge="제외")                               # 이유 없음 → 문제
        by["CWE-99999"].update(judge="새 노드")                           # 닫힌 목록 → 문제
        by["웹쉘 설치"].update(judge="연결", judge_id="T1505.003")
        by["서명키를 폐기하지 않음"].update(judge="판단 불가", judge_note="근거 확인 필요")
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = _csv.DictWriter(f, list(rows[0]), lineterminator="\r\n"); w.writeheader(); w.writerows(rows)
        try:
            L.write_review_csv(res["entity_review_queue"], path)
            raise AssertionError("판정이 있는 검토표를 덮어씀")
        except FileExistsError:
            pass
        dec = LD.empty()
        rep = R.apply_sheet(rows, dec, bb, "Taegyu", "2026-12-02")
        probs = " | ".join(rep["problems"])
        assert len(rep["problems"]) == 2 and "이유가 필요" in probs and "닫힌 목록" in probs, rep["problems"]
        assert len(rep["applied"]) == 3 and len(rep["pending"]) == 1, rep
        # 잘못된 대상 ID와 인식 못 하는 판정 값은 기록하지 않는다
        bad = [{"행": "2", "entity_type": "Technique", "instance": "x", "judge": "연결", "judge_id": "T9999", "suggested_id": ""},
               {"행": "3", "entity_type": "Technique", "instance": "y", "judge": "맞음"},
               {"행": "4", "entity_type": "MalwareFamily", "instance": "z", "judge": "연결", "judge_id": "", "suggested_id": ""}]
        rep2 = R.apply_sheet(bad, LD.empty(), bb, "T", "2026-12-02")
        assert len(rep2["problems"]) == 3 and not rep2["applied"], rep2
        # 결정 파일에 저장하고 다시 연결하면 자동 규칙보다 결정이 앞선다
        LD.save(dec, Path(d, "dec.json"))
        bb.link_decisions = LD.load(Path(d, "dec.json"))
        res2 = L.link_documents([doc], bb)
        st = {t["target_entity_instance"]: t["target_link"] for t in res2["docs"][0]["kg_extraction_triplets"]}
        assert st["DirtyCow"]["status"] == "linked" and st["DirtyCow"]["node_id"] == "CVE-2016-5195" and st["DirtyCow"]["decided_by"] == "Taegyu"
        assert st["슬리버"]["node_id"] == "S0633" and st["슬리버"]["node_name"] == "Sliver" and st["웹쉘 설치"]["node_id"] == "T1505.003"
        assert st["CWE-99999"]["status"] == "review" and st["가짜 도구"]["status"] == "new_pending"        # 문제 있던 행은 반영되지 않음
        left = {r["instance"] for r in res2["entity_review_queue"]}
        assert left == {"가짜 도구", "CWE-99999", "서명키를 폐기하지 않음"}, left                           # 처리된 항목은 대기열에서 빠진다
        # 결정을 바꾸면 이전 결정이 history에 남는다. 같은 판정을 다시 넣으면 변화 없음
        r3 = [{"행": "2", "entity_type": "MalwareFamily", "instance": "슬리버", "judge": "새 노드"}]
        R.apply_sheet(r3, dec, bb, "Taegyu", "2026-12-03")
        assert dec["history"] and dec["history"][0]["replaced"]["node_id"] == "S0633"
        assert R.apply_sheet(r3, dec, bb, "Taegyu", "2026-12-03")["unchanged"] == ["2"]
        # 새 노드로 확정하면 새 노드 목록에 확정 상태로 나온다
        bb.link_decisions = dec
        n = {x["instance"]: x["status"] for x in L.link_documents([doc], bb)["new_nodes"]}
        assert n["슬리버"] == "new_confirmed"

def test_graph_export():
    """연결 결과 → 노드와 관계 CSV, Neo4j 질의 파일. 제외된 개체와 규칙에 어긋난 관계는 빠지고, 뼈대에서 유도한 관계는 표시된다."""
    import csv as _csv
    import tempfile
    import entity_linking as L
    import graph_export as G
    import link_decisions as LD

    bb = L.Backbone.load()
    bb.link_decisions = LD.empty()
    bb.incident_decisions = __import__("incident_review").empty()
    LD.record(bb.link_decisions, "MalwareFamily", "가짜 도구", "exclude", "", "", "T", "2026-12-03", "악성코드가 아님")
    LD.record(bb.link_decisions, "MalwareFamily", "새 도구", "new", "", "", "T", "2026-12-03")
    def trip(rel, ttype, inst, quote="q", status="confirmed"):
        return {"source_entity_instance": "사건 X", "source_entity_type": "Incident", "relation": rel, "target_entity_instance": inst,
                "target_entity_type": ttype, "assertion_status": status, "evidence_quote": quote}
    def doc(doc_id, extra=()):
        d = {"doc_id": doc_id, "source_type": "media", "document_date": "2025-06",
             "incident_mentions": [{"name": "사건 X", "breached_org": "SK텔레콤", "headline_date": "2025-06", "signals": []}],
             "kg_extraction_triplets": [trip("EXPLOITED_VULNERABILITY", "Vulnerability", "CVE-2016-5195"),
                                        trip("USED_TECHNIQUE", "Technique", "T1505.003"),
                                        trip("USED_MALWARE", "MalwareFamily", "BPFDoor"),
                                        trip("USED_MALWARE", "MalwareFamily", "새 도구"),
                                        trip("USED_MALWARE", "MalwareFamily", "가짜 도구"),
                                        trip("HAS_ROOT_CAUSE", "RootCause", "WEAK_ACCESS_CONTROL", "여러   줄\n근거", "claimed"),
                                        *extra],
             "entities_extracted": []}
        return d
    bad = trip("USED_BEHAVIOR", "RootCause", "WEAK_ACCESS_CONTROL")                  # 허용되지 않은 관계 조합
    import measurements as M
    dA = M.attach_to_document(doc("A"), [{"incident": "사건 X", "metric": "affected_people", "raw": "1,631명", "evidence": "고객은 1,631명이며",
                                          "group": "고객", "basis": "increment", "assertion_status": "confirmed"},
                                         {"incident": "없는 사건", "metric": "affected_people", "raw": "5명", "evidence": "5명", "assertion_status": "confirmed"}],
                              "추가 확인된 고객은 1,631명이며 임직원은 460명")
    docs = L.link_documents([dA, doc("B", [bad])], bb)
    for d in docs["docs"]:                                                            # check_triplet이 붙이는 표시를 시험용으로 직접 붙인다
        for tt in d["kg_extraction_triplets"]:
            tt["ontology_conformed"] = tt["relation"] != "USED_BEHAVIOR"
            tt["quote_verified"] = True
    g = G.build(docs["docs"], docs["incidents"], bb)
    rel = lambda r: [e for e in g.edges if e["relation"] == r]
    assert len(rel("USED_MALWARE")) == 4                                              # 문서 A, B에서 각각 BPFDoor와 새 도구. 같은 관계도 문서마다 따로 둔다
    assert {e["doc_id"] for e in rel("USED_MALWARE")} == {"A", "B"} and not rel("USED_BEHAVIOR")
    assert g.skipped["사람이 제외한 개체에 걸린 관계"] == 2 and g.skipped["관계가 온톨로지에 맞지 않음"] == 1
    assert not any("가짜 도구" in k for k in g.nodes)                                  # 제외된 개체는 노드가 되지 않는다
    assert g.nodes["MalwareFamily:NEW:새 도구"]["status"] == "new_confirmed" and g.nodes["MalwareFamily:NEW:새 도구"]["docs"] == {"A", "B"}
    inc = [k for k, n in g.nodes.items() if n["label"] == "Incident"]
    meas = [e for e in g.edges if e["relation"] == "HAS_MEASUREMENT"]                 # 수치: 별도 노드 + 사건에서 오는 관계. 사건을 못 찾은 수치는 건너뛴다
    assert len(meas) == 1 and meas[0]["source_id"] == inc[0] and meas[0]["quote_verified"] == "true" and meas[0]["assertion_status"] == "claimed"
    mn = g.nodes[meas[0]["target_id"]]
    assert (mn["label"], mn["value"], mn["group"], mn["basis"], mn["metric"]) == ("Measurement", 1631, "고객", "increment", "affected_people")
    assert g.skipped["수치가 가리키는 사건을 문서의 사건 언급에서 찾지 못함"] == 1
    assert len(inc) == 1 and g.nodes[inc[0]]["breached_org"] == "SK텔레콤" and g.nodes[inc[0]]["needs_review"] == "false"
    # 뼈대에서 유도한 관계: 구분 표시, 연결된 노드에만
    bb_edges = {(e["source_id"], e["relation"], e["target_id"]) for e in g.edges if e["origin"] == "backbone"}
    assert ("Technique:T1505.003", "PART_OF_TACTIC", "Tactic:persistence") in bb_edges
    assert any(s == "MalwareFamily:S1161" and r == "USES_TECHNIQUE" for s, r, _ in bb_edges)
    assert any(s == "Vulnerability:CVE-2016-5195" and r == "HAS_WEAKNESS" for s, r, _ in bb_edges)
    assert not any(s.startswith("MalwareFamily:NEW") for s, _, _ in bb_edges)
    assert all(e["assertion_status"] == "backbone_derived" for e in g.edges if e["origin"] == "backbone")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        (out / "nodes_Old.csv").write_text("x")                                        # 이전 실행의 파일은 지워진다
        rep = G.write(g, out)
        assert not (out / "nodes_Old.csv").exists() and (out / "load.cypher").exists()
        rows = list(_csv.DictReader(open(out / "edges_HAS_ROOT_CAUSE.csv", encoding="utf-8")))
        assert len(rows) == 2 and rows[0]["evidence_quote"] == "여러 줄 근거" and rows[0]["assertion_status"] == "claimed"
        inc_rows = list(_csv.DictReader(open(out / "nodes_Incident.csv", encoding="utf-8")))
        assert inc_rows[0]["breached_org"] == "SK텔레콤"
        cy = (out / "load.cypher").read_text(encoding="utf-8")
        assert "REQUIRE n.node_id IS UNIQUE" in cy and "file:///nodes_Incident.csv" in cy and "MERGE (a)-[r:HAS_ROOT_CAUSE {edge_id: row.edge_id}]->(b)" in cy
        assert "n.breached_org = row.breached_org" in cy and rep["edges_by_origin"]["backbone"] == len(bb_edges)
        assert rep["skipped_edges"]["사람이 제외한 개체에 걸린 관계"] == 2
        mrows = list(_csv.DictReader(open(out / "nodes_Measurement.csv", encoding="utf-8")))
        assert mrows[0]["group"] == "고객" and mrows[0]["basis"] == "increment" and "n.`group` = row.group" in cy and "toInteger(row.value)" in cy
        assert G.write_measurement_report(docs["docs"], docs["incidents"], out) == 1 and "구분=increment" in (out / "measurements.md").read_text(encoding="utf-8")

def test_local_software():
    """우리가 등록한 소프트웨어(LS0001…): 이름·별칭으로 자동 연결되고, 링크 판정의 `연결` 대상이 되며, MITRE 항목과 구분된다."""
    import entity_linking as L
    import link_decisions as LD
    import local_software as LS

    reg = LS.empty()
    lid = LS.add(reg, "시험용 원격 에이전트", ["test-agent (build x)", "시험 에이전트"], "T", "같은 악성코드라고 판단", "2026-12-09", lid="LS9999")   # 실제 등록 ID와 겹치지 않게
    bb = L.Backbone.load()
    bb.link_decisions, bb.incident_decisions = LD.empty(), __import__("incident_review").empty()
    assert lid not in bb.attack["software"]                                                # 합치기 전에는 목록에 없다
    LS.merge(bb.attack, reg)
    bb.software_idx = __import__("actors").build_software_index(bb.attack)
    assert LS.check(reg, bb.attack["software"]) == []
    r = L.link_entity("MalwareFamily", "TEST-AGENT (build X)", bb)                        # 별칭 일치(대소문자 무시)로 자동 연결
    assert r["status"] == "linked" and r["node_id"] == lid and bb.attack["software"][lid]["origin"] == "local"
    assert LD.validate_target("MalwareFamily", lid.lower(), bb)[0]                          # 링크 판정표의 `연결` 대상
    assert bb.attack["software"]["S1161"].get("origin") != "local"                           # MITRE 항목은 구분됨
    reg2 = LS.empty()
    LS.add(reg2, "BPFDoor 변종", ["bpfdoor"], "T", "n", "2026-12-09")                       # MITRE 이름과 겹치면 막는다
    assert any("MITRE" in p for p in LS.check(reg2, bb.attack["software"]))
    # 실제 data/local_software.json이 규칙을 지키고 시험 목록과 섞이지 않았는지
    real = L.Backbone.load()
    assert LS.check(LS.load(), real.attack["software"]) == []
    LS.self_test()


def test_measurement_answer_key():
    """수치 정답표: 검사 규칙과 그래프 대조(둘 다 자체 시험), 실제 정답표 파일이 규칙을 지키는지."""
    import measurement_answer_key as MAK
    import measurement_check as MC

    MAK.self_test()
    MC.self_test()
    assert MAK.check() == []                                              # 근거 행이 모두 사람이 확인한 행인지 포함


def test_incident_review():
    """합치지 못한 사건을 사람이 판정하면 사건 해소에 반영된다. 판정은 사건 ID가 아니라 언급 키로 저장된다."""
    import json as _json
    import tempfile
    import entity_linking as L
    import incident_review as IR
    import incident_resolution as ir

    bb = L.Backbone.load()
    bb.link_decisions = __import__("link_decisions").empty()
    bb.incident_decisions = IR.empty()
    def doc(doc_id, name, org, date, sig=()):
        return {"doc_id": doc_id, "source_type": "media", "document_date": date,
                "incident_mentions": [{"name": name, "breached_org": org, "headline_date": date, "signals": list(sig)}],
                "kg_extraction_triplets": [], "entities_extracted": []}
    docs = [doc("A", "쿠팡 침해사고", "쿠팡", "2025-11"), doc("B", "쿠팡 개인정보 유출", "쿠팡", "2025-11-20"),
            doc("C", "금융권 캠페인", "", "2026-10"), doc("D", "SK 유출", "SK텔레콤", "2025-04")]
    res = L.link_documents(docs, bb)
    assert len(res["incidents"]) == 4 and res["incident_review_queue"], res["incidents"]
    rows = res["incident_review_rows"]
    kinds = sorted(r["kind"] for r in rows)
    assert kinds == ["pair", "unknown_org"], kinds                                   # 조직 미상 사건은 쌍마다 묻지 않고 한 줄
    unk = next(r for r in rows if r["kind"] == "unknown_org")
    assert len(_json.loads(unk["candidates"])) == 3 and unk["행"] in (2, 3)
    with tempfile.TemporaryDirectory() as d:
        path = Path(d, "incident_review.csv")
        IR.write_sheet(rows, path)
        sheet = IR.read_sheet(path)
        pair = next(r for r in sheet if r["kind"] == "pair")
        unk = next(r for r in sheet if r["kind"] == "unknown_org")
        pair["judge"] = "같음"
        unk["judge"] = "다름"
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = __import__("csv").DictWriter(f, list(sheet[0]), lineterminator="\r\n"); w.writeheader(); w.writerows(sheet)
        try:
            IR.write_sheet(rows, path)
            raise AssertionError("판정이 있는 표를 덮어씀")
        except FileExistsError:
            pass
        dec = IR.empty()
        rep = IR.apply_sheet(sheet, dec, "Taegyu", "2026-12-03")
        assert not rep["problems"] and len(rep["applied"]) == 2 and rep["pairs_recorded"] == 1 + 3, rep
        assert {p["decision"] for p in dec["pairs"]} == {"same", "different"} and all("#" in p["a"] for p in dec["pairs"])
        # 반영 후 다시 연결하면 같은 조직의 두 언급은 한 사건이 되고, 조직 미상 사건은 더 묻지 않는다
        bb.incident_decisions = dec
        res2 = L.link_documents(docs, bb)
        assert len(res2["incidents"]) == 3 and not res2["incident_review_queue"] and not res2["incident_review_rows"], res2["incident_review_queue"]
        coup = next(i for i in res2["incidents"] if i["breached_org"] == "쿠팡")
        assert sorted(coup["doc_ids"]) == ["A", "B"]
        # 판정 오류는 반영하지 않고 이유를 알려 준다
        bad = [dict(unk, judge="같음", judge_target="없는 사건"), dict(pair, judge="맞음"), dict(pair, judge="판단 불가", judge_note=""),
               dict(pair, judge="같음", members_a=""), dict(pair, judge="같음", judge_target="x")]
        rep2 = IR.apply_sheet(bad, IR.empty(), "T", "2026-12-03")
        assert len(rep2["problems"]) == 5, rep2["problems"]
        cands = _json.loads(unk["candidates"])
        d_ok = IR.empty()
        ok = IR.apply_sheet([dict(unk, judge="같음", judge_target=cands[0]["incident_id"])], d_ok, "T", "2026-12-03")
        assert not ok["problems"] and ok["applied"]
        assert sorted(p["decision"] for p in d_ok["pairs"]) == ["different"] * (len(cands) - 1) + ["same"], d_ok["pairs"]    # 고른 후보와 같고 나머지와는 다름
        # 결정을 바꾸면 이전 결정이 history에 남는다. 같은 판정을 다시 넣으면 변화 없음
        pair["judge"] = "다름"
        IR.apply_sheet([pair], dec, "Taegyu", "2026-12-04")
        assert dec["history"] and dec["history"][0]["replaced"]["decision"] == "same"
        assert IR.apply_sheet([pair], dec, "Taegyu", "2026-12-04")["unchanged"] == [pair["행"]]
        bb.incident_decisions = dec
        assert len(L.link_documents(docs, bb)["incidents"]) == 4                  # 다름으로 바꾸면 다시 갈라진다
        # 결정 파일 저장과 읽기
        IR.save(dec, Path(d, "dec.json"))
        assert IR.load(Path(d, "dec.json")) == dec
    # 조직이 적힌 언급이 하나라도 있으면 묶음의 조직으로 쓴다
    m = lambda i, org: {"mention_id": i, "doc_id": i, "name": i, "breached_org": org, "headline_date": "2025-01", "attack_span": None, "signals": ["x"]}
    r = ir.resolve([m("p", ""), m("q", "쿠팡")], decisions={"pairs": [{"a": ir.mention_key(m("p", "")), "b": ir.mention_key(m("q", "")), "decision": "same"}]})
    assert len(r["incidents"]) == 1 and r["incidents"][0]["breached_org"] == "쿠팡"
    # 판정 이어받기: 조직 미상 언급이 사건 x와 '다르다'고 판정됐으면, x와 같은 사건으로 묶이는 새 문서와도 다시 묻지 않는다
    mm = lambda i, org, dt, sig: {"mention_id": i, "doc_id": i, "name": i, "breached_org": org, "headline_date": dt, "attack_span": None, "signals": sig}
    u, x, y = mm("u", "", "2026-01", []), mm("x", "A은행", "2026-01", ["s"]), mm("y", "A은행", "2026-02", ["s"])
    diff = {"pairs": [{"a": ir.mention_key(u), "b": ir.mention_key(x), "decision": "different"}]}
    assert len(ir.resolve([u, x, y])["review_queue"]) == 1                       # 판정이 없으면 묻는다
    r = ir.resolve([u, x, y], decisions=diff)
    assert r["review_queue"] == [] and r["inherited_pairs"] == [{"a": "u", "b": "y"}]
    same = {"pairs": [{"a": ir.mention_key(u), "b": ir.mention_key(x), "decision": "same"}]}     # '같다'는 이어받지 않는다
    assert ir.resolve([u, x, y], decisions=same)["inherited_pairs"] == []

def test_technique_mapping():
    """행동 → ATT&CK 후보 → 사람 판정 → 확정 집계 → 그래프 관계. 사람이 확인하기 전의 AI 제안은 확정으로 세지 않는다."""
    import numpy as np
    import tempfile
    import attack_mapping as AM
    import entity_linking as L
    import graph_export as G
    import technique_mapping as TM

    bb = L.Backbone.load()
    bb.link_decisions = __import__("link_decisions").empty()
    bb.incident_decisions = __import__("incident_review").empty()
    cat, replaced = bb.attack["techniques"], bb.attack.get("replaced_techniques")
    def trip(rel, ttype, inst, quote="q", status="confirmed"):
        return {"source_entity_instance": "사건 X", "source_entity_type": "Incident", "relation": rel, "target_entity_instance": inst,
                "target_entity_type": ttype, "assertion_status": status, "evidence_quote": quote}
    BEH = ["서명키로 위조 토큰을 만들어 인증을 통과", "웹쉘을 설치", "공격자가 협박 메일을 보냄", "근거 없는 행동"]
    doc = {"doc_id": "A", "source_type": "official_government", "document_date": "2025-06",
           "incident_mentions": [{"name": "사건 X", "breached_org": "쿠팡", "headline_date": "2025-06", "signals": []}],
           "kg_extraction_triplets": [trip("USED_BEHAVIOR", "AttackBehavior", b, f"근거 {i}", "claimed" if i == 3 else "confirmed") for i, b in enumerate(BEH)]
                                     + [trip("USED_MALWARE", "MalwareFamily", "BPFDoor")], "entities_extracted": []}
    res = L.link_documents([doc], bb)
    behaviors = TM.behaviors_from_docs(res["docs"])
    assert [b["behavior"] for b in behaviors] == BEH and behaviors[3]["assertion_status"] == "claimed"
    key = lambda i: TM.norm(BEH[i])
    cand = lambda tid, conf="high", spec="": {"technique_id": tid, "confidence": conf, "evidence_strength": "direct", "evidence_quote": "q", **({"specific_evidence": spec} if spec else {})}
    proposals = {"behaviors": {
        key(0): {"behavior": BEH[0], "status": "ai_suggested", "candidates": [cand("T1606"), cand("T1550", "medium")]},
        key(1): {"behavior": BEH[1], "status": "ai_suggested", "candidates": [cand("T1505.003"), cand("T9999")]},          # 하위 기법은 구체적 근거가 없으면 상위로, 없는 ID는 버림
        key(2): {"behavior": BEH[2], "status": "ai_suggested", "candidates": [cand("T1657", "low")]}}}
    records = TM.merge_records(proposals, {"behaviors": {}})
    rows = TM.build_rows(behaviors, records, cat, replaced)
    assert [r["candidate_id"] for r in rows] == ["T1606", "T1550", "T1505", "T1657"], [r["candidate_id"] for r in rows]   # T1505.003은 T1505로 올라가고 T9999는 빠짐
    assert rows[0]["행"] == 2 and rows[3]["assertion_status"] == "confirmed"
    # 사람이 확인하기 전에는 확정이 아니다
    layer = TM.layer_for_incidents(res["docs"], records, bb.attack)
    inc = next(iter(layer.values()))
    forge = next(b for b in inc["behaviors"] if b["behavior"] == BEH[0])
    assert forge["mapping_status"] == "ai_suggested" and not any(x["counted"] for x in forge["techniques"])
    assert next(b for b in inc["behaviors"] if b["behavior"] == BEH[3])["mapping_status"] == "unmapped"
    # 판정: 맞음 / 틀림+대체 / 맞는 기법 없음 / 판단 불가 이유 없음 / 후보 ID 오류
    with tempfile.TemporaryDirectory() as d:
        path = Path(d, "technique_review.csv")
        TM.write_sheet(rows, path)
        sheet = TM.read_sheet(path)
        sheet[0].update(judge="맞음")                                                     # T1606
        sheet[1].update(judge="틀림", judge_id="T1078")                                    # T1550 대신 T1078
        sheet[2].update(judge="맞음", judge_note="웹쉘")                                    # T1505(상위로 올라간 후보)
        sheet[3].update(judge="맞는 기법 없음")
        import csv as _csv
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            w = _csv.DictWriter(f, list(sheet[0]), lineterminator="\r\n"); w.writeheader(); w.writerows(sheet)
        try:
            TM.write_sheet(rows, path)
            raise AssertionError("판정이 있는 표를 덮어씀")
        except FileExistsError:
            pass
        dec = {"behaviors": {}}
        rep = TM.apply_sheet(TM.read_sheet(path), proposals, dec, cat, "Taegyu", "2026-12-03", replaced, "20.1")
        assert not rep["problems"] and len(rep["decided"]) == 3, rep
        d0, d1, d2 = (dec["behaviors"][key(i)] for i in (0, 1, 2))
        assert d0["status"] == "human_confirmed" and [c["technique_id"] for c in d0["candidates"]] == ["T1606", "T1078"] and d0["reviewed_by"] == "Taegyu"
        assert d1["status"] == "human_confirmed" and d1["candidates"][0]["technique_id"] == "T1505" and d2["status"] == "no_match"
        bad = [dict(sheet[0], judge="판단 불가", judge_note=""), dict(sheet[1], judge="맞음", candidate_id="T9999"), dict(sheet[2], judge="아님")]
        rep2 = TM.apply_sheet(bad, proposals, {"behaviors": {}}, cat, "T", "2026-12-03", replaced)
        assert len(rep2["problems"]) == 3, rep2["problems"]
        waiting = TM.apply_sheet([dict(sheet[0], judge="판단 불가", judge_note="근거 부족"), dict(sheet[1], judge="")], proposals, {"behaviors": {}}, cat, "T", "2026-12-03", replaced)
        assert waiting["pending"] == [sheet[0]["행"]] and not waiting["decided"]
        # 하위 기법을 사람이 확인하면 구체성의 근거가 남는다
        sub = TM.apply_sheet([dict(sheet[2], candidate_id="T1505.003", judge="맞음")], proposals, dec2 := {"behaviors": {}}, cat, "Taegyu", "2026-12-03", replaced)
        assert dec2["behaviors"][key(1)]["candidates"][0]["specific_evidence"].startswith("사람 확인") and not sub["problems"]
        # 결정이 제안보다 앞서고, 확정만 확정으로 센다
        records2 = TM.merge_records(proposals, dec)
        layer2 = next(iter(TM.layer_for_incidents(res["docs"], records2, bb.attack).values()))
        by = {b["behavior"]: b for b in layer2["behaviors"]}
        assert by[BEH[0]]["mapping_status"] == "human_confirmed" and all(x["counted"] for x in by[BEH[0]]["techniques"])
        assert by[BEH[2]]["mapping_status"] == "no_match" and by[BEH[2]]["techniques"] == []
        # 그래프: 확정은 counted=true, 확인 전은 ai_suggested, no_match는 올리지 않음
        proposals["behaviors"][key(3)] = {"behavior": BEH[3], "status": "ai_suggested", "candidates": [cand("T1657", "low")]}
        g = G.build(res["docs"], res["incidents"], bb, TM.merge_records(proposals, dec))
        me = [e for e in g.edges if e["relation"] == "MAPPED_TO_TECHNIQUE"]
        st = {(e["source_id"].split(":", 2)[2], e["target_id"]): (e["assertion_status"], e["counted"]) for e in me}
        assert st[(BEH[0], "Technique:T1606")] == ("human_confirmed", "true") and st[(BEH[3], "Technique:T1657")] == ("ai_suggested", "false")
        assert not any(s == BEH[2] for s, _ in st)
        assert any(e["relation"] == "PART_OF_TACTIC" and e["source_id"] == "Technique:T1606" for e in g.edges)       # 매핑된 기법도 전술에 이어진다
        assert all(e["reviewed_by"] == "Taegyu" for e in me if e["assertion_status"] == "human_confirmed")
    # Claude 제안자: 후보 목록 밖 ID는 버리고, 맞는 것이 없으면 no_match
    class Toy:
        def encode(self, texts):
            v = np.array([[t.lower().count(c) for c in "abcdefghijklmnopqrstuvwxyz"] + [1.0] for t in texts], dtype=float)
            return v / np.linalg.norm(v, axis=1, keepdims=True)
    index = {"Technique": [("Forge Web Credentials", "T1606"), ("Use Alternate Authentication Material", "T1550")]}
    def proposer(model_resp):
        return TM.ClaudeProposer(L.SemanticMatcher(index, Toy(), FakeClient({}), bb.semantic_names()), FakeClient({"Mapping_Proposal_Model": model_resp}), cat)
    ok = proposer({"status": "ai_suggested", "candidates": [cand("T1606"), cand("T1078")], "goal_tactic": ""}).propose(BEH[0], "근거")
    assert ok["status"] == "ai_suggested" and [c["technique_id"] for c in ok["candidates"]] == ["T1606"]           # T1078은 후보 목록 밖이라 버림
    none = proposer({"status": "ai_suggested", "candidates": [cand("T1078")], "goal_tactic": "persistence"}).propose(BEH[0], "근거")
    assert none["status"] == "no_match" and none["candidates"] == [] and none["goal_tactic"] == "persistence"

def test_cq_check():
    """역량 질문 질의와 정답표 대조: 칸 상태, 확정 구분, 표준 번호(CWE는 RootCause 대응표를 거침)를 확인한다."""
    import json as _json
    import tempfile
    import cq_check as CQ
    import entity_linking as L
    import graph_export as G
    import technique_mapping as TM

    bb = L.Backbone.load()
    bb.link_decisions = __import__("link_decisions").empty()
    bb.incident_decisions = __import__("incident_review").empty()
    def trip(rel, ttype, inst, status="confirmed"):
        return {"source_entity_instance": "사건 X", "source_entity_type": "Incident", "relation": rel, "target_entity_instance": inst,
                "target_entity_type": ttype, "assertion_status": status, "evidence_quote": "q"}
    doc = {"doc_id": "A", "source_type": "official_government", "document_date": "2025-06",
           "incident_mentions": [{"name": "사건 X", "breached_org": "SK텔레콤", "headline_date": "2025-06", "signals": []}],
           "kg_extraction_triplets": [trip("EXPLOITED_VULNERABILITY", "Vulnerability", "CVE-2016-5195"),
                                      trip("HAS_ROOT_CAUSE", "RootCause", "INSUFFICIENT_ENCRYPTION"),
                                      trip("HAS_ROOT_CAUSE", "RootCause", "WEAK_ACCESS_CONTROL"),
                                      trip("USED_MALWARE", "MalwareFamily", "BPFDoor", "claimed"),
                                      trip("USED_BEHAVIOR", "AttackBehavior", "토큰 위조"),
                                      trip("AFFECTED_ASSET", "Asset", "서버", "claimed")], "entities_extracted": []}
    res = L.link_documents([doc], bb)
    for d in res["docs"]:
        for tt in d["kg_extraction_triplets"]:
            tt["ontology_conformed"], tt["quote_verified"] = True, True
    props = {"behaviors": {TM.norm("토큰 위조"): {"behavior": "토큰 위조", "status": "ai_suggested", "candidates": [
        {"technique_id": "T1606", "confidence": "high", "evidence_strength": "direct", "evidence_quote": "q"}]}}}
    g = G.build(res["docs"], res["incidents"], bb, TM.merge_records(props, {"behaviors": {}}))
    cwe = _json.load(open(CQ.ROOT / "data" / "cwe_catalog.json", encoding="utf-8"))
    with tempfile.TemporaryDirectory() as d:
        G.write(g, Path(d))
        nodes, edges = CQ.load_graph(Path(d))
    # 질의: 설정의 관계 목록에서 만들고, 파이썬 실행 결과와 행 수가 맞는다
    assert "[r:HAS_ROOT_CAUSE|EXPLOITED_WEAKNESS]" not in CQ.cypher_for("b") and "r:EXPLOITED_WEAKNESS|HAS_ROOT_CAUSE" in CQ.cypher_for("b")
    assert "MAPPED_TO_TECHNIQUE" in CQ.cypher_for("c") and "MAPPED_TO_TECHNIQUE" not in CQ.cypher_for("a")
    assert len(CQ.run_cq(nodes, edges, "a")) == 1 and len(CQ.run_cq(nodes, edges, "b")) == 2
    c_rows = CQ.run_cq(nodes, edges, "c")
    assert {r["relation"] for r in c_rows} == {"USED_MALWARE", "USED_BEHAVIOR", "MAPPED_TO_TECHNIQUE"}
    assert next(r for r in c_rows if r["relation"] == "MAPPED_TO_TECHNIQUE")["behavior"] == "토큰 위조"
    key = lambda aid, slot, state, status, ids="", inc="SK텔레콤": {"answer_id": aid, "incident": inc, "slot": slot, "slot_state": state,
                                                                 "assertion_status": status, "answer": "문장", "standard_candidates": ids}
    rows = CQ.compare([
        key("1", "a", "answered", "confirmed", "CVE-2016-5195"),          # 번호와 확정 구분 모두 맞음
        key("2", "a", "not_confirmed", "n/a"),                             # 확정된 답이 있어서 불일치
        key("3", "b", "answered", "confirmed", "CWE-312"),                 # 상위 311이 INSUFFICIENT_ENCRYPTION 대응표에 있음
        key("4", "b", "answered", "confirmed", "CWE-256"),                 # 대응표에 없고 넓은 상위(284)로만 닿아서 없음
        key("5", "c", "answered", "claimed"),                              # BPFDoor가 주장이라 주장 항목은 있음
        key("6", "c", "answered", "confirmed", "T1606"),                   # 기법 매핑이 확인 전이라 확정이 아님
        key("7", "asset", "answered", "confirmed"),                        # 자산이 주장뿐이라 확정이 없음
        key("8", "ref", "not_confirmed", "n/a"),                           # 답이 없는 칸은 일치
        key("9", "a", "answered", "confirmed", "", "없는 사건"),             # 그래프에 없는 사건
    ], nodes, edges, cwe)
    v = {r["answer_id"]: r["verdict"] for r in rows}
    assert v["1"] == "일치(번호 확인됨)" and v["2"] == "불일치(칸 상태)" and v["3"] == "일치(번호 확인됨)", v
    assert v["4"] == "불일치(표준 번호)" and v["5"] == "상태 일치, 내용과 확정 구분은 사람 확인", v
    assert v["6"] == "확정 구분 다름(그래프에 확정이 없음)" and v["7"] == "확정 구분 다름(그래프에 확정이 없음)", v
    assert v["8"] == "일치(확정된 답 없음)" and v["9"] == "불일치(칸 상태)", v
    claim = CQ.compare([key("10", "c", "answered", "claimed")], nodes, edges, cwe)[0]
    only_conf = [e for e in edges if e["relation"] != "USED_MALWARE"]                      # 주장 항목(BPFDoor)을 빼면 주장이 없다
    assert CQ.compare([key("11", "c", "answered", "claimed")], nodes, only_conf, cwe)[0]["verdict"] == "주장 항목이 그래프에 없음"
    assert CQ._ancestors("CWE-312", cwe) >= {"CWE-311"} and "CWE-284" not in CQ._ancestors("CWE-262", cwe)
    s = CQ.summary(rows)
    assert s["rows"] == 9 and "cq.cypher" not in CQ.cypher_file() and CQ.cypher_file().count("MATCH (i:Incident)") == 6


def test_campaign_review():
    """캠페인은 이름이 달라도 자동으로 합치지 않고 사람이 본다. 비교 대상이 없으면 묻지 않고, 판정은 이름 단위로 이어지며, 그래프에서 한 노드가 된다."""
    import link_decisions as LD
    import entity_linking as L
    import graph_export as G
    import link_review as R

    bb = L.Backbone.load()
    bb.link_decisions = LD.empty()
    bb.incident_decisions = __import__("incident_review").empty()

    def doc(doc_id, camp, inc="사건 X", org="SK텔레콤"):
        return {"doc_id": doc_id, "source_type": "media", "document_date": "2025-06", "entities_extracted": [],
                "incident_mentions": [{"name": inc, "breached_org": org, "headline_date": "2025-06", "signals": []}],
                "kg_extraction_triplets": [{"source_entity_instance": inc, "source_entity_type": "Incident", "relation": "PART_OF_CAMPAIGN",
                                            "target_entity_instance": camp, "target_entity_type": "Campaign", "assertion_status": "claimed",
                                            "evidence_quote": "q", "ontology_conformed": True, "quote_verified": True}]}
    one = L.link_documents([doc("A", "ARTEX 캠페인")], bb)
    assert not [r for r in one["entity_review_queue"] if r["entity_type"] == "Campaign"]          # 캠페인이 하나뿐이면 물을 것이 없다
    two = L.link_documents([doc("A", "ARTEX 캠페인"), doc("B", "2026 금융권 사건군", inc="사건 Y", org="KB국민은행"), doc("C", "artex  캠페인")], bb)
    q = {r["instance"]: r for r in two["entity_review_queue"] if r["entity_type"] == "Campaign"}
    assert set(q) == {"ARTEX 캠페인", "2026 금융권 사건군"}                                      # 이름이 완전히 같은 것(공백, 대소문자)은 한 줄
    assert q["ARTEX 캠페인"]["status"] == "new_pending" and "2026 금융권 사건군" in q["ARTEX 캠페인"]["candidates"]
    g = G.build(two["docs"], two["incidents"], bb)
    assert len([k for k in g.nodes if k.startswith("Campaign:")]) == 2                              # 판정 전에는 합치지 않는다

    rows = [{"행": "2", "entity_type": "Campaign", "instance": "2026 금융권 사건군", "judge": "연결", "judge_id": "존재하지 않는 캠페인", "candidates": q["2026 금융권 사건군"]["candidates"]}]
    dec = LD.empty()
    rep = R.apply_sheet(rows, dec, bb, "T", "2026-12-08")
    assert rep["problems"] and not dec["decisions"]                                                   # 후보에 없는 이름에는 합칠 수 없다
    rows[0]["judge_id"] = "ARTEX 캠페인"
    rep = R.apply_sheet(rows, dec, bb, "T", "2026-12-08")
    assert rep["applied"] == ["2"] and not rep["problems"]
    rows2 = [{"행": "2", "entity_type": "Campaign", "instance": "ARTEX 캠페인", "judge": "연결", "judge_id": "2026 금융권 사건군",
              "candidates": json.dumps([{"name": "2026 금융권 사건군"}], ensure_ascii=False)}]
    assert R.apply_sheet(rows2, dec, bb, "T", "2026-12-08")["problems"]                               # 이미 합쳐진 쪽에는 다시 합칠 수 없다
    rows3 = [{"행": "2", "entity_type": "Campaign", "instance": "ARTEX 캠페인", "judge": "연결", "judge_id": "ARTEX 캠페인", "candidates": '[{"name": "ARTEX 캠페인"}]'}]
    assert R.apply_sheet(rows3, dec, bb, "T", "2026-12-08")["problems"]                               # 자기 자신에는 합칠 수 없다

    bb.link_decisions = dec
    after = L.link_documents([doc("A", "ARTEX 캠페인"), doc("B", "2026 금융권 사건군", inc="사건 Y", org="KB국민은행")], bb)
    assert not [r for r in after["entity_review_queue"] if r["entity_type"] == "Campaign" and r["instance"] == "2026 금융권 사건군"]
    g = G.build(after["docs"], after["incidents"], bb)
    camps = [k for k, n in g.nodes.items() if n["label"] == "Campaign"]
    assert camps == ["Campaign:NEW:artex 캠페인"] and g.nodes[camps[0]]["surface_forms"] == {"ARTEX 캠페인", "2026 금융권 사건군"}
    assert len([e for e in g.edges if e["relation"] == "PART_OF_CAMPAIGN" and e["target_id"] == camps[0]]) == 2


def test_measurement_groups():
    """집단 이름 정규화: 확정 목록의 별칭은 대표 이름으로 바뀌어 비교되고, 목록에 없으면 unknown_group이 붙되 비교는 막지 않는다."""
    import measurement_groups as MG
    import measurements as M
    MG.self_test()
    reg = {"groups": {"IMSI 기준": {"aliases": ["휴대전화번호·IMSI 기준"], "reviewed_by": "t", "reviewed_at": "2026-12-08"}}}
    def rec(doc, group, raw="2,696만 건"):
        return {"incident": "X", "metric": "affected_records", "raw": raw, "evidence": raw, "group": group, "basis": "total",
                "assertion_status": "confirmed", "doc_id": doc, "source_type": "official_government", "as_of": "2025-07-04", "review": []}
    ms = [MG.apply_to_measurement(M.normalize_measurement(rec(d, g)), reg) for d, g in (("A", "IMSI 기준"), ("B", "휴대전화번호·IMSI 기준"), ("C", "계정 기준"))]
    s = M.summarize_measurements(ms, "X", 3)
    by = {g["group"]: g for g in s["groups"]}
    assert set(by) == {"IMSI 기준", "계정 기준"} and len(by["IMSI 기준"]["rows"]) == 2        # A와 B가 한 집단으로 묶임
    assert by["IMSI 기준"]["range"] == (26_960_000, 26_960_000) and not by["IMSI 기준"]["sources_differ"]
    assert by["계정 기준"]["rows"][0]["review"] == ["unknown_group"] and by["계정 기준"]["range"] is not None   # 목록에 없어도 비교는 막지 않음
    assert by["IMSI 기준"]["rows"][1]["group_raw"] == "휴대전화번호·IMSI 기준" if len(by["IMSI 기준"]["rows"]) > 1 else True


def test_campaign_support():
    """사건 하나만 묶인 캠페인은 구조 위반으로 표시되고, 둘 이상이면 그대로 둔다."""
    def pc(src, camp):
        return {"source_entity_type": "Incident", "source_entity_instance": src, "relation": "PART_OF_CAMPAIGN",
                "target_entity_type": "Campaign", "target_entity_instance": camp, "ontology_conformed": True, "issues": []}
    one = check_campaign_support([pc("A 사고", "금융권 공격")])
    assert one[0]["ontology_conformed"] is False and one[0]["issues"]
    assert check_campaign_support(one)[0]["issues"] == one[0]["issues"]                      # 두 번 돌려도 같은 결과
    two = check_campaign_support([pc("A 사고", "금융권 공격"), pc("B 사고", "금융권 공격")])
    assert all(t["ontology_conformed"] and not t["issues"] for t in two)
    other = {**pc("A 사고", "x"), "relation": "USED_MALWARE", "target_entity_type": "MalwareFamily"}
    assert check_campaign_support([other])[0] == other


def test_child_nist_proposals():
    """하위 시드의 NIST 제안은 판정 후 대응표(확정, 검토자 있음)에 옮겨졌고, 확정 번호는 제안 목록의 부분집합이어야 한다."""
    import json
    import nist_catalog as N
    from _paths import consts as c
    cat = json.loads(N.OUT.read_text(encoding="utf-8"))
    rows = N.proposed_review_rows(cat)
    assert rows and {r["root_cause"] for r in rows} == set(c.ROOT_CAUSE_NIST_PROPOSED)
    for seed in c.ROOT_CAUSE_NIST_PROPOSED:
        m = c.ROOT_CAUSE_STANDARD_MAP[seed]
        assert m["mapping_status"] == "confirmed" and m["reviewed_by"]
        assert set(c.ROOT_CAUSE_NIST_PROPOSED[seed]["nist_csf"] + c.ROOT_CAUSE_NIST_PROPOSED[seed]["nist_800_53"]) \
            >= set(m["nist_csf"] + m["nist_800_53"]) - set()


def main():
    # 1) 근거 문장 검사와 규칙 검사
    assert quote_in_document("과도한  접근권한\n부여", DOC) and not quote_in_document("없는 문장", DOC)
    ok = check_triplet(triplet(), DOC)
    assert ok["ontology_conformed"] and ok["quote_verified"] and ok["issues"] == []
    bad = check_triplet(triplet(relation="EXPLOITED_VULNERABILITY", target_entity_type="Vulnerability",
                                target_entity_instance="DirtyCow", evidence_quote="지어낸 문장"), DOC)
    assert bad["ontology_conformed"] and not bad["quote_verified"] and any("ID 형식" in i for i in bad["issues"])     # 번호 없는 이름은 관계를 버리지 않고 표시만 한다
    wrong = check_triplet(triplet(relation="EXPLOITED_VULNERABILITY"), DOC)                                          # 관계와 개체 종류가 맞지 않음
    assert not wrong["ontology_conformed"]
    assert check_entity("RootCause", "NOT_A_SEED") and check_entity("ActorOrigin", "FORMER_INSIDER") == []
    assert check_entity("Vulnerability", "CVE-2016-5195") == [] and check_entity("Foo", "x")
    # 2) 구조화 출력 틀: 목록은 객체로 감싸야 도구 입력이 된다
    s = _tool_schema(Kg_Extraction_Model, True)
    assert s["type"] == "object" and s["properties"]["items"]["type"] == "array"
    # 2-1) ClaudeClient: 가짜 API 객체로 도구 호출 응답을 해석하는지, 실패하면 다시 시도하는지 확인
    calls = []

    class FakeApi:
        class messages:
            @staticmethod
            def create(**kw):
                calls.append(kw)
                if len(calls) == 1:
                    raise ConnectionError("일시 오류")
                return NS(content=[NS(type="tool_use", input={"items": [triplet()]})])
    import llm
    llm.time.sleep = lambda s: None
    got = ClaudeClient(FakeApi, retries=2).structured("질문", DOC, Kg_Extraction_Model, model="m", as_list=True)
    assert len(got) == 1 and len(calls) == 2 and calls[1]["tool_choice"] == {"type": "tool", "name": "record"}
    assert calls[1]["messages"][0]["content"][0]["cache_control"] == {"type": "ephemeral"}
    # 3) 문서 → JSON 전체 흐름(가짜 LLM)
    fake = FakeClient({
        "Document_Meta_Model": {"source_type": "official_government", "document_date": "2025-12",
                                "incident_mentions": [{"name": "쿠팡 유출", "breached_org": "쿠팡", "signals": []}]},
        "Kg_Extraction_Model": [triplet(), triplet(relation="USED_BEHAVIOR", target_entity_type="AttackBehavior",
                                                  target_entity_instance="서명키 악용", evidence_quote="서명키를 악용했다")],
        "Entity_Extraction_Model": [{"entity_instance": "CVE-2016-5195", "entity_type": "Vulnerability"},
                                    {"entity_instance": "DirtyCow", "entity_type": "Vulnerability"}],
    })
    with tempfile.TemporaryDirectory() as d:
        docs, out = Path(d, "docs"), Path(d, "out")
        docs.mkdir()
        (docs / "CPG-01.txt").write_text(DOC, encoding="utf-8")
        (docs / "bad.hwp").write_text("x")                      # 지원하지 않는 확장자는 대상에서 빠진다
        (docs / "SHORT.txt").write_text("짧음")                  # 글자가 너무 적으면 실패로 기록한다
        stats = run(docs, out, fake, "m1", "m2", max_workers=1)
        assert stats["found"] == 2 and stats["done"] == 1 and "SHORT" in stats["failed"], stats
        r = json.loads((out / "CPG-01.json").read_text(encoding="utf-8"))
        assert r["source_type"] == "official_government" and len(r["kg_extraction_triplets"]) == 2
        assert all(t["quote_verified"] and t["ontology_conformed"] for t in r["kg_extraction_triplets"])
        assert r["models"] == {"extraction": "m1", "metadata": "m2"}
        assert r["entities_extracted"][1]["issues"], "ID 형식이 아닌 개체를 표시하지 못함"
        assert run(docs, out, fake, "m1", "m2")["skipped_existing"] == 1      # 이어서 실행
        # 출처 유형 상한: 보안 업체와 연구자 문서의 confirmed는 claimed로 낮추고, 피해 조직과 당국 문서는 그대로 둔다
        vendor = FakeClient({"Document_Meta_Model": {"source_type": "security_vendor", "document_date": "2025-12",
                                                      "incident_mentions": [{"name": "쿠팡 유출", "breached_org": "쿠팡", "signals": []}]},
                             "Kg_Extraction_Model": [triplet(), triplet(assertion_status="inferred")],
                             "Entity_Extraction_Model": [{"entity_instance": "CVE-2016-5195", "entity_type": "Vulnerability"}]})
        out2 = Path(d, "out2"); run(docs, out2, vendor, "m1", "m2", max_workers=1)
        v = json.loads((out2 / "CPG-01.json").read_text(encoding="utf-8"))["kg_extraction_triplets"]
        assert [t["assertion_status"] for t in v] == ["claimed", "inferred"] and v[0]["assertion_capped_from"] == "confirmed" and "assertion_capped_from" not in v[1]
        assert json.loads((out / "CPG-01.json").read_text(encoding="utf-8"))["kg_extraction_triplets"][0]["assertion_status"] == "confirmed"
    # 출처 유형 상한 면제 설정: 기본(빈 목록)은 모든 관계를 낮추고, 목록에 넣은 관계만 면제하며, 없는 이름은 validate()가 잡는다
    import conformance as _cf
    from _paths import consts as _c
    assert _c.CAP_EXEMPT_RELATIONS == ()
    _t = {"relation": "BREACHED_ORGANIZATION", "assertion_status": "confirmed"}
    assert _cf.cap_assertion(_t, "researcher")["assertion_status"] == "claimed"
    _c.CAP_EXEMPT_RELATIONS = ("BREACHED_ORGANIZATION",)
    try:
        assert _cf.cap_assertion(_t, "researcher") is _t                                              # 면제된 관계는 그대로
        assert _cf.cap_assertion({**_t, "relation": "USED_MALWARE"}, "researcher")["assertion_status"] == "claimed"
        assert _c.validate() == []
        _c.CAP_EXEMPT_RELATIONS = ("NO_SUCH_RELATION",)
        assert any("CAP_EXEMPT_RELATIONS" in x for x in _c.validate())
    finally:
        _c.CAP_EXEMPT_RELATIONS = ()
    # 4) 글자 추출(html, hwpx)
    with tempfile.TemporaryDirectory() as d:
        h = Path(d, "a.html"); h.write_text("<html><script>x()</script><p>" + "본문 " * 80 + "</p></html>", encoding="utf-8")
        assert "x()" not in extract_text(h) and "본문" in extract_text(h)
        import zipfile
        z = Path(d, "a.hwpx")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("Contents/section0.xml", "<hs:sec><hp:p><hp:run><hp:t>" + "한글 문단 " * 60 + "&lt;GB&gt;</hp:t></hp:run></hp:p></hs:sec>")
        assert "한글 문단" in extract_text(z) and "<GB>" in extract_text(z)      # hwpx의 &lt; 같은 기호를 원래 글자로 되돌린다
    # 5) 임베딩 시험의 순위와 요약 계산(가짜 모델: 글자 수를 벡터로)
    import numpy as np
    import embedding_eval as E

    class Toy:
        def encode(self, texts, **kw):
            v = np.array([[len(t) % 5 == k for k in range(5)] for t in texts], dtype=float) + 0.01
            return v / np.linalg.norm(v, axis=1, keepdims=True)
    idx = {"Technique": [("abcde", "T1"), ("abcdefghij", "T1"), ("x", "T2")], "Tactic": [("ab", "persistence")]}
    rows = E.evaluate(Toy(), [{"kind": "Technique", "query": "abcdefghij", "expected": "T1", "label_source": ""},
                              {"kind": "NEGATIVE", "query": "zz", "expected": "", "label_source": ""}], idx)
    assert rows[0]["hit_top1"] and rows[0]["rank_of_expected"] == 1 and rows[1]["hit_top1"] == ""
    assert E.summarize(rows)["by_kind"]["Technique"] == {"n": 1, "top1": 1, "top3": 1}
    assert len(E.build_index()["ThreatActor"]) > 178, "별칭이 색인에 들어가지 않음"
    test_entity_linking()
    test_local_software()
    test_measurement_answer_key()
    test_link_review()
    test_campaign_review()
    test_graph_export()
    test_incident_review()
    test_technique_mapping()
    test_cq_check()
    test_child_nist_proposals()
    test_campaign_support()
    test_measurement_groups()
    print("파이프라인 자체 시험 통과")


if __name__ == "__main__":
    main()
