"""온톨로지 적합성 검사(원본 `ontology_conformance_agent.py`의 보안 분야판).
원본은 기후 어휘 집합(realm, experiment 등)으로 검사했다. 여기서는 consts의 규칙으로 검사한다:
관계와 개체 종류 조합, ID 형식, 닫힌 시드(RootCause, ActorOrigin), 근거 문장이 원문에 실제로 있는지."""
import re

from _paths import consts as C

ONTOLOGY = {(s, t, r) for s, t, r in C.FILTERED_RELATIONSHIP_SOURCE_TO_TARGET}
CLOSED_SEEDS = {"RootCause": set(C.ROOT_CAUSE_SEED), "ActorOrigin": set(C.ACTOR_ORIGIN_SEED)}


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "").lower()


def quote_in_document(quote: str, document: str) -> bool:
    """근거 문장이 원문에 있는가(공백과 대소문자는 무시). 모델이 문장을 지어내는지 막는 검사."""
    q = _norm(quote)
    return bool(q) and q in _norm(document)


def check_entity(entity_type: str, instance: str) -> list[str]:
    problems = []
    if entity_type not in C.ENTITY_TYPES:
        return [f"정의되지 않은 개체 종류 {entity_type}"]
    pat = C.ID_PATTERNS.get(entity_type)
    if pat and not re.match(pat, instance.strip()):
        problems.append(f"{entity_type} ID 형식이 아님: {instance}")
    seed = CLOSED_SEEDS.get(entity_type)
    if seed is not None and instance not in seed:
        problems.append(f"{entity_type}이 닫힌 시드에 없음: {instance}")
    return problems


def check_triplet(t: dict, document: str) -> dict:
    """트리플렛 하나를 검사해 `ontology_conformed`, `quote_verified`, `issues`를 붙여 돌려준다. 버리지 않고 표시만 한다."""
    issues = []
    if (t["source_entity_type"], t["target_entity_type"], t["relation"]) not in ONTOLOGY:
        issues.append(f"허용되지 않은 관계 조합 ({t['source_entity_type']}, {t['relation']}, {t['target_entity_type']})")
    issues += check_entity(t["source_entity_type"], t["source_entity_instance"])
    issues += check_entity(t["target_entity_type"], t["target_entity_instance"])
    verified = quote_in_document(t.get("evidence_quote", ""), document)
    if not verified:
        issues.append("근거 문장이 원문에서 발견되지 않음")
    # ID 형식이 아닌 이름(예: 'DirtyCow')은 규칙 위반이 아니라 연결 문제다: 관계는 유지하고 연결 단계가 `no_id`로 사람에게 보낸다
    structural = [i for i in issues if "근거" not in i and "ID 형식" not in i]
    return {**t, "ontology_conformed": not structural, "quote_verified": verified, "issues": issues}


CAMPAIGN_SINGLE_ISSUE = "Campaign에 묶인 사건이 이 문서에 1개뿐(캠페인은 사건 둘 이상의 묶음)"


def check_campaign_support(triplets: list[dict]) -> list[dict]:
    """PART_OF_CAMPAIGN은 한 문서에서 같은 Campaign에 사건이 둘 이상 묶일 때만 둔다(Campaign 정의: 사건 둘 이상의 묶음).
    사건 하나에 붙은 캠페인은 사건 이름을 바꿔 부른 것이라 구조 위반으로 표시한다(`ontology_conformed`가 거짓이 되어 그래프에서 빠진다. 버리지는 않는다).
    한 문서 안에서만 센다: 사건들이 서로 다른 문서에 흩어져 있는 묶음은 이 검사로는 인정되지 않는다."""
    members: dict[str, set] = {}
    for t in triplets:
        if t.get("relation") == "PART_OF_CAMPAIGN":
            members.setdefault(_norm(t["target_entity_instance"]), set()).add(_norm(t["source_entity_instance"]))
    out = []
    for t in triplets:
        if (t.get("relation") == "PART_OF_CAMPAIGN" and len(members[_norm(t["target_entity_instance"])]) < 2
                and CAMPAIGN_SINGLE_ISSUE not in t.get("issues", [])):
            t = {**t, "ontology_conformed": False, "issues": list(t.get("issues", [])) + [CAMPAIGN_SINGLE_ISSUE]}
        out.append(t)
    return out


def cap_assertion(t: dict, source_type: str) -> dict:
    """출처 유형이 `SOURCE_TYPES_CAPPED_AT_CLAIMED`에 속하면 confirmed를 claimed로 낮춘다. 낮췄다는 사실은 `assertion_capped_from`에 남긴다.
    inferred처럼 이미 더 약한 구분은 그대로 둔다. `C.CAP_EXEMPT_RELATIONS`에 있는 관계는 낮추지 않는다(기본은 비어 있음)."""
    if (source_type in C.SOURCE_TYPES_CAPPED_AT_CLAIMED and t.get("assertion_status") == "confirmed"
            and t.get("relation") not in C.CAP_EXEMPT_RELATIONS):
        return {**t, "assertion_status": "claimed", "assertion_capped_from": "confirmed"}
    return t
