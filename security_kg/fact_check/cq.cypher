// 이 파일은 cq_check.py가 만들었다. 그래프를 적재한 뒤 Neo4j에서 질의마다 실행하고 행 수를 cq_report.md와 비교한다.

// 칸 a: EXPLOITED_VULNERABILITY
MATCH (i:Incident)-[r:EXPLOITED_VULNERABILITY]->(t)
RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,
       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type
ORDER BY org, relation, target;

// 칸 b: EXPLOITED_WEAKNESS|HAS_ROOT_CAUSE
MATCH (i:Incident)-[r:EXPLOITED_WEAKNESS|HAS_ROOT_CAUSE]->(t)
RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,
       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type
ORDER BY org, relation, target;

// 칸 c: USED_BEHAVIOR|USED_TECHNIQUE|USED_MALWARE
MATCH (i:Incident)-[r:USED_BEHAVIOR|USED_TECHNIQUE|USED_MALWARE]->(t)
RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,
       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type
ORDER BY org, relation, target;

// 칸 c의 기법 매핑: 서술형 행동 → ATT&CK 기법 (사람이 확인한 것은 counted=true)
MATCH (i:Incident)-[:USED_BEHAVIOR]->(b)-[m:MAPPED_TO_TECHNIQUE]->(t:Technique)
RETURN i.node_id AS incident, i.breached_org AS org, 'MAPPED_TO_TECHNIQUE' AS relation, t.node_id AS target_id, t.name AS target,
       m.assertion_status AS status, b.name AS behavior, m.counted AS counted
ORDER BY org, target;

// 칸 ref: HAS_ACTOR_ORIGIN|ATTRIBUTED_TO|ACCOUNT_OWNER_ORIGIN
MATCH (i:Incident)-[r:HAS_ACTOR_ORIGIN|ATTRIBUTED_TO|ACCOUNT_OWNER_ORIGIN]->(t)
RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,
       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type
ORDER BY org, relation, target;

// 칸 asset: AFFECTED_ASSET
MATCH (i:Incident)-[r:AFFECTED_ASSET]->(t)
RETURN i.node_id AS incident, i.breached_org AS org, type(r) AS relation, t.node_id AS target_id, t.name AS target,
       r.assertion_status AS status, r.doc_id AS doc, r.source_type AS source_type
ORDER BY org, relation, target;
