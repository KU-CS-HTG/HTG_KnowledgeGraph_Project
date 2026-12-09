# 보안 사건 추출 파이프라인 (운영-D5)

원본 ClimateKG 코드를 고쳐 쓰는 대신, 보안 분야용 코드를 이 폴더에 새로 쓰고 원본은 `_original_climatekg/`에 읽기 전용으로 두었다(출처 커밋은 그 폴더의 README).
LLM은 Gemini에서 **Claude**로 바꿨다. 모델은 `llm.py`에서만 부른다.

**상태: 구조와 가짜 응답 시험까지만 확인했다. 실제 API로 자동 추출을 실행한 적이 없고, 추출 품질도 평가하지 않았다. 파일럿 37건의 추출 결과는 Claude Code 세션이 직접(손으로) 만든 것이며, 그 뒤의 연결·그래프 내보내기·질의 대조는 실제로 실행했다.**

## 원본과의 대응

| 원본(`_original_climatekg/`) | 여기 | 바뀐 점 |
| --- | --- | --- |
| `extraction_agent.py` (Gemini, PDF 업로드, 컨텍스트 캐시, 문서당 약 5회 호출) | `extraction_agent.py`, `llm.py` | Claude, 문서를 텍스트로 바꿔 전달(프롬프트 캐시 블록), 문서당 3회(메타데이터, 관계, 개체). 논문 전용 호출(분야, 문제, 방법, 관측, 기후 모델, 논문 선별)은 없앰. 수치는 `measurements.py`의 별도 층이라 여기서 받지 않음 |
| `models.py` | `models.py` | `assertion_status` 추가, `paragraph` → `evidence_quote`(원문 그대로), `Document_Meta_Model`(source_type, document_date, incident_mentions) 추가 |
| `prompts_deprecated.py`, `consts.py`의 기후 정의 | `prompts.py` | `extraction/consts.py`의 정의, 관계, 시드, 규칙을 읽어 프롬프트를 만든다(다시 쓰지 않음) |
| `ontology_conformance_agent.py` (기후 어휘 집합 6개) | `conformance.py` | 관계·종류 조합, ID 형식(`ID_PATTERNS`), 닫힌 시드(RootCause, ActorOrigin) 검사. **근거 문장이 원문에 실제로 있는지**도 검사(`quote_verified`). 버리지 않고 표시만 한다 |
| `find_papers.py`, `parse_pdfs_olmocr.py` | `doc_text.py` | pdf(pdftotext), hwpx, html, txt, md에서 본문 추출. `.hwp`는 미지원 |
| `entity_linking.py` (1,568줄, 모든 종류를 임베딩 0.8로 합치고 애매하면 LLM) | `entity_linking.py` | 종류마다 다른 규칙(아래 "개체 연결 규칙"). 임계값 자동 합치기 없음. Neo4j 세션 없이 파일만 읽고 쓴다 |
| `create_embeddings.py` | `embedding_eval.build_index` + `SemanticMatcher` | 색인을 실행 때 만든다(약 1분, CPU). 저장 파일은 아직 없음 |
| `kg_create/neo4j_v2.py` (그래프에 직접 적재) | `graph_export.py` | 파일로 먼저 내보낸다: 노드 CSV, 관계 CSV, Neo4j용 `load.cypher`. Neo4j에는 사용자가 Docker로 적재해 행 수가 파이썬 결과와 맞는 것을 확인했다(이전 버전 그래프 기준, 지금 그래프로 다시 확인하지는 않았다) |
| `validation_agent.py`, `evaluation_agent.py`, `evidence_validation_agent.py` | **아직 안 함** | 같은 `llm.py`로 옮길 예정. 근거 문장 검사로 일부 대체 가능한지 먼저 본다 |

## 실행

```bash
pip install anthropic pydantic        # pdftotext(poppler-utils)도 필요
python pipeline/test_pipeline.py      # 키 없이 구조 시험
export ANTHROPIC_API_KEY=...          # 키는 저장소에 쓰지 않는다
python pipeline/extraction_agent.py --docs-dir <문서 폴더> --out-dir <출력 폴더>
```

문서 원본은 저장소에 올리지 않는다(운영-D2: 드라이브에 보관, 파일 이름 `<doc_id>.<확장자>`). 출력은 `<doc_id>.json`이고, 이미 있으면 건너뛴다.

## 사람 판정 반영 (`link_review.py`, `link_decisions.py`)

```
entity_linking.py → entity_review.csv → 사람이 judge 채움 → link_review.py → data/link_decisions.json → entity_linking.py 다시 실행
```

- 검토표 열: `행`(엑셀 행), `entity_type`, `instance`, `status`, `reason`, `suggested_id`, `candidates`, `docs`, `evidence`, `judge`, `judge_id`, `judge_note`. 한 이름은 한 줄로 모으고 나온 문서를 `docs`에 나열한다.
- 대기열에 오르는 것: `review`, `unverified_id`, `no_id`, 그리고 뼈대나 시드와 비교할 수 있는 종류(MalwareFamily, ThreatActor, RootCause, Organization, Product)의 `new_pending`. AttackBehavior, Asset, Campaign의 새 노드는 확인하지 않는다.
- `judge` 값: `연결`(대상은 `judge_id`, 비면 `suggested_id`; 실제 목록에 있는 ID여야 함), `새 노드`(닫힌 목록인 CVE, CWE, 기법, 전술은 불가), `제외`(`judge_note` 필수), `판단 불가`(`judge_note` 필수, 결정을 기록하지 않고 계속 대기).
- 결정은 추적되는 `data/link_decisions.json`에 `{종류|정규화한 이름 → 결정, 대상, 판정자, 날짜, 메모}`로 저장된다. 같은 이름의 결정을 바꾸면 이전 결정은 `history`에 남는다. 결정은 문서와 무관하게 이름 단위로 적용되고, 자동 규칙보다 **앞선다**.
- 판정이 들어 있는 `entity_review.csv`는 `entity_linking.py`가 덮어쓰지 않는다(`--force`로만). 결정을 반영한 뒤 다시 돌리면 처리된 항목은 대기열에서 빠진다.
- 새 상태: `new_confirmed`(사람이 새 노드로 확정), `excluded`(사람이 버림).
- 행위자 이름은 이 표와 기존 `actor_review.py`(`data/actor_decisions.json`) 둘 다에서 결정할 수 있다. 같은 이름에 둘이 다르면 이 표의 결정이 앞선다.

```bash
python pipeline/link_review.py --sheet <출력 폴더>/entity_review.csv --by Taegyu --dry-run   # 검사만
python pipeline/link_review.py --sheet <출력 폴더>/entity_review.csv --by Taegyu             # 반영
```

문제가 있는 행(없는 ID, 이유 없는 `제외`, 닫힌 목록에 `새 노드` 등)은 반영하지 않고 이유를 알려 준다. 나머지 행은 반영된다.

## 역량 질문과 정답표 대조 (`cq_check.py`)

수업 그래프의 "질문을 Cypher로 바꿔 정답과 비교하기"에 해당하는 단계다. 질문 틀 (a)(b)(c)와 참고 정보(공격자 유형, 침해된 자산)를 칸마다 질의 하나로 만들고(`cq.cypher`, `consts.ANSWER_SLOTS`와 `CONTEXT_FIELDS`에서 생성), 정답표 28행과 대조한다.

```bash
python pipeline/cq_check.py --graph <graph_export 출력 폴더> --out <폴더>
```

- 같은 질의를 내보낸 CSV에서 파이썬으로도 돌려서 대조한다. 이 환경에는 Neo4j가 없어 Cypher는 실행해 본 적이 없다. Neo4j에서 `cq.cypher`를 돌렸을 때 행 수가 `cq_report.md`와 같으면 질의가 맞게 쓰인 것이다.
- 대조하는 것: (1) 칸 상태(`answered`면 그래프에 답이 있어야 하고, `not_confirmed`나 `not_mentioned_in_sources`면 확정된 답이 없어야 함), (2) 확정 구분(정답표가 confirmed면 그래프에 확정이 있어야 하고, claimed면 주장 항목이 있어야 함), (3) 표준 번호(CVE, S번호, ATT&CK 기법, ActorOrigin은 그래프에 있는지. CWE는 RootCause의 CWE 대응표를 거쳐 보되 상위 항목은 두 단계까지, 두 단계 위는 MITRE가 매핑에 권하지 않는 넓은 항목이면 뺀다).
- 정답표의 서술문은 자동으로 비교하지 않는다. 그래프의 항목을 나란히 보여 주고 "내용과 확정 구분은 사람 확인"으로 표시한다. 일치하지 않는 것이 그래프의 오류인지 정답표의 오류인지는 사람이 본다.
- 결과: `cq_vs_answer_key.csv`(정답표 행마다 판정), `cq_report.md`(요약과 Neo4j 행 수), `cq.cypher`.
- 현재 10건 결과는 `fact_check/cq_report_10docs.md`와 `cq_vs_answer_key_10docs.csv`.

## 기법 매핑 (`technique_mapping.py`, 결정 D5~D8)

서술형 행동(`AttackBehavior`)을 ATT&CK 기법에 잇는 단계다. 검증과 집계는 기존 `attack_mapping.py`가 하고, 이 파일은 파이프라인에 잇는다.

```
연결된 문서 → 행동 모으기 → AI가 후보 제안(data/technique_proposals.json) → technique_review.csv → 사람이 judge → data/technique_decisions.json → 기법 층 보고서와 그래프
```

- **제안(AI):** `ClaudeProposer`(임베딩으로 후보 15개를 뽑고 Claude가 그 안에서 고름, 목록 밖 ID는 버림, API 키 필요) 또는 Claude Code 세션이 같은 형식으로 쓴다(`proposed_by`에 기록). 지금 파일은 세션이 제안한 것이다. 제안은 `ai_suggested`이며 **확정으로 세지 않는다**(`MAPPING_REQUIRES_HUMAN_CONFIRMATION`).
- **검토표:** 후보마다 한 줄. `judge`: `맞음`, `틀림`(`judge_id`로 대체 기법 지정 가능), `맞는 기법 없음`(그 행동은 no_match), `판단 불가`(`judge_note` 필수, 계속 대기). 행동의 모든 줄이 정해져야 결정이 되고, 오류가 있는 행동은 건너뛰고(이유를 알려 줌) 나머지 행동은 저장한다. 판정이 들어 있는 표는 덮어쓰지 않는다.
- **하위 기법:** 구체적인 근거(`specific_evidence`)가 없는 하위 기법 후보는 상위 기법으로 올려서 보여 준다(D7). 사람이 하위 기법을 `맞음`으로 확인하면 그 확인이 구체성의 근거로 기록된다.
- **보고서:** `technique_layer.md`에 사건별로 행동, 후보와 확정 여부, 문서가 직접 쓴 기법(documented), 악성코드에서 뼈대 유도한 기법(backbone_derived), 전술별 집계를 보여 준다.
- **그래프:** `graph_export.py`가 `AttackBehavior -[MAPPED_TO_TECHNIQUE]-> Technique` 관계를 만든다. 사람이 확인한 것은 `assertion_status=human_confirmed`, `counted=true`, `reviewed_by`가 붙고, AI 제안은 `ai_suggested`, `counted=false`로 구분해서 올린다. 기각과 no_match는 올리지 않는다. 매핑된 기법도 전술(`PART_OF_TACTIC`)에 이어진다.

```bash
python pipeline/technique_mapping.py --linked <entity_linking 출력 폴더> --out <폴더>              # 검토표와 기법 층 보고서
python pipeline/technique_mapping.py --apply <검토표> --by Taegyu [--dry-run]                    # 판정 반영
```

**한계:** 실제 `ClaudeProposer`는 실행해 본 적이 없다(가짜 응답으로만 시험). 현재 제안 30개 행동, 46개 후보는 세션이 제안한 것이고 사람이 확인하지 않았다.

## 사건 확인 도구 (`incident_review.py`)

`incident_resolution`은 조직, 시기, 공유 신호(CVE, 악성코드, 행위자 이름)가 모두 맞을 때만 사건을 합치고 나머지는 확인 대기열로 보낸다(정밀도 우선). CVE나 악성코드 이름이 없는 사건(쿠팡, 레벨인피니트)은 같은 사건이어도 갈라지므로 사람이 한 번 판정한다.

```
entity_linking.py → incident_review.csv → 사람이 judge 채움 → incident_review.py → data/incident_decisions.json → entity_linking.py 다시 실행
```

- 표의 `kind`: `pair`(사건 묶음 두 개: `같음`이면 합치고 `다름`이면 합치지 않고 다시 묻지 않음), `unknown_org`(침해 조직을 밝히지 않은 문서의 사건. 이름 있는 사건과 쌍마다 묻지 않고 한 줄로 모음. `같음`이면 `judge_target`에 후보 사건 ID 하나를 적고, 고른 후보와는 같고 나머지 후보와는 다르다고 함께 기록됨. `다름`이면 후보 모두와 다름). `판단 불가`는 `judge_note`가 필요하고 결정을 기록하지 않는다.
- 결정은 사건 ID가 아니라 **언급 키**(`<문서>#<사건 이름>`)의 쌍으로 `data/incident_decisions.json`에 저장된다. 사건 ID는 실행마다 달라질 수 있기 때문이다. 같은 쌍의 결정을 바꾸면 이전 결정이 `history`에 남는다.
- 오류가 하나라도 있으면 아무것도 저장하지 않는다(사건 결정은 한 번에 반영). 판정이 들어 있는 `incident_review.csv`는 `entity_linking.py`가 덮어쓰지 않는다(`--force`로만).
- 같다고 한 언급의 묶음은 조직이 적힌 첫 언급의 조직을 쓴다.
- 금융권처럼 한 캠페인에 속한 여러 조직의 사건은 합치는 것이 아니라 `Campaign`에 속하게 하는 것이 맞다. 이 도구는 합치기(`같음`)와 분리(`다름`)만 한다. 캠페인 소속은 추출 단계의 `PART_OF_CAMPAIGN`이다.

```bash
python pipeline/incident_review.py --sheet <출력 폴더>/incident_review.csv --by Taegyu --dry-run   # 검사만
python pipeline/incident_review.py --sheet <출력 폴더>/incident_review.csv --by Taegyu             # 반영
```

## 그래프 내보내기 (`graph_export.py`)

```bash
python pipeline/graph_export.py --linked <entity_linking 출력 폴더> --out <내보낼 폴더>
```

- 출력: `nodes_<종류>.csv`, `edges_<관계>.csv`, `load.cypher`(MERGE라서 다시 실행해도 중복되지 않음), `graph_report.json`(개수, 상태별 노드, 건너뛴 관계와 이유).
- 노드 키는 `<종류>:<노드 ID>`(새 노드는 `<종류>:NEW:<이름>`). 모든 노드에 `:Entity` 라벨과 종류 라벨이 붙고, `status`(`linked`, `new_confirmed`, `new_pending`, `review`, `unverified_id`, `no_id`)와 `origin`(`backbone` 또는 `document`)이 속성이다. 확정된 것만 보려면 질의에서 `status`로 거른다.
- 관계마다 `assertion_status`(확정, 주장, 추정), `evidence_quote`, `doc_id`, `source_type`, `document_date`, `quote_verified`가 붙는다. 기법 매핑 관계(`MAPPED_TO_TECHNIQUE`)는 `confidence`, `counted`, `reviewed_by`도 가진다. 같은 관계가 여러 문서에 있으면 문서마다 따로 둔다(`edge_id` = `<문서>#<순번>`).
- 빠지는 것: 사람이 `제외`한 개체와 그 개체에 걸린 관계, `ontology_conformed`가 거짓인 관계. 이유별 개수는 `graph_report.json`의 `skipped_edges`.
- 뼈대에서 유도한 관계(기법 → 전술 `PART_OF_TACTIC`, 악성코드 → 기법 `USES_TECHNIQUE`, CVE → CWE `HAS_WEAKNESS`)는 **연결된(`linked`) 노드에 대해서만** 만들고 `origin=backbone`, `assertion_status=backbone_derived`로 구분한다(결정 D8).

로컬 Neo4j에 넣는 법: `nodes_*.csv`, `edges_*.csv`를 Neo4j의 `import` 폴더에 복사하고 `load.cypher`를 실행한다(Neo4j Browser에 붙여 넣거나 `cypher-shell -f load.cypher`). 확인 질의 예:

```cypher
// 사건별 (c) 악성코드와 확정 구분
MATCH (i:Incident)-[r:USED_MALWARE]->(m:MalwareFamily) RETURN i.name, m.name, r.assertion_status, r.doc_id ORDER BY i.name;
// 사건별 (b) 근본 원인
MATCH (i:Incident)-[r:HAS_ROOT_CAUSE]->(c:RootCause) RETURN i.name, c.name, r.assertion_status, r.source_type;
```

**이 코드는 실제 Neo4j에 실행해 본 적이 없다.** CSV와 Cypher 문장이 만들어지는 것까지만 시험했다. 질의 예도 같다.

## 임베딩 모델 시험 결과 (BAAI/bge-m3, 2026-11-27)

`embedding_eval.py`, 질의 `embedding_eval_cases.csv`(40개), 결과 `embedding_eval_result.csv`. 뼈대 색인은 ATT&CK 기법 706, 전술 15, 소프트웨어와 별칭, 그룹과 별칭, CWE 984, RootCause 시드를 쓴다. CPU에서 약 1분.

| 질의 종류 | 개수 | 1위가 정답 | 3위 안에 정답 |
| --- | --- | --- | --- |
| 전체 | 35 | 21 (60%) | 29 (83%) |
| 행위자(별칭 검토표의 4행) | 4 | 4 | 4 |
| 악성코드(BPFDoor, 비피에프도어 등) | 4 | 4 | 4 |
| 전술 | 3 | 3 | 3 |
| 기법 | 12 | 4 | 7 |
| 약점(CWE) | 7 | 3 | 6 |
| RootCause | 5 | 3 | 5 |

- **이름은 잘 맞고 서술은 잘 못 맞는다.** 한국어 음역(김수키, 라자루스, 비피에프도어)은 영어 항목에 맞았다. 반면 "공급망 침해", "무차별 대입 공격"처럼 기법을 서술한 말은 영어 기법 이름과 맞추지 못한 경우가 많았다(기법 12개 중 1위 정답 4개. 예: "공급망 침해"는 `T1195 Supply Chain Compromise`를 3위 안에 넣지 못함).
- **점수로 맞고 틀림을 가를 수 없다.** 1위가 정답일 때 점수는 0.55~1.0, 오답일 때 0.53~0.84로 겹치고, 부정 예(개인정보보호위원회, 쿠팡 등 뼈대와 무관한 말)의 1위 점수도 0.56~0.65였다. 원본의 0.8 같은 임계값은 이 모델에서 쓸 수 없다. 점수만으로 합치지 않는다.
- **질의를 영어로 옮기면 나아진다(탐색적 확인).** 한국어 서술이 틀렸던 14개를 사람이 영어로 옮겨 다시 넣었더니 1위 정답이 0개에서 6개, 3위 안이 11개로 늘었다. 실제로는 Claude가 옮기게 한다.
- **정답 라벨에 모호함이 있다.** 하드코딩된 비밀번호(CWE-798 대 CWE-259), 경쟁 상태(CWE-362 대 CWE-364), 인증 누락(CWE-306 대 CWE-862)처럼 서로 가까운 항목은 오답이 아니라 라벨이 애매한 것일 수 있다. 정답 라벨은 별칭 검토표 4행을 빼고 Claude가 썼고 사람이 확인하지 않았다.

**결정(제안): 임베딩은 후보를 찾는 데만 쓴다.** 연결 순서는 (1) 정확 일치(ID, 이름, 별칭 사전) (2) 질의를 Claude가 영어로 옮긴 뒤 임베딩으로 상위 5개 후보 (3) Claude가 후보 중에 같은 것이 있는지 판정, 없으면 `no_match` (4) 애매하면 사람 확인. 점수 임계값으로 자동 합치지 않는다.

## 개체 연결 규칙 (`entity_linking.py`)

| 종류 | 처리 |
| --- | --- |
| Vulnerability(CVE), Weakness(CWE), Technique | **정확한 ID로만** 연결. ID 형식이 맞아도 목록에 없으면 `unverified_id`(CVE) 또는 `review`(CWE, 기법; 폐기된 기법 ID는 `replaced_by`를 보여 줌). 번호 없이 이름만 있으면(`DirtyCow`) 번호를 만들지 않고 `no_id`. CWE와 기법은 이름이 **정확히** 같을 때만 이름으로 연결 |
| ActorOrigin, RootCause | 닫힌 시드와 정확히 일치. RootCause가 시드에 없으면 의미 후보를 거쳐 새 노드 대기 |
| ThreatActor | `actors.plan_actor`: ATT&CK 정확 일치만 연결, MISP는 후보, 별칭 사전(사람이 확정한 것 포함), 새 이름은 확인 대기 |
| MalwareFamily | ATT&CK 소프트웨어 이름·별칭이 정확히 하나에 일치하면 연결, 여럿이면 확인 |
| Organization | 별칭 사전(`ORG_ALIAS_SEED`). 없으면 새 노드(확인 대기) |
| Incident | 문서 전체의 사건 언급을 `incident_resolution.resolve`로 먼저 묶고, 트리플렛의 사건 이름을 사건 ID에 잇는다 |
| AttackBehavior, Asset, Campaign, Product | 새 노드 |
| 의미 후보(못 이은 이름에만) | 질의를 Claude가 영어로 옮김 → bge-m3로 상위 5개 → Claude가 같은 것을 고르거나 `null`. 후보 밖 ID는 버린다. **점수 임계값은 쓰지 않는다.** 파일럿 동안은 Claude가 고른 것도 `review`(사람 확인) |

출력: 문서마다 `source_link`, `target_link`(상태, 방법, 노드 ID, 이유, 후보)가 붙은 JSON, `incidents.json`, `new_nodes.json`, `incident_review_queue.json`, 사람이 판정하는 `entity_review.csv`(`행` = 엑셀 행, `judge`, `judge_id`, `judge_note` 빈 칸). 상태: `linked`, `review`, `new_pending`, `unverified_id`, `no_id`, `rejected`.

시험(`test_pipeline.py`): 실제 `data/` 뼈대와 가짜 LLM, 가짜 임베딩으로 규칙을 확인했다. 실제 bge-m3 임베딩과 가짜 LLM 응답으로 "공급망 침해" → T1195 후보 흐름이 이어지는 것도 한 번 돌려 봤다. **실제 Claude 판정은 돌려 본 적이 없다.**

## 남은 일 (5~6단계와 보강)
1. ~~`entity_linking.py` 대체~~ 완료(위). 사람 판정 반영은 완료(위 "사람 판정 반영").
2. ~~그래프 적재 코드~~ 파일로 내보내기까지 완료(위). 실제 Neo4j 적재와 질의는 로컬에서 확인해야 한다. 뼈대 전체(CVE 1,805건, ATT&CK 전체 등)를 노드로 올리는 것은 하지 않았고, 문서에서 연결된 노드와 그에서 유도한 관계만 만든다.
3. ~~기법 매핑 단계~~ 연결 완료(위 "기법 매핑"). 사람 판정 대기.
4. 실제 문서 22건으로 소규모 실행. 정답표 대조는 `cq_check.py`로 가능(문서 10건 기준 결과는 위).

## 알아 둘 점
- `llm.py`의 모델 이름(`claude-sonnet-5-5`, `claude-haiku-5-5`)과 도구 호출 방식은 이 세션에서 실제 API로 시험하지 못했다.
- 긴 문서는 한 번에 보낸다(쪼개지 않음). 문서가 모델 입력 한도를 넘으면 실패로 기록된다.
- 스캔 이미지 PDF는 글자가 안 뽑혀 실패로 기록된다(글자 인식 필요).
