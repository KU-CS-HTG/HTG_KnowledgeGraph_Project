"""`security_kg_reproduce.ipynb`를 만든다.

노트북의 '🔶 하드코딩' 셀은 이 스크립트가 저장소의 `data/*.json`, `fact_check/*.csv`에 있는 **사람 판정**을 읽어
코드 안에 그대로 박아 넣은 것이다. 판정이 바뀌면 이 스크립트를 다시 돌려 노트북을 새로 만든다.

    python notebooks/build_notebook.py            # → notebooks/security_kg_reproduce.ipynb
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

import nbformat as nbf

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HARD = "🔶 **하드코딩** — 사람(Taegyu 등)이 이미 판정한 값을 그대로 옮긴 셀입니다. 파이프라인이 계산한 값이 아닙니다."


def jlit(obj) -> str:
    s = json.dumps(obj, ensure_ascii=False, indent=1)
    assert "'''" not in s
    return s


def read_json(p):
    return json.loads((ROOT / p).read_text(encoding="utf-8"))


def read_csv(p):
    with open(ROOT / p, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


cells = []
md = lambda t: cells.append(nbf.v4.new_markdown_cell(t.strip("\n")))
code = lambda t: cells.append(nbf.v4.new_code_cell(t.strip("\n")))

# ───────────────────────── 0. 안내
md("""
# security_kg 재현 노트북

보안 사건 문서 → 지식 그래프 → 질문·수치 정답표 대조까지, 지금까지 `security_kg/`에서 한 과정을 처음부터 다시 돌려 봅니다.

## 읽는 법

| 표시 | 뜻 |
| --- | --- |
| 🔶 **하드코딩** | 사람이 이미 판정한 값을 코드에 그대로 박은 셀. 이 값들이 그래프의 모양을 정합니다. 판정이 바뀌면 `notebooks/build_notebook.py`를 다시 돌려 이 노트북을 새로 만듭니다 |
| ⚙️ **계산** | 저장소의 파이프라인 코드를 그대로 실행하는 셀 |
| 📦 **입력** | 저장소 밖(구글 드라이브)에서 가져와야 하는 것 |

## 전체 흐름

```
0 준비(작업 복사본, 판정 파일 비우기)
1 입력 확인: 문서 목록, 추출 JSON(드라이브)
2 뼈대(ATT&CK, CWE, CVE/KEV, NIST) 확인
3 판정 전 연결 → 사람이 봐야 할 대기열이 얼마나 되는지 확인
4 🔶 판정 반영(개체 연결, 로컬 소프트웨어, 사건 합치기, 수치 집단, 기법 매핑)
5 판정 후 다시 연결 → 대기열 0
6 그래프 내보내기 (CSV + load.cypher)
7 질문(a·b·c) 정답표와 대조
8 수치 정답표와 대조
9 🔶 정답표 검토 판정·사실 확인표 판정 반영 후 검사
10 자체 시험
11 Neo4j 적재 방법(참고)
```

## 꼭 알아 둘 점

- **추출 JSON은 저장소에 없습니다.** 근거 문장(원문 인용)이 들어 있고 저장소가 공개라서 구글 드라이브에 둡니다. 1단계에서 경로만 지정하면 됩니다.
- **추출은 사람이 만든 것에 가깝습니다.** 지금 37문서의 추출 JSON은 Claude Code 세션이 원문을 읽고 직접 만들었습니다. 실제 API(`extraction_agent.py`, `--semantic`)로 돌려 본 적이 없습니다. 노트북에는 API로 추출하는 셀이 있지만 기본은 꺼져 있습니다.
- **기법 후보(`data/technique_proposals.json`)도 AI(세션)가 제안한 것**이며 저장소 파일을 그대로 씁니다. 그 후보를 맞다/틀리다고 한 판정이 4단계의 하드코딩입니다.
- 정답표(`fact_check/*_key*.csv`) 본문은 사람이 원문에서 확인해 만든 입력이라 저장소 파일을 그대로 씁니다. 그 위의 **검토 판정**만 9단계에서 하드코딩합니다.
- 이 노트북은 저장소의 `data/`를 건드리지 않습니다. 작업 복사본에서만 판정을 지우고 다시 넣습니다.
""")

# ───────────────────────── 0. 준비
md("""
## 0. 준비 — 작업 복사본 만들기 ⚙️

`security_kg/` 전체를 고정된 작업 폴더(기본 `<임시 폴더>/security_kg_repro`)에 복사하고(다시 실행하면 그 폴더를 지우고 새로 만들어 폴더가 쌓이지 않습니다), 사람 판정이 들어 있는 파일 6개를 **비웁니다**. 그래야 4단계에서 판정을 하드코딩으로 넣었을 때의 변화를 볼 수 있습니다.
""")
code('''
import csv, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

# 이 노트북이 security_kg/notebooks/ 안에 있다고 보고 저장소 위치를 찾는다. 다른 곳에 있으면 REPO를 직접 지정.
REPO = next((p for p in [Path.cwd(), *Path.cwd().parents] if (p / "pipeline" / "entity_linking.py").exists()), None) \\
       or next((p / "security_kg" for p in [Path.cwd(), *Path.cwd().parents] if (p / "security_kg" / "pipeline").exists()), None)
assert REPO, "security_kg 폴더를 찾지 못했습니다. REPO를 직접 지정하세요."

# 작업 폴더는 고정 위치 하나만 쓴다(실행할 때마다 새로 만들지 않고 지우고 다시 만든다). 바꾸려면 환경변수 SECURITY_KG_WORK.
WORK_ROOT = Path(os.environ.get("SECURITY_KG_WORK", Path(tempfile.gettempdir()) / "security_kg_repro")).resolve()
MARK = WORK_ROOT / ".security_kg_repro"
if WORK_ROOT.exists():
    # 우리가 만든 폴더(표시 파일이 있는 곳)만 지운다. 다른 폴더를 가리키면 멈춘다.
    assert MARK.exists() or not any(WORK_ROOT.iterdir()), f"{WORK_ROOT}은 이 노트북이 만든 폴더가 아니라 지우지 않습니다. SECURITY_KG_WORK를 다른 경로로 지정하세요."
    def _force(fn, path, exc):                      # 윈도우의 읽기 전용 파일도 지운다
        os.chmod(path, 0o700); fn(path)
    shutil.rmtree(WORK_ROOT, onerror=_force)
WORK_ROOT.mkdir(parents=True); MARK.write_text("security_kg 재현 노트북의 작업 폴더. 실행할 때마다 지우고 다시 만듭니다.\\n", encoding="utf-8")
WORK = WORK_ROOT / "security_kg"
shutil.copytree(REPO, WORK, ignore=shutil.ignore_patterns("__pycache__", "_original_climatekg", "notebooks", "raw", "export"))
OUT = WORK_ROOT / "out"; OUT.mkdir()

def run(cmd, cwd=WORK, show=True):
    """작업 복사본에서 파이썬 스크립트를 실행하고 출력을 보여 준다."""
    # 윈도우 기본 인코딩(cp949)에서도 한글이 깨지지 않도록 자식 프로세스와 읽는 쪽 모두 UTF-8로 맞춘다.
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, *map(str, cmd)], cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env)
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    if show: print(out[-3500:])
    assert r.returncode == 0, f"실패: {cmd}\\n{out[-1500:]}"
    return out

# 사람 판정이 들어 있는 파일 6개를 빈 상태로 되돌린다(작업 복사본에서만).
EMPTY = {
    "data/link_decisions.json":      {"decisions": {}, "history": []},
    "data/incident_decisions.json":  {"pairs": [], "history": []},
    "data/technique_decisions.json": {"behaviors": {}},
    "data/measurement_groups.json":  {"groups": {}},
    "data/local_software.json":      {"entries": {}, "history": []},
    "data/actor_decisions.json":     {"confirmed_aliases": {}, "confirmed_new": [], "rejected": [], "migrated": {}},
}
for rel, empty in EMPTY.items():
    (WORK / rel).write_text(json.dumps(empty, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")

print("저장소:", REPO); print("작업 복사본:", WORK); print("출력 폴더:", OUT)
''')

# ───────────────────────── 1. 입력
md("""
## 1. 입력 확인 📦

### 1-1. 문서 목록 (저장소에 있음)
`fact_check/pilot_docs.csv`가 파일럿 문서 목록입니다. 문서 원본(pdf, hwpx 등)은 저장소에 없고 `<doc_id>.<확장자>` 이름으로 드라이브에 둡니다.
""")
code('''
run(["pilot_docs.py"])
''')
md("""
### 1-2. 추출 JSON (드라이브에서 가져옴) 📦

구글 드라이브의 `security_kg_extracted_37docs_*.zip`을 풀어 `extracted_37docs/`(문서 37개의 `<doc_id>.json`)가 있는 폴더를 `EXT_DIR`로 지정합니다.
환경변수 `SECURITY_KG_EXT`로 줘도 됩니다.

**처음부터 API로 추출하려면** 아래 `RUN_API_EXTRACTION = True`로 바꾸고 문서 원본 폴더 `DOCS_DIR`와 `ANTHROPIC_API_KEY`를 준비하세요. 이 경로는 실제 API로 끝까지 돌려 본 적이 없고, 결과가 지금의 추출 JSON과 같다는 보장이 없습니다. 그러면 4단계의 하드코딩 판정도 이름이 어긋나 그대로 들어맞지 않을 수 있습니다.
""")
code('''
EXT_DIR  = Path(os.environ.get("SECURITY_KG_EXT", "extracted_37docs"))   # ← 드라이브에서 받은 추출 JSON 폴더로 바꾸세요
DOCS_DIR = Path("docs_original")                                         # 문서 원본 폴더(API 추출할 때만)
RUN_API_EXTRACTION = False                                               # True면 API로 새로 추출(키 필요, 비용 발생)

if RUN_API_EXTRACTION:
    assert os.environ.get("ANTHROPIC_API_KEY"), "ANTHROPIC_API_KEY가 필요합니다"
    EXT_DIR = OUT / "extracted"
    run(["pipeline/extraction_agent.py", "--docs-dir", DOCS_DIR.resolve(), "--out-dir", EXT_DIR])

EXT_DIR = EXT_DIR.resolve()
files = sorted(EXT_DIR.glob("*.json")) if EXT_DIR.exists() else []
print(f"추출 JSON {len(files)}개 ({EXT_DIR})")
assert len(files) >= 37, ("추출 JSON 37개가 필요합니다. 드라이브의 zip을 풀어 EXT_DIR을 지정하세요. "
                          "(zip 안의 extracted_37docs/ 폴더)")
sample = json.loads(files[0].read_text(encoding="utf-8"))
print(files[0].name, "→ 최상위 키:", list(sample))
''')

# ───────────────────────── 2. 뼈대
md("""
## 2. 뼈대(backbone) 확인 ⚙️

닫힌 목록(ATT&CK 기법·전술·소프트웨어·그룹, CWE, CVE/KEV, NIST 대응)은 이미 `data/`에 내려받아 저장소에 있습니다. 새로 내려받으려면 `backbone.py`, `cwe_catalog.py`, `nist_catalog.py`를 쓰지만(네트워크 필요) 이 노트북에서는 저장된 파일을 씁니다.
""")
code('''
def n(path, *keys):
    d = json.loads((WORK / path).read_text(encoding="utf-8"))
    for k in keys: d = d[k]
    return len(d)

atk = json.loads((WORK / "data/attack_catalog.json").read_text(encoding="utf-8"))
print("ATT&CK 항목:", {k: len(v) for k, v in atk.items() if hasattr(v, "__len__") and not isinstance(v, str)})
print("CWE 항목:", len(json.loads((WORK / "data/cwe_catalog.json").read_text(encoding="utf-8")).get("entries", {})) or "(구조 확인용)")
kev = json.loads((WORK / "data/kev.json").read_text(encoding="utf-8"))
print("KEV 파일 최상위 키:", list(kev)[:6])

# 정답표 검사(answer_key.py)가 쓰는 표준 번호 목록(backbone/export/*.csv)은 저장소에서 제외된 결과물이라 data/에서 다시 만든다.
run(["backbone.py", "export"])
''')

# ───────────────────────── 3. 판정 전 연결
md("""
## 3. 판정 전 연결 ⚙️

`entity_linking.py`가 추출 JSON의 개체를 뼈대와 이어 줍니다. 판정 파일이 비어 있으므로 **자동 규칙으로만** 연결됩니다.
출력에서 `incident_review`(사건 합치기 대기)와 `entity_review`(개체 연결 대기)가 사람이 봐야 할 양입니다.
""")
code('''
out0 = run(["pipeline/entity_linking.py", "--extracted", EXT_DIR, "--out", OUT / "linked_before"])
before = json.loads(out0.splitlines()[-1])
print()
print(f"판정 전: 사건 {before['incidents']}개, 개체 검토 대기 {before['entity_review']}건, 사건 검토 대기 {before['incident_review']}건")
''')
md("""
같은 사건이 문서마다 따로 잡혀 사건이 19개로 나옵니다(최종은 9개). 다음 4단계의 판정이 이것을 줄입니다.
""")

# ───────────────────────── 4. 판정 하드코딩
md(f"""
## 4. 판정 반영 {HARD}

판정은 원래 검토표(CSV)에 `judge` 값을 적고 `link_review.py`, `incident_review.py` 같은 도구로 `data/*.json`에 반영하는 방식으로 했습니다.
여기서는 그 **결과(최종 판정 파일)** 를 코드에 박아 한 번에 넣습니다. 판정자는 모두 Taegyu이고, 각 항목에 날짜가 남아 있습니다.

| 하드코딩 셀 | 저장되는 파일 | 내용 |
| --- | --- | --- |
| 4-1 | `data/local_software.json` | ATT&CK에 없는 악성코드 `LS0001`(세 이름을 같은 것으로 판정) |
| 4-2 | `data/link_decisions.json` | 개체 이름별 연결/새 노드 판정 |
| 4-3 | `data/incident_decisions.json` | 사건 쌍 같음/다름 판정 |
| 4-4 | `data/measurement_groups.json` | 수치 집단 이름(대표 이름과 별칭) |
| 4-5 | `data/technique_decisions.json` | 서술형 행동 → ATT&CK 기법 맞음/틀림 판정 |
""")

md("### 4-1. 로컬 소프트웨어 `LS0001` 🔶 하드코딩")
code(f'''
# 🔶 하드코딩: 레벨인피니트 PC 런처 사건의 세 이름(LVI-05·06·07)을 같은 악성코드로 본 판정 (Taegyu, 2026-12-09)
LOCAL_SOFTWARE = json.loads(r\'\'\'
{jlit(read_json("data/local_software.json"))}
\'\'\')
(WORK / "data/local_software.json").write_text(json.dumps(LOCAL_SOFTWARE, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")
print("등록:", {{k: v["name"] for k, v in LOCAL_SOFTWARE["entries"].items()}})
''')

md("### 4-2. 개체 연결 판정 🔶 하드코딩")
code(f'''
# 🔶 하드코딩: 이름 단위 연결 판정. decision이 new면 새 노드, link면 node_id의 뼈대 노드에 연결
LINK_DECISIONS = json.loads(r\'\'\'
{jlit(read_json("data/link_decisions.json"))}
\'\'\')
(WORK / "data/link_decisions.json").write_text(json.dumps(LINK_DECISIONS, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")
print("판정", len(LINK_DECISIONS["decisions"]), "건:")
for k, v in LINK_DECISIONS["decisions"].items():
    print(" ", v["entity_type"], "|", v["instance"], "→", v["decision"], v.get("node_id", ""))
''')

md("""
### 4-3. 사건 합치기 판정 🔶 하드코딩

두 문서에서 나온 사건 후보 쌍을 `same`(같은 사건)/`different`(다른 사건)로 판정한 기록입니다. `a`, `b`는 `문서ID#사건 제목`입니다.
같은 사건으로 판정된 쌍이 이어져 최종 사건 9개가 됩니다.
""")
code(f'''
# 🔶 하드코딩: 사건 쌍 판정 (same/different)
INCIDENT_DECISIONS = json.loads(r\'\'\'
{jlit(read_json("data/incident_decisions.json"))}
\'\'\')
(WORK / "data/incident_decisions.json").write_text(json.dumps(INCIDENT_DECISIONS, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")
from collections import Counter
print("판정", len(INCIDENT_DECISIONS["pairs"]), "쌍:", dict(Counter(p["decision"] for p in INCIDENT_DECISIONS["pairs"])))
''')

md("### 4-4. 수치 집단 이름 🔶 하드코딩")
code(f'''
# 🔶 하드코딩: 수치 집단의 대표 이름과 별칭 (같은 집단을 문서마다 다르게 부르는 이름을 하나로 모음)
MEASUREMENT_GROUPS = json.loads(r\'\'\'
{jlit(read_json("data/measurement_groups.json"))}
\'\'\')
(WORK / "data/measurement_groups.json").write_text(json.dumps(MEASUREMENT_GROUPS, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")
print("집단", len(MEASUREMENT_GROUPS["groups"]), "개:", list(MEASUREMENT_GROUPS["groups"]))
''')

md("""
### 4-5. 기법 매핑 판정 🔶 하드코딩

AI(세션)가 제안한 ATT&CK 기법 후보(`data/technique_proposals.json`, 저장소 파일 그대로)를 사람이 확인한 결과입니다.
`status`: `human_confirmed`(맞음), `human_rejected`(틀림), `human_no_match`(맞는 기법 없음) 등. **확정(`human_confirmed`)만 기법 층으로 센다**는 규칙은 코드에 있습니다.
""")
code(f'''
# 🔶 하드코딩: 행동(서술문) → ATT&CK 기법 판정
TECHNIQUE_DECISIONS = json.loads(r\'\'\'
{jlit(read_json("data/technique_decisions.json"))}
\'\'\')
(WORK / "data/technique_decisions.json").write_text(json.dumps(TECHNIQUE_DECISIONS, ensure_ascii=False, indent=1) + "\\n", encoding="utf-8")
print("판정한 행동", len(TECHNIQUE_DECISIONS["behaviors"]), "개:", dict(Counter(b["status"] for b in TECHNIQUE_DECISIONS["behaviors"].values())))
''')

# ───────────────────────── 5. 판정 후 연결
md("""
## 5. 판정 후 다시 연결 ⚙️

같은 명령을 다시 실행합니다. 이제 판정이 자동 규칙보다 앞서 적용되어 대기열이 비어야 합니다.
""")
code('''
out1 = run(["pipeline/entity_linking.py", "--extracted", EXT_DIR, "--out", OUT / "linked"])
after = json.loads(out1.splitlines()[-1])
print()
print("          판정 전 → 판정 후")
for k in ("incidents", "entity_review", "incident_review"):
    print(f"{k:16s}{before[k]:4d} → {after[k]:4d}")
assert after["incident_review"] == 0 and after["entity_review"] == 0, "검토 대기가 남았습니다: 추출 JSON이 하드코딩 판정과 다른 것 같습니다"
assert after["incidents"] == 9
''')
md("### 기법 층 보고서와 수치 집단 점검 ⚙️")
code('''
run(["pipeline/technique_mapping.py", "--linked", OUT / "linked", "--out", OUT / "technique"])
print()
print((OUT / "technique" / "technique_layer.md").read_text(encoding="utf-8")[:2500])
''')
code('''
# 목록에 없는 수치 집단 이름이 남았는지 점검(남으면 검토표가 만들어진다)
run(["measurement_groups.py", "--extracted", EXT_DIR, "--out", OUT / "measurement_group_review.csv"])
''')

# ───────────────────────── 6. 그래프
md("""
## 6. 그래프 내보내기 ⚙️

연결된 결과를 Neo4j용 CSV(`nodes_*.csv`, `edges_*.csv`)와 `load.cypher`로 내보냅니다. **기준값**: 노드 252개, 관계 401개(2026-12-09 기준).
""")
code('''
run(["pipeline/graph_export.py", "--linked", OUT / "linked", "--out", OUT / "graph"], show=False)
rep = json.loads((OUT / "graph" / "graph_report.json").read_text(encoding="utf-8"))
n_nodes, n_edges = sum(rep["nodes"].values()), sum(rep["edges"].values())
print("노드", n_nodes, rep["nodes"]); print("관계", n_edges, rep["edges"])
print("건너뛴 관계:", rep.get("skipped_edges"))
EXPECTED = {"nodes": 252, "edges": 401}          # 기준값(하드코딩된 비교 대상)
print("기준값과 같음" if (n_nodes, n_edges) == (EXPECTED["nodes"], EXPECTED["edges"]) else f"⚠ 기준값 {EXPECTED}와 다름")
''')

# ───────────────────────── 7. CQ
md("""
## 7. 질문(a·b·c) 정답표와 대조 ⚙️

정답표(`fact_check/answer_key_draft.csv`, 32행)의 질문 틀 (a)취약점 (b)약점·관리 실패 (c)행동·기법과 참고 정보를 Cypher 질의로 바꿔(`cq.cypher`) 같은 질의를 내보낸 CSV에서 파이썬으로 돌려 대조합니다. 이 환경에서는 Cypher를 직접 실행하지 않고, Neo4j에서 `cq.cypher`를 돌렸을 때 행 수가 보고서와 같은지 사람이 확인하는 방식입니다.
**기준값**: 정답이 있는 행 25/25, 표준 번호 10/10.
""")
code('''
cq = run(["pipeline/cq_check.py", "--graph", OUT / "graph", "--out", OUT / "cq"], show=False)
cqr = json.loads(cq.strip().splitlines()[-1])
print(cqr)
assert cqr["answered_rows_with_graph_answer"] == "25/25" and cqr["rows_with_ids_all_found"] == "10/10"
print((OUT / "cq" / "cq_report.md").read_text(encoding="utf-8")[:1800])
''')

# ───────────────────────── 8. 수치
md("""
## 8. 수치 정답표와 대조 ⚙️

수치 정답표(`fact_check/measurement_answer_key.csv`, 18행 MK01~MK18)를 그래프의 `Measurement` 노드와 대조합니다. 원문 표기의 눈금 안의 차이("3,367만"과 33,673,817)는 같은 값으로 봅니다. **기준값**: 18/18 일치.
이 숫자는 정답표가 담은 18개 수치에 대한 결과일 뿐, 문서 전체의 수치가 빠짐없다는 뜻은 아닙니다.
""")
code('''
mk = run(["pipeline/measurement_check.py", "--graph", OUT / "graph", "--linked", OUT / "linked", "--out", OUT / "measurement"], show=False)
mkr = json.loads(mk.strip().splitlines()[-1]); print(mkr)
assert mkr["verdicts"] == {"일치": 18}
print((OUT / "measurement" / "measurement_check_report.md").read_text(encoding="utf-8")[:1500] if (OUT / "measurement" / "measurement_check_report.md").exists() else sorted(p.name for p in (OUT / "measurement").iterdir()))
''')

# ───────────────────────── 9. 정답표 검토 판정
ak = read_csv("fact_check/answer_key_review.csv")
mkrev = read_csv("fact_check/measurement_answer_key_review.csv")
facts = read_csv("fact_check/incident_facts.csv")
AK_J = {r["answer_id"]: [r["judge_answer"], r["judge_candidates"], r["judge_note"]] for r in ak}
MK_J = {r["answer_id"]: [r["judge_answer"], r["judge_note"]] for r in mkrev}
FACT_J = {r["id"]: {k: r[k] for k in ("result", "official_url", "correction", "checked_by", "checked_date")} for r in facts}

md(f"""
## 9. 정답표 검토 판정 반영 {HARD}

정답표 본문은 사람이 원문에서 확인해 만든 **입력**이라 저장소 파일을 그대로 씁니다. 그 위에 사람이 한 판정 세 가지를 작업 복사본에서 비운 뒤 코드의 하드코딩 값으로 다시 채우고 검사합니다.

| 판정 | 파일 | 행 수 |
| --- | --- | --- |
| 정답표 검토표(맞음/수정 필요…, 표준 후보 적절/부적절) | `fact_check/answer_key_review.csv` | {len(ak)} |
| 수치 정답표 검토표 | `fact_check/measurement_answer_key_review.csv` | {len(mkrev)} |
| 사실 확인표(1차 자료와 대조한 결과: 일치/일부 일치/불일치/확인 불가) | `fact_check/incident_facts.csv` | {len(facts)} |
""")
code(f'''
# 🔶 하드코딩: 정답표 검토표 — answer_id → [judge_answer, judge_candidates, judge_note]
AK_JUDGE = json.loads(r\'\'\'
{jlit(AK_J)}
\'\'\')
# 🔶 하드코딩: 수치 정답표 검토표 — answer_id → [judge_answer, judge_note]
MK_JUDGE = json.loads(r\'\'\'
{jlit(MK_J)}
\'\'\')
''')
code(f'''
# 🔶 하드코딩: 사실 확인표 — id → 확인 결과(result, official_url, correction, checked_by, checked_date)
FACT_JUDGE = json.loads(r\'\'\'
{jlit(FACT_J)}
\'\'\')
''')
code('''
def refill(rel, fill):
    """CSV의 판정 칸을 비웠다가 하드코딩 값으로 다시 채운다. 엑셀이 큰 수를 바꾸지 않도록 값은 문자열 그대로 둔다."""
    p = WORK / rel
    with open(p, encoding="utf-8-sig", newline="") as f:
        rd = csv.DictReader(f); cols = rd.fieldnames; rows = list(rd)
    for r in rows: fill(r)
    with open(p, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols); w.writeheader(); w.writerows(rows)
    return rows

def fill_ak(r):
    r["judge_answer"], r["judge_candidates"], r["judge_note"] = AK_JUDGE[r["answer_id"]]
def fill_mk(r):
    r["judge_answer"], r["judge_note"] = MK_JUDGE[r["answer_id"]]
def fill_fact(r):
    r.update(FACT_JUDGE[r["id"]])

# 먼저 정답표 검토표의 판정 칸을 비운다(= 판정 전). 아래에서 하드코딩 값으로 채운다.
refill("fact_check/answer_key_review.csv", lambda r: r.update(judge_answer="", judge_candidates="", judge_note=""))
''')
code('''
refill("fact_check/answer_key_review.csv", fill_ak)
refill("fact_check/measurement_answer_key_review.csv", fill_mk)
refill("fact_check/incident_facts.csv", fill_fact)
print("== 정답표(a·b·c) =="); run(["answer_key.py"])
print("== 수치 정답표 =="); run(["measurement_answer_key.py"])
print("== 사실 확인표 =="); run(["fact_check.py"])
''')
code('''
# 하드코딩한 값이 저장소에 실제로 있는 판정 파일과 같은지 확인
def same(rel):
    a = (REPO / rel).read_text(encoding="utf-8-sig").replace("\\r\\n", "\\n")
    b = (WORK / rel).read_text(encoding="utf-8-sig").replace("\\r\\n", "\\n")
    return a == b
for rel in ("fact_check/answer_key_review.csv", "fact_check/measurement_answer_key_review.csv", "fact_check/incident_facts.csv"):
    print(("같음  " if same(rel) else "다름  "), rel)
for rel in EMPTY:
    a = json.loads((REPO / rel).read_text(encoding="utf-8")); b = json.loads((WORK / rel).read_text(encoding="utf-8"))
    print(("같음  " if a == b else "다름  "), rel)
''')

# ───────────────────────── 10. 시험
md("""
## 10. 자체 시험 ⚙️

저장소의 시험(`pipeline/test_pipeline.py`)입니다. API 키 없이 가짜 응답으로 구조만 확인합니다. 시간이 걸릴 수 있습니다.
""")
code('''
run(["pipeline/test_pipeline.py"])
''')

# ───────────────────────── 11. Neo4j
md("""
## 11. Neo4j에 올려 보기 (참고)

이 노트북은 Neo4j를 직접 실행하지 않습니다. 6단계 출력 폴더(`OUT / "graph"`)의 CSV와 `load.cypher`, `cq.cypher`를 아래처럼 올립니다. 컨테이너 이름과 비밀번호는 본인 환경에 맞게 바꾸세요.

```bash
# 1) 이전 그래프를 비웁니다 (MERGE는 없어진 노드를 지우지 않아서 필요)
#    Neo4j Browser(http://localhost:7474)에서:  MATCH (n) DETACH DELETE n
# 2) 파일을 컨테이너의 import 폴더로 복사
docker cp <graph 폴더>/. security-kg-neo4j:/var/lib/neo4j/import/
# 3) 적재
docker exec -i security-kg-neo4j cypher-shell -u neo4j -p <비밀번호> -f /var/lib/neo4j/import/load.cypher
```

적재 뒤 `MATCH (n) RETURN count(n)`, `MATCH ()-[r]->() RETURN count(r)`가 6단계의 노드·관계 수와 같으면 맞게 들어간 것입니다.

⚠️ 그래프 CSV에는 `evidence_quote`(기사·보고서 원문 일부)가 들어 있습니다. 저장소는 공개이므로 **저장소에 올리지 말고** 드라이브에 보관하세요.
""")
code('''
print("그래프 폴더:", OUT / "graph")
print(sorted(p.name for p in (OUT / "graph").iterdir())[:40])
''')

md("""
## 정리 — 재현의 한계

- 추출 JSON은 세션이 손으로 만든 것이며 실제 API로 재현한 적이 없습니다. 추출이 달라지면 4단계의 하드코딩 판정(이름 단위)이 맞지 않아 5단계의 대기열이 0이 되지 않을 수 있습니다.
- 4단계의 기법 후보(`technique_proposals.json`)는 AI 제안이고 저장소 파일을 그대로 씁니다. 새 문서를 넣으면 후보를 새로 만들고(`ClaudeProposer` 또는 세션) 사람이 다시 판정해야 합니다.
- 수치 정답표 18/18은 정답표가 담은 18개 수치만의 결과입니다.
- 코드에 박힌 일부 목록(CVE/NVD 전체, SP 800-61 Rev.3, C2–C5, D1)은 공식 파일로 확인하지 못했습니다(`README.md`의 "알려진 한계").
- Neo4j 적재는 이 노트북이 아니라 사용자가 Docker에서 합니다.
""")

nb = nbf.v4.new_notebook()
nb["cells"] = cells
nb["metadata"] = {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                  "language_info": {"name": "python"}}
out = HERE / "security_kg_reproduce.ipynb"
nbf.write(nb, out)
print("작성:", out, f"({len(cells)}셀, {out.stat().st_size // 1024}KB)")
