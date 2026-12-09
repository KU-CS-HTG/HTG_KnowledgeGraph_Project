"""수치 정답표(`fact_check/measurement_answer_key.csv`)의 검사와 검토표(2026-12-09, 수치 평가 A안).

정답표(a·b·c)는 질문 칸이 정해져 있어 수치를 담지 못한다. 그래서 수치는 따로 둔다. 원칙은 같다:
  - 정답은 사람이 1차 자료로 확인한 사실 확인표의 행(`fact_rows`)에서 가져온다. 그래프에서 가져오지 않는다.
  - Claude가 초안을 쓰고 사람(Taegyu)이 검토표에서 `맞음`/`수정 필요`/`삭제`/`판단 불가`를 판정한다.
  - 그래프와의 대조는 `pipeline/measurement_check.py`가 한다(판정하지 않고 어긋난 곳을 보여 준다).

열: answer_id, incident(침해 조직 이름, 사건 밖 수치는 '(사건 밖)'), metric, group, basis, unit_kind, currency, value, qualifier,
    expected_status(confirmed|claimed), fact_rows, note
  group, basis가 비어 있으면 그 항목은 대조하지 않는다(문서가 구분하지 않았거나 이 행에서 중요하지 않음).

사용: python measurement_answer_key.py            # 검사와 검토표 판정 집계
      python measurement_answer_key.py --sheet    # 검토표 만들기(판정이 있으면 덮어쓰지 않음, --force로만)
      python measurement_answer_key.py --self-test
"""
import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "extraction"))
import consts  # noqa: E402

KEY = HERE / "fact_check" / "measurement_answer_key.csv"
REVIEW = HERE / "fact_check" / "measurement_answer_key_review.csv"
FACTS = HERE / "fact_check" / "incident_facts.csv"
COLUMNS = ["answer_id", "incident", "metric", "group", "basis", "unit_kind", "currency", "value", "qualifier", "expected_status", "fact_rows", "note"]
REVIEW_COLUMNS = ["행", "answer_id", "incident", "metric", "group", "basis", "unit_kind", "currency", "value", "qualifier", "expected_status",
                  "note", "evidence", "judge_answer", "judge_note"]
STATUSES = {"confirmed", "claimed"}
VERIFIED = {"일치", "일부 일치"}                       # 사람이 1차 자료로 확인한 행만 근거로 쓴다
JUDGE_ANSWER = ["맞음", "수정 필요", "삭제", "판단 불가"]
NEEDS_NOTE = ["수정 필요", "삭제", "판단 불가"]
OUT_OF_INCIDENT = "(사건 밖)"


def _load(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def check(rows=None, facts=None) -> list[str]:
    if rows is None:
        with open(KEY, encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != COLUMNS:
                return [f"열이 다름: {reader.fieldnames}"]
            rows = list(reader)
    facts = {r["id"]: r for r in (facts if facts is not None else _load(FACTS))}
    problems, seen = [], set()
    for i, r in enumerate(rows, 2):
        if r["answer_id"] in seen:
            problems.append(f"{i}: answer_id 중복 {r['answer_id']}")
        seen.add(r["answer_id"])
        if not r["incident"].strip():
            problems.append(f"{i}: incident가 비어 있음")
        spec = consts.MEASUREMENT_METRICS.get(r["metric"])
        if spec is None:
            problems.append(f"{i}: metric '{r['metric']}'이(가) 정의에 없음")
        elif r["unit_kind"] and spec["unit_kind"] and r["unit_kind"] != spec["unit_kind"]:
            problems.append(f"{i}: unit_kind '{r['unit_kind']}'이(가) metric {r['metric']}의 단위({spec['unit_kind']})와 다름")
        if r["basis"] and r["basis"] not in consts.MEASUREMENT_BASES:
            problems.append(f"{i}: basis '{r['basis']}'")
        if r["qualifier"] not in ("exact", "approx"):
            problems.append(f"{i}: qualifier는 exact 또는 approx(범위·한계 표현은 정답으로 쓰지 않음)")
        if r["expected_status"] not in STATUSES:
            problems.append(f"{i}: expected_status '{r['expected_status']}'")
        if (r["unit_kind"] == "money") != bool(r["currency"]):
            problems.append(f"{i}: 금액이면 currency가 있어야 하고, 금액이 아니면 없어야 함")
        try:
            float(r["value"])
        except ValueError:
            problems.append(f"{i}: value가 숫자가 아님 '{r['value']}'")
        ids = [x.strip() for x in r["fact_rows"].split(",") if x.strip()]
        if not ids:
            problems.append(f"{i}: fact_rows가 비어 있음(근거 없는 정답 금지)")
        for fid in ids:
            f = facts.get(fid)
            if f is None:
                problems.append(f"{i}: fact_rows '{fid}'가 사실 확인표에 없음")
            elif f["result"] not in VERIFIED:
                problems.append(f"{i}: 근거 {fid}의 result가 '{f['result']}'임(사람이 확인한 '일치' 또는 '일부 일치'만 근거로 씀)")
    return problems


def build_review(rows=None, facts=None) -> list[dict]:
    import answer_key_review as AKR
    rows = rows if rows is not None else _load(KEY)
    facts = {r["id"]: r for r in (facts if facts is not None else _load(FACTS))}
    out = []
    for k in rows:
        out.append({"행": len(out) + 2, **{c: k[c] for c in ("answer_id", "incident", "metric", "group", "basis", "unit_kind", "currency", "value",
                                                                 "qualifier", "expected_status", "note")},
                    "evidence": AKR.evidence_text(k["fact_rows"], facts), "judge_answer": "", "judge_note": ""})
    return out


def has_judgments(path=REVIEW) -> bool:
    p = Path(path)
    return p.exists() and any((r.get("judge_answer") or "").strip() for r in _load(p))


def write_review(rows, path=REVIEW, force=False):
    if not force and has_judgments(path):
        raise FileExistsError(f"{path}에 사람이 판정한 내용이 있어 덮어쓰지 않았음(--force로만 덮어씀)")
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, REVIEW_COLUMNS, lineterminator="\r\n")
        w.writeheader()
        w.writerows(rows)


def tally(rows) -> dict:
    g = lambda r, k: (r.get(k) or "").strip()
    ans = [r for r in rows if g(r, "judge_answer") in JUDGE_ANSWER]
    return {"total": len(rows), "answered": len(ans), "overall": Counter(g(r, "judge_answer") for r in ans),
            "empty": [r for r in rows if not g(r, "judge_answer")],
            "unknown": [r for r in rows if g(r, "judge_answer") and g(r, "judge_answer") not in JUDGE_ANSWER],
            "note_missing": [r for r in rows if g(r, "judge_answer") in NEEDS_NOTE and not g(r, "judge_note")],
            "need_change": [r for r in ans if g(r, "judge_answer") in ("수정 필요", "삭제")]}


def _same_number(a: str, b: str) -> bool:
    try:
        x, y = float(a), float(b)
    except ValueError:
        return False
    return abs(x - y) <= 1e-6 * max(abs(x), abs(y), 1.0)        # 엑셀은 유효숫자 6자리까지 남기므로 그만큼의 오차는 같은 수로 본다


def check_review_against_key(review, key_rows=None) -> list[str]:
    key_rows = key_rows if key_rows is not None else _load(KEY)
    key = {k["answer_id"]: k for k in key_rows}
    problems = []
    for r in review:
        k = key.get(r["answer_id"])
        if k is None:
            problems.append(f"행 {r['행']} {r['answer_id']}: 정답표에 없는 행")
            continue
        for c in ("incident", "metric", "group", "basis", "unit_kind", "currency", "value", "qualifier", "expected_status"):
            if c == "value" and _same_number(r[c], k[c]):          # 엑셀이 큰 수를 1.34791E+11로 바꿔 저장해도 같은 수면 같게 본다
                continue
            if r[c] != k[c]:
                problems.append(f"행 {r['행']} {r['answer_id']}: {c}이(가) 정답표와 다름(정답표가 바뀌었으면 검토표를 다시 확인)")
    for i in key:
        if i not in {r["answer_id"] for r in review}:
            problems.append(f"{i}: 정답표에 있으나 검토표에 없음")
    return problems


def self_test():
    facts = [{"id": "F1", "claim": "주장", "result": "일치", "note": "근거 1쪽"}, {"id": "F2", "claim": "주장2", "result": "", "note": ""}]
    base = dict(answer_id="A1", incident="X", metric="affected_people", group="고객", basis="total", unit_kind="people", currency="", value="99",
                qualifier="exact", expected_status="confirmed", fact_rows="F1", note="")
    assert check([base], facts) == []
    bad = {**base, "answer_id": "A2", "metric": "nope", "value": "x", "fact_rows": "F2,F9", "expected_status": "maybe", "qualifier": "range", "basis": "z"}
    p = check([base, bad], facts)
    for needle in ("metric 'nope'", "숫자가 아님", "F9", "result가 ''", "expected_status", "qualifier", "basis"):
        assert any(needle in x for x in p), needle
    assert any("중복" in x for x in check([base, base], facts))
    assert any("currency" in x for x in check([{**base, "unit_kind": "money", "metric": "fine"}], facts))
    assert any("단위" in x for x in check([{**base, "unit_kind": "records"}], facts))
    rv = build_review([base], facts)
    assert rv[0]["evidence"].startswith("F1 주장 [일치]") and check_review_against_key(rv, [base]) == []
    rv[0]["judge_answer"] = "수정 필요"
    t = tally(rv)
    assert t["answered"] == 1 and t["note_missing"] and t["need_change"]
    assert check_review_against_key(rv, [{**base, "value": "100"}])
    big = {**base, "value": "134791000000"}
    rvb = build_review([big], facts)
    rvb[0]["value"] = "1.34791E+11"                                       # 엑셀이 바꾼 표기
    assert check_review_against_key(rvb, [big]) == []
    rvb[0]["value"] = "1.34792E+11"
    assert check_review_against_key(rvb, [big])                           # 다른 수는 잡는다
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        pth = Path(d) / "r.csv"
        write_review(rv, pth, force=True)
        try:
            write_review(rv, pth)
            raise AssertionError("판정이 있는 검토표를 덮어씀")
        except FileExistsError:
            pass
    print("자체 시험 통과")


def main():
    if "--self-test" in sys.argv:
        return self_test()
    if "--sheet" in sys.argv:
        try:
            rows = build_review()
            write_review(rows, force="--force" in sys.argv)
            print(f"검토표를 만들었습니다: {REVIEW} ({len(rows)}행)")
        except FileExistsError as e:
            print("검토표를 만들지 않았습니다:", e)
        return
    problems = check()
    print("수치 정답표 검사:", "문제 없음" if not problems else "")
    for p in problems:
        print(" -", p)
    if REVIEW.exists():
        review = _load(REVIEW)
        t = tally(review)
        print(f"검토표 판정 {t['answered']}/{t['total']}행: {dict(t['overall'])}")
        for label, k in (("아직 판정하지 않은 행", "empty"), ("인식하지 못한 값", "unknown"), ("메모가 필요한데 비어 있는 행", "note_missing"),
                         ("수정 필요 또는 삭제", "need_change")):
            if t[k]:
                print(f"  {label}:", [(r["행"], r["answer_id"]) for r in t[k]])
        mism = check_review_against_key(review)
        print("검토표와 정답표 일치:", "일치함" if not mism else "")
        for p in mism:
            print(" -", p)
        problems += mism
    if problems:
        sys.exit(1)


if __name__ == "__main__":
    main()
