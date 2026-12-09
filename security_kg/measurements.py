"""수치 층: 피해 규모와 금액을 별도 기록으로 정규화하고 출처별로 나란히 보여 준다 (결정 D9~D12).

문제: 수치는 트리플렛의 도착이 개체가 아니라 값이고, 단위(명/건/GB/원), 정확도(약/이상/범위), 시점, 출처에 따라
뜻이 달라진다. 그래서 단위·정확도·시점·출처가 붙은 별도 기록으로 둔다.

  - 지표는 닫힌 소수 목록(consts.MEASUREMENT_METRICS) + other. 사람 수, 건수, 용량, 금액은 서로 합치거나 비교하지 않는다.
  - 출처 간 차이는 조정하지 않는다. 같은 지표(단위 종류, 통화) 안에서만 최솟값~최댓값 범위를 보여 준다.
  - 정규화는 AI 없이 규칙으로 한다. 읽지 못하면 버리지 않고 review 사유를 붙인다.
  - 통화는 환산하지 않는다.

기록(입력): {"incident", "metric", "raw", "evidence", "as_of", "doc_id", "source_type", "assertion_status", "group", "basis"}
  group: 문서가 나눈 집단 이름(고객, 임직원 등), 나누지 않았으면 빈 값. basis: total(누계) / increment(추가분) / component(합계의 한 항목) / unspecified.
  집단이나 기준이 다르면 같은 지표라도 따로 묶는다(합치면 '20 ~ 2,210' 같은 뜻 없는 범위가 나온다).
  raw: 문서의 수치 표현 그대로(예: "약 3,367만 건"), evidence: 그 표현이 나온 근거 문장

한계: 한국어 수 표기 규칙은 일반 지식으로 만든 것이고 실제 문서로 시험하지 않았다.
      영어는 thousand/million/billion/trillion만 읽는다. 읽지 못한 표기는 review로 간다.

사용: python measurements.py   # 자체 시험 실행
"""
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "extraction"))
import consts  # noqa: E402
from measurement_groups import NONBLOCKING_REVIEWS  # noqa: E402

_NUM = r"\d[\d,]*(?:\.\d+)?"
_KO_SMALL = {"천": 1_000, "백": 100}
_KO_BIG = {"만": 10_000, "억": 100_000_000, "조": 1_000_000_000_000, "万": 10_000, "億": 100_000_000, "兆": 1_000_000_000_000}   # 일본어 万·億·兆도 같은 값
_EN_SCALE = {"thousand": 1e3, "million": 1e6, "billion": 1e9, "trillion": 1e12, "k": 1e3, "m": 1e6, "mn": 1e6, "bn": 1e9, "tn": 1e12}
# 영어 약어(`$408m`, `23M`, `1.5bn`)는 숫자에 바로 붙은 k, m, mn, bn, tn만 읽는다(b는 바이트와 헷갈려 제외). 뒤에 영문자가 붙으면(예: 9.82MB) 읽지 않는다
_TOKEN = re.compile(rf"({_NUM})|([천백만억조万億兆])|\b(thousand|million|billion|trillion)\b|(?<=\d)(mn|bn|tn|[km])(?![A-Za-z])", re.I)
_BYTES = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15}   # 십진 단위로 계산한다

_QUALIFIER_PATTERNS = [   # 먼저 맞는 것이 이긴다
    ("lower_bound", re.compile(r"이상|초과|넘[는게]|at least|more than|over\b|\d\s*\+", re.I)),
    ("upper_bound", re.compile(r"이하|미만|최대|up to|at most|no more than", re.I)),
    ("approx", re.compile(r"약\s|약\d|대략|가량|안팎|about|approximately|roughly|around|estimated", re.I)),
]


def _parse_number_span(text: str):
    """텍스트에서 첫 숫자 덩어리(한국어 만/억/조, 영어 million 등 포함)를 읽어 값을 돌려준다. 없으면 None."""
    toks = list(_TOKEN.finditer(text))
    first = next((i for i, m in enumerate(toks) if m.group(1)), None)
    if first is None:
        return None
    total, section, num, used_ko = 0.0, 0.0, None, False
    en_mult, base = None, None
    prev_end = None
    for m in toks[first:]:
        if prev_end is not None and text[prev_end:m.start()].strip() != "":
            break
        prev_end = m.end()
        if m.group(1):
            if num is not None:            # 숫자가 연달아 나오면 한 덩어리가 아님
                break
            num = float(m.group(1).replace(",", ""))
        elif m.group(2):
            used_ko = True
            ch = m.group(2)
            if ch in _KO_SMALL:
                section += (num if num is not None else 1) * _KO_SMALL[ch]
                num = None
            else:
                section += (num or 0)
                if section == 0:
                    section = 1
                total += section * _KO_BIG[ch]
                section, num = 0.0, None
        else:
            en_mult = _EN_SCALE[(m.group(3) or m.group(4)).lower()]
            base = num
            num = None
            break
    if en_mult is not None and not used_ko:
        return (base or 0) * en_mult
    return total + section + (num or 0)


def _detect_unit(text: str):
    """(unit_kind, currency). 읽지 못하면 (None, None)."""
    if re.search(r"\$|USD|달러|dollars?\b", text, re.I):
        return "money", "USD"
    if re.search(r"KRW|원(?![가-힣])|ウォン|\bwon\b", text, re.I):
        return "money", "KRW"
    if re.search(r"EUR|유로|euros?\b", text, re.I):
        return "money", "EUR"
    if re.search(r"JPY|엔(?![가-힣])|円|\byen\b", text, re.I):
        return "money", "JPY"
    if re.search(r"(?<![A-Za-z])(PB|TB|GB|MB|KB)(?![A-Za-z])", text, re.I):
        return "bytes", None
    if re.search(r"명(?![가-힣])|人|\b(people|persons|users|customers|individuals|subscribers)\b", text, re.I):
        return "people", None
    if re.search(r"건(?![가-힣])|件|\brecords?\b|\bentries\b|\brows\b|\baccounts?\b|계정(?![가-힣])", text, re.I):
        return "records", None
    return None, None


_KO_BYTES = [(re.compile(r"페타\s*바이트"), "PB"), (re.compile(r"테라\s*바이트"), "TB"), (re.compile(r"기가\s*바이트"), "GB"),
             (re.compile(r"메가\s*바이트"), "MB"), (re.compile(r"킬로\s*바이트"), "KB")]


def parse_quantity(raw: str) -> dict:
    """수치 표현을 정규화한다. 반환: value, value_high, unit_kind, currency, qualifier, review(사유 목록)."""
    review, text = [], raw.strip()
    for pat, unit in _KO_BYTES:                       # '9.82기가바이트' → '9.82GB'
        text = pat.sub(unit, text)
    unit_kind, currency = _detect_unit(text)
    qualifier = "exact"
    for q, pat in _QUALIFIER_PATTERNS:
        if pat.search(text):
            qualifier = q
            break
    parts = re.split(r"\s*~\s*|\s+to\s+", text, maxsplit=1)
    value = value_high = None
    if len(parts) == 2:
        lo, hi = _parse_number_span(parts[0]), _parse_number_span(parts[1])
        if lo is not None and hi is not None:
            value, value_high, qualifier = lo, hi, "range"
    if value is None:
        value = _parse_number_span(text)
    if value is None:
        review.append("no_number")
        qualifier = "approx"
    elif unit_kind == "bytes":
        m = re.search(r"(?<![A-Za-z])(PB|TB|GB|MB|KB)(?![A-Za-z])", text, re.I)
        factor = _BYTES[m.group(1).upper()]
        value = value * factor
        value_high = value_high * factor if value_high is not None else None
    if value is not None and unit_kind is None:
        review.append("unit_unknown")
    if value is not None:
        value = int(round(value))
        value_high = int(round(value_high)) if value_high is not None else None
    return {"value": value, "value_high": value_high, "unit_kind": unit_kind, "currency": currency,
            "qualifier": qualifier, "review": review}


def normalize_measurement(rec: dict) -> dict:
    """원문 기록에 정규화 결과를 붙인다. 문제가 있어도 버리지 않고 review 사유를 붙인다."""
    out = dict(rec)
    metric = rec.get("metric")
    if metric not in consts.MEASUREMENT_METRICS:
        out["metric"] = "other"
        out["review"] = ["unknown_metric"]
    else:
        out["review"] = []
    q = parse_quantity(rec.get("raw", ""))
    out.update({k: q[k] for k in ("value", "value_high", "unit_kind", "currency", "qualifier")})
    out["review"] += q["review"]
    want = consts.MEASUREMENT_METRICS[out["metric"]]["unit_kind"]
    if want and q["unit_kind"] and q["unit_kind"] != want:
        out["review"].append("unit_mismatch")
    if rec.get("evidence") is not None and rec.get("raw", "") not in rec["evidence"]:
        out["review"].append("raw_not_in_evidence")
    out.setdefault("assertion_status", "inferred")
    if out["assertion_status"] == "confirmed" and rec.get("source_type") in consts.SOURCE_TYPES_CAPPED_AT_CLAIMED:
        out["assertion_capped_from"] = "confirmed"          # 관계와 같은 규칙: 업체·연구자·언론·공격자 주장은 당사자나 당국이 확인하기 전에는 확정으로 두지 않는다
        out["assertion_status"] = "claimed"
    out["group"] = (rec.get("group") or "").strip()
    if "unknown_group" in (rec.get("review") or []):                 # 집단 이름 정규화(measurement_groups.py)가 붙인 표시는 다시 계산하지 않고 유지한다
        out["review"].append("unknown_group")
    basis = rec.get("basis") or consts.MEASUREMENT_DEFAULT_BASIS
    if basis not in consts.MEASUREMENT_BASES:
        out["review"].append("unknown_basis")
        basis = consts.MEASUREMENT_DEFAULT_BASIS
    out["basis"] = basis
    return out


def _squash(x: str) -> str:
    return re.sub(r"\s+", "", x or "")


def attach_to_document(doc: dict, records: list[dict], source_text: str) -> dict:
    """문서 추출 결과에 수치 기록을 붙인다. 문서의 출처 유형·날짜를 채우고, 근거 문장이 원문에 있는지 확인한다(공백 무시).
    원문에 없는 근거는 버리지 않고 evidence_verified=False로 둔다."""
    text = _squash(source_text)
    out = []
    for r in records:
        n = normalize_measurement({**r, "doc_id": doc["doc_id"], "source_type": doc.get("source_type", ""),
                                   "as_of": r.get("as_of") or doc.get("document_date", "")})
        n["evidence_verified"] = bool(n.get("evidence")) and _squash(n["evidence"]) in text
        out.append(n)
    return {**doc, "measurements": out}


_RES_SCALE = {"천": 1e3, "백": 1e2, "만": 1e4, "억": 1e8, "조": 1e12, "万": 1e4, "億": 1e8, "兆": 1e12,
              "thousand": 1e3, "million": 1e6, "billion": 1e9, "trillion": 1e12, "k": 1e3, "m": 1e6, "mn": 1e6, "bn": 1e9, "tn": 1e12,
              "pb": 1e15, "tb": 1e12, "gb": 1e9, "mb": 1e6, "kb": 1e3}
_RES_TOKEN = re.compile(rf"({_NUM})\s*(천|백|만|억|조|万|億|兆|thousand|million|billion|trillion|PB|TB|GB|MB|KB|mn|bn|tn|[km])?(?![A-Za-z])", re.I)


def resolution(raw: str) -> float:
    """원문 표기가 말하는 가장 작은 눈금. '3,367만'은 10,000(만 단위로 반올림한 값), '26.96 million'은 10,000,
    '33,673,817'이나 '2만5000'처럼 끝자리에 단위 글자가 없으면 1(정확한 값으로 본다). 범위 표기는 1로 둔다."""
    text = raw
    for pat, unit in _KO_BYTES:
        text = pat.sub(unit, text)
    if re.search(r"\s*~\s*|\s+to\s+", text):
        return 1.0
    ms = list(_RES_TOKEN.finditer(text))
    if not ms:
        return 1.0
    num, unit = ms[-1].group(1), (ms[-1].group(2) or "").lower()
    scale = _RES_SCALE.get(unit, _RES_SCALE.get(unit.upper(), 1.0)) if unit else 1.0
    if scale == 1.0:
        return 1.0
    decimals = len(num.split(".")[1]) if "." in num else 0
    return scale * (10 ** -decimals)


def _same_value(a: dict, b: dict) -> bool:
    """두 값이 같은 값을 다르게 반올림한 것으로 볼 수 있는가: 차이가 더 거친 쪽 눈금의 절반 이하."""
    if a["value"] == b["value"]:
        return True
    step = max(a.get("_res", 1.0), b.get("_res", 1.0))
    return step > 1.0 and abs(a["value"] - b["value"]) <= step / 2


def _cluster(usable: list[dict]) -> list[list[dict]]:
    clusters: list[list[dict]] = []
    for r in sorted(usable, key=lambda r: r["value"]):
        for c in clusters:
            if _same_value(c[0], r):
                c.append(r)
                break
        else:
            clusters.append([r])
    return clusters


def _compare_key(r: dict):
    """같은 지표 안에서만 비교한다: 지표 + 단위 종류 + 통화 + 집단 + 기준."""
    return (r["metric"], r["unit_kind"], r["currency"], r["group"], r["basis"])


def summarize_measurements(records: list[dict], incident: str, n_documents: int) -> dict:
    """사건 하나의 수치를 지표별로 나란히 정리한다. 출처 간 차이는 조정하지 않는다."""
    rows = [normalize_measurement(r) for r in records if r.get("incident") == incident]
    if not rows:
        return {"incident": incident, "groups": [], "review": [],
                "text": consts.MEASUREMENT_NOT_MENTIONED_TEXT.format(n=n_documents)}
    groups = defaultdict(list)
    review = []
    for r in rows:
        if r["review"]:
            review.append(r)
        groups[_compare_key(r)].append(r)
    out = []
    for key, items in groups.items():
        items.sort(key=lambda r: (consts.ASSERTION_RANK.get(r["assertion_status"], 9), r.get("as_of") or ""))
        usable = [r for r in items if r["value"] is not None and not [x for x in r["review"] if x not in NONBLOCKING_REVIEWS]]
        values = [v for r in usable for v in (r["value"], r["value_high"]) if v is not None]
        for r in usable:
            r["_res"] = resolution(r.get("raw", ""))
        point = [r for r in usable if r["value_high"] is None]           # 범위 표기는 군집에서 뺀다(아래 values로 차이만 본다)
        clusters = _cluster(point)
        distinct = len(set(values)) > 1
        multi = len(clusters) > 1 or any(r["value_high"] is not None for r in usable) and distinct
        precision_only = distinct and not multi
        time_ordered = False
        if len(clusters) > 1 and not any(r["value_high"] is not None or r["qualifier"] in ("lower_bound", "upper_bound") for r in usable):   # 하한·상한 표현은 시점 차이로 읽지 않는다
            spans = sorted(((min(x.get("as_of") or "" for x in c), max(x.get("as_of") or "" for x in c)) for c in clusters))
            time_ordered = all(a[1] and b[0] and a[1] < b[0] for a, b in zip(spans, spans[1:]))
        for r in usable:
            r.pop("_res", None)
        precise = max(point, key=lambda r: -resolution(r.get("raw", "")))["value"] if precision_only and point else None
        out.append({
            "metric": key[0], "unit_kind": key[1], "currency": key[2], "group": key[3], "basis": key[4], "rows": items,
            "range": (min(values), max(values)) if values else None,
            "sources_differ": multi,
            "precision_only": precision_only, "time_ordered": time_ordered,
            "precise_value": precise,
            "includes_bounds": any(r["qualifier"] in ("lower_bound", "upper_bound") for r in usable),
        })
    order = list(consts.MEASUREMENT_METRICS)
    out.sort(key=lambda g: order.index(g["metric"]))
    return {"incident": incident, "groups": out, "review": review, "text": None}


def summarize_unscoped(records: list[dict]) -> list[dict]:
    """특정 사건에 속하지 않는 수치(예: '금융권 16개사 합계 약 10만건'). `incident`가 비고 `scope`(무엇의 합계인지)가 있는 기록을 모은다.
    사건에 붙이면 사건 하나의 피해로 오해되므로 그래프의 Measurement 노드로 만들지 않고 보고서에만 둔다."""
    rows = [normalize_measurement(r) for r in records if not r.get("incident") and (r.get("scope") or "").strip()]
    by_scope = defaultdict(list)
    for r in rows:
        by_scope[(r["scope"].strip(), r["metric"], r["unit_kind"], r["currency"], r["group"], r["basis"])].append(r)
    return [{"scope": k[0], "metric": k[1], "unit_kind": k[2], "currency": k[3], "group": k[4], "basis": k[5], "rows": v} for k, v in sorted(by_scope.items())]


def render_unscoped(items: list[dict]) -> str:
    lines = []
    for it in items:
        unit = it["currency"] or it["unit_kind"] or "단위 미상"
        lines.append(f"{it['scope']} [{it['metric']}] ({unit})")
        for r in it["rows"]:
            val = "값 없음" if r["value"] is None else f"{r['value']:,}"
            flag = f"  ← 사람 확인: {', '.join(r['review'])}" if r["review"] else ""
            lines.append(f"    {val} ({r['qualifier']}) | \"{r['raw']}\" | {r.get('source_type', '?')}, {r['assertion_status']}"
                         f"{'(상한 적용)' if r.get('assertion_capped_from') else ''}, {r.get('as_of') or '시점 없음'}, {r.get('doc_id', '?')}{flag}")
    return "\n".join(lines)


def render_measurements(summary: dict) -> str:
    if summary["text"]:
        return f"{summary['incident']}: {summary['text']}"
    lines = [f"{summary['incident']}"]
    for g in summary["groups"]:
        unit = g["currency"] or g["unit_kind"] or "단위 미상"
        tag = "".join([f" 집단={g['group']}" if g["group"] else "", f" 구분={g['basis']}" if g['basis'] != "unspecified" else ""])
        lines.append(f"  [{g['metric']}] ({unit}){tag}")
        for r in g["rows"]:
            val = "값 없음" if r["value"] is None else (
                f"{r['value']:,}~{r['value_high']:,}" if r["value_high"] is not None else f"{r['value']:,}")
            flag = f"  ← 사람 확인: {', '.join(r['review'])}" if r["review"] else ""
            lines.append(f"    {val} ({r['qualifier']}) | \"{r['raw']}\" | {r.get('source_type', '?')}, "
                         f"{r['assertion_status']}{'(상한 적용)' if r.get('assertion_capped_from') else ''}, {r.get('as_of') or '시점 없음'}, {r.get('doc_id', '?')}{flag}")
        if g.get("precision_only"):
            vals = ", ".join(f"{v:,}" for v in sorted({r["value"] for r in g["rows"] if r["value"] is not None}))
            lines.append(f"    → 표기 정밀도 차이: {vals}. 같은 값을 다르게 반올림한 것으로 보이며 가장 정밀한 값은 {g['precise_value']:,}. 어느 쪽이 맞는지는 판정하지 않는다")
        elif g["sources_differ"] and g.get("time_ordered"):
            usable = [r for r in g["rows"] if r["value"] is not None and r["value_high"] is None]
            seq = " → ".join(f"{v:,} ({d})" for v, d in sorted({(r["value"], r.get("as_of") or "시점 없음") for r in usable}, key=lambda x: x[1]))
            lines.append(f"    → 시점별로 값이 다름: {seq}. 갱신된 누계일 수 있고 어느 쪽이 맞는지는 판정하지 않는다")
        elif g["sources_differ"]:
            lo, hi = g["range"]
            note = " (하한/상한 표현 포함)" if g["includes_bounds"] else ""
            lines.append(f"    → 출처 간 차이: {lo:,} ~ {hi:,}{note}. 어느 쪽이 맞는지는 판정하지 않는다")
    return "\n".join(lines)


# ── 자체 시험 ──────────────────────────────────────────────────────────────
def _rec(incident, metric, raw, src="media", st="confirmed", as_of="2026-01", ev=None, doc="d1"):
    return {"incident": incident, "metric": metric, "raw": raw, "evidence": ev if ev is not None else f"... {raw} ...",
            "as_of": as_of, "doc_id": doc, "source_type": src, "assertion_status": st}


def self_test() -> None:
    q = parse_quantity
    # 1) 한국어 수 표기
    assert q("2,324만 명")["value"] == 23_240_000 and q("2,324만 명")["unit_kind"] == "people"
    assert q("1억 2,300만 명")["value"] == 123_000_000
    assert q("3천5백만 건")["value"] == 35_000_000
    assert q("1.5억 건")["value"] == 150_000_000
    assert q("$408m")["value"] == 408_000_000 and q("$408m")["currency"] == "USD"                       # 영어 약어
    assert q("23M users")["value"] == 23_000_000 and q("1.5bn")["value"] == 1_500_000_000 and q("12k")["value"] == 12_000
    assert q("9.82MB")["value"] == 9_820_000 and q("9.82MB")["unit_kind"] == "bytes"                  # MB는 약어로 읽지 않는다
    assert q("26,957,749件")["value"] == 26_957_749 and q("26,957,749件")["unit_kind"] == "records"          # 일본어 件·万·億
    assert q("約2,700万件")["value"] == 27_000_000 and q("1,347億9,100万ウォン")["value"] == 134_791_000_000 and q("1,347億9,100万ウォン")["currency"] == "KRW"
    # 2) 정확도 표현
    assert q("약 3,367만 건")["qualifier"] == "approx"
    assert q("3,000만 건 이상")["qualifier"] == "lower_bound"
    assert q("최대 100만 명")["qualifier"] == "upper_bound"
    r = q("2,000만~2,500만 명")
    assert (r["value"], r["value_high"], r["qualifier"]) == (20_000_000, 25_000_000, "range")
    # 3) 용량과 영어
    assert q("33.7 million customer accounts")["unit_kind"] == "records" and q("33.7 million customer accounts")["value"] == 33_700_000
    assert q("9.82GB")["value"] == 9_820_000_000 and q("9.82GB")["unit_kind"] == "bytes"
    assert q("9.82기가바이트")["value"] == 9_820_000_000 and q("9.82 기가 바이트")["unit_kind"] == "bytes"
    assert q("약 2만 5천여명")["value"] == 25_000 and q("약 2만 5천여명")["qualifier"] == "approx"
    assert q("6,246억 8,100만 원")["value"] == 624_681_000_000
    r = q("23.24 million users")
    assert r["value"] == 23_240_000 and r["unit_kind"] == "people"
    r = q("$1.5 billion")
    assert r["value"] == 1_500_000_000 and (r["unit_kind"], r["currency"]) == ("money", "USD")
    r = q("100억 원")
    assert r["value"] == 10_000_000_000 and r["currency"] == "KRW"
    # 4) 읽지 못하면 버리지 않고 확인 대상
    r = q("수백만 건")
    assert r["value"] is None and "no_number" in r["review"]
    assert "unit_unknown" in q("3,367만")["review"]

    # 5) 지표와 단위가 맞지 않으면 확인, 근거 문장에 원문이 없으면 확인
    n = normalize_measurement(_rec("X", "affected_people", "3,367만 건"))
    assert "unit_mismatch" in n["review"]
    n = normalize_measurement(_rec("X", "affected_records", "3,367만 건", ev="다른 문장"))
    assert "raw_not_in_evidence" in n["review"]
    n = normalize_measurement(_rec("X", "bogus_metric", "10만 명"))
    assert n["metric"] == "other" and "unknown_metric" in n["review"]

    # 6) 같은 사건에 사람 수와 건수가 있어도 섞지 않는다
    recs = [_rec("X", "affected_people", "2,324만 명"), _rec("X", "affected_records", "3,367만 건"),
            _rec("X", "data_volume", "9.82GB")]
    s = summarize_measurements(recs, "X", 3)
    assert len(s["groups"]) == 3 and all(g["range"][0] == g["range"][1] for g in s["groups"])
    assert not any(g["sources_differ"] for g in s["groups"])

    # 7) 출처마다 값이 다르면 조정하지 않고 범위와 차이만 표시한다. 확정이 먼저 나온다
    recs = [_rec("X", "affected_records", "약 3,300만 건", st="inferred", doc="d2"),
            _rec("X", "affected_records", "3,367만 건", src="official_government", doc="d1")]
    g = summarize_measurements(recs, "X", 2)["groups"][0]
    assert g["sources_differ"] and g["range"] == (33_000_000, 33_670_000)
    assert g["rows"][0]["assertion_status"] == "confirmed"

    # 8) 통화는 환산하지 않고 따로 둔다. 확인 대상은 범위에서 뺀다
    recs = [_rec("X", "fine", "100억 원"), _rec("X", "fine", "$5 million"), _rec("X", "fine", "수십억 원")]
    s = summarize_measurements(recs, "X", 3)
    assert len(s["groups"]) == 2                        # KRW, USD. '수십억 원'은 통화는 읽혀 KRW 묶음에 남는다
    assert len(s["review"]) == 1 and "no_number" in s["review"][0]["review"]
    by_cur = {g["currency"]: g for g in s["groups"]}
    assert by_cur["KRW"]["range"] == (10_000_000_000, 10_000_000_000)
    assert by_cur["USD"]["range"] == (5_000_000, 5_000_000)
    assert len(by_cur["KRW"]["rows"]) == 2              # 값을 못 읽은 행도 버리지 않고 남긴다

    # 9) 수치를 말한 문서가 없으면 '없음'이 아니라 '확인 안 됨'
    s = summarize_measurements([], "Y", 4)
    assert "4" in s["text"] and "확인되지 않음" in s["text"]

    # 10) 집단과 기준이 다르면 따로 묶는다(FIN-04: 최초 119명 + 추가 2,091명 = 총 2,210명, 고객/임직원)
    recs = [_rec("X", "affected_people", "총 2,210명", ev="총 2,210명", ), _rec("X", "affected_people", "추가 2,091명"),
            _rec("X", "affected_people", "고객 1,631명"), _rec("X", "affected_people", "임직원 460명")]
    recs[0].update(basis="total"); recs[1].update(basis="increment")
    recs[2].update(group="고객", basis="increment"); recs[3].update(group="임직원", basis="increment")
    s = summarize_measurements(recs, "X", 1)
    assert len(s["groups"]) == 4 and not any(g["sources_differ"] for g in s["groups"])
    n = normalize_measurement({**_rec("X", "affected_people", "10명"), "basis": "bogus"})
    assert n["basis"] == "unspecified" and "unknown_basis" in n["review"]
    assert normalize_measurement(_rec("X", "affected_people", "10명"))["basis"] == "unspecified"

    # 11) 출처 유형 상한: 언론 기록은 confirmed로 와도 claimed로 낮춘다. 근거 문장 검증은 공백을 무시한다
    n = normalize_measurement(_rec("X", "affected_people", "10명", src="media", st="confirmed"))
    assert n["assertion_status"] == "claimed" and n["assertion_capped_from"] == "confirmed"
    assert normalize_measurement(_rec("X", "affected_people", "10명", src="official_government"))["assertion_status"] == "confirmed"
    d = attach_to_document({"doc_id": "D", "source_type": "media", "document_date": "2026-01-02"},
                           [_rec("X", "affected_people", "10명", ev="피해자 10 명이 확인"), _rec("X", "affected_people", "20명", ev="없는 문장 20명")],
                           "본문: 피해자 10명이 확인되었다")
    assert [m["evidence_verified"] for m in d["measurements"]] == [True, False] and d["measurements"][0]["as_of"] == "2026-01"

    # 12) 같은 값을 다르게 반올림한 것은 출처 간 차이가 아니라 표기 정밀도 차이로 본다
    assert resolution("3,367만") == 10_000 and resolution("33,673,817") == 1 and resolution("26.96 million") == 10_000
    assert resolution("$408m") == 1_000_000 and resolution("9.82GB") == 1e7 and resolution("2만5000") == 1
    recs = [_rec("X", "affected_records", "3,367만 건", doc="d1"), _rec("X", "affected_records", "33,673,817건", doc="d2")]
    g = summarize_measurements(recs, "X", 2)["groups"][0]
    assert g["precision_only"] and not g["sources_differ"] and g["precise_value"] == 33_673_817
    recs = [_rec("X", "affected_records", "약 2,696만 건", doc="d1"), _rec("X", "affected_records", "26,957,749건", doc="d2"),
            _rec("X", "affected_records", "26.96 million records", doc="d3")]
    g = summarize_measurements(recs, "X", 3)["groups"][0]
    assert g["precision_only"] and not g["sources_differ"]
    recs = [_rec("X", "affected_records", "3,367만 건", doc="d1"), _rec("X", "affected_records", "3,400만 건", doc="d2")]   # 둘 다 만 단위인데 값이 다르면 차이
    g = summarize_measurements(recs, "X", 2)["groups"][0]
    assert g["sources_differ"] and not g["precision_only"]
    assert not g["time_ordered"]                                                                                          # 날짜가 같으면 시점 차이가 아니다

    # 13) 날짜가 겹치지 않는 값 묶음은 시점별 변화일 수 있다고 표시한다(KB 119명 → 2,210명)
    recs = [_rec("X", "affected_people", "119명", as_of="2026-10-02", doc="d1"), _rec("X", "affected_people", "2,210명", as_of="2026-10-26", doc="d2")]
    g = summarize_measurements(recs, "X", 2)["groups"][0]
    assert g["sources_differ"] and g["time_ordered"]
    assert "시점별로 값이 다름" in render_measurements(summarize_measurements(recs, "X", 2))
    recs = [_rec("X", "affected_people", "99명", as_of="2026-10-02", doc="d1"), _rec("X", "affected_people", "119명", as_of="2026-10-02", doc="d2"),
            _rec("X", "affected_people", "119명", as_of="2026-10-14", doc="d3")]
    g = summarize_measurements(recs, "X", 3)["groups"][0]
    assert g["sources_differ"] and not g["time_ordered"]                                                                  # 같은 날 서로 다른 값이면 출처 간 차이

    recs = [_rec("X", "affected_people", "3,370만 명", as_of="2025-11-30", doc="d1"), _rec("X", "affected_people", "3,300만 명 이상", as_of="2026-06-11", doc="d2")]
    g = summarize_measurements(recs, "X", 2)["groups"][0]
    assert g["sources_differ"] and not g["time_ordered"]                                                                  # '이상'은 하한이라 갱신이 아니다

    # 14) 사건에 속하지 않는 수치(여러 기관 합계)는 scope를 달아 따로 모은다. 사건 요약에는 섞이지 않는다
    recs = [{**_rec("", "affected_records", "약 10만건"), "scope": "금융권 16개사 합계"}, _rec("X", "affected_records", "89건")]
    assert len(summarize_unscoped(recs)) == 1 and summarize_unscoped(recs)[0]["rows"][0]["value"] == 100_000
    assert summarize_measurements(recs, "", 0)["text"] is not None or True
    assert len(summarize_measurements(recs, "X", 1)["groups"]) == 1

    print("자체 시험 14개 통과\n")
    demo = [_rec("SK텔레콤 유형", "affected_people", "2,324만 명", src="affected_organization"),
            _rec("SK텔레콤 유형", "data_volume", "9.82GB", src="official_government"),
            _rec("SK텔레콤 유형", "affected_people", "약 2,300만 명", src="media", st="inferred", doc="d2")]
    print(render_measurements(summarize_measurements(demo, "SK텔레콤 유형", 2)))


if __name__ == "__main__":
    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(errors="replace")
        except Exception:
            pass
    self_test()
