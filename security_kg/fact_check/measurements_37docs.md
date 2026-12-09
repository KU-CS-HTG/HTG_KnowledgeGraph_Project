# 사건별 수치 (measurements.py가 만든 요약)

- 같은 지표라도 집단(고객/임직원 등)과 기준(total=누계, increment=추가분, component=합계의 한 항목)이 다르면 따로 묶는다.
- 출처 간 차이는 조정하지 않는다. 사람 확인이 필요한 행은 '← 사람 확인'으로 표시한다.

```
INC-KB국민은행-202609
  [affected_people] (people) 집단=고객 구분=total
    99 (exact) | "99명" | affected_organization, confirmed, 2026-10-02, FIN-03
    119 (exact) | "119명" | media, claimed(상한 적용), 2026-10-02, FIN-14
    119 (exact) | "119명" | media, claimed(상한 적용), 2026-10-14, FIN-15
    → 출처 간 차이: 99 ~ 119. 어느 쪽이 맞는지는 판정하지 않는다
  [affected_people] (people) 집단=임직원 구분=total
    20 (exact) | "20명" | affected_organization, confirmed, 2026-10-02, FIN-03
  [affected_people] (people) 구분=total
    119 (exact) | "119명" | affected_organization, confirmed, 2026-10-26, FIN-04
    2,210 (exact) | "총 2,210명" | affected_organization, confirmed, 2026-10-26, FIN-04
    → 출처 간 차이: 119 ~ 2,210. 어느 쪽이 맞는지는 판정하지 않는다
  [affected_people] (people) 구분=increment
    2,091 (exact) | "2,091명" | affected_organization, confirmed, 2026-10-26, FIN-04
  [affected_people] (people) 집단=고객 구분=increment
    1,631 (exact) | "1,631명" | affected_organization, confirmed, 2026-10-26, FIN-04
  [affected_people] (people) 집단=임직원 구분=increment
    460 (exact) | "460명" | affected_organization, confirmed, 2026-10-26, FIN-04
```

```
INC-SK텔레콤-202504
  [affected_people] (people) 구분=total
    23,244,649 (exact) | "23,244,649명" | official_government, confirmed, 2025-08-28, SKT-02
  [affected_records] (records) 집단=IMSI 기준 구분=total
    26,960,000 (approx) | "약 2,696만건" | official_government, confirmed, 2025-07-04, SKT-01
    26,960,000 (approx) | "약 2,696만 건" | official_government, confirmed, 2025-08-28, SKT-02
    26,960,000 (approx) | "약 2696만 건" | media, claimed(상한 적용), 2025-07-04, SKT-04
    26,960,000 (exact) | "2696만건" | media, claimed(상한 적용), 2025-07-04, SKT-05
    26,957,749 (exact) | "26,957,749件" | security_vendor, claimed(상한 적용), 2025-08-08, SKT-07
    → 표기 정밀도 차이: 26,957,749, 26,960,000. 같은 값을 다르게 반올림한 것으로 보이며 가장 정밀한 값은 26,957,749. 어느 쪽이 맞는지는 판정하지 않는다
  [affected_records] (records) 집단=유심 인증키(Ki) 구분=total
    26,144,363 (exact) | "26,144,363건" | official_government, confirmed, 2025-08-28, SKT-02
  [affected_records] (records) 집단=계정 기준 구분=total
    26,960,000 (exact) | "26.96 million accounts" | media, claimed(상한 적용), 2025-07-04, SKT-06
  [data_volume] (bytes) 구분=total
    9,820,000,000 (exact) | "9.82기가 바이트" | official_government, confirmed, 2025-07-04, SKT-01
    9,820,000,000 (exact) | "9.82GB" | media, claimed(상한 적용), 2025-07-04, SKT-04
    9,820,000,000 (exact) | "9.82기가바이트(GB)" | media, claimed(상한 적용), 2025-07-04, SKT-05
  [fine] (KRW)
    134,791,000,000 (exact) | "1,347억 9,100만 원" | official_government, confirmed, 2025-08-28, SKT-02
  [fine] (KRW) 집단=과태료 구분=component
    9,600,000 (exact) | "960만 원" | official_government, confirmed, 2025-08-28, SKT-02
  [fine] (KRW) 집단=과태료 상한
    30,000,000 (upper_bound) | "up to 30 million won" | media, claimed(상한 적용), 2025-07-04, SKT-06
```

```
INC-unknown-org-202610: 확인되지 않음: 처리한 문서 5개 중 수치 언급 없음
```

```
INC-unknown-org-202611: 확인되지 않음: 처리한 문서 1개 중 수치 언급 없음
```

```
INC-레벨인피니트-202611: 확인되지 않음: 처리한 문서 7개 중 수치 언급 없음
```

```
INC-산은캐피탈-202610
  [affected_people] (people) 집단=고객 구분=total
    848 (exact) | "848명" | media, claimed(상한 적용), 2026-10-14, FIN-15
```

```
INC-신한은행-202609
  [affected_people] (people) 집단=고객 구분=total
    25,000 (approx) | "약 2만 5천여명" | affected_organization, confirmed, 2026-10-01, FIN-05
    25,000 (exact) | "2만5000여명" | media, claimed(상한 적용), 2026-10-01, FIN-13
    25,000 (approx) | "약 2만5000명" | media, claimed(상한 적용), 2026-10-14, FIN-15
  [affected_records] (records) 구분=total
    25,000 (exact) | "2만5000여건" | media, claimed(상한 적용), 2026-10-01, FIN-13
  [affected_records] (records) 집단=주민등록번호 구분=component
    66 (exact) | "66건" | media, claimed(상한 적용), 2026-10-01, FIN-13
  [affected_records] (records) 집단=연계정보(CI) 구분=component
    97 (exact) | "97건" | media, claimed(상한 적용), 2026-10-01, FIN-13
```

```
INC-쿠팡-202511
  [affected_people] (people) 집단=회원 구분=total
    33,222,472 (exact) | "33,222,472명" | official_government, confirmed, 2026-06-11, CPG-02
  [affected_people] (people) 집단=회원이 아닌 정보주체 구분=total
    4,338,368 (exact) | "4,338,368명" | official_government, confirmed, 2026-06-11, CPG-02
  [affected_people] (people) 구분=total
    37,550,000 (approx) | "약 3,755만 명" | official_government, confirmed, 2026-06-11, CPG-02
  [affected_people] (people) 집단=고객 구분=increment
    165,000 (exact) | "16만5000여 명" | media, claimed(상한 적용), 2026-02-05, CPG-05
  [affected_people] (people) 집단=고객 구분=total
    33,700,000 (exact) | "3370만 명" | media, claimed(상한 적용), 2025-11-30, CPG-08
    33,000,000 (lower_bound) | "more than 33 million customers" | media, claimed(상한 적용), 2026-06-11, CPG-07
    → 출처 간 차이: 33,000,000 ~ 33,700,000 (하한/상한 표현 포함). 어느 쪽이 맞는지는 판정하지 않는다
  [affected_records] (records) 구분=total
    33,670,000 (exact) | "3,367만 건" | official_government, confirmed, 2026-02-10, CPG-01
    33,673,817 (exact) | "3367만3817건" | media, claimed(상한 적용), 2026-02-10, CPG-06
    → 표기 정밀도 차이: 33,670,000, 33,673,817. 같은 값을 다르게 반올림한 것으로 보이며 가장 정밀한 값은 33,673,817. 어느 쪽이 맞는지는 판정하지 않는다
  [affected_records] (records) 집단=고객 계정 구분=total
    33,700,000 (exact) | "33.7 million customer accounts" | affected_organization, confirmed, 2025-12-29, CPG-04
  [affected_records] (records) 집단=보유 확인된 계정 구분=total
    3,000 (approx) | "approximately 3,000 accounts" | affected_organization, confirmed, 2025-12-29, CPG-04
  [affected_records] (records) 구분=increment
    165,000 (approx) | "약 16만5000건" | media, claimed(상한 적용), 2026-02-05, CPG-05
  [affected_records] (records) 집단=최초 신고 시 확인 계정 구분=total
    4,536 (exact) | "4536건" | media, claimed(상한 적용), 2025-11-30, CPG-08
  [fine] (KRW) 집단=과징금: 안전조치 의무 위반(유출 관련) 구분=component
    423,575,000,000 (exact) | "4,235억 7,500만 원" | official_government, confirmed, 2026-06-11, CPG-02
  [fine] (KRW) 집단=과징금: 법적 근거 없는 수집·이용 구분=component
    201,106,000,000 (exact) | "2,011억 600만 원" | official_government, confirmed, 2026-06-11, CPG-02
  [fine] (KRW) 집단=과징금 구분=total
    624,681,000,000 (exact) | "6,246억 8,100만 원" | official_government, confirmed, 2026-06-11, CPG-02
  [fine] (KRW) 집단=과태료 구분=component
    16,800,000 (exact) | "1,680만 원" | official_government, confirmed, 2026-06-11, CPG-02
  [fine] (KRW) 집단=과태료 상한
    30,000,000 (upper_bound) | "3000만원 이하" | media, claimed(상한 적용), 2026-02-10, CPG-06
  [fine] (USD) 집단=과징금 구분=total
    408,000,000 (exact) | "$408m" | media, claimed(상한 적용), 2026-06-11, CPG-07
  [other] (단위 미상)
    148,056,502 (exact) | "148,056,502회" | official_government, confirmed, 2026-02-10, CPG-01  ← 사람 확인: unit_unknown
    148,056,502 (exact) | "1억4805만6502회" | media, claimed(상한 적용), 2026-02-10, CPG-06  ← 사람 확인: unit_unknown
```

```
INC-하나은행-202609
  [affected_people] (people) 집단=고객 구분=total
    89 (exact) | "89명" | affected_organization, confirmed, 2026-10-03, FIN-06
    89 (exact) | "89명" | media, claimed(상한 적용), 2026-10-14, FIN-15
```

# 특정 사건에 속하지 않는 수치

- 여러 기관의 합계처럼 사건 하나의 피해가 아닌 수치. 그래프의 Measurement 노드로 만들지 않고 이 보고서에만 둔다.

```
금융권 16개사 합계 [affected_records] (records)
    100,000 (approx) | "약 10만건" | official_government, confirmed, 2026-10-14, FIN-01
    100,000 (approx) | "약 10만건" | media, claimed(상한 적용), 2026-10-14, FIN-15
```
