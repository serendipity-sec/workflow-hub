# D0–D9 구현과 지원 계약 (0.11.2)

이 문서는 PR #71 후속 구현의 현재 코드 계약이다. 최종 완료 판단은 [평가 기록](../../validation/security-improvement-20261203/README.md)의 실행 결과·리뷰·외부 한계와 함께 한다. 2026-11-29 설계와 과거 평가 결과는 덮어쓰지 않았다.

## 공통 사실과 결과 버전

- D0: PR 시작 head `40ab3858ba78440ddc77e5bf5706dbf54fcec2fc`에서 43개를 새 실행했다. 별도의 고정 29개 명제는 TP9/FN2/FP5/TN7/U6, 전체 43개는 partial/inconclusive였다. 새 B 결과와 구분한다.
- D1/D5: 값 identity는 value/revision/item/branch/call을 구분한다. 대안 join은 출처·민감도를 합치고, 방어는 동일 identity에 공통으로 성립할 때만 유지한다. 미지원·예산 초과는 알려진 출처를 삭제하지 않는다.
- D1 후속 검증: catch는 최종 throw 힙의 객체 별칭을 유지하고, 계산된 속성 읽기·구조 분해는 키 효과 이후의 힙을 사용한다. 열거 가능한 속성명의 출처는 속성값·definedness와 별도로 보존한다. 전체 객체·직렬화의 깊이·흐름 한도에서도 현재 자식과 지연된 후보를 요약하며, 공개 값으로 덮어쓴 과거 민감도를 되살리지 않는다. 이 계약은 제한된 정적 의미이며 임의 JavaScript 실행의 완전한 모델이 아니다.
- D2: 고정 n8n schema에 따른 HTTP name/value 역할, 제한된 literal AST 매핑, span별 제품 문맥, Unicode code-point 기준을 사용한다. native 2.0.0에는 recognizer/score/role/reason/spanScope가 있으며 1.0.0은 별도 호환 decoder로 읽는다. 점수는 참의 확률이나 실행 증거가 아니다.
- D2/N07: Set 3.3/3.4의 정확한 문자열 assignment→output field만 detector 후보로 전파한다. metadata/note/불명 JSON/동적 필드명은 runtime taint로 승격하지 않는다. 덮어쓴 필드와 public sibling은 분리한다.
- D3: TransferExtent의 whole_origin/projection/aggregate와 민감도를 분리한다. raw 후보 ID는 보존하고 같은 sink의 민감도·전체 범위는 서비스 카드 하나에 함께 표시한다.
- D4: n8n 고정 파서의 첫 **이스케이프되지 않은** 닫는 구분자를 따른다. JS 문자열/정규식/주석 안이라도 구분자가 먼저 닫히면 파싱 불완전으로 남긴다. 닫는 구분자 이스케이프는 해제하여 해석한다. 이 공식 동작 때문에 기존 SQL 테스트의 이스케이프된 opener와 literal closer 기대값을 교정했다.
- D4: Google Visualization `tq`는 DB SQL과 분리한다. 고정 Google endpoint + 외부 보간을 후보로 보고, 상수·닫힌 유한 literal 대안·검토된 ISO 날짜 부분집합을 구분한다. URL encoding은 방어가 아니다.
- D6/D7: shallow Merge 선택/충돌/미매칭 후보와 호출별 정의 hash·인자·반환·효과를 연결한다. [고정 소스와 실제 합성 helper conformance](05-semantic-conformance.md)의 지원표를 따른다.
- D8: 실제 인자 위치의 constant/workflow/model_generated/unknown과 read/write/send/execute/subcall을 구분한다. 검토된 Chat HITL 1.3→Agent 2.2/3.1 경로만 원래 도구 인자에 대해 configured로 표시한다. 다른 경로·도구·retry에 승인을 복사하지 않는다. 모든 configured 결과도 승인 주체·운영 강제는 미확인이다.
- D9: 명시적 throw의 알려진 데이터만 오류 후보로 연결한다. 잡힌 throw도 가능 효과이므로 uncaught/실전송으로 주장하지 않는다. 일반 provider 오류는 앞선 입력 전체를 자동 복사하지 않는다. 변경 작업 retry·변경/고정 키·선언된 서버 계약·공유 memory·변경 효과가 있는 cycle을 별도로 보고한다.
- assessment **1.1.0 / engine 0.11.2**, 기존 **1.0.0 / engine 0.3–0.10** decoder를 유지한다. callSummary는 definition_analyzed의 childAnalysisKey와 일치해야 하며 원문 인자·비밀 해시를 포함하지 않는다.
- evidence **1.2.0**은 `declaredApprovalBindings`와 `declaredApprovalAttempts`를 추가한다. opaque 인자·주체·정책 참조, workflow hash·정적 호출 문맥·실제 typed route, 선언된 승인·거절·시간·재사용 한도를 비교한다. 같은 참조는 선언의 일관성만 뜻하며 실제 인자·주체·실행 승인·현재 만료나 철회를 검증하지 않는다. 기존 1.1.0의 `effectPolicies`와 1.0.0 입력을 계속 읽고, 구버전에서는 신규 필드를 거부한다. verified snapshot/observed call 수집기는 이번 지원 범위가 아니다. [세부 경계](05-semantic-conformance.md#a04e06-선언-승인-범위-비교)를 따른다.
- D2/N06: 겹치는 NLP chunk가 같은 위치에 전체 이름과 가장자리의 잘린 조각을 내면 전체 span의 실제 점수·사유를 보존해 한 후보로 묶는다. 다른 위치·분류·recognizer·role·disposition, 내부의 포함 span과 decoded field-scope 후보는 합치지 않는다. 합성 한글·emoji·겹침·잘린 경계와 독립된 두 위치를 고정 native 모델로 검사하며, 다국어 정확도 보장으로 해석하지 않는다.
- 별도 AI 보조 검사와 서비스 연동은 이번 정적 작업에서 보류한다. D8은 워크플로에 선언된 AI 도구의 정적 효과 분석을 뜻한다.

## 요구군 → 코드 → 검증

총 63개 **요구군**이며 독립 정확도 표본이나 테스트 개수와 다르다. [담당 코드와 테스트 참조](../../validation/security-improvement-20261203/requirements.json)는 기존 요구군을 보존하며, 현 작업트리의 최종 검증 결과는 [평가 기록](../../validation/security-improvement-20261203/README.md)에 따로 기록한다. native·공개 코퍼스·한도 측정은 별도 범위로 판정한다.

| ID  | 요구                              | 담당 코드                                                             | 검증 사례                                                                                        | 결과 해석                                           |
| --- | --------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | --------------------------------------------------- |
| S01 | 동일 값 Guard                     | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S02 | true/false/우회/error             | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S03 | revision·원본 직접 참조           | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S04 | scalar·quoted·identifier·다중문장 | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S05 | bound value/동적 구조             | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S06 | 상수 query/command와 비밀         | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S07 | 필드 marker/template              | `sql-semantics.ts / parameter-template.ts`                            | `sql-common-semantics.test.mjs`                                                                  | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S08 | 이스케이프·불완전 경계            | `sql-semantics.ts / parameter-template.ts`                            | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S09 | SQL quote/comment/backslash       | `sql-semantics.ts / parameter-template.ts`                            | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S10 | 예산·순서 정합                    | `sql-semantics.ts / parameter-template.ts`                            | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S11 | Google tq 위험/날짜               | `query-language.ts`                                                   | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S12 | encoding/유한 허용값              | `query-language.ts`                                                   | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S13 | 모델 동적 query/상수              | `query-language.ts`                                                   | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| S14 | 미래버전/endpoint/한도            | `query-language.ts`                                                   | `d4-query-language.test.mjs; sql-common-semantics.test.mjs`                                      | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C01 | spread                            | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C02 | rest                              | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C03 | heap/alias/aggregate              | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C04 | for-of RHS                        | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C05 | try/catch/finally                 | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| C06 | getter/setter                     | `code-log-flow.ts`                                                    | `d1-code-semantics.test.mjs`                                                                     | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| N01 | HTTP name/value 역할              | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| N02 | reviewed/future schema            | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| N03 | 제품/같은 이름의 사람             | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 실제 native 합성 재검증; 자연 제품 FP2 보존         |
| N04 | 제품 설명+연락처 혼합             | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 실제 native 합성 재검증; 자연 제품 FP2 보존         |
| N05 | 프로그램 literal·JSON             | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| N06 | Unicode·chunk offset              | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-boundary-conformance.mjs; native-n06-independent-review.md` | 실제 NLP 4건과 별도 recognizer 모의 13건            |
| N07 | note/Set 런타임 매핑              | `field-semantics.ts / native-inspection.ts / native-inspection.py`    | `d2-field-semantics.test.mjs; native-expression-review.md`                                       | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| L01 | first/alias/stringify             | `semantic-contract.ts / extended-sinks.ts / service-report.ts`        | `d3-transfer-extent.test.mjs; d1-code-semantics.test.mjs`                                        | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| L02 | 민감도와 전체 범위                | `semantic-contract.ts / extended-sinks.ts / service-report.ts`        | `d3-transfer-extent.test.mjs; d1-code-semantics.test.mjs`                                        | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| L03 | getter/replacer/unknown           | `semantic-contract.ts / extended-sinks.ts / service-report.ts`        | `d3-transfer-extent.test.mjs; d1-code-semantics.test.mjs`                                        | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| L04 | 6개 결함의 정상 대응              | `semantic-contract.ts / extended-sinks.ts / service-report.ts`        | `d3-transfer-extent.test.mjs; d1-code-semantics.test.mjs`                                        | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| L05 | 순환·budget·accessor              | `semantic-contract.ts / extended-sinks.ts / service-report.ts`        | `d3-transfer-extent.test.mjs; d1-code-semantics.test.mjs`                                        | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F01 | first/current                     | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F02 | all/index                         | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F03 | paired 경로                       | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F04 | 분기/우회                         | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F05 | append/선택                       | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F06 | position/clash/suffix             | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F07 | matching/다중/미매칭              | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F08 | run·error·loop                    | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F09 | 호출별 인자/반환                  | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F10 | schema·누락·null                  | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F11 | wait/terminal/효과                | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F12 | 누락·동적·재귀·한도               | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F13 | 메타모픽 변형                     | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| F14 | 미래버전                          | `item-proofs.ts / value-flow.ts / assessment-subworkflows.ts`         | `d5-item-proofs.test.mjs; d6-merge-semantics.test.mjs; d7-subworkflow-flow.test.mjs`             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A01 | 입력영향·효과 구분                | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A02 | 자료형/검증 구분                  | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A03 | 검토된 HITL barrier               | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A04 | 다른 tool/인자/주체               | `approval-binding.ts / execution-effects.ts / assessment-evidence.ts` | `design-acceptance-semantics.test.mjs; approval-binding-independent.mjs`                         | 선언 일치 검사; 실제 승인·권한 증명 아님            |
| A05 | 필수 승인 정책                    | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A06 | error/우회 대안                   | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A07 | 선언/검증·hash                    | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| A08 | Workflow Tool 매핑                | `assessment-subworkflows.ts / value-flow.ts / execution-effects.ts`   | `a08-workflow-tool.test.mjs; a08-helper-conformance.mjs`                                         | 고정 자식 정의·조건부 효과; 실제 호출 증명 아님     |
| A09 | 원격 설명 불신                    | `execution-effects.ts (workflow/rules) / assessment-evidence.ts`      | `d8-d9-effects.test.mjs`                                                                         | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E01 | 커스텀 throw 출처                 | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E02 | provider error shape              | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E03 | write/read retry                  | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E04 | 키·서버 계약                      | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E05 | tenant 키 충돌                    | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E06 | 재승인 정책                       | `approval-binding.ts / execution-effects.ts / assessment-evidence.ts` | `design-acceptance-semantics.test.mjs; d8-d9-effects.test.mjs`                                   | 선언된 반복 정책·횟수 비교; 실제 사용 횟수 미확인   |
| E07 | session 공유                      | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |
| E08 | 외부효과 반복/한도                | `execution-effects.ts (workflow/rules) / code-log-flow.ts`            | `d8-d9-effects.test.mjs; d1-code-semantics.test.mjs`                                             | 지원 부분집합 회귀; 최종 실행 결과는 평가 기록 참조 |

## 한도와 증거 수준

입력/출력·AST·상태·child8/depth3·180초 OS 경계를 유지한다. Code 로그 값 분석은 node당 누적 4,096 요청을 적용한다. 앞선 node가 뒤의 독립적인 로그 출처를 지우지 않도록 node별 예산을 분리하되 같은 node에 예산을 재발급하지 않는다. [합성 한도 측정과 상한 설명](05-semantic-conformance.md#code-효과-예산의-소유권)을 함께 읽는다. 효과 인자 의무는 512개, 출력 후보/진단은 각 240개를 보존하고 잔여 범위는 budget gap으로 표시한다. 개별 언어의 지원하지 않는 의미는 안전으로 판정하지 않는다. 일반 Code pairing, Merge deep/fuzzy 및 불명 item cardinality, 임의 사용자 helper와 prototype/Proxy, 미래 node version은 구체적인 미지원 이유를 남긴다.

실행 가능한 원본/사용자 workflow는 실행하지 않는다. 공식 n8n 대조는 작성한 합성 배열과 mock 서비스만 사용한다. 환경 정책은 선언과 실제 검증을 구분하며, 원문 주석·remote tool 설명·AI 후보는 정책을 바꿀 수 없다.

## 주요 원문

- n8n 고정 commit `86dff76e10efba250a4d3e57760e4eb5d2bbea25`: [expression parser](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/workflow/src/extensions/expression-parser.ts), [tool 인자 schema](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/core/src/execution-engine/node-execution-context/utils/create-node-as-tool.ts), [HITL 응답 처리](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/@n8n/nodes-langchain/utils/agent-execution/processHitlResponses.ts).
- [Google Visualization query language](https://developers.google.com/chart/interactive/docs/querylanguage).
- 실제 설치 n8n 이미지/모듈 hash는 conformance 기록에 별도로 보존한다. 설치 이미지와 위 commit의 동일성을 검증했다고 주장하지 않는다.

승인 선언의 UTC 시각 비교는 입력 schema가 허용한 소수 초 전체 정밀도를 보존한다. 발행·만료 구간과 시도 순서·경계는 같은 비교기를 사용하며, 같은 밀리초라는 이유로 시각을 합치지 않는다. 이는 선언의 시간적 일관성 비교일 뿐 실제 승인자 권한·실행·현재 유효성 증거를 추가하지 않는다.
