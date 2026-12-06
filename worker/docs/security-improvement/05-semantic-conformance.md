# Code · item · Merge · 하위 호출 의미 검증

2026-12-02 구현 기록. 워크플로를 실행하는 인터프리터가 아니라 제한된 정적 값·효과 분석이다. 아래 합성 사례와 확인된 부분집합을 넘어 정확성이나 실제 유출을 주장하지 않는다.

## 계약과 연결

- `workflow/semantic-contract.ts`: `ValueIdentity`는 값, revision, item, branch, call 문맥을 분리한다. 민감도와 `TransferExtent`는 별도 축이다. `AnalysisObligation`은 분석/미확인/미지원/예산 상태이며 정책 위반을 자동 생성하지 않는다.
- `workflow/item-proofs.ts`: selector마다 scope를 구분하고 동일 identity에만 Guard를 적용한다. 원본 재참조와 다른 호출에는 Guard를 복사하지 않는다.
- `ValueFlow`의 resolve/output/Code log·throw 결과에 identity와 extent를 연결한다. 하위 호출의 입력·반환은 내부 `AbstractValue`로 전달하며, 공개 `callSummary` v1에는 호출 해시·mode·wait·개수·고정 gap 코드만 포함한다.
- parent policy/credential/approval 선언은 child에 그대로 상속하지 않는다. 정의 hash와 callsite로 구분한 파일에서 child 효과를 독립 검사한다. 반환을 사용하지 않는 호출도 검사한다.

## 공식 소스와 실제 합성 호출

공식 소스는 commit `86dff76e10efba250a4d3e57760e4eb5d2bbea25`로 고정해 읽었다.

| 범위                  | 근거                                                                                                                                                                                                                                                                                                                                                                            |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| item selector·pairing | [workflow-data-proxy.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/workflow/src/workflow-data-proxy.ts), [공식 item linking](https://docs.n8n.io/build/work-with-data/reference-data/link-data-items/how-items-link-through-workflows)                                                                                               |
| 위치 결합             | [combineByPosition.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/Merge/v3/actions/mode/combineByPosition.ts)                                                                                                                                                                                                        |
| matching·중복·미매칭  | [combineByFields.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/Merge/v3/actions/mode/combineByFields.ts), [helpers/utils.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/Merge/v3/helpers/utils.ts)                                                       |
| append                | [append.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/Merge/v3/actions/mode/append.ts)                                                                                                                                                                                                                              |
| 호출·wait·입력        | [ExecuteWorkflow.node.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/ExecuteWorkflow/ExecuteWorkflow/ExecuteWorkflow.node.ts), [입력 mapper](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/utils/workflowInputsResourceMapping/GenericFunctions.ts)                |
| child schema·누락값   | [ExecuteWorkflowTrigger.node.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/ExecuteWorkflow/ExecuteWorkflowTrigger/ExecuteWorkflowTrigger.node.ts), [constants.ts](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/utils/workflowInputsResourceMapping/constants.ts) |

기존 공식 n8n 2.48.7 이미지의 실제 Merge/trigger/mapper 함수를 **작성한 합성 배열만으로** 호출했다. 네트워크 없음, read-only root, capability 전부 제거, 512 MiB/64 PID 제한을 적용했다. 결과는 [semantic-runtime.json](../../validation/security-improvement-20261202/semantic-runtime.json), 재현 스크립트는 [semantic-runtime-conformance.mjs](../../scripts/security-evaluation-20261202/semantic-runtime-conformance.mjs)다. 15개 assertion이 통과했다. 이미지 digest와 JS module hash를 기록했으며 이미지와 위 Git commit의 전체 소스 동등성은 확인하지 않았다. 업로드·공개 워크플로, 원격 서비스, 실제 업무 데이터를 실행하지 않았다.

첫 실행에서 suffix 예상값이 틀려 assertion이 실패했다. 소스와 실제 실행을 대조하니 position 모드는 suffix 처리 전 `preferred`를 보관하고 그 원래 JSON을 마지막에 다시 합쳤다. 따라서 마지막 입력의 원래 `value_1`이 첫 입력에서 생성한 `value_1`을 덮을 수 있다. 분석기는 이 충돌의 최종 출처 또는 불확실한 양쪽 후보를 보존하도록 수정했다. 단순 `left.value_2`/`right.value` 사례 자체는 결함이 아니며, 실제 결함은 preferred 원래 키와 생성된 suffix 키의 충돌이었다.

## 요구군 추적

테스트 그룹은 여러 assertion을 포함한다. 아래 ID를 독립 정확도 표본이나 발견한 취약점 수로 세지 않는다.

| 요구군  | 구현과 검증                                                                                                                 | 남는 경계                                                                                 |
| ------- | --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| C01     | [d1-code-semantics](../../test/d1-code-semantics.test.mjs): 정확 배열 spread 위치와 불명 길이 뒤 suffix 후보                | 임의 iterator는 arity gap                                                                 |
| C02     | 같은 파일: rest 배열·index·빈 rest                                                                                          | 미지원 pattern은 후보와 gap                                                               |
| C03     | 같은 파일: nested/alias/branch heap, 강한 갱신과 가능한 alias의 약한 갱신                                                   | heap 512/깊이32 제한, 순환 gap                                                            |
| C04     | 같은 파일: 기존 변수·구조분해 for-of RHS 효과                                                                               | 반복 횟수는 미확인                                                                        |
| C05     | 같은 파일: 중간 상태·throw 값·catch·finally·return 종료                                                                     | 가능한 예외 상태의 보수적 join, 실제 throw 여부 미확인                                    |
| C06     | 같은 파일: 접근한 getter·setter·this·직렬화 getter의 효과                                                                   | 동적 key/Proxy/prototype·재귀는 구체적 gap, 정의만으로 효과 생성하지 않음                 |
| F01–F02 | [d5-item-proofs](../../test/d5-item-proofs.test.mjs): current/first/all/index0/index1 identity·Guard 분리                   | runtime 존재·cardinality 미확인                                                           |
| F03     | 같은 파일: 확인된 단일 연결 경로의 paired 참조, Merge 뒤 모호한 계보                                                        | 임의 Code `pairedItem`, 재정렬·동적 pairing은 지원하지 않고 출처+gap                      |
| F04     | 같은 파일 및 기존 [value-flow](../../test/value-flow.test.mjs): true/false/bypass·Switch·원본 재참조                        | 지원하지 않은 predicate를 불가능 경로로 제거하지 않음                                     |
| F05     | d5: append 모든 대안의 Guard 교집합·chooseBranch 선택 입력                                                                  | item 구간의 정확한 길이 미확인                                                            |
| F06     | [d6-merge-semantics](../../test/d6-merge-semantics.test.mjs), 실제 helper: shallow clash/suffix/original preferred/unpaired | deep·불명 길이·overrideEmpty는 양쪽 후보와 partial                                        |
| F07     | d6 및 실제 helper: 정확 matching key·output input 선택·중복·미매칭                                                          | fuzzy/dynamic key·row cardinality는 partial, equality를 권한/row identity로 승격하지 않음 |
| F08     | d5 및 기존 value-flow: alwaysOutputData/executeOnce/cycle                                                                   | loop/run index와 legacy 실행 순서는 미지원 gap                                            |
| F09     | [d7-subworkflow-flow](../../test/d7-subworkflow-flow.test.mjs): 같은 정의에 공개/민감 인자 두 호출, 각 반환·로그 분리       | 실제 호출·운영 효과 아님                                                                  |
| F10     | d7 및 실제 mapper/trigger: mode·schema trim·removed·null·타입 선언                                                          | 변환 의미 미확인은 gap, 숫자 schema만으로 Guard 생성하지 않음                             |
| F11     | d7: wait=false 즉시 caller 입력, 다중 terminal partial, 반환 미사용 child 로그                                              | terminal 실행 순서·횟수는 미확인                                                          |
| F12     | d7 및 기존 [assessment-engine](../../test/assessment-engine.test.mjs): 누락/동적/재귀/depth/children                        | 자동 fetch 없음, 한도 초과 출처와 gap 유지                                                |
| F13     | d5: ID 유지 이름 변경·배열 순서·무해 field projection                                                                       | ID 자체 변경은 별도 identity                                                              |
| F14     | d5 및 기존 [extended-sinks](../../test/extended-sinks.test.mjs): 미래 source/sink 버전                                      | 지원 profile 범위 밖 안전 판정 없음                                                       |

`throws`는 도달 가능한 정적 ThrowStatement 값이다. catch에서 처리되는 throw도 포함할 수 있으므로 uncaught error나 실제 로그 전송의 증거가 아니다. 일반 provider error에 앞선 전체 입력을 자동 복사하지 않는다.

## Code 효과 예산의 소유권

전체 workflow에 하나였던 log 전용 값 분석 예산은 앞선 큰 Code 노드가 뒤의 독립적인 whole-input log 후보까지 지우는 문제가 있었다. 900개의 합성 field log 뒤에 별도 Code 노드의 whole-input log를 검사하면 기존 결과는 후보 0개였고, 단독 검사에서는 1개였다. 예산을 Code node별로 분리하고 같은 node의 누적 request/constant 카운터는 유지했다. 따라서 새 source 문자열로 같은 node를 재검사해도 예산을 초기화하지 않으며, 같은 결과는 기존 bounded cache에서 재사용한다. 임시 분석기의 큰 값 cache는 보관하지 않는다.

node당 4,096 값 요청, 입력당 128 node 한도이므로 이론적인 합산 값 요청 예산은 파일당 524,288이다. 이 수치는 실제 실행 횟수가 아니며 256 KiB 입력, 65,536자 Code source, 4,096 effect step, shape/recursion 한도 및 호출자 process memory/wall 제한도 함께 적용된다. 입력 byte 한도 때문에 모든 node를 최대 source 크기로 동시에 채울 수 없다. 두 검사 순서, 큰 node 뒤의 risk 후보 보존, 같은 node의 예산 재발급 금지를 `d1-code-semantics`에서 확인한다.

별도 [semantic-budget-probe](../../scripts/security-evaluation-20261202/semantic-budget-probe.mjs)는 byte 한도 안의 작성한 합성 입력에서 7개 큰 Code 노드와 마지막 risk 노드를 96 MiB V8 heap/20초 child wall 제한으로 검사한다. 10개 fresh process와 정방향/역방향 순서를 사용한 로컬 p95/RSS는 [측정 결과](../../validation/security-improvement-20261202/semantic-budget.json)에 저장한다. 이는 전체 그래프의 최악값이나 운영 Lambda p95가 아니다.

2026-12-02 리뷰 수정 후 Node 24.14.0/Windows 측정 입력은 221,123 bytes/9 nodes였다. module import 이후 context 생성과 Code 효과 검사 구간의 p95는 326.3313 ms, process peak RSS 최대는 118,584 KiB였다. V8 heap cap과 process RSS는 다른 지표이며 10회 모두 risk 후보와 first-item scope를 유지했다.

## 필수 정적 리뷰 후 수정

Codex 정적 리뷰의 1–10, 14번은 각각 합성 회귀로 재현했다. 수정 전 11개 그룹 모두 실패했고, 수정 후 child 반환값의 parent projection을 추가한 [review-semantic-regressions](../../test/review-semantic-regressions.test.mjs) 12개 그룹 및 전체 worker 781개 테스트가 통과했다. 비문제로 제외한 항목은 없다.

- 외부 파일 origin은 내부 analysis context ID를 보존한다. 공급된 정의 중 정확한 소유 context에서 source facts를 가져오며, 같은 node ID를 가진 다른 호출/파일로 재해석하거나 Guard를 복사하지 않는다. caller 경로와 기존 uncertainty를 보존한다.
- 미확정 heap write와 getter/data descriptor의 branch 대안을 합치고, 내장 메서드 receiver는 최신 heap으로 평가한다. 직접 member 호출에만 receiver를 전달한다. 단순히 떼어 낸 method alias에 `this`를 빌려주지 않는다.
- 직렬화는 중첩 getter를 제한된 깊이/노드 수로 방문하며 `toJSON`을 일반 property getter보다 먼저 처리한다. 순환/예산/사용자 정의 의미의 gap은 유지한다. object literal의 확정 overwrite는 이전 descriptor를 제거한다.
- 이미 decoded된 SQL hole은 JS expression으로 한 번만 해석한다. sole-hole 판정은 원본 offset/end를 사용해 객체형 결과와 sibling projection 정밀도를 유지한다.
- 추가적인 지원 filter를 지난 동일 값의 기존 유효 Guard만 좁아진 branch identity로 연결한다. bypass join, 변환된 값, 다른 call의 proof는 허용하지 않는다. child effect count에는 실제 `code_execution` category를 포함한다.

실행 시 trigger의 inputSource가 없으면 passthrough fallback을 사용한다. UI description의 기본값을 실행 fallback으로 간주하지 않는다. [고정 core 파라미터 읽기](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/core/src/execution-engine/node-execution-context/node-execution-context.ts)와 누락-mode 합성 helper 호출로 확인했다.

## 정적 재리뷰 R17–R22

두 번째 정적 리뷰의 여섯 항목은 수정 전 합성 회귀 6개 그룹 모두 실패했다. 최초 red log의 임시 ID `S01`–`S06`은 기존 SQL 요구군과 구분하기 위해 최종 테스트에서 `R17`–`R22`로 변경했다(S01→R17, …, S06→R22). 기존 red log bytes는 변경하지 않았다.

- R17: 미확정 key에 저장한 객체를 값 요약으로만 합치지 않고 allocation reference로 유지한다. concrete/dynamic 후속 갱신은 unknown-write 내부 alias까지 제한된 탐색으로 전달한다. 최대 128개 참조 뒤 overflow는 알려진 후보와 allocation ID를 보존한 gap으로 합친다.
- R18: 내장 메서드는 callee 평가 시 얻은 receiver reference를 유지하며, argument 평가가 끝난 뒤 최신 heap을 materialize한다. argument 식을 다시 실행하지 않는다.
- R19: 직접 method의 receiver와 captured 환경을 같은 clone map으로 복제하여 `this`와 captured receiver alias를 보존한다. detached method와 arrow의 기존 경계는 유지한다.
- R20: `toJSON` 결과에는 같은 property 위치의 `toJSON`을 다시 적용하지 않고 contents를 직렬화한다. `return this`는 contents 방문 전 순환으로 취급하지 않으며, 실제 child cycle은 깊이/노드/step 한도와 gap으로 처리한다.
- R21: 가능한 `toJSON`과 부재 branch가 합쳐지면 custom 반환값과 일반 contents/getter 대안을 모두 방문한다.
- R22: 배열은 특별한 `toJSON` lookup 외에는 element index만 직렬화한다. 임의 non-index property의 getter 효과는 생성하지 않는다. 배열끼리 branch join한 경우에도 배열 shape를 유지한다.

최종 Code/test overlay만 적용한 별도 B3 snapshot에서 TypeScript compile 및 63개 대상 테스트가 통과했다. [review-semantic-regressions](../../test/review-semantic-regressions.test.mjs)에는 public control, replacement `toJSON` 비재실행, 실제 cycle, dynamic-key gap, joined-array control이 포함된다. 이 결과는 공유 tree의 최종 전체 verify 또는 최종 운영 성능 측정을 대신하지 않는다. 기존 781개 전체 테스트와 위 budget 숫자는 앞선 수정 snapshot의 기록이며 최종 통합 검증 결과는 통합 disposition에서 별도로 관리한다. 비문제로 제외한 재리뷰 항목은 없다.

## 최종 정적 리뷰 R26–R32

일곱 추가 Code 항목은 수정 전 각 risk 회귀가 모두 실패했다(별도 `review-final-code-red.log`, 0/7). R29/R32 등은 기존에도 uncertainty 진단이 있었으므로 모든 실패를 complete 판정으로 설명하지 않는다.

R26은 배열 destructuring에 현재 heap의 property read를 사용한다. R27은 argument helper가 환경을 join한 뒤 pending receiver의 allocation ID를 현재 환경에서 bounded 탐색해 새 heap을 읽는다. R28은 setter와 ordinary data descriptor가 공존하는 branch에서 setter 효과와 data write를 함께 유지한다. R29는 알려진 noncallable 대안을 별도 표시하여 함수/객체 `toJSON` join의 일반 직렬화 대안을 잃지 않는다. R30은 property 순서를 보존하고 앞선 getter 효과 뒤의 현재 값을 순서대로 읽는다. R31은 추적 한도 밖의 유효 배열 index를 알려진 source를 보존하는 overflow 요약과 `code_log_array_element_limit` 진단으로 넓힌다. R32는 object spread의 열거 가능한 getter read와 효과를 방문하고 반환값을 data property로 복사한다.

추가 회귀는 각 risk/public 쌍, setter-only 정상 객체, 이전에 직렬화한 property를 뒤 getter가 바꾸는 순서, spread getter의 로그 효과와 정의-only 음성 대조를 포함한다. 모든 검사는 합성 Code AST의 정적 분석이며 Code 자체를 실행하지 않는다. 검증 상태와 최종 snapshot/hash는 통합 disposition 및 별도 로그에 기록한다.

B4 source snapshot에 이 Code/test 변경만 덮어쓴 별도 `review-final-code-worker`에서 TypeScript compile, 대상 ESLint, 71개 회귀 테스트가 통과했다(`review-final-code-green4.log`). 중간 검증에서 R20 cycle 회귀를 발견했고 clone 간 allocation ID를 cycle 판정에 사용하여 수정했다. 기존 array-destructured callable 테스트는 더 이상 gap만 요구하지 않고 구체적인 sensitive log 양성/public 음성으로 강화했다. 외부 함수가 포함된 미확정 호출의 gap assertion은 그대로 유지했다. 공유 tree 전체 검증과 운영 성능 측정은 별도 통합 단계다.

## 재개 통합 리뷰 R39–R43와 소비자 불변식

B5에서 R39–R43 5개 그룹이 모두 실패했고, array/ObjectPattern rest의 형제 경로도 별도 2개 그룹으로 실패를 재현했다. 원본 red 로그는 `review-resumed-code-red.log` 및 `review-resumed-code-siblings-red.log`에 보존한다. Code 자체나 workflow를 실행하지 않고 합성 AST만 검사했다.

- R39: `elements`가 있어도 unknown write/overflow가 있으면 call spread의 길이를 확정하지 않는다. 알려진 원소와 overflow 출처를 uncertain argument summary에 보존하고 `code_log_spread_arity_unresolved`를 남긴다. 배열 literal spread와 rest도 같은 원칙을 적용하며 non-index 확정 property는 배열 원소로 승격하지 않는다.
- R40: 모든 argument 평가 뒤 retained object arguments와 직접 method receiver를 allocation ID로 현재 heap에서 다시 찾는다. 미리 읽은 primitive property는 snapshot을 유지한다. 함수 invocation의 captured 환경, `this`, object parameters는 같은 clone map을 사용하여 가능한 alias를 유지한다.
- R41: ArrayPattern rest는 남은 원소의 새 배열을 구성하고 unknown extent의 출처를 보존한다. sparse tracked index는 undefined hole을 채워 bounded vector를 유지한다. declaration/parameter/assignment pattern을 같은 binding 경로로 처리한다. ObjectPattern rest는 공통 own-property copy로 getter를 읽고, 확정 제외 key는 새 객체에서 제거한다. 불명 exclusion/extent는 진단을 유지한다.
- R42: spread, object rest, serialization은 공통 integer-key-first 순서를 사용한다. 각 getter 효과 뒤 현재 heap의 다음 값을 읽는다. 숫자처럼 보이지만 index가 아닌 `01`은 string 삽입 순서를 유지한다.
- R43: getter-only/setter-only descriptor와 data/absent 대안을 구분한다. join은 accessor의 absent 가능성을 명시적으로 보존한다. 확정 getter-only assignment는 data property나 unknown write를 만들지 않으며, data/absent branch와 setter 효과는 유지한다.

소비자 감사는 clone/materialize/join, array literal·call spread, 함수 rest·ArrayPattern rest, serialization, bounded index write를 포함한다. 배열 추적 한도 128, heap 탐색 512, 기존 effect/shape/recursion 한도는 유지했다. 한계 밖 index/extent는 알려진 후보와 gap으로 넓힌다. Object copy의 128-property 한계 밖 getter 효과를 완전히 해석한다고 주장하지 않는다.

공통 property read는 선택된 필드만 재구성해 기존 field-name sensitivity 판정을 유지하면서 배열의 매 원소마다 전체 container를 재확장하지 않는다. 회귀 검증 중 기존 constructed-field hint를 빠뜨린 시도를 발견해 수정했고, 해당 기존 테스트를 유지했다. 최종 후보 B5 source와 소유 Code/test overlay의 TypeScript compile 및 78개 대상 테스트가 통과했다(`review-resumed-code-green4.log`). 공유 tree의 전체 검증·성능 측정·독립 리뷰 결론은 별도 통합 증거이며 이 수치로 대체하지 않는다.

## R50–R55: extent·호출 writeback·overflow 보존

B6에서 여섯 리뷰 그룹 모두 실패를 재현했다(`review-r50-r55-red.log`). 수정 후에는 sensitive class뿐 아니라 실제 webhook `/body/password` origin을 보존하는지 검사한다. 작성한 합성 입력의 public 대조군과 0/1/127/128/129 경계값, 길이가 다른 branch, root/nested/외부 alias, 함수 rest, modeled/unresolved callable 조합을 포함한다. AST만 분석하며 합성 Code도 실행하지 않는다.

- R50: 다른 길이의 배열을 join하면 별도 uncertain extent를 보존한다. ArrayPattern rest, 배열 literal spread, call spread가 이 상태를 함께 소비하며 뒤 argument의 가능한 위치를 고정하지 않는다.
- R51: 함수 호출 뒤 root revision만 비교하지 않고 복제된 invocation graph의 변경된 allocation을 조정한다. 구조적 child 참조와 allocation mutation epoch를 함께 사용하여 member wrapper·중첩 helper·branch 변경을 포착한다. captured scope 밖의 caller alias에도 같은 allocation의 변경을 전달한다. heap alias 탐색과 변경 대상 수는 512 한계/진단을 유지한다.
- R52: destructuring assignment는 각 binding을 즉시 기존 환경에 반영하므로 뒤 default가 앞 assignment를 읽는다. declaration과 parameter의 local binding 경로는 유지한다.
- R53: 128개 tracked argument 뒤에도 하나의 overflow lane을 보존한다. 한계 이후의 fixed parameter와 rest는 그 보수적 요약을 소비하며, 알려진 출처를 버리지 않고 `code_log_call_argument_limit`을 남긴다.
- R54: 한 호출 또는 앞선 호출들이 128개 log argument 결과를 채우면 이후 값을 마지막 bounded 결과에 합친다. origin·scope 후보와 `log_argument_limit`을 보존한다. 기존 전체 Code field 위치를 사용하며 정확한 개별 line 위치를 새로 주장하지 않는다.
- R55: modeled callable과 unresolved callable이 공존하면 unresolved 반환 요약에 argument와 receiver 출처를 포함해 modeled 반환값과 합친다. 알려진 public 함수끼리의 join을 같은 방식으로 taint하지 않는다.

초기 writeback 수정의 외부 nested alias 누락은 새 형제 회귀가 검출했고, caller allocation alias 조정으로 수정했다. 최종 별도 B6+소유 Code/test overlay의 TypeScript compile 및 84개 대상 테스트가 통과했다(`review-r50-r55-green3.log`). 이 수치는 통합 전체 테스트나 운영 성능 결과가 아니다. 반복문·동적 extent·재귀·한계 밖 정밀도는 기존 gap으로 남는다.

## R56–R65: 선택적 suffix·mutation registry·default 정의 여부

고정 `42c30ec8…` 후보에서 열 개 그룹이 모두 실패했다(`review-r56-r65-red.log`). 129/130개 fixed parameter, 128+1+511/512/513 argument, 9개 함수 대안, 중첩 mutation/rebinding, defined default 음성 대조를 합성 AST로 검사했다.

- R56/R57: call argument에는 tracked 위치와 optional 위치, 최종 uncertain suffix lane을 구분하는 내부 표지가 있다. 미확정 spread가 0번에서 시작해도 tail 후보를 유지한다. 함수 rest는 optional suffix를 단일 확정 원소로 변환하지 않고 새 배열의 uncertain extent/후보로 전달한다. 공개 결과 schema는 바꾸지 않았다.
- R58: candidate metadata는 모든 seed와 이미 발견한 frontier를 먼저 수집한다. 값 identity가 같아도 서로 다른 facts 객체를 임의로 덮어쓰지 않는다. nested 객체를 만든 뒤 mutation하고 641개 argument 중 앞에 배치한 형제 사례도 별도 red로 검증했다(`review-r58-nested-seed-red.log`). 단순히 traversal 한도를 16,384로 높인 중간 후보는 최종 설계로 채택하지 않았다. **최종 candidate traversal 한도는 기존 512**이다. pending 값이 남으면 같은 Code에서 이미 관찰한 secret/PII/기타 source facts의 최대 3개 shape-free 요약을 더하고 `code_log_candidate_metadata_widened`를 남긴다. 각 요약의 origin/path 수는 공통 value-flow 한도와 `flow_alternative_limit`에 따른다. 이 fallback은 아직 확인하지 못한 descendant를 정밀하게 연결했다고 주장하지 않으며 관련 없는 같은-Code 사실도 포함할 수 있다. 정확한 transfer extent와 Guard를 부여하지 않는다. 한계에 도달하지 않은 정상 경로에는 사용하지 않으며, 사용하지 않은 password 값을 먼저 읽고 public만 로그하는 음성 대조가 이를 검증한다.
- R59: 현재 allocation state는 변수 binding과 별개인 **environment별 table**에 둔다. branch/call fork에서 같은 clone map으로 복제하고 control-flow join에서 상태도 합친다. 따라서 final binding에서 사라진 write를 잃지 않으며, 모든 과거 write를 무조건 합쳐 이미 public으로 덮어쓴 secret을 되살리지 않는다. table은 관찰된 modified allocation만 저장하고 기존 입력/effect/heap 한도에 종속된다. sequential secret→public→null, branch secret→public→null, nested overwrite 음성 대조와 각 branch 안에서 rebind하는 양성 대조를 추가했다.
- R60: array/object literal의 뒤 initializer 효과가 끝난 뒤 retained object reference를 현재 heap으로 갱신한다. 먼저 읽은 primitive property는 snapshot으로 유지한다.
- R61/R62: accessor 부재는 undefined/noncallable read 대안으로 포함한다. 8개를 넘는 함수 대안은 truncation gap과 unresolved 반환 후보를 함께 보존한다.
- R63: log/throw는 공통 bounded aggregation을 사용한다. 각 공개 내부 배열은 최대 128개이며 초과값은 마지막 요약에 알려진 origin과 해당 limit 진단을 보존한다. catch 전달값의 별도 64개 제한도 초과 후보를 합친다.
- R64: 내부 definedness는 definitely-defined, undefined, unknown을 구분한다. 확정 public/null/false/0/object/array 값에는 default나 그 효과를 평가하지 않는다. undefined에는 default만, 불명 값에는 두 대안을 유지한다.
- R65: destructuring member target은 내부 Value marker를 통해 일반 heap assignment 처리로 연결한다. setter 효과와 getter-only 비쓰기 규칙을 그대로 적용한다.

최종 별도 source overlay에서 TypeScript compile, ESLint 및 94개 대상 테스트가 통과했다(`review-r56-r65-green6.log`). 초기 literal definedness 유실과 nested seed starvation은 회귀가 검출하여 수정했다. 16,384-only 중간 후보의 결과는 최종 후보 증거로 사용하지 않는다. 공유 전체 verify 및 bounded facts-summary/state-table 변경의 최종 RSS/p95는 별도 통합 증거가 필요하며, 과거 성능 숫자를 재사용하지 않는다.

## R69–R74 및 C01/C06 경계

`review-r69-r74-red.log`에서 여섯 추가 리뷰 그룹을 재현했다. uncertain spread는 기존 128 이후 argument를 덮어쓰지 않고 같은 bounded suffix에 합친다. pending 객체 참조는 binding이 모두 사라져도 environment별 allocation state에서 갱신하며 secret→public overwrite는 되살리지 않는다. 함수의 도달 가능한 fallthrough는 undefined 반환 대안으로 유지하고, 모든 분기가 return/throw로 종료되면 추가하지 않는다. setter-only descriptor의 undefined read는 descriptor 부재와 독립적이며, unknown write는 출처와 definedness를 함께 넓힌다.

Accessor 목록의 독립적인 8개 truncation을 제거했다. AST에서 이미 구성된 getter/setter 대안은 공통 4,096 effect 작업·호출 깊이·재귀 한도 안에서 평가한다. 한계에 도달한 효과까지 완전하다고 주장하지 않으며 기존 limit gap을 유지한다. ordinary function 대안의 별도 8개 한도는 바꾸지 않았다. 8/9/12 accessor 대안과 public 변형, 명시적 setter, 정의만 된 accessor 및 이전 bounded 회귀를 검사한다.

새 `design-acceptance-semantics.test.mjs`는 Symbol.iterator spread/for-of, Proxy, Object.create, dynamic key의 알려진 출처와 public 대조를 확인한다. 각각 iterator/proxy/prototype/dynamic-property 효과 미확인 진단을 명시한다. 임의 iterator나 Proxy trap을 실행·해석한다고 주장하지 않으며, 정의만 된 함수 body를 실행 효과로 세지 않는다. 지원되는 고정 array spread와 exact property는 이 추가 gap을 받지 않는다.

## A04/E06 선언 승인 범위 비교

Evidence 1.2.0의 선택적 `declaredApprovalBindings`와 `declaredApprovalAttempts`는 각각 최대 64개이다. 1.0/1.1은 계속 해독하며 신규 필드는 거부한다. ID/source/reference 무결성, duplicate useIndex, 시간 순서 및 엄격한 필드를 검사한다. 값 대신 opaque reference를 사용하고 공개 결과에는 이 reference나 원본 인자를 내보내지 않는다.

비교 대상은 workflow hash, 정적 호출 문맥, agent/tool/operation, 논리 작업, argument/subject/policy reference, 선언된 승인/거절, 유효 구간, 사용 횟수 및 retry 정책이다. 실제 분석의 hash·문맥·typed tool route와도 비교한다. 일치 결과는 **선언의 일관성**이며 실제 인자·주체·호출·강제·현재 만료/철회/누적 사용을 검증한 결과가 아니다. 주체 또는 실제 문맥이 빠지면 unresolved로 남는다. 요구 정책과 불일치가 함께 있을 때만 정책 우회 후보를 만들고, 정책이 없으면 구체적 진단으로 남긴다. HITL configured 판정은 별개이며 선언을 verified_snapshot/observed_call로 승격하지 않는다. 검증 수집기는 구현하지 않았다.

Focused acceptance는 동일/변경된 인자·tool·agent·operation·주체·workflow·문맥·논리 작업·정책, 만료 경계, denial, 재시도/횟수 및 legacy strict decode를 포함한다. 선언 시간 비교는 실제 현재 freshness 증명이 아니다. 공유 전체 테스트와 독립 검증은 별도 통합 증거로 기록한다.

공유 tool의 여러 agent route 중 attempt가 지정한 tool+agent에만 비교를 연결한다. 다른 route로 같은 attempt를 복제하지 않는다. 존재하지 않는 route는 unresolved이며, 미지원 agent/tool 버전에서는 match를 생성하지 않는다. binding의 retry 선언은 해당 tool의 더 엄격한 선언 정책을 덮어쓰지 못한다. 이 경계의 추가 red/green 증거는 `approval-route-review-red.log`와 후속 acceptance 결과에 남긴다.

## R75–R79 및 R83: unchanged branch와 completion 보존

여섯 소유 리뷰 그룹을 `review-r75-r79-r83-red.log`에서 재현했다. R75는 fork의 기존 clone graph에서 **수정되지 않은 allocation state도** 등록하여 한 분기의 write가 모든 분기의 상태를 대체하지 않게 한다. 따라서 이전 R59의 modified-only table 설명은 이 후보부터 확장된다. allocation은 기존 4,096 effect 작업 한도 안에서 생성되며 별도 무제한 탐색을 추가하지 않는다. lexical value와 allocation state join은 같은 memo를 재사용한다. 중첩 공유 객체/128MB 기존 회귀가 중복 join으로 인한 조기 budget 소진을 검출했고 memo 공유로 수정했다.

R76은 원래 argument/suffix 객체 참조를 먼저 현재 heap으로 갱신한 뒤 bounded metadata summary로 축약한다. R77은 data/absent 쓰기가 가능한 descriptor 대안에서만 unknown write의 출처·definedness를 getter 결과와 합친다. 확정 getter-only는 쓰기 가능한 data property로 바꾸지 않는다.

R78은 함수 completion의 최종 heap으로 객체 반환 참조를 갱신하며 primitive 반환 snapshot은 유지한다. R79는 try/catch의 pending return과 finalizer return을 분리한다. unconditional return/throw인 finally는 앞 pending return을 대체하고, fallthrough 가능 finally는 앞 대안을 보존한다. nested finally, partial return, return/throw 혼합 종료 및 앞 분기의 별도 return을 합성 회귀로 검사한다. 완전한 ECMAScript 예외/경로 실행을 약속하는 것은 아니며 기존 unsupported·budget 진단은 남는다.

R83의 retry 정책 비교는 방향성이 있다. tool이 same-argument 재사용을 허용해도 fresh every-attempt binding은 더 엄격하므로 첫 사용에 부합한다. 반대로 every-attempt 요구에 reusable binding을 적용하거나, every-attempt binding 자체를 두 번 사용하는 것은 mismatch이다. 이 결론 역시 선언 수준이다. 0/127/128/129 argument 경계, alias 해제, secret→public overwrite, nested object 반환, public/definedness 대조를 포함한다. 통합 전체 verify 및 최신 성능 결과는 별도 증거이다.

## R84–R86 및 R90: descendant refresh와 completion별 heap

네 리뷰 그룹은 `review-r84-r86-r90-red.log`에서 실패를 재현했다. R84는 retained container의 root뿐 아니라 properties/elements/unknown writes의 descendant allocation도 현재 상태로 갱신한다. memo로 공유 참조·cycle을 처리하며 한 refresh는 512개 값/깊이 32로 제한한다. 한계에는 current allocation과 이미 관찰한 같은-Code facts를 한 번만 요약하고 `code_log_heap_refresh_limit` 및 metadata-widened 진단을 남긴다. 한계에서 관련 없는 같은-Code 후보가 포함될 수 있으며 정확한 Guard/전달 범위는 증명하지 않는다. 정상 경로에는 이 fallback을 적용하지 않는다.

R85의 반환은 값과 private environment/heap snapshot을 가진 내부 ReturnCompletion이다. If의 종료된 분기를 계속 실행하는 환경에 섞지 않으며, caller 쪽 가능한 write는 별도로 합친다. 함수 종료 때 하나의 마지막 heap으로 모든 과거 반환을 다시 덮어쓰지 않는다. enclosing finally는 자신이 둘러싼 pending completion 각각에 적용하고, abrupt completion이면 앞 반환을 대체한다. try/catch의 닫힌 lexical map은 finally 진입 전에 제거하되 allocation state는 유지한다. 이 lexical-shadow 형제 사례는 중간 후보에서 별도 red(`review-r85-lexical-red.log`)로 검출했다.

ReturnCompletion은 최대 64개이다. 초과분은 마지막 값/heap 요약에 합치고 `code_log_return_completion_limit`을 낸다. 63/64/65개 prefix 뒤 sensitive return과 public 변형으로 알려진 출처의 보존을 검사했다. 기존 4,096 effect 작업·호출/AST 깊이 제한은 유지한다. loop·switch·임의 예외의 모든 실행 경로를 완전히 해석한다는 뜻은 아니며 기존 gap은 남는다. R86은 setter-only/absent 대안에서 가능한 ordinary unknown write를 undefined read와 합치고, 확정 setter-only에는 해당 data write를 만들지 않는다.

R90은 generator 호출 시 parameter default 효과와 generator body 실행을 구분한다. Node24에서 직접 작성한 최소 합성 코드의 `default → created` 순서와 body 미실행을 확인했다(`review-r90-generator-creation-runtime.json`). 업로드/공개 workflow는 실행하지 않았다. generator 생성은 body를 해석하지 않고 deferred 진단을 남긴다. `.next/.return/.throw`, array/call spread, for-of의 resumption은 지원하지 않는 효과로 명시하며 이미 알려진 argument/default/captured 후보를 보존한다. 그 반환 요약은 실제 yield나 body log가 관측되었다는 주장이 아니며, 불명 resumption에서 같은 환경의 후보가 더 포함될 수 있다.

최종 isolated overlay compile·ESLint와 125개 focused 테스트가 통과했다(`review-r84-r86-r90-green5.log`). nested wrapper/alias/cycle, 512 초과 refresh, completion overflow, public overwrite, conditional finally/throw, lexical shadow, generator 생성/default/resumption을 포함한다. 공유 전체 verify·독립 replay·최신 성능은 별도 통합 증거이며 이전 성능 수치를 재사용하지 않는다.

## R92–R96: abrupt completion과 retained reference 일관성

`review-r92-r96-red.log`는 새 합성 회귀를 immutable B10의 실제 dist에 연결하여 다섯 그룹을 재현한 기록이다. frozen B10 파일은 수정하지 않았다. R92의 내부 completion은 return뿐 아니라 throw/break/continue의 kind·값·heap snapshot을 보존한다. 각각 최대 64개(전체 최대 256개)이며 같은 kind의 초과분만 마지막 값/heap 요약에 합친다. throw의 63/64/65 prefix 뒤 알려진 source, catch가 public으로 지우는 대조, nested finally/override, break/continue-finally를 검사한다. catch는 처리한 throw를 소비하고 finally는 pending completion마다 적용된다. loop/switch는 자신의 control completion을 소비하며 기존 bounded summary/gap을 유지한다.

지원 helper에서 발견한 explicit throw도 captured binding·allocation state를 caller scope로 옮겨 가능한 caller completion으로 전달한다. callee의 내부 lexical scope를 caller에 그대로 붙이지 않는다. 이 처리는 known throw 경로의 보존이며 임의 호출의 예외·fallthrough·스케줄링을 완전히 결정하는 실행기가 아니다. 공개 `throws` 배열은 기존 reached-candidate 계약을 유지하며 escaping exception만의 목록으로 새로 주장하지 않는다.

R93은 computed-key 평가와 RHS 효과 뒤, 그리고 setter 효과 뒤에 retained assignment receiver를 갱신한다. compound assignment의 먼저 읽은 scalar는 snapshot으로 유지한다. R94는 미확정 object-literal key 때문에 앞 property 참조를 지우지 않고 key/value 후보를 unknown-write 영역에 보존한다. spread도 이 참조를 전달한다. 미확정 정의가 앞 accessor를 data property로 대체할 가능성은 descriptor 대안으로 남기며, 나중의 확정 accessor 정의는 그 대안을 제거한다. 완전한 local reference map과 unknown-write 후보가 있는 값은 오래된 construction-time aggregate를 다시 합쳐 public overwrite 이전의 secret을 되살리지 않는다. 외부·불완전 shape의 원본 후보는 계속 보존한다.

R95의 array element/rest declaration·assignment·parameter pattern은 generator를 소비할 때 known argument/default/captured 후보와 resumption gap을 유지한다. R96은 generator의 next/return/throw 후보와 같은 receiver에 존재하는 ordinary method 대안을 함께 처리한다. generator body의 dormant log는 생성 시 실행 효과가 되지 않으며, 지원 ordinary method의 구체적 log 효과도 generator 대안 때문에 삭제하지 않는다. 추가 대조는 alias·cycle·nested receiver·key effect·primitive snapshot·public overwrite를 포함한다. 공유 전체 verify, 독립 replay 및 최신 성능 검증은 별도 통합 증거이다.
