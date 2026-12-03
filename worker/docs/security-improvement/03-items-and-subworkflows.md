# 03. n8n item·분기·Merge·서브워크플로 추적

## 현재 기반과 해결할 문제

현재 `AbstractValue`에는 origins/fields/valueId/guards와 representativeElement/projectionAlternatives가 있다. Merge append·chooseBranch를 부분 지원하고 combineByPosition은 필드 후보를 보존하되 Guard를 해제한다. 서브워크플로는 제공된 정의를 해시로 묶어 분석하지만 인자/반환 연결은 `subworkflow_argument_and_return_flow_unresolved`다. [현재 값 흐름 계약](../value-flow.md), [현재 하위 정의 탐색](../../src/assessment/assessment-subworkflows.ts).

문제는 노드 A의 필드 `id`와 노드 B의 필드 `id`가 같아 보여도 **어느 item·분기·호출에서 나온 값인지 다를 수 있다는 것**이다. 문자열 경로가 같다는 이유로 숫자 Guard나 승인을 공유하면 미탐이 된다. 모든 item을 합치기만 하면 정상 검증도 잃어 오탐·판단 유보가 늘어난다.

공식 n8n은 item마다 선행 item과의 연결 정보를 가지고, 분할·재정렬·합성 때 관계가 달라질 수 있다고 설명한다. 이 관계를 정적 기호로 모델링한다. 실제 item 데이터를 수집하는 설계가 아니다. [공식 item linking](https://docs.n8n.io/build/work-with-data/reference-data/link-data-items/how-items-link-through-workflows.md).

## A. item 관계와 값 identity

내부 `ItemContext` 제안:

```ts
type ItemContext = {
  contextId: string;
  selector: "current" | "first" | "all" | "index" | "paired" | "unknown";
  index?: number; // 검증된 정적 index만
  nodeKey: string;
  inputPort: number;
  outputPort: number;
  runContext: string; // 반복 실행 차수의 기호; 실측 번호 아님
  callContext: string;
  relation:
    "one_to_one" | "filtered" | "many_to_one" | "one_to_many" | "unknown";
  parentContextRefs: string[];
  cardinality: "zero" | "one" | "many" | "unknown";
};
```

itemContext는 값에 부가되는 내부 근거다. 기존 `valueId`를 단순 노드명에서 계산하지 않는다. 같은 origin이어도 selector/분기/호출/revision이 다르면 다른 proof 대상이다. 반대로 순수 rename/projection은 출처 관계를 유지할 수 있으나 정확한 identity 동등성은 변환 계약으로만 인정한다.

| 참조                   | 모델                                 | 안전 근거로 추정하지 않을 것         |
| ---------------------- | ------------------------------------ | ------------------------------------ |
| `$json.f`              | 현재 실행 item의 필드                | 앞선 node의 first item과 같다고 간주 |
| `$input.first()`       | 입력 collection의 첫 item            | 현재 item/모든 item과 같다고 간주    |
| `$input.all()`         | 전체 collection의 기호 + 원소 요약   | 첫 item만 보고 나머지 민감도 제거    |
| `$('X').item`          | 현재 item에서 X까지의 paired lineage | lineage가 모호할 때 index0으로 대체  |
| `$('X').first()/all()` | X의 collection을 명시적으로 선택     | 현재 경로의 IF를 자동 상속           |
| Code `pairedItem`      | 검토된 literal index/input mapping만 | 임의 동적 mapping의 정확성           |
| AI sub-node 표현식     | 노드/버전별 first-item 계약          | 일반 root-node처럼 item마다 평가     |

sub-node의 first-item 동작은 공식 문서에 명시돼 있다. 모든 커뮤니티 node에 확대하지 않고 개별 프로필에 반영한다. [공식 sub-node 예](https://docs.n8n.io/integrations/builtin/cluster-nodes/sub-nodes/n8n-nodes-langchain.embeddingsawsbedrock/).

불명확한 pairing은 origin/민감도는 합쳐 보존하고 `item_lineage_unresolved`를 남긴다. 매핑 실패가 실제 runtime error인지도 지원 의미가 확인될 때만 주장한다. unknown을 가짜 first item으로 치환하지 않는다.

## B. 분기와 Guard 전달

`PathState={valueFacts,itemContext,predicates,completion}`를 제한된 대안 목록으로 유지한다. predicate는 지원된 동일값 타입 검사·리터럴 비교만 처리하며 임의 표현식의 참/거짓을 실행하지 않는다.

1. IF/Switch/filter 통과 edge에만 해당 Guard를 추가한다. 값 변경 시 revision을 증가시킨다.
2. 단순 projection은 해당 필드 proof만 옮긴다. 다른 필드, 집계 결과, 별도 원본 참조에는 옮기지 않는다.
3. 여러 경로가 sink로 들어오면 각 대안별로 검토한다. 경고 억제에는 모든 가능한 relevant 대안의 proof가 필요하다. 알려진 위험 대안이 하나라도 있으면 후보를 유지한다.
4. 서로 모순인 지원 predicate는 불가능 경로로 제거할 수 있으나, 이해하지 못한 조건은 제거 근거가 아니다. 전체 그래프 도달 가능성만으로 실행 순서·입력 존재를 확정하지 않는다.
5. error/continue 경로, `alwaysOutputData`, `executeOnce`, retry, loop run은 별도 execution context를 만든다. 엄격히 지원하지 않는 옵션이면 기존 Guard를 확정하지 않고 gap을 남긴다.

분기 대안 한도를 넘으면 출처/효과의 합집합, Guard의 교집합으로 widen한다. 공백에는 영향을 받는 sink를 기록한다. 순환은 유한 fixpoint/widening으로 끝내고 끝나지 않은 경로를 안전으로 처리하지 않는다.

## C. Merge의 모드별 전이

최신 공식 문서는 모드, 충돌 처리, matching 옵션을 구분한다. 문서가 지원하는 전체 기능을 현재 엔진이 지원한다고 선언하지 않는다. 각 노드 버전의 소스와 합성 의미 fixture를 확인한 모드만 등록한다. [공식 Merge](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.merge).

| 모드                | 값/관계 전이                                                                                    | Guard 처리                                                                |
| ------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| append              | 각 input의 item 대안을 순서별 collection 구간으로 이어 붙임; 입력별 provenance 유지             | 해당 item 대안의 proof만 유지; 입력 전체 공통 Guard로 승격 금지           |
| choose branch       | 선택 input의 값 유지, 대기 조건과 데이터 origin 분리                                            | 선택 input proof만; 다른 input이 검증됐다는 이유로 상속 금지              |
| combine by position | 두 입력의 같은 index 관계를 기호화; 길이·누락·순서·충돌 옵션 반영                               | 선택된 최종 필드 출처가 확정될 때만 그 proof 유지, 나머지는 partial       |
| matching fields     | join key의 equality와 출처를 분리. duplicate/multiple match·null·형변환·미매칭·output type 기록 | key equality가 전체 row 동일성을 뜻하지 않음. 다른 필드의 Guard 전달 금지 |
| all combinations    | 두 입력의 관계 곱을 기호화, 실제 무제한 조합 열거 금지                                          | 결합 결과의 각 필드 proof를 해당 입력 identity에만 연결                   |
| SQL Query           | 별도 AlaSQL 의미 프로필 필요                                                                    | PostgreSQL parser/Guard를 그대로 재사용하지 않음; 초기는 explicit gap     |

충돌 옵션을 모르면 어느 입력 필드가 남는지 알 수 없으므로 가능한 양쪽 값을 보존한다. default 충돌 방향은 검토 버전에만 적용한다. unknown length를 같은 길이로 추정하거나 `id` equality를 사용자 소유권 검증으로 해석하지 않는다.

우선 구현은 현재 append/chooseBranch의 item 정밀화 → combineByPosition → matching fields 순서다. matching fields의 모든 옵션을 한 번에 지원하지 않고 exact equality·고정 키·지원 clash mode부터 시작한다. legacy workflow execution order는 별도 계약으로 분리한다.

## D. 하위 workflow 인자·반환·효과

현재 해시 결합 입력 bundle, child8/depth3, URL/파일 자동 fetch 금지, 재귀 cycle 진단을 유지한다. 새로운 `CallSummary`는 다음 정보를 가진다.

```ts
type CallSummary = {
  callerAnalysisKey: string;
  callsiteNodeKey: string;
  childInputSha256: string;
  contextKey: string;
  mode: "all_items" | "each_item" | "unknown";
  waitsForCompletion: boolean | "unknown";
  inputBindings: BindingFact[];
  returnFacts: ValueFacts[];
  effects: EffectSummary[];
  gaps: string[];
};
```

**분석 순서**

1. 정적 target과 제공된 자식 정의를 현재 계약대로 대응시킨다. workflow ID만으로 같은 내용을 가정하지 않는다.
2. caller의 resource mapper에서 인자별 expression을 현재 item/call context로 해석한다. 누락/null/default/형변환은 버전별 계약대로 모델링하고 schema의 숫자 타입 선언만으로 strict numeric proof를 부여하지 않는다.
3. 자식 trigger의 입력 mode와 대응시킨다. 전달하지 않은 부모 필드를 자식에게 자동 제공하지 않는다.
4. 자식의 local value/Guard identity를 호출 문맥으로 namespace한다. 실제 동일 값이라는 매핑이 증명될 때만 부모 proof를 제한적으로 전달한다. 부모 policy/credential/approval을 모든 child node에 복사하지 않는다.
5. 자식의 위험 효과와 반환값을 따로 분석한다. 반환값을 읽지 않는 부모에서도 자식 로그/전송 효과는 보고한다.
6. wait=true일 때만 지원된 종료/반환 계약에 따라 부모 output과 연결한다. 여러 terminal branch가 있으면 실행 의미를 확인해 합치거나 unresolved로 둔다. wait=false는 자식 효과 후보를 보존하되 child final return을 부모 즉시 output으로 사용하지 않는다.
7. 같은 자식을 서로 다른 인자로 호출한 결과는 다른 contextKey로 저장한다. context 한도를 넘으면 보수적 summary와 gap을 사용한다.

공식 문서가 all-items/each-item, wait 옵션과 부모→trigger→반환 구조를 설명한다. 고정 소스의 resource mapper는 1.4 이전/이후 변환 설정 차이를 드러낸다. 따라서 “타입이 같으니 모든 버전에 적용”하지 않는다. [공식 Execute Sub-workflow](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.executeworkflow.md), [고정 소스](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/ExecuteWorkflow/ExecuteWorkflow/ExecuteWorkflow.node.ts).

새 evidence-enriched 평가에서 자식 정의를 추가하면 입력 조건이 달라진다. 기존 Phase 0 U를 원본 JSON만으로 해소했다고 보고하지 않는다. 기존 root-only 결과, 동일 root+검증된 child bundle 결과를 각각 보존한다. AI workflow tool도 같은 CallSummary를 사용할 수 있도록 두되, tool의 모델 인자는 [04](04-ai-and-execution-effects.md)의 generated-value 근거를 받는다.

## E. 구현 위치·검증 명세

`value-flow.ts`의 AbstractValue/guardKey/join과 `node-catalog.ts`를 확장하고, item·path/proof 유틸은 별도 모듈로 둔다. `assessment-subworkflows.ts`는 정의 해석과 호출 binding을 분리한다. `assessment-engine.ts`는 child가 독립 file report만 내는 현재 구조에 summary 연결을 추가한다. 공개 스키마 변경은 버전·decoder·report formatter를 함께 갱신한다.

| ID  | 검증 요구군                                      | 필수 결과                                    |
| --- | ------------------------------------------------ | -------------------------------------------- |
| F01 | item0은 검증, item1은 위험                       | item0 Guard로 item1 warning 억제0            |
| F02 | first/current/all/paired와 정적 index            | selector 구분, 모호하면 출처 보존+gap        |
| F03 | 순서 변경·filter·새 item·pairedItem              | 실제 지원 관계만 증명, 첫 item 대체0         |
| F04 | IF true/false·Switch fallback·직접 원본 재참조   | 경로별 proof, 우회 정탐 유지                 |
| F05 | Merge append·choose branch                       | 다른 input의 Guard 전염0                     |
| F06 | position join의 다른 길이·field clash            | 최종 필드 origin에만 proof, 불명은 partial   |
| F07 | matching duplicate·unmatched·coercion            | row identity/권한으로 equality 과장0         |
| F08 | loop/run index·legacy order·alwaysOutputData     | 미지원 실행 의미가 안전으로 바뀌지 않음      |
| F09 | 같은 child를 공개/민감 인자로 두 번 호출         | context별 효과·반환 분리                     |
| F10 | all-items/each-item·mapper 누락/null/변환        | 해당 버전의 입력 계약, 타입 선언만으로 방어0 |
| F11 | wait=false·여러 terminal·child return 미사용     | 가짜 반환 연결0, 자식 효과 보존              |
| F12 | 누락/동적/재귀 child·depth/children/context 한도 | 기존 출처+구체적 gap, child 자동 fetch0      |
| F13 | 노드 이름/배열 순서 변경·무해 projection 추가    | 의미 동등한 결과, proof가 바뀌면 사유 명시   |
| F14 | source·sink 미지원 버전                          | 지원 범위를 넘는 soundness 주장0             |

이14개는 검증 요구군이다. 새 노드/모드별 지원 확정 전 공식 **고정 버전 소스**와 합성 conformance fixture를 작성해야 한다. 이번에는 그 실행을 하지 않았다. 범위 개선은 원인별 gap 발생 수 외에 “미확인인 위험 sink 의무 수”로 측정하여 카드 통합 효과와 구분한다.
