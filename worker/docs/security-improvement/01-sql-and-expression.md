# 01. SQL Guard와 상수·표현식 의미

## 현재 구현과 해결 범위

`sql-semantics.ts`의 `sqlQueryFacts`, `inspectSqlOperation`, `hasSqlNumericGuard`를 기본/확장 SQL 규칙이 공유한다. `parameter-template.ts`는 ValueFlow와 명령 규칙에도 사용된다. 별도 SELECT/IF 정규식 판단을 제거했고, 공개 고정 명령1건·통제 숫자 Guard1건의 오탐을 줄였다. [현재 구현 계약](../sql-common-semantics.md).

이 1차 구현을 유지하면서 해결할 것은 ① 어떤 필드가 어떤 언어인지의 일관성, ② 방어가 인정되거나 거부된 이유, ③ 정규식 template 분할의 한계, ④ SQL과 유사하지만 다른 `tq` 언어다. SQL 공통 모듈이 이미 있다는 사실을 무시하고 새 SQL 엔진을 만들지 않는다.

## A. 필드 문법과 상수 판정

새 `field-semantics.ts`를 기존 카탈로그 옆에 둔다. 키는 `(node.type, typeVersion, operation/resource, parameterPointer)`다. 값은 `language`, `expressionMode`, `role`, `support`, `sourceRef`, `fixtureIds`다.

| 필드 종류         | 해석 모드                                    | 지원하지 않을 때                                           |
| ----------------- | -------------------------------------------- | ---------------------------------------------------------- |
| 일반 n8n 파라미터 | 현재 `=` 접두사 계약, 지원 template          | 본문에 `{{`가 있다는 이유만으로 프로그램으로 승격하지 않음 |
| 검토된 SQL query  | 해당 노드의 별도 template 계약 + SQL dialect | 문자열만으로 PostgreSQL/MySQL 구문을 추정하지 않음         |
| Code body         | JavaScript/Python AST 전용                   | n8n template 재분석 금지                                   |
| JSON/raw body     | 노드 버전별 JSON·표현식 계약                 | JSON처럼 보이는 텍스트만으로 의미 확정 금지                |
| command           | 해당 노드의 template 계약 + 실행 capability  | 상수여도 명령 실행 관측 유지                               |
| gviz `tq`         | URL 전달 표현식 + Google query language      | 일반 SQL sanitizer·parameter 계약 재사용 금지              |

제안 API는 `resolveParameterFacts(node, pointer, value, flow)`다. 결과는 `syntax`, `holes`, `resolution`, `constancy`, `value`, `gaps`를 분리한다. 문자열이 모두 알려진 상수일 때만 상수 접기를 하고, 원문·상수 내용은 내부에만 둔다. 값의 민감도는 별도라 고정 비밀번호를 공개 상수로 낮추지 않는다. 이미 해석한 문자열의 `{{...}}`를 재평가하지 않는다.

현재 template 분할은 정규식 기반이다. 확장 시 n8n의 **고정 버전 파서 의미를 대조한** scanner를 어댑터 뒤에 둔다. 문자열·escape·주석·중첩 괄호·template literal을 구분하며, `}}`가 문자열 내부에 있는 경우를 다룬다. JavaScript regex literal이나 문법이 모호하면 억지로 상수로 만들지 않고 `expression_boundary_unresolved`와 원래 가능한 입력 출처를 보존한다. 전체 n8n 파서와의 동등성을 확보하기 전에는 “완전 호환”이라고 하지 않는다. 임의 코드 평가·모듈 import 실행은 없다.

분할기 교체는 SQL 소비자부터 shadow 비교한다. 이전/새 parser 차이를 정상·위험·미확인으로 검토한 뒤 적용하고, Python NLP의 template literal 추출은 TS에서 제공하는 동일 span map을 소비한다. Code AST 구문은 이 분할기를 통하지 않는다.

## B. 방어 판정 계약

`evaluateSqlProtection(facts, hole, context)`의 결과를 다음처럼 구조화한다. 이름은 제안이다.

```ts
type ProtectionDecision = {
  result: "proven_for_context" | "not_proven" | "unsupported";
  mechanism?: "bound_value" | "strict_numeric_guard" | "constant";
  valueIdentity: ValueIdentity;
  sinkContext: "scalar" | "identifier" | "structure" | "quoted" | "unknown";
  evidenceRefs: string[];
  reasonCodes: string[];
};
```

숫자 Guard는 **검토된 단일 statement·지원 scalar 비교 위치·같은 값·통과 경로**에서만 인정한다. 정적 숫자 타입/표현 의미가 지원되지 않는 값, 문자열 강제변환, NaN/Infinity 가능성 등은 검토 fixture 없이 방어 범위를 넓히지 않는다. `Number(x)`나 `parseInt(x)` 호출 존재만으로 공통 Guard를 만들지 않는다. parser가 query를 받아들였다는 사실도 취약점 방어는 아니다.

`bound_value`는 query placeholder와 실제 driver/node의 parameter mapping·mode가 맞는 경우에 한한다. identifier/order/전체 query를 value binding으로 보호했다고 주장하지 않는다. node가 지원하는 SQL dialect·binding 의미가 확인되지 않으면 보류한다.

Guard는 `(valueId, revision, itemContext, callContext)`와 해당 분기 조건에 결합한다. 이 identity 확장은 D5 이후 적용하며, 그 전에는 현재 보수적 프로필을 유지한다. 모든 가능한 relevant 경로에 방어가 성립할 때만 목표 warning을 억제한다. 위험 가능 경로 하나라도 남으면 후보를 유지하고, 경로 가능성 자체가 미확인이면 공백을 함께 표시한다.

기본/확장 규칙은 동일 `ProtectionDecision`에서 신호를 만든다. 표현문구·분석 상세 차이는 허용하지만 같은 hole을 한쪽에서 “보호됨”, 다른 쪽에서 “보호되지 않음”으로 해석하지 못하도록 불변식 테스트를 둔다. 캐시는 같은 분석 세션·프로필·문맥의 사실에만 적용하며 재해석으로 resolve budget을 중복 소모하지 않는다.

거부 이유 예: `guard_value_mismatch`, `guard_path_bypass`, `guard_value_changed`, `guard_item_unresolved`, `sql_context_unsupported`. 공개 결과에는 원문 Guard 리터럴 대신 고정 코드와 마스킹된 위치를 보여 준다.

## C. `tq` 미탐의 별도 해결

Phase 0 `real-ai-query-language`는 일반 SQL DB 호출과 다른 언어다. Google 공식 문서는 `tq`가 URL로 전달하는 query이며 SQL과 유사하지만 다른 문법임을 설명한다. URL encoding 요구를 query 구조 방어로 해석하지 않는다. [공식 명세](https://developers.google.com/chart/interactive/docs/querylanguage).

1. 검토된 HTTP 노드에서 고정 Google Visualization endpoint 또는 별도 신뢰된 sink 선언과 `tq` parameter를 식별한다. 단순히 파라미터 이름이 `tq`인 임의 URL까지 확정하지 않는다.
2. 파라미터 객체 방식과 정적 URL 문자열 방식을 구분한다. URL parsing/percent decoding은 전달 레이어에서 정확히 한 번 적용하며 동적 fragment는 그대로 추적한다. encoding을 보안 제거로 취급하지 않는다.
3. 최소 언어 모델은 query 전체/열 식별자/구조/숫자·날짜·문자열 리터럴 위치다. 검토되지 않은 문법은 `query_language_context_unresolved`를 남긴다.
4. 원본 외부값·모델 생성값이 query 구조나 인용문 안에 직접 보간되면 `query_language_input_candidate`를 만든다. 같은 값 출처와 변환을 보여 준다.
5. 상수 query, 지원된 숫자 직렬화, 정확한 고정 날짜 포맷, 검토된 유한 열거값의 해당 위치만 방어 대상으로 고려한다. 일반 replace/encoding/“안전한 SQL을 생성” prompt는 방어가 아니다.

권한·시트 공개 여부·실제 query 실행은 별도 환경 근거다. `tq` 후보를 DB SQL injection 성공으로 표현하지 않는다.

## D. 구현·회귀 명세

현재 변경 대상은 `parameter-template.ts`, `sql-semantics.ts`, 두 SQL rule 소비자다. `field-semantics.ts`, query-language 규칙은 새 파일 제안이다. 지원 확장마다 프로필 버전을 올리고 변경 전후를 같은 엔진으로 비교한다.

| ID  | 검증할 쌍/조건                                         | 필수 결과                                               |
| --- | ------------------------------------------------------ | ------------------------------------------------------- |
| S01 | 같은 값 엄격 Guard / 다른 필드 검사                    | 전자만 보호, 후자 위험 유지                             |
| S02 | 통과 분기 / false·우회·오류 분기                       | 우회에 Guard 상속 금지                                  |
| S03 | 검사값 그대로 / 재대입·원본 직접 참조                  | 변경/직접 참조는 별도 identity                          |
| S04 | scalar / identifier·quoted·comment·multi-statement     | 지원 scalar 밖 숫자 면제 금지                           |
| S05 | 실제 bound value / 동적 query 구조·mapping 불명        | 후자 candidate/gap 보존                                 |
| S06 | 상수 query·명령 / 상수 비밀 문자열                     | dynamic warning 감소와 secret/capability 보존 동시 확인 |
| S07 | marker 없는 literal / 노드별 SQL template              | 필드 계약대로 분류, 임의 재평가 금지                    |
| S08 | 문자열 안 delimiter·nested object·escape / 불완전 경계 | 파서 대조 결과 또는 명시적 unknown                      |
| S09 | dollar quote·nested comment·backslash                  | 모든 hole 보존, 부적절한 Guard 면제0                    |
| S10 | 많은 상수 hole 뒤 Guard / 노드 배열 순서 변경          | 예산 중복 없음, 정합한 결과                             |
| S11 | `tq` 외부 보간 / 고정 query·검토된 날짜                | 위험 후보/정상 반례 구분                                |
| S12 | URL encoding만 / 유한 허용값 생성                      | encoding은 query 방어 아님                              |
| S13 | 모델이 query 구조 생성 / 모델값 없는 상수              | 전자 후보 유지; LLM 존재 자체는 취약점 아님             |
| S14 | future node version·동적 endpoint·parser limit         | partial/gap, 안전 판정 금지                             |

S01–S10에는 기존33개 테스트를 재사용하고 필요한 경계만 추가한다. 이 표는 14개 **검증 요구군**이며 실행된14개 테스트가 아니다. D4 완료는 기존 TP/TN 보존, 기본/확장 방어 모순0, `tq`의 고정 FN과 대응 반례를 별도로 확인한 상태다.
