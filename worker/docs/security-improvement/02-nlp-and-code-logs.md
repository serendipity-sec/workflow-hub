# 02. NLP 필드 문맥, Code 출처 보존, 전체 객체 로그

## 현재 상태와 우선순위

현재 NLP는 모든 비어 있지 않은 필드를 같은 방식으로 검사하지 않는다. `nativeNlpScope`가 metadata/program/prose/data/template/json을 나누고, Python helper는 format recognizer와 PERSON/LOCATION NER를 분리한다. 고정 버전은 Presidio2.2.366·spaCy3.8.18·영어 small 모델3.8.0이다. **이미 있는 문맥 분류를 정확한 노드 schema 기반으로 보완**한다. 모델 교체를 먼저 하지 않는다.

남은 FP5개는 HTTP query parameter의 **이름** `lang` 세 곳, setup note의 제품명 Pinecone/Gemini 두 곳이다. 값 `lang`이 들어간 모든 필드가 metadata라는 뜻은 아니다. 같은 문자열이 개인/주소 데이터로 쓰이는 경우를 반드시 보존한다. 고정 라벨(로컬 보관).

로그는 전체 객체 상세 FN1개와 별도 Code 로그 결함6개를 나눠 처리한다. 상세 표현을 고치기 전에 인자·상태·효과가 사라지는 여섯 결함을 고친다. [현재 Code 소스](../../src/workflow/code-log-flow.ts), [리뷰 요약](README.md).

## A. NLP 역할 분류

제안 함수 `classifyFieldRole(node, scalarField, fieldSemantics)`는 `{role, certainty, schemaRef, literalSegments, gaps}`를 반환한다. schemaRef는 검토된 node 버전·operation·경로를 가리킨다. 업로드한 주석에 “이건 metadata”라고 써도 역할을 바꾸지 않는다.

| 역할                | 예                                                               | 검사 정책                                                       |
| ------------------- | ---------------------------------------------------------------- | --------------------------------------------------------------- |
| `schema_key`        | 검토된 HTTP `queryParameters.parameters[].name`, header/body key | 일반 이름 NER 제외; secret/이메일·전화 등 format 검사는 유지    |
| `enum_or_selector`  | 지원 operation/resource·언어 enum                                | schema에 실제로 속하는 값만 이름 NER 제외                       |
| `data_value`        | 같은 배열의 `.value`, Set 값, pinData, 실제 이름·주소            | PERSON/LOCATION 및 format 검사; 제품 단어 전역 제외 없음        |
| `instruction_prose` | 검토된 Sticky Note/setup 설명                                    | NER 유지, 좁은 기술 문맥의 span만 비개인정보 판정 가능          |
| `program_literal`   | Code/표현식 안 문자열 리터럴                                     | 실행 없이 AST literal 추출, 지원하는 literal만 검사; 나머지 gap |
| `template_text`     | prompt/본문의 literal 구간                                       | 공통 분할기의 span map 사용, 보간된 runtime 값은 ValueFlow 담당 |
| `unknown`           | 커뮤니티 노드/미지원 버전/불명확한 중첩 필드                     | 기존 보수적 검사와 역할 불명 공백 유지                          |

HTTP parameters 안의 `.name`은 JSON 문법상 값이어도 역할상 key다. 반대로 arbitrary data 안의 `name` 속성은 개인정보일 수 있다. 단순 suffix `name` 일괄 제외는 하지 않는다. 동적 parameter 이름도 expression 속 literal/출처를 따로 보존하고 metadata라는 이유로 모든 내용을 버리지 않는다.

schema key에도 실제 사람 이름을 삽입할 수 있으므로 NER 제외가 개인정보 부재의 증명은 아니다. 검토된 역할에서 일반 명칭 NER를 적용하지 않은 범위는 scope에 남긴다. 알려진 데이터 분류·format/secret 후보가 있으면 metadata 역할보다 우선 보존하고, 자유 텍스트인 미확인 key는 보수적 검사 대상으로 둔다.

### 제품명 문맥의 제한

1. 후보 span이 정확한 제품 토큰과 일치하고, 검토된 설명 필드에서 해당 문장/항목이 설치·provider/model 설정을 지시하는지 확인한다.
2. 이름·주소·배송·연락처 등 데이터 문맥이 충돌하면 제외하지 않는다. 문장 수준으로 상충하는 경우 `uncertain`을 유지한다.
3. 주변 링크가 있으면 문자열 구조상 기술 문서/제품 참조라는 보조 근거로만 쓴다. URL을 자동 방문하거나 링크의 주장 자체를 정책으로 신뢰하지 않는다.
4. `candidate_disposition=technical_context`와 결정 규칙 ID를 남긴다. 원시 NER 후보와 최종 유효 후보를 별도 보존하여 단순 표시 숨김과 탐지 판정 변화를 구분한다.
5. 코드·pinData·payload·고객명·주소에는 제품 토큰 제외를 적용하지 않는다. setup note에도 실제 개인정보가 섞일 수 있으므로 note 전체를 제외하지 않는다.

이 규칙이 두 자연 사례에서 충분한 근거를 만들지 못하면 FP를 남기고 후속 문맥 모델 대상으로 둔다. NER 점수 threshold를 전역으로 올려 목표 FP 수에 맞추지 않는다. 역할 규칙의 일반성은 동일 단어·다른 의미의 대응 사례와 새로운 자연 원본에서 검증한다.

### native 결과 계약과 출처 연결

현재 helper는 entity code와 offset을 반환하지만 recognizer·score·문맥 판정 사유를 결과로 전달하지 않는다. 내부 v2 결과에 `recognizerId`, `score`, `role`, `disposition`, `reasonCode`, `spanRef`를 추가하는 것을 제안한다. 점수는 모델 신뢰도 보조값이며 취약점 확률이 아니다. Presidio는 결정 추적과 문맥 보강 기능을 제공하므로 이를 **검토한 고정 설치 버전**에서 adapter로 추출한다. 최신 문서의 기본 동작을 설치 버전에 그대로 가정하지 않는다. [Presidio 공식 문서](https://microsoft.github.io/presidio/analyzer/).

Python의 code point offset과 JS의 UTF-16 index를 명시적으로 변환한다. JSON string을 decode하면 decoded pointer+decoded span과 원본 위치 매핑을 별도로 보존한다. 정확한 매핑이 불가능하면 `span_scope=field`로 표시하고 field 전체를 정확한 entity span인 것처럼 다루지 않는다. chunk overlap·emoji·한글·escape에 대한 중복/위치 회귀가 필요하다.

NER 결과를 바로 모든 같은 이름의 runtime 필드에 붙이지 않는다. `SourceAnnotation`으로 연결하려면 지원 Set/raw JSON/literal 표현식의 **정확한 출력 필드 매핑**이 필요하다. note의 PERSON 후보는 업로드 정의 내용의 PII 후보이지, 자동으로 업무 데이터 흐름의 출처가 아니다. 기존 operator/schema annotation과 detector candidate의 provenance를 분리한다. 공개 보고서에는 원문 span·PII·비밀을 싣지 않는다.

## B. Code 로그6개 결함의 수정 설계

현재 `code-log-flow`는 호출 인자를 `Value[]`로, 객체를 `data`와 `properties`로 별도 유지하고, catch를 try 이전 환경에서 시작한다. 이 경계에서 출처·효과가 누락된다. 일반 JS 인터프리터를 만들지 않고 아래 지원 부분집합을 고친다.

| ID  | 결함                             | 수정 알고리즘                                                                                                                                                                                                                 | 정상 반례·남는 한계                                                                                                      |
| --- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| C01 | spread 인자 위치 손실            | `ArgumentVector={knownPrefix, knownSuffix, unknownTail}`로 정규화. 정확한 bounded 배열 spread만 순서대로 펼침. 길이 모르는 spread 뒤 인자는 가능한 매개변수에 합쳐 전달, 생략값으로 확정 금지                                 | 공개 배열/빈 배열, 민감값이 두 번째 이후 위치, unknown spread 앞뒤. 임의 iterator는 효과 미확인                          |
| C02 | rest parameter 출처 손실         | RestElement에 남은 실제 인자를 배열 summary로 bind. 알려진 index와 전체 원소 민감도를 함께 유지. destructuring/default는 기존 지원 계약 사용                                                                                  | 빈 rest, index 선택, rest 내 shadowing. 미지원 pattern은 인자 출처+gap 유지                                              |
| C03 | property와 aggregate 불일치      | 객체 allocation identity와 branch별 heap 상태를 도입하거나 보수적 alias invalidation으로 연결. 확정된 단일 참조·키만 strong update, 다중/unknown alias는 weak join. 객체 materialize/직렬화 때 필드+unknown write를 다시 집계 | alias를 통한 쓰기, nested object, 공개 덮어쓰기, unknown key, 순환 참조. singleton 증명 없으면 비밀을 지웠다고 단정 금지 |
| C04 | 기존 변수 for-of의 RHS 효과 누락 | iterable RHS를 LHS 형태와 무관하게 먼저 한 번 정적으로 분석. 기존 변수/구조분해/새 선언을 공통 bind 경로로 처리. 본문0회와 반복 요약은 별도                                                                                   | 빈 iterable이어도 RHS 로그 효과 존재, loop shadowing, RHS 안 호출. 실제 반복 횟수 미확인                                 |
| C05 | try 중간 대입→catch 누락         | transfer 결과에 normal/throw completion을 구분. 명시적 throw와 예외 가능 지점의 환경·heap을 bounded join해 catch 입력으로 전달. finally는 정상/예외/return 각 completion에 적용                                               | throw 전후 재대입, catch shadow, 정상 경로, finally 로그. 예외 가능성을 모르면 중간 상태 후보를 보수적으로 보존          |
| C06 | getter/setter 효과 누락          | property descriptor에 data/get/set을 구분. 지원되는 실제 접근/대입 시 getter/setter body를 제한적으로 효과 분석하고 receiver/argument 전달. accessor 정의만으로 실행됐다고 세지 않음                                          | 읽지 않은 getter, setter 대입, 동적 key/prototype/Proxy. 미지원 시 해당 접근 위치에 구체적 effect gap과 알려진 출처 보존 |

heap 요약의 키는 소스 allocation 위치+call context다. 객체가 함수 밖으로 escape하거나 alias 관계가 모호해지면 exact field 정밀도를 낮추되 알려진 민감 출처는 잃지 않는다. branch clone은 환경만 복제하고 mutable heap을 공유해 반대 분기의 값을 덮어쓰지 않도록 copy-on-write 또는 immutable join을 사용한다.

`expr()`는 값과 효과를 함께 반환/누적하는 계약을 유지한다. 식의 결과를 안 쓰더라도 computed key·argument·iterable·getter의 효과는 관찰해야 한다. 예산을 넘긴 helper/accessor에 대해서는 관련 인자·receiver·captured state를 후보에 보존하고 sink에 붙은 gap을 만든다. 미실행 함수 본문의 모든 로그를 전역 정탐으로 올려 오탐을 늘리지 않는다.

C06에서 우선 concrete gap만 만들면 “침묵하는 미지원 제거”는 달성하나 **출처가 연결된 로그 탐지 완료는 아니다**. 지원 subset의 getter/setter에는 실제 정적 로그 후보까지 요구한다. 모든 수정은 Code 출력 분석기 `bounded-code.ts`와 같은 의미를 쓰는지 대조하되, 두 엔진 전면 합병은 별도 작업이다.

## C. 전체 객체 로그 상세

현재 `extended-sinks.ts:data()`는 secret/personal 분류가 있으면 `whole_object_transferred`를 생성하지 않는 분기 구조다. 또한 serialization 후 전체 입력 범위를 표현할 근거가 약할 수 있다. **객체 범위와 민감도는 독립된 축**으로 모델링한다.

제안 내부 `TransferExtent`:

```ts
type TransferExtent = {
  kind: "whole_origin" | "projection" | "aggregate" | "unknown";
  originRefs: string[];
  excludedFields?: string[]; // 내부 전용
  serialized: boolean;
  completeness: "known" | "partial";
};
```

- `$input.first().json`은 첫 item의 전체 객체이지 모든 item이 아니다. `itemContext=first`와 `whole_origin`을 함께 둔다.
- 별칭은 동일 extent를 유지한다. 지원 `JSON.stringify(value, null, indent)`는 serialization 근거를 붙이고 전체 내용 범위를 유지한다. replacer function/array, getter/toJSON/custom 호출이 있으면 별도 projection/unknown 효과 계약 없이는 전체 보존을 확정하지 않는다.
- `{ email: input.email }`은 projection이다. 객체를 만들었다는 이유로 원본 전체로 표시하지 않는다. 알려진 필드 제거도 알 수 없는 나머지 필드를 모두 공개로 만들지 않는다.
- 민감 후보가 있는 전체 객체에서는 secret/PII 근거와 whole-object 근거를 모두 보존한다. 같은 sink/경로의 사용자 카드에서 함께 설명하고 고유 위험은 중복 집계하지 않는다.
- `console.log` 위치, origin, item 범위, 변환, 분기, 민감도 근거, unknown을 보여 준다. 실제 로그 저장소 접근권한·보존기간은 환경 확인 사항이다.

Phase 0 `real-whole-input-log-detail`는 기존 `whole_object_transferred` 명제를 그대로 평가한다. 신규 구현이 다른 내부 extent를 사용해도 기존 의미의 근거를 호환 출력하여 **기존 평가기를 고쳐 성공으로 만들지 않는다**. 원래 있던 generic console 경고와 새 상세 근거를 새 유출2건으로 세지 않는다.

## D. 구현 단계와 수용 시험

D1(Code6건) → D3(전체 객체)로 진행하며, D2(NLP)는 별도 프로필로 분리 평가한다. native contract·Python helper·Node decoder·설명·masking·service disposition을 한 묶음으로 바꾼다. NLP 모델은 첫 단계에서 고정한다.

| ID  | 검증 요구군                                          | 성공 기준                                                             |
| --- | ---------------------------------------------------- | --------------------------------------------------------------------- |
| N01 | 실제 HTTP query/header key와 같은 내용의 data value  | key의 PERSON FP 제거, value의 후보 보존                               |
| N02 | reviewed schema / 유사 경로의 미지원 node            | 미지원에서 임의 NER 제외0                                             |
| N03 | 제품 설정 문장 / 같은 토큰의 사람·장소 문장          | 기술 문맥만 제외, 후보·판정 이유 추적 가능                            |
| N04 | note 안 제품 설명+실제 연락처 혼재                   | span 단위 판단, format/secret 결과 보존                               |
| N05 | Code literal·template literal·escaped JSON           | 정확한 값/범위 또는 명시적 부분 매핑                                  |
| N06 | 한글·영문 혼합·emoji·chunk 경계                      | offset/중복 오류0, 영어 범위 밖 성능 미확인 명시                      |
| N07 | NLP 후보가 있는 note / Set payload                   | note를 runtime taint로 전파하지 않음, payload는 정확한 mapping만 전파 |
| L01 | 첫 input 전체→alias→JSON.stringify→log               | whole-object 근거와 first-item 범위 유지                              |
| L02 | 비밀 필드가 있는 전체 객체 / 공개 한 필드 projection | 민감도+범위 동시 표시, projection을 전체로 오인0                      |
| L03 | replacer/getter/toJSON/unknown helper                | 실행 없이 효과 후보·명시적 gap, completeness 과장0                    |
| L04 | C01–C06 각각의 민감/공개/미지원 대응 사례            | 출처 보존, shadow/상수 오탐 회귀0                                     |
| L05 | 예산 한도·순환 객체·다수 accessor                    | 제한 내 종료, 알려진 출처 소실0, 영향 sink gap                        |

이 ID는 실행된 테스트 수가 아니다. NLP5개 FP 목표와 로그 상세1개 FN 목표는 각각 자연/통제 결과를 나눠 보고한다. 경고 숨김, 서비스 카드 통합, detector 판정 수정, 분석 능력 확장을 서로 다른 변화로 기록한다.
