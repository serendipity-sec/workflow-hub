# 04. AI 도구 인자·승인·권한과 오류·재시도

## 현재 기반과 목적

현재 `ai-flow.ts`는 검토된 AI node/typed port, prompt·document·memory·vector 흐름, tool 연결과 일부 인자 marker를 검사한다. `aiApprovals`는 agent node·tool 목록·required 선언을 받으며 실제 승인 강제를 미확인으로 남긴다. 이 경계를 유지하면서 **어떤 인자가 어떤 권한 있는 작업에 도달하는지**를 더 구체적으로 연결한다. [현재 AI 규칙](../../src/rules/ai-flow.ts), [evidence 계약](../../src/assessment/assessment-evidence.ts).

오류/재시도는 설정 유무만으로 취약하다고 하지 않는다. 민감 데이터·외부 효과·승인 정책·중복 방지 계약이 연결될 때 보안 명제를 만든다. 업무 정책이 없으면 후보/환경 확인까지만 제공한다.

## A. AI 데이터와 효과 모델

세 가지 축을 분리한다.

| 축        | 내용                                                              | 잘못된 추론 방지                                             |
| --------- | ----------------------------------------------------------------- | ------------------------------------------------------------ |
| 입력 영향 | 외부 문서/검색/메모리/tool 응답/사용자 입력이 agent 문맥에 들어감 | 입력이 외부라는 이유만으로 민감 데이터로 분류하지 않음       |
| 기밀성    | 토큰·개인정보·비공개 데이터가 model/tool/로그로 전달됨            | 모델을 쓴다는 이유만으로 전송 위반이라 하지 않음             |
| 실행 권한 | tool의 operation·credential scope·대상·주체                       | credential 참조만으로 관리자 권한을 부여했다고 단정하지 않음 |

`ToolInvocationSummary` 제안 필드: `agentRef`, `toolRef`, `typedConnectionPath`, `argumentFacts`, `destinationFacts`, `effects`, `approvalAssessment`, `capabilityEvidence`, `gaps`. 실제 호출 기록이 없으면 이름과 무관하게 **호출 가능성의 정적 요약**이다.

인자별 `originKind`는 constant/workflow_value/model_generated/unknown이다. `$fromAI()`·지원 placeholder·tool schema에 대해 생성되는 인자 위치를 기록한다. schema가 string/number라고 선언해도 모델값의 내용·업무 권한·escaping이 검증됐다고 판단하지 않는다. JSON output parser도 형식과 보안 방어를 분리한다.

외부 문서→agent→모델 인자의 경로는 간접 영향 후보이며 모델 내부의 정확한 값 흐름 증명이 아니다. 이 경로에 `influence=possible`을 붙이고, 직접 workflow expression의 정적 데이터 전달과 다른 근거로 표현한다. “prompt injection 성공”으로 표시하지 않는다.

### 작업별 효과 adapter

| tool 종류               | 인자→효과 연결                                           | 판정 경계                                                                  |
| ----------------------- | -------------------------------------------------------- | -------------------------------------------------------------------------- |
| HTTP                    | URL·method·header·body·수신처를 분리                     | 고정 body 전송과 동적 URL/SSRF를 구별, redirect/DNS/egress는 환경 근거     |
| SQL                     | query 구조·값 binding·connection 참조                    | [01](01-sql-and-expression.md)의 같은 SQL facts 사용; read/write 권한 별도 |
| Code                    | model 인자에서 Code 입력으로 연결, 지원 AST 효과 summary | sourceCode 생성과 단순 데이터 인자를 구분, sandbox 실효성 미확인           |
| Workflow                | model/workflow 인자→child trigger→효과                   | [03](03-items-and-subworkflows.md)의 CallSummary, 동적 target은 gap        |
| 메일/메시지/데이터 변경 | 수신처·payload·operation·대상 resource                   | 정책상 허용된 전달인지 별도 판정                                           |
| MCP                     | server identity/tool schema/정적 연결까지만              | 원격 description으로 권한을 증명하지 않음, remote tool 자동 호출0          |

우선 HTTP tool과 Workflow tool의 고정 target/지원 인자 mapping부터 구현한다. SQL/Code는 기존 sink engine의 adapter를 재사용하며 지원되지 않는 tool 버전은 후보와 구체적 gap을 낸다.

## B. 승인 적용 범위와 증거 수준

n8n 공식 HITL은 특정 tool 호출을 멈추고 지정된 인자를 사람이 승인/거절하는 구조다. 일반 Wait/IF나 “승인을 받으라”는 prompt를 이 구조와 동등하게 취급하지 않는다. [공식 HITL](https://docs.n8n.io/build/integrate-ai/ai-examples/human-in-the-loop-for-tools.md).

승인 근거의 **상태**와 **적용 범위**를 따로 둔다.

| 근거 상태         | 필요한 입력                                | 주장 가능한 범위                                       |
| ----------------- | ------------------------------------------ | ------------------------------------------------------ |
| missing           | 없음                                       | 적용 여부 미확인                                       |
| declared          | 현재 aiApprovals 또는 사용자 정책          | 승인 필요/구성 주장, 실제 강제 아님                    |
| configured        | 검토된 HITL node/버전·정적 경로·deny 동작  | 정의상 승인 장벽 존재, 실제 승인 주체/운영 강제 미확인 |
| verified_snapshot | 검증된 수집기·정책 출처·버전/시점/인스턴스 | snapshot이 증명하는 운영 설정 범위                     |
| observed_call     | 검증된 특정 호출/인자/결과 영수증          | 해당 호출에서의 관측; 다른 미래 호출로 일반화 금지     |

서명만으로 내용의 진실을 보증하지 않는다. 신뢰 anchor, 수집기 권한/버전, 인스턴스, workflow hash/version, timestamp/expiry, replay 방지의 검증이 필요하다. 사용자가 JSON에 `verified=true`라고 적으면 선언으로만 처리한다. 실제 비밀 credential은 수집하지 않는다.

제안 `ApprovalBinding`은 agent/tool/operation, workflow hash, call context, subject 또는 검토자 조건, 인자 제약 또는 canonical argument binding, 허용 대상, 승인/거절/만료 경로, policy reference를 가진다. 값이나 단순 해시를 공개하지 않고 내부 opaque reference로 연결한다. 정적 unknown 인자를 미리 승인된 literal로 만들지 않는다.

**판정 알고리즘**

1. trusted policy에서 해당 effect가 승인을 요구하는지 결정한다. 정책이 없으면 “승인 정책 미확인”이며 승인 누락 확정 위반으로 만들지 않는다.
2. 모든 관련 호출 경로에서 해당 tool·인자·주체에 맞는 approval binding이 실행 전 적용되는지 검사한다. 연결 graph의 단순 dominator만으로 충분하지 않고 인자 identity와 typed tool 경로도 확인한다.
3. 승인 이후 값 변경, 다른 tool/agent 호출, 하위 workflow 우회, 오류/timeout/deny 후 fallback, retry의 새 인자에는 기존 승인을 자동 재사용하지 않는다.
4. 승인 필요 정책과 **지원된 실제 우회 경로**가 함께 있으면 policy bypass 정적 경로를 보고한다. path나 enforce 정보가 미확인이면 candidate+gap으로 제한한다.
5. 승인은 SQL injection 방어·credential 최소권한·수신처 정책의 대체가 아니다. 서로 다른 판정으로 유지한다.

권한 비교는 `requiredCapabilities`와 `grantedCapabilities`의 부분집합 검사다. 실제 grants를 모르면 과도 권한 확정 대신 환경 확인을 낸다. 권한 초과가 보여도 실제 악용 성공과 구분한다. 업로드 workflow 안의 allowlist/주석은 외부 trusted policy를 덮어쓸 수 없다.

## C. 오류와 재시도 그래프

정상 데이터 graph에 다음을 더한 `ExecutionEffectGraph`를 만든다: success, handled_error, terminal_failure, retry, subcall, detached_subcall, approval_deny/timeout. edge에는 trigger 조건과 알려진 데이터 shape, 호출/시도 문맥, 지원 근거를 붙인다.

`onError`, `retryOnFail`, `maxTries`, `waitBetweenTries`, `alwaysOutputData`, `executeOnce`, workflow execution order, errorWorkflow를 버전별로 읽는다. node의 오류 출력과 전체 workflow의 Error Trigger는 다르다. 지원하지 않는 옵션이나 동적 설정은 graph를 삭제하지 않고 `execution_semantics_unresolved`로 남긴다. [공식 node settings](https://docs.n8n.io/build/understand-workflows/workflow-components/work-with-nodes.md).

Error Trigger의 문서상 payload는 실행/오류/워크플로 정보이며 항상 실패한 노드의 전체 입력을 포함한다는 계약이 아니다. 메시지·stack·커스텀 error 값에 어떤 데이터가 들어갈지는 해당 node/throw 모델로 확인한다. 앞 노드의 모든 secret을 오류 payload에 무조건 붙이지 않는다. 불명확한 provider 오류는 민감 가능성과 unknown을 분리한다. [공식 오류 처리](https://docs.n8n.io/build/flow-logic/handle-errors-gracefully.md).

### 신규 판정 명제

| 명제                       | 필요한 근거                                                                          | 정상 반례/판단 유보                                                               |
| -------------------------- | ------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- |
| 오류 경로 민감 데이터 전달 | 실패 payload/명시적 throw·로그의 민감 출처→로그/외부 전송                            | 마스킹·허용 필드 projection이면 해당 전송 반례; provider payload shape 모르면 gap |
| retry 중복 외부 효과       | 비멱등 effect가 재시도 가능하고 완료 후 응답 실패 등 재실행 가능성 존재              | duplicate 발생 확정이 아니라 후보. 단순 GET/순수 계산은 같은 위험 명제가 아님     |
| 중복 방지 불충분           | 같은 논리 작업에서 key 변경·누락/잘못된 scope가 확인되고 해당 서버 계약상 보호 안 됨 | key 이름 존재만으로 보호 판정 금지, 서버 계약 모르면 미확인                       |
| 승인 거절/오류 우회        | 승인 필요 정책+deny/timeout/error 후 민감 tool 경로                                  | fallback이 읽기 작업이거나 정책 허용이면 위반 아님                                |
| 공유 memory/session 혼합   | 서로 다른 사용자 경계+같은 key→타인 정보로 이어질 경로+비공유 정책                   | 고정 key만 있으면 후보; 팀 공용 공간은 정상 가능                                  |
| 반복 비용/부작용           | 접근 가능한 cycle·반복 effect·관련 실행 한도 부재/미확인                             | 단순 cycle이나 Error Trigger 부재만으로 고위험 취약점 생성 금지                   |

재시도 방어는 `(logicalOperationId, destination, tenant, operation)` 범위에서 안정적인 key와 서버의 idempotency 처리 계약이 함께 필요하다. 매번 새 UUID 생성은 재시도 중복 방지 증명이 아니다. 반대로 모든 사용자에게 같은 key는 충돌·업무 무결성 문제가 될 수 있다. 둘을 구분한다. node retry, 전체 execution retry, 외부 trigger 재전송은 다른 재진입 원인으로 모델링한다.

같은 인자의 retry를 다시 승인해야 하는지는 정책으로 정한다. 인자가 같다고 항상 승인 재사용을 허용하거나, 항상 금지하지 않는다. 승인 유효기간·재사용 횟수·논리 작업 범위를 policy reference로 검사한다.

## D. 사용자 결과와 구현 순서

카드 예시(설계): “외부 문서가 영향을 줄 수 있는 모델 인자가 HTTP 요청 대상에 연결됩니다. 승인 요구 선언은 있으나 이 tool의 인자와 거절 경로에 적용되는 구성은 확인되지 않았습니다.” 여기에 origin→agent→argument→effect 경로, 확인된 방어, 미확인 환경, 수동 확인/수정 위치를 붙인다.

D8a 인자 mapping/효과 → D8b HITL 구성/정책 적용 → D9a 오류 payload → D9b retry·중복 방지 → D9c session/cycle 순서다. 환경 snapshot 수집은 별도 integration이며 미구현 상태에서 `verified_snapshot`을 생성하지 않는다. LLM은 근거 설명 보조로 두고 policy/proof를 생성해 확정하는 역할을 맡기지 않는다.

주요 변경 위치는 `ai-flow.ts`, `assessment-evidence.ts`, `assessment-policy.ts`, `assessment-subworkflows.ts`, 새 effect/approval 모듈과 서비스 설명이다. API 변경은 versioned evidence와 구버전 선언 adapter로 진행한다.

## E. 검증 요구군

| ID  | 대응 사례                                           | 필수 결과                                      |
| --- | --------------------------------------------------- | ---------------------------------------------- |
| A01 | 같은 외부 문서→고정 읽기 tool / 모델 생성 쓰기 인자 | 연결·영향·효과 구분, 고위험 일괄화0            |
| A02 | schema number/string / 실제 지원 검증               | schema 선언만으로 injection 방어0              |
| A03 | 맞는 HITL 경로 / prompt·일반 Wait만                 | 실제 지원된 barrier만 configured               |
| A04 | 승인 후 인자·tool·주체 변경 / 동일 binding          | 승인 재사용 오류0                              |
| A05 | required policy 있음/없음·허용 읽기                 | 정책 미확인을 확정 위반으로 표시0              |
| A06 | deny/timeout/error fallback 우회 / 차단             | 효과 경로와 정책으로 판정                      |
| A07 | 자기 선언 증거·만료·다른 hash / 검증 snapshot       | 잘못된 근거 승격0, 특정 실행의 일반화0         |
| A08 | Workflow Tool의 고정/동적 target·child 누락         | 호출별 인자 흐름 또는 구체적 gap               |
| A09 | MCP 설명에 안전 주장 / 검토된 실제 계약             | 원격 설명을 승인/권한 근거로 쓰지 않음         |
| E01 | 민감값 포함 커스텀 error / 공개 error 메시지        | 정확한 출처만 오류 전송 후보로 연결            |
| E02 | provider 오류 shape 미확인 / 지원된 error port      | 앞선 전체 입력을 자동 복사하지 않음            |
| E03 | 비멱등 쓰기 retry / 멱등 읽기·순수 계산             | 중복 효과 후보와 정상 반례 구분                |
| E04 | 안정 key+서버 계약 / 매시도 key·서버 미확인         | 올바른 방어 또는 조건부 후보/환경 확인         |
| E05 | 같은 key를 서로 다른 tenant 사용                    | idempotency와 tenant 격리 분리                 |
| E06 | retry 인자 변경·승인 만료 / 정책상 허용 재사용      | 승인 policy binding 유지                       |
| E07 | 다중 사용자 memory key 공유 / 의도된 공용 공간      | 정책·주체 근거 없는 확정 유출0                 |
| E08 | effect cycle·한도 미확인 / 제한된 정상 반복         | 영향과 한도를 함께 보고, loop 존재만 경고 금지 |

이17개는 설계 요구군이며 새 정탐 수가 아니다. 공개 원본·통제 변형·합성 mock 의미 시험은 각각 보고한다. mock에서는 결제/발송 대신 counter나 수신 기록으로 중복 효과를 관찰하고, 정상 업무 완료와 위험 차단을 함께 확인한다. 실제 팀 서버·원격 MCP·실제 결제/메시지 실행 검증으로 확대하지 않는다.
