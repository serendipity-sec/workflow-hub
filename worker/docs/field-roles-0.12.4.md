# 0.12.4 필드 역할 분류와 데모 표본 전후 검증

이슈 #106의 기록이다. 0.12.3에서는 수정본 워크플로도 `nlp_field_role_unresolved` 분석 공백 때문에 전부 `review_required`로 남았다. 이 문제를 줄이고, 수정본에 남던 Code 반환 형태 오탐도 고친다. 위험 탐지 규칙과 결과 계약(`assessmentVersion`·`inspectionVersion`·`serviceReportVersion` 1.1.0, `rulesVersion` 0.2.0)은 바꾸지 않는다.

## 바꾼 것

- **표준 필드 역할**: 고정한 n8n 소스(`n8n-io/n8n@86dff76e10efba250a4d3e57760e4eb5d2bbea25`, 2.48.7)에서 확인한 필드만 분류한다. 대상은 Postgres·postgresTool v2–2.8, emailSend v2·2.1, IF v2–2.4 필터 조건, scheduleTrigger v1–1.4, formTrigger v2.2·2.3, form, chatTrigger v1·1.1, Telegram v1–1.2, lmChatOpenAi v1.2, lmChatGoogleGemini v1, AI Agent v2–2.2, n8n이 생성하는 `*Tool` 노드의 `descriptionType`·`toolDescription`, toolCode 설명, Dropbox·YouTube v1, HTTP 요청 multipart 항목이다.
  - 선택값(`enum_or_selector`)은 값이 소스의 옵션 목록과 정확히 같을 때만 인정한다. 목록에 없는 값과 다른 노드 버전은 기존처럼 미분류로 남는다. 표현식(`=`로 시작)은 선택값·데이터 필드 모두 이번 규칙에서 빠지고 기존처럼 템플릿(`template_text`)으로 남는다.
  - IF v2.4는 고정 소스에서 v2–2.3과 같은 `IfV2` 정의를 쓴다. 그래서 기존 IF 분기 선택값(`looseTypeValidation` 등)의 버전 목록에도 2.4를 더했다.
  - 사용자가 적는 값(수신자 주소, 폼 문구, 비교값, 모델 이름, 도구 설명 등)은 `data_value`로 둔다. 미분류 값도 이미 전체 텍스트를 데이터 범위로 검사했다. 이번에 분류한 데이터 필드는 값이 JSON이어도 JSON 문자열 값으로 좁히지 않고 전체 텍스트 범위를 유지한다(`fullTextDataReasonCodes`). 그래서 탐지 범위는 같고 공백 표시만 사라진다.
  - IF 조건 `id`는 n8n이 만드는 UUID나 `condition-1`·`condition_2` 형태일 때만 `schema_key`다. `seoul-1`처럼 다른 단어에 번호가 붙은 값을 포함해 그 밖의 값은 기존처럼 미분류로 남고, 인명·지명 인식을 그대로 받는다.
  - `*Tool` 노드의 `descriptionType`·`toolDescription`은 n8n이 도구 노드를 생성할 때(`packages/cli/src/tool-generation/ai-tools.ts`의 `convertNodeToAiTool`) 노드 종류·버전과 관계없이 같은 정의로 붙인다. 그래서 이 두 필드만 버전을 고정하지 않는다. 고정 리비전의 `packages/nodes-base`에는 원래 이름이 `Tool`로 끝나는 노드가 없다. `descriptionType`은 `auto`·`manual`일 때만 선택값이다.
- **노드 인터페이스 밖 속성**: n8n 노드 인터페이스에 없는 최상위 속성(예: 템플릿 사이트가 붙인 `cid`, `creator`)은 n8n이 실행에 쓰지 않는다. 이 값은 `data_value`(`node_unrecognized_property`)로 분류해 비밀정보·개인정보 인식기를 모두 계속 적용한다. 이 처리는 #106에서 사람이 결정했다.
- **메모 노드 색상**: stickyNote v1 `color`는 프리셋 `1`–`7` 또는 `#RRGGBB`일 때만 선택값이다. 메모 본문은 기존 `instruction_prose` 역할을 유지한다.
- **바꾸지 않은 것**: postgresTool의 `query`와 toolCode의 `jsCode`는 미분류로 남겼다. 이 둘을 프로그램 역할로 바꾸면 인명·지명 인식이 문자열 리터럴로 좁아져 탐지 범위가 줄기 때문이다.
- **Code 노드 반환 형태**: 고정 소스에서 n8n은 반환값을 다음처럼 처리한다.
  - 모두 한 번 실행: `normalizeItems`가 `json` 키 없는 일반 객체와 그런 객체의 배열을 각각 `{ json: 객체 }`로 감싼다.
  - 항목마다 실행: JS 러너 `extractJsonData`와 Python 러너 `_extract_json_data_per_item`이 일반 객체를 그대로 `json`으로 쓴다.
  - 두 모드 모두 `result-validation.ts`의 같은 검증을 거친다.

  워커도 이제 같은 규칙으로 출력을 만든다(`bounded-code.ts`의 `plainItemObject`). 이 규칙이 적용되는 조건은 다음과 같다.
  - 키를 모두 아는 객체여야 한다.
  - n8n 항목 키(`json`·`binary`·`pairedItem`·`error`·`index`)가 없어야 한다.
  - 숫자 키가 하나도 없어야 한다.
  - 값이 다시 `{ json }` 모양이 아니어야 한다.

  이전에는 이런 반환을 해석하지 못했다(`code_return_shape_unresolved`). 그래서 코드가 읽은 값을 모두 출력에 합쳤고, 읽기만 하고 반환하지 않은 토큰도 다음 노드로 전달된 것으로 봤다. 다음 경우는 이전처럼 보수적으로 합친다.
  - 항목 키가 있는 경우
  - 펼침(`...`) 때문에 키를 모르는 경우
  - `{ json }`과 일반 객체가 섞인 배열
  - 분기마다 `{ json }`과 일반 객체를 따로 반환하는 경우
  - 분기마다 일반 객체와 배열을 따로 반환해 숫자 키와 이름 키가 섞이는 경우
  - 숫자 키만 있는 반환: 배열과 `{ 0: ... }` 객체를 구분할 수 없으므로 두 해석을 모두 후보로 둔다.

  `{ json }`과 일반 객체를 분기마다 따로 반환하는 경우는 이전에 `json` 쪽만 읽어 일반 객체 분기의 값을 놓쳤다. 이번에 함께 고쳤다.
  - 남은 한계: `{ 0: { json: ... } }`처럼 숫자 키 값이 모두 `{ json }`인 객체는 이 PR 전과 같이 항목 목록으로 읽는다. 실제 n8n은 이 객체를 통째로 `json`에 둔다. 이 해석을 바꾸면 흔한 `[{ json }]` 반환의 근거 수준도 함께 바뀐다. 그래서 이번 범위에서는 바꾸지 않았다.

- **엔진 버전 0.12.4**: 분석 결과가 달라지므로 엔진 버전을 올렸다. 내부 상수 `fieldSemanticsVersion`도 1.1.0으로 올렸다. 이 상수는 결과 계약에 들어가지 않는다. 0.12.4의 진단 원인·표시 분류는 0.12.3과 같다(`currentDiagnosticEngine`). 저장된 0.12.3 결과는 기존과 같은 서비스 보고서로 재현한다.

## 전후 검증

입력은 사람이 고른 공개 원본과 수정본 15개다. 원본 JSON과 검사 결과 원문은 저장소에 넣지 않는다. 같은 런타임(`workflow-worker-assessment-runtime:0.12.3`)과 로컬 Docker 격리에서 수정 전(main `0a9f967`, 엔진 0.12.3)과 수정 후(엔진 0.12.4)를 각각 검사했다. 15개 모두 `executionStatus=completed`, 도구 실패 0이다.

| 표본         | 입력 SHA-256(앞 12자리) | HIGH/MED 전→후 | 분석 공백 전→후 |
| ------------ | ----------------------- | -------------- | --------------- |
| 19988 원본   | `9705bb43f44c`          | 3/4 → 3/4      | 31 → 31         |
| 19988 중간본 | `e811c5fc0563`          | 2/4 → 2/4      | 31 → 31         |
| 19988 최종본 | `3b758cf0e580`          | 0/3 → 0/3      | 31 → 31         |
| 10111 원본   | `8a19dcef346d`          | 5/26 → 5/25    | 77 → 68         |
| 10111 수정본 | `d75e4c172cfe`          | 0/25 → 0/24    | 74 → 65         |
| 13877 원본   | `0172411a3df9`          | 13/10 → 12/11  | 62 → 47         |
| 13877 수정본 | `85df1cb1bc59`          | 1/8 → 0/9      | 46 → 32         |
| 2090 원본    | `1de5b9edd338`          | 1/6 → 1/6      | 14 → 12         |
| 2090 수정본  | `ad8f0ea562c9`          | 0/7 → 0/7      | 14 → 12         |
| 4596 원본    | `f6a280e5f1f6`          | 0/5 → 0/5      | 3 → 3           |
| 4596 수정본  | `8395124fdf9d`          | 0/2 → 0/2      | 3 → 3           |
| 4751 원본    | `d530c75ba66b`          | 4/13 → 4/12    | 39 → 29         |
| 4751 수정본  | `d1697c1b7be6`          | 0/11 → 0/10    | 41 → 31         |
| 5819 원본    | `0f6467311e62`          | 1/25 → 1/25    | 42 → 30         |
| 5819 수정본  | `eb9513335535`          | 0/24 → 0/24    | 42 → 30         |

- 줄어든 공백은 합계 −95다.
  - `nlp_field_role_unresolved` −88
  - `code_return_shape_unresolved` −6
  - `sql_input_flow_partially_analyzed` −1

  다른 공백 코드의 수는 바뀌지 않았다.

- HIGH 위험 후보는 13877 두 개를 빼면 13개 모두 개수와 위치가 같다. 13877에서는 다음이 바뀌었다.
  - 원본과 수정본 모두 Telegram `text`의 HIGH `secret_candidate_transferred`가 사라졌다. 13번 Code 노드는 두 파일에서 같다. 토큰은 테넌트 조회 SQL로만 가고, Telegram 메시지는 `entity_name`·`event_date`·`extra_data` 등으로 만든다. 그래서 두 파일 모두 오탐이었다.
  - 대신 같은 위치에 MED `whole_object_transferred`가 생겼다. 요청 본문의 `extra_data`를 통째로 펼쳐 메시지에 넣기 때문이다. 정탐이다.
  - 원본의 SQL HIGH(19번 노드)는 그대로다. 근거는 `candidate`에서 `supported_path`로 더 구체적이 됐다.
- MED 2종이 사라졌다. 둘 다 영어 개체명 모델이 선택값을 인명으로 오인한 경우다.
  - 10111: IF 조건 연산자 값 `gte`의 `nlp_person_candidate`.
  - 4751: 메모 노드 색상 `#FFFFFF`의 `nlp_person_candidate`.

  두 값은 이제 선택값이라 인명·지명 인식에서 빠지고, 메일·전화·IP·카드 형식 인식은 계속 적용된다.

- 19988은 공백이 Code·HTTP 노드의 값 흐름 해석 한계에서 나오므로 이번 변경의 영향을 받지 않는다.

## 수정본에서 남은 결과 판정

| 표본         | 결과                                                                                                                                 | 판정                                                                                                                                                                                                                                                                                                     | 조치                                                                            |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| 2090 수정본  | postgresTool `options.queryReplacement`의 MED `N8N_TOOL_EFFECT_ARGUMENTS`(화면 제목 "AI 도구 인자·승인", 원본 범주 `code_execution`) | 정탐. 쿼리는 고정·바인딩됐지만 모델이 `customer_id`를 정하므로 다른 고객 행을 조회할 수 있다. 원본의 HIGH SQL 후보가 이 MED로 바뀐 것이 기대 결과다                                                                                                                                                      | 워커 변경 없음. 범주 값은 규칙 단위 계약이라 유지한다                           |
| 13877 수정본 | Telegram `text`의 HIGH `secret_candidate_transferred`                                                                                | 오탐. 원인은 Code 노드가 `{ token, ... }`처럼 `json` 키 없는 일반 객체를 반환할 때 반환 형태를 해석하지 못하는 것(`code_return_shape_unresolved`)이다. 그러면 코드가 읽기만 한 `x-tenant-token` 헤더까지 출력 전체에 합쳐진다. 헤더 이름만 바꾸거나 읽기를 지우면 HIGH가 사라짐을 변형 입력으로 확인했다 | 사람의 결정에 따라 이번 PR에서 고쳤다(위 "Code 노드 반환 형태"). 수정 후 HIGH 0 |
| 4751 수정본  | URL 2곳의 `input_provenance_unresolved` 추가                                                                                         | 보수적 판정. 수정본이 고정 호스트와 `encodeURIComponent(... \|\| '')`로 바꾸면서 입력 출처를 끝까지 해석하지 못한다. SSRF HIGH 4건은 수정본에서 사라졌다                                                                                                                                                 | 기록만 한다                                                                     |

## 남은 범위

- 데모 표본에서 아직 미분류로 남은 필드는 26개다. 5819의 AI 도구 노드(`httpRequestTool`, `dateTimeTool`, `cryptoTool`, `rssFeedReadTool`), YouTube `regionCode`, 그리고 탐지 범위 때문에 남긴 postgresTool `query`·toolCode `jsCode`다.
- 수정본이 여전히 `review_required`인 주된 이유는 Code·HTTP 값 흐름의 분석 공백이다. 이번 변경은 이 공백을 다루지 않는다.
- 실제 Lambda 배포와 백엔드 `SCAN_CURRENT_ENGINE_VERSION=0.12.4` 설정은 #98에서 확인한다.
