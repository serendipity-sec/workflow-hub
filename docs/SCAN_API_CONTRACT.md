# 보안 검사 입력·출력·상태 API 계약

> 상태: [#39](https://github.com/serendipity-sec/workflow-hub/issues/39)에서 합의하고 [#57](https://github.com/serendipity-sec/workflow-hub/issues/57)에서 백엔드 HTTP API·DB(V9)·워커 내부 API·임대 회수를 구현하고, [#62](https://github.com/serendipity-sec/workflow-hub/issues/62)에서 등록 시 자동 검사·검사 미수행(`skipped`, V10)·결과 최신 여부(`freshness`)를 추가했으며, [#63](https://github.com/serendipity-sec/workflow-hub/issues/63)에서 두 버전의 보안 변화를 비교하는 백엔드 API·DB(V11)·워커 비교 내부 API를 추가했고(9절), [#67](https://github.com/serendipity-sec/workflow-hub/issues/67)에서 소유자 수동 보안 검사 취소 API(5.6절)를 추가한 공통 API 계약.
>
> 구현된 HTTP API의 단일 기준은 백엔드 컨트롤러의 OpenAPI 어노테이션(`/swagger-ui.html`, `/v3/api-docs`)이며 본 문서를 함께 동기화한다. 실제 AWS SQS/S3/Lambda 연동, 프론트엔드 검사·취소·비교 화면, 워커 Lambda의 팀 배포 검증, 온디맨드 LLM 설명 생성 API, 워커 비교 작업의 실제 AWS 연결과 비교 수동 취소는 별도 후속 이슈에서 진행한다.

로컬 Lambda SQS 어댑터와 배포 준비 파일은 [워커 실행 계약](../worker/docs/lambda-adapter.md) 및 [배포 절차](../worker/deploy/README.md)에 있다. OpenRouter 보조 검사는 이번 배포 범위에서 보류한다. 이 코드는 실제 AWS 배포·VPC·SQS 연결 완료를 의미하지 않는다.

## 1. 목적과 범위

백엔드(`backend/`), 프론트엔드(`frontend/`), 보안 워커(`worker/`)가 **같은 워크플로 버전과 원본 파일 바이트(SHA-256)** 를 기준으로 검사 요청, 진행 상태 조회, 작업 전달, 결과 제출을 일관되게 처리하도록 요청·응답·상태·오류 계약을 정의한다.

- **기준 워커 출력**: `worker/`의 통합 검사 진입점 `inspect` (`inspectionVersion: "1.1.0"` = `assessment 1.0.0` + `serviceReport 1.1.0`, [worker/docs/integration-handoff.md](../worker/docs/integration-handoff.md)).
- **버전 간 비교(#63)**: 같은 워크플로의 두 버전을 각 버전의 최신 `completed` 검사로 비교하는 비동기 API와 워커 위임 계약을 9절에 둔다. 작업 메시지는 `taskKind`(`security_scan`, `assessment_comparison`)로 구분하며 같은 큐(`SCAN_QUEUE_URL`)를 쓴다(6.1절).
- **`#14` 모의 계약과의 관계**: [worker/docs/contract.md](../worker/docs/contract.md)의 초기 SQL 단일 규칙 계약(`mock-once`, `POST /claim`, Presigned URL, 15초 lease)은 참고 자료로 검토했으며, 실제 서비스 계약은 본 문서를 따른다.
- **불변·안전 원칙**:
  - 업로드한 워크플로·Code 노드·표현식은 서버와 워커 모두에서 실행하지 않는다.
  - 검사 결과는 지원 범위 내 정적 분석 근거이며, 탐지 0건(`checked`)도 실제 실행 환경 전체의 안전성 보증으로 표시하지 않는다.
  - 원본 파일 본문, 인증 헤더, 원문 비밀정보는 로그와 오류 응답에 포함하지 않는다.

---

## 2. 아키텍처와 인증·보안 경계

### 2.1 작업 전달과 실행 흐름 (AWS 프리 티어 기준)

1차 서비스는 **AWS SQS + Private Subnet Lambda(Container Image) Push** 방식을 기본 실행 모델로 사용한다.

```mermaid
sequenceDiagram
    participant FE as Frontend (React SPA)
    participant BE as Spring Boot API + DB
    participant SQS as AWS SQS
    participant WK as Worker Lambda (Private Subnet)
    participant S3 as Private S3

    FE->>BE: POST /api/workflows/{workflowId}/versions/{versionId}/scans
    BE->>BE: 소유권·해시·중복·크기 검증 후 ScanRun/Job 저장 (queued)
    BE->>SQS: ScanTaskMessage 발행
    BE-->>FE: 202 Accepted (scanRunId, executionStatus: queued)

    SQS->>WK: 이벤트 트리거 (attemptId, inputSha256 등)
    WK->>BE: GET /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/file
    BE->>S3: 원본 바이트 읽기
    BE->>BE: queued -> running 전환, leaseExpiresAt(기본 60초) 발급
    BE-->>WK: 200 OK (원본 JSON 바이트 + X-Lease-Expires-At)

    WK->>WK: SHA-256 대조 후 정적 분석 (최대 180초)
    loop 분석이 끝날 때까지 25초마다
        WK->>BE: POST /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/heartbeat
        BE-->>WK: 200 OK (leaseExpiresAt을 서버 시각 + 임대 길이로 연장)
    end

    WK->>BE: PUT /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/result
    BE->>S3: serviceReport·assessment 원문 비공개 저장 (pending_objects 보호)
    BE->>BE: 시도·임대·해시·버전 검증 후 상태·요약·S3 키 커밋 (completed/failed/timed_out)
    BE-->>WK: 201 Created

    loop 종료 상태까지 2~3초 간격
        FE->>BE: GET /api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}
        BE-->>FE: 200 OK (DB 4축 상태 + summary + reportAvailable / 오류 정보)
    end

    opt 자세히 보기 클릭 (reportAvailable=true)
        FE->>BE: GET /api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/report
        BE->>S3: 소유권 확인 후 serviceReport 읽기
        BE-->>FE: 200 OK (serviceReport 원문 JSON)
    end
```

- **자동 검사 시작 경로 (#62)**: 위 흐름은 사용자가 검사 버튼을 눌러 시작하는 수동 요청 기준이다. `POST /api/workflows`(v1 업로드)와 MINOR/MAJOR 버전 등록은 새 버전 행을 넣는 트랜잭션 안에서 `common/events`의 `WorkflowVersionRegisteredEvent`를 발행한다. workflow 도메인은 analysis 도메인을 직접 참조하지 않으며(`WorkflowDeletionEvent`와 같은 방식), analysis의 동기 리스너 `ScanAutoStartListener`가 같은 트랜잭션에서 `ScanRun`(+`AnalysisJob`, 시도 1)을 `queued`로 만든다. `ScanRun` 생성이 실패하면 등록도 실패한다.
  - SQS 발행은 커밋 후 analysis 전용 실행기(스레드 4, 큐 200)로 넘겨 수행하므로 등록 응답 `201`은 SQS 호출을 기다리지 않는다.
  - SQS 거부(4xx)·타임아웃·연결 실패·실행기 포화 모두 등록 응답 `201`을 바꾸지 않는다. 실행은 `queued`로 남고 `ScanLeaseRecovery`가 `SCAN_DISPATCH_RETRY_DELAY` 뒤 같은 `attemptId`로 다시 발행한다(시도가 소진되면 기존 규칙대로 `timed_out`). SQS 장애 중에는 실행기 대기가 재발행 간격보다 길어질 수 있으므로, 실행기는 보내기 직전에 그 시도가 아직 확인되지 않은 첫 발행인지(회수기가 재발행하거나 다음 시도로 넘기지 않았는지) 다시 확인하고 아니면 보내지 않는다. 5.1절의 "첫 발행 명확 거부 → `failed` + `503`" 규칙은 수동 요청에만 적용하며 자동 검사에는 적용하지 않는다.
  - 파일 크기가 검사 한도(`SCAN_MAX_FILE_BYTES`)를 넘으면 `queued` 실행을 만들지 않고 `skipped` 행을 바로 남긴다(3.4절). 등록 응답은 그대로 `201`이다.
  - 같은 `Idempotency-Key`로 등록을 재요청(replay)하면 기존 버전만 반환하고 검사를 새로 만들지 않는다. 자동 검사가 `queued`/`running`인 동안 같은 버전의 수동 요청은 기존처럼 `409 SCAN_ALREADY_IN_PROGRESS`다.
  - 이 기능 이전에 등록된 버전, 다운로드 직전, 오래된 결과(`freshness: outdated`), 파생 버전은 자동 검사하지 않는다. 필요하면 소유자가 수동 검사 API(5.1절)로 다시 검사한다.
- **네트워크 경계**: Worker Lambda는 인터넷 출구(NAT Gateway)가 없는 Private Subnet에 배치하고, 백엔드 EC2의 VPC Private IP로만 `/internal/worker/v1/**`를 호출한다.
- **동시성 보호**: 단일 백엔드(`t3.micro`) 메모리·네트워크 보호를 위해 Lambda 동시 실행 상한(Reserved Concurrency, 권장 2~3)을 설정한다.
- **실행 환경 독립성**: 추후 EC2/ECS 상시 워커(Pull)로 전환하더라도 작업 식별자, `GET /file`, `POST /heartbeat`, `PUT /result` 계약은 그대로 유지한다.

### 2.2 인증 및 권한 분리

| 대상 경로                                | 인증 수단                                                        | 인가·차단 규칙                                                                                                                                                                                                                                                                                                                                                                   |
| :--------------------------------------- | :--------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 사용자 API (`/api/workflows/**`)         | Supabase 사용자 Access Token (`Authorization: Bearer <jwt>`)     | 백엔드가 비대칭 JWKS·issuer·audience·만료 검증 후 `sub`로 소유권 확인. 미인증은 `401`, 타인 소유·없는 ID·잘못된 UUID·삭제된 워크플로/버전은 모두 동일한 `404` 반환                                                                                                                                                                                                               |
| 워커 내부 API (`/internal/worker/v1/**`) | 서비스 전용 Bearer 토큰 (`Authorization: Bearer <worker-token>`) | 사용자 Supabase JWT와 완전히 분리된 자격 증명. 키 회전을 위해 복수 활성 토큰을 허용한다. 인증 스킴(`Bearer`)은 대소문자를 구분하지 않고 스킴 뒤 공백은 하나 이상 허용한다. 토큰에 공백·제어 문자가 있는 설정은 기동 시 거부한다. 토큰 누락·형식 오류·미일치는 `401`, 권한 없는 주체는 `403`. 외부 인터넷에서는 Security Group·리버스 프록시/WAF로 `/internal/**` 접근을 차단한다 |

Lambda 워커가 서비스 Bearer 토큰을 보내는 백엔드 origin은 HTTPS여야 하며 인증서·호스트 이름 검증을 유지한다. 사설 IPv4 주소에도 평문 HTTP 예외를 두지 않는다. 기존에 내부 HTTP만 제공하던 환경은 TLS를 제공하는 사설 endpoint를 준비한 뒤 큐를 활성화한다. 로컬 Runtime API의 HTTP는 서비스 토큰을 보내는 백엔드 API와 분리한다. 전송 보호의 기준은 [RFC 6750 5.2절](https://www.rfc-editor.org/rfc/rfc6750#section-5.2)이다.

### 2.3 공통 오류 응답 형식

모든 오류 응답은 기존 백엔드 [ApiError](../backend/src/main/java/dev/workflowhub/common/api/ApiError.java) 형식(`code`, `message`, `requestId`)과 `X-Request-Id` 응답 헤더를 따른다. 추가 문맥이 필요한 충돌 응답(예: `409 SCAN_ALREADY_IN_PROGRESS`)은 기존 백엔드 충돌 응답 관례에 따라 `details` 필드를 확장해 반환한다.

```json
{
  "code": "WORKFLOW_VERSION_NOT_FOUND",
  "message": "Workflow version not found",
  "requestId": "3f1c0f5e-52a8-4d2b-9a43-6b2f6f8f0c11"
}
```

---

## 3. 식별자 · 파일 해시 · 버전 연결 규칙

### 3.1 핵심 식별자

| 필드                | 형식                               | 소유·생성 주체                              | 역할                                                                                                               |
| :------------------ | :--------------------------------- | :------------------------------------------ | :----------------------------------------------------------------------------------------------------------------- |
| `scanRunId`         | UUID v4                            | 백엔드                                      | 특정 버전에 대한 보안 검사 실행 1건의 불변 식별자. 재검사 시 새 `scanRunId`를 발급하며 과거 결과를 덮어쓰지 않는다 |
| `taskId`            | UUID v4                            | 백엔드                                      | `ScanRun`에 연결된 비동기 작업(`AnalysisJob`) 식별자                                                               |
| `attemptId`         | UUID v4                            | 백엔드                                      | 작업의 단일 실행 시도 식별자. 재시도마다 새 `attemptId`를 발급해 지연·만료된 이전 시도의 결과 덮어쓰기를 막는다    |
| `workflowId`        | UUID v4                            | 백엔드                                      | 워크플로 식별자 (소유권 검증 기준)                                                                                 |
| `workflowVersionId` | UUID v4                            | 백엔드                                      | 검사 대상 불변 버전 식별자                                                                                         |
| `inputSha256`       | 소문자 hex 64자 (`^[0-9a-f]{64}$`) | 백엔드 (`workflow_versions.content_sha256`) | 서버가 S3에 저장한 원본 바이트의 SHA-256. 클라이언트 해시나 S3 ETag는 사용하지 않는다                              |

### 3.2 결과 계약 · 엔진 · 규칙 버전 연결

워커가 결과를 제출하면 검사 실행에 아래 버전 정보를 기록하고 조회 응답의 `versions`로 반환한다. 결과 제출 전(`queued`, `running`, 결과 없이 끝난 `cancelled`·`timed_out` 등)에는 `versions`가 `null`이므로 클라이언트는 `versions`가 있는지 먼저 확인한다.

```json
{
  "contractVersion": "1.0.0",
  "inspectionVersion": "1.1.0",
  "assessmentVersion": "1.0.0",
  "engineVersion": "0.10.0",
  "rulesVersion": "0.10.0",
  "adapterVersion": "n8n@2.48.7/workflow-json@1"
}
```

### 3.3 해시 누락 및 불일치 처리

1. **해시 누락 (`workflow_versions.content_sha256 == null`)**
   - 검사 요청(`POST .../scans`) 시 백엔드는 작업을 생성하지 않고 `409 VERSION_HASH_UNAVAILABLE`로 즉시 거절한다. 해시가 확인되지 않은 버전에는 검사 결과를 연결하지 않는다.
2. **워커 다운로드 시 해시 불일치**
   - 워커는 `GET /file`로 수신한 바이트의 SHA-256을 계산해 SQS 메시지의 `inputSha256`과 대조한다.
   - 불일치하면 분석기를 실행하지 않고 즉시 `PUT /result`에 `outcome: "failed"`, `error: { "code": "hash_mismatch", "retryable": false }`를 제출한다. `hash_mismatch`는 재시도하지 않는다.
3. **결과 제출 시 식별자·해시 불일치**
   - 백엔드는 모든 결과(`completed`·`failed`·`timed_out`)에서 `PUT /result` 본문의 공통 필드 `scanRunId`, `workflowVersionId`, `inputSha256`이 DB의 작업 기록과 일치하는지 검증한다.
   - `outcome: "completed"` 결과에서만 `inspection.inputSha256`, `inspection.assessment.inputSha256`, `inspection.serviceReport.inputSha256`, `inspection.llm.inputSha256`도 함께 검증한다. 실패·시간 초과 결과에는 `inspection`이 없다.
   - 하나라도 다르면 `409 RESULT_IDENTITY_MISMATCH`로 거절하고 결과를 저장하지 않는다.

### 3.4 입력 한도 차이 처리

현재 백엔드 업로드 한도(`5 MiB` / 깊이 64 / 노드 300 / 연결 1,500)와 워커 정적 분석 한도(`256 KiB` / 깊이 32 / 노드 128 / 연결 128)는 다르다.

- **파일 크기 초과 (`size_bytes > SCAN_MAX_FILE_BYTES`, 기본 `262144`)**: 판정 기준은 수동·자동 검사가 같고 경로별 결과만 다르다.
  - **수동 검사(`POST .../scans`)**: 백엔드가 `422 SCAN_FILE_TOO_LARGE`로 즉시 거절하고 `ScanRun`을 생성하지 않는다.
  - **자동 검사(등록 시)**: 업로드 한도(`5 MiB`) 이하이지만 검사 한도를 넘는 파일도 등록은 `201`이며, `executionStatus: "skipped"`, `skipReason: "file_too_large"`인 `ScanRun` 행을 남긴다. job·attempt 행과 SQS 발행은 없다.
  - 검사 한도는 설정값이라 바뀔 수 있으므로 `skipped`는 버전의 속성이 아니라 "그때의 한도로 건너뜀"이라는 실행 기록이다. 한도를 올린 뒤 수동 검사하면 새 `ScanRun` 행이 생기며 기존 `skipped` 행은 그대로 남는다.
  - 해시 미기록(`hash_missing`)은 `skipReason`에 없다. V6 이후 등록은 항상 해시를 계산하며, 해시 없는 기존 버전의 수동 검사는 3.3절대로 `409 VERSION_HASH_UNAVAILABLE`이다.
- **워커 구조 한도 초과 (깊이 > 32, 노드 > 128, 연결 > 128)**: 워커가 분석 단계에서 감지하고 `outcome: "failed"`, `error: { "code": "depth_limit" | "graph_limit", "retryable": false }`로 제출한다(재시도 안 함).

---

## 4. 4축 상태 모델과 전이 규칙

검사 실행 상태, 분석 범위, 정책 판단, 공개 상태를 서로 섞지 않고 4개 축으로 분리한다.

### 4.1 축별 정의

| 축               | 필드                                          | 허용 값                                                                                                                         | 의미                                                                                                                                                                             |
| :--------------- | :-------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1. 검사 실행** | `executionStatus`                             | `queued`, `running`, `completed`, `failed`, `timed_out`, `cancelled`, `skipped`                                                 | 비동기 검사 프로세스가 어디까지 수행됐는가. `skipped`는 검사 한도 초과로 시작하지 않은 종료 상태(`skipReason` 참조)                                                              |
| **2. 분석 범위** | `analysisCoverage`                            | `checked`, `partial`, `unsupported`, `unknown`                                                                                  | 지원 프로파일 안에서 어디까지 확인했고 어디가 미확인인가                                                                                                                         |
| **3. 정책 판단** | `policy.evaluationStatus` / `policy.decision` | 처리 상태: `not_applicable`, `pending`, `completed`, `failed`<br/>판단 결과: `allow`, `review`, `block`, `inconclusive`, `null` | 서비스 정책 평가 처리 상태와 판단 결과. 1차 정책 엔진 미구현 단계에서는 `evaluationStatus: "not_applicable"`, `decision: null`이며 워커 참고 판정(`advisoryDecision`)과 구분한다 |
| **4. 공개 상태** | `publicationStatus`                           | `private`, `published`, `withdrawn`                                                                                             | 선택한 버전의 현재 공개 상태. 기본값은 `private`                                                                                                                                 |

- **검사 미수행 (`skipped`, #62, V10)**: `scan_runs.skip_reason`(현재 값은 `file_too_large` 하나)은 `skipped`일 때만 값이 있고 그 외에는 `NULL`이며 DB CHECK로 강제한다. `skipped` 행은 `started_at = null`, `finished_at = created_at`, `analysisCoverage = unknown`, `summary = null`, `reportAvailable = false`이고 job·attempt 행이 없다.
- **LLM 보조 설명 (`llm`)**: `status`는 `not_requested` · `generated` · `failed`를 사용한다. 1차 검사 시 Private Subnet Lambda는 외부 LLM을 호출하지 않으므로 검사 완료 시 기본값은 `not_requested`이며, 사용자가 원할 때 요청하는 온디맨드 생성 API는 후속 이슈에서 추가한다.

### 4.2 실행 상태 전이

```mermaid
stateDiagram-v2
    [*] --> queued: POST /scans (202) 또는 버전 등록 시 자동 시작
    [*] --> skipped: 버전 등록 시 size_bytes > SCAN_MAX_FILE_BYTES
    queued --> running: GET /file 수락
    queued --> cancelled: 워크플로/버전 삭제 또는 소유자 취소 (POST /cancel)
    running --> completed: PUT /result (outcome=completed)
    running --> failed: PUT /result (outcome=failed, 비재시도 오류 또는 재시도 소진)
    running --> timed_out: PUT /result (outcome=timed_out) 또는 lease 만료 후 재시도 소진
    running --> queued: 일시 오류/lease 만료 (attemptNumber < maxAttempts)
    running --> cancelled: 워크플로/버전 삭제 또는 소유자 취소 (POST /cancel)
```

- 종료 상태(`completed`, `failed`, `timed_out`, `cancelled`, `skipped`)에 도달한 `ScanRun`은 다른 상태로 전이하지 않는다.
- `skipped`는 생성과 동시에 종료 상태다. SQS로 발행하지 않고 `ScanLeaseRecovery` 대상이 아니며, "버전당 진행 중 검사 1건" 제약(`queued`/`running`)에 걸리지 않는다. 같은 버전에 수동 검사를 다시 요청하면 새 `ScanRun`이 생긴다.

### 4.3 프론트엔드 상태 구분 진리표

프론트엔드는 아래 조합을 기준으로 **탐지 0건 · 위험 발견 · 부분 분석/미지원 · 분석 실패 · 시간 초과 · 진행 중**을 명확히 구분한다.

| 화면 표시 구분                      | `executionStatus`                                 | `analysisCoverage`           | `summary.findingCount` | `summary.analysisGapCount`   | 화면 안내 원칙                                                                                                                                                          |
| :---------------------------------- | :------------------------------------------------ | :--------------------------- | :--------------------- | :--------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **대기 / 검사 중**                  | `queued` / `running`                              | `unknown`                    | `null`                 | `null`                       | 진행 표시 + 2~3초 간격 폴링 유지                                                                                                                                        |
| **탐지 0건 (지원 범위 완료)**       | `completed`                                       | `checked`                    | `0`                    | `0`                          | "지원 범위 내 탐지 0건" 표시. 단, `environmentChecks` 확인 안내 및 전체 안전성 보증 문구 금지                                                                           |
| **위험 후보 발견 (지원 범위 완료)** | `completed`                                       | `checked`                    | `>= 1`                 | `0`                          | `serviceReport.findings`의 위치·이유·조치 표시                                                                                                                          |
| **부분 분석 / 미지원 항목 있음**    | `completed`                                       | `partial` 또는 `unsupported` | `>= 0`                 | `>= 1` (또는 도구 일부 실패) | `analysisGaps`와 생략 건수(`omitted`)를 반드시 함께 표시. 탐지 0건이어도 문제 없음으로 표시 금지                                                                        |
| **분석 실패**                       | `failed`                                          | `unknown`                    | `null`                 | `null`                       | `error.code`와 사용자 안내 표시, 재검사 가능 여부 안내                                                                                                                  |
| **시간 초과**                       | `timed_out`                                       | `unknown`                    | `null`                 | `null`                       | 분석 시간 초과 또는 워커 응답 만료 안내, 재검사 버튼 제공                                                                                                               |
| **취소됨**                          | `cancelled`                                       | `unknown`                    | `null`                 | `null`                       | 소유자 수동 취소 또는 버전/워크플로 삭제 등으로 중단됨 표시, 재검사 버튼 제공                                                                                           |
| **검사 전**                         | 이력 없음(`latest`의 `data: null`) 또는 `queued`  | `unknown`                    | `null`                 | `null`                       | 아직 결과가 없음. 이력 없음은 이 기능 이전 등록 버전일 수 있으며 수동 검사 버튼 제공. `queued`는 자동 검사 대기이므로 폴링 유지                                         |
| **발행 실패**                       | `failed` (`error.code == "scan_dispatch_failed"`) | `unknown`                    | `null`                 | `null`                       | 수동 요청에서 SQS가 첫 발행을 명확히 거부해 마감된 경우(위 "분석 실패" 행의 한 경우). 재검사 버튼 제공. 자동 검사는 발행에 실패해도 `queued`로 남아 회수기가 재발행한다 |
| **검사 불가**                       | `skipped`                                         | `unknown`                    | `null`                 | `null`                       | `skipReason`(`file_too_large`)으로 사유 안내. 리포트는 없으며 한도 이하로 줄이거나 한도 상향 후 수동 검사를 안내한다                                                    |

- 위 표에서 "검사 전"·"발행 실패"·"검사 불가"는 서로 다른 화면 상태다. 기존 행의 정의는 바꾸지 않고, "발행 실패"는 "분석 실패"(`failed`)를 `error.code`로 세분한 행이다.
- **매핑 규칙 (`worker` → `analysisCoverage`)**:
  - `executionStatus != "completed"` → `unknown`
  - `executionStatus == "completed"`이고 `assessment.status == "analyzed"`이며 `serviceReport.executionStatus == "completed"`이고 `serviceReport.counts.analysisGaps == 0` → `checked`
  - `executionStatus == "completed"`이고 `assessment.status == "unsupported"` → `unsupported`
  - 그 외 `executionStatus == "completed"` (예: `assessment.status == "partial"`, `analysisGaps >= 1`, 또는 도구 일부 실패 `completed_with_errors`) → `partial`

---

## 5. 사용자 API 계약 (Frontend ↔ Backend)

모든 경로는 `application/json`을 반환하며 Supabase 사용자 Bearer JWT가 필수다.

### 5.1 보안 검사 요청

- `POST /api/workflows/{workflowId}/versions/{versionId}/scans`
- **용도**: 소유자 수동 검사(재검사 포함)다. 새 버전 등록 시의 검사는 사용자 요청 없이 자동으로 시작된다(2.1절).
- **헤더**:
  - `Authorization: Bearer <supabase-access-token>` (필수)
  - `Idempotency-Key: <string>` (선택, 최대 128자 — 네트워크 재시도 시 동일 `scanRunId` 반환용)
- **요청 본문**: 없음(또는 빈 객체 `{}`)
- **응답**:
  - `202 Accepted`: 새 `ScanRun`을 저장해 보존했다. SQS 발행 완료를 보장하지 않는다. 발행 결과를 알 수 없는 실패(시간 초과·연결 끊김·SQS 5xx 등) 뒤에는 현재 실행을 반환하며, 발행이 확인되지 않은 `queued` 시도는 회수기가 같은 `attemptId`로 다시 발행한다. 워커가 이미 시작했거나, 소유자가 수동 취소했거나, 회수기가 발행을 넘겨받았으면 최초 발행이 명확히 거부돼도 현재 실행을 반환한다. 버전이 살아 있는 상태에서 발행 도중 소유자가 수동 취소한 경우에는 `404` 대신 현재 상태(`cancelled`)로 `202`를 반환한다. 키가 유지되고 최초 요청이 확정 거부로 실행을 마감할 수 없으면 동일 `Idempotency-Key` 재전송은 `202`와 같은 `scanRunId`를 받는다. 워커가 이미 시작했거나, 소유자가 수동 취소했거나, 회수기가 발행을 넘겨받은 경우에는 최초 SQS 호출 도중의 재전송도 같은 응답을 받는다. 확정 거부로 키가 해제된 뒤 같은 키로 요청하면 새 검사 실행을 만든다.
  - `400 INVALID_IDEMPOTENCY_KEY`: `Idempotency-Key` 형식 오류(공백·128자 초과 등)
  - `401 UNAUTHORIZED`: 토큰 없음·유효하지 않음
  - `404 WORKFLOW_VERSION_NOT_FOUND`: 타인 소유·존재하지 않는 워크플로/버전·삭제된 항목·잘못된 UUID 또는 발행 중 삭제로 취소된 실행
  - `409 VERSION_HASH_UNAVAILABLE`: 대상 버전의 `content_sha256`이 기록되지 않음(`null`)
  - `409 SCAN_ALREADY_IN_PROGRESS`: 같은 버전에 이미 `queued` 또는 `running` 상태인 검사(자동 검사 포함)가 있음. `skipped` 행은 진행 중 검사로 보지 않는다. 오류 응답의 `details`에 진행 중인 `scanRunId`와 `executionStatus`를 함께 반환한다.
  - `409 IDEMPOTENCY_KEY_CONFLICT`: 같은 `Idempotency-Key`를 다른 버전에 재사용함
  - `422 SCAN_FILE_TOO_LARGE`: 원본 파일 크기가 검사 파일 크기 한도(`SCAN_MAX_FILE_BYTES`, 기본 256 KiB)를 초과함. 수동 요청에서는 `ScanRun`을 만들지 않는다(자동 검사는 `skipped` 행을 남기며 3.4절 참조).
  - `503 SCAN_DISPATCH_UNAVAILABLE`의 두 경우(수동 요청에만 해당하며 자동 검사에는 적용하지 않는다)
    - 최초 요청이 미확인 상태인 첫 시도를 여전히 맡고 있을 때 SQS가 발행을 명확히 거부했다(메시지가 큐에 들어가지 않았음을 확인할 수 있는 4xx 서비스 오류). 실행을 `failed`로 보존하고 멱등성 키를 해제한다. 오류의 `error.code`는 `scan_dispatch_failed`이며, `retryable: false`는 서버가 이 실행의 발행을 다시 시도하지 않는다는 뜻이다. SDK가 같은 호출 안에서 재시도한 뒤의 4xx는 앞선 시도가 메시지를 넣었을 수 있으므로 결과 불명으로 본다.
    - 같은 키의 재요청이 들어왔을 때 최초 요청이 아직 확정 거부로 실행을 마감할 수 있다. 첫 시도가 여전히 `queued`이고 최초 요청이 발행을 맡고 있으며, 발행 확인이나 호출 종료 기록이 없을 때만 이 응답을 받는다. 잠시 뒤 같은 키로 다시 요청한다.

### 5.2 버전별 검사 이력 목록 조회

- `GET /api/workflows/{workflowId}/versions/{versionId}/scans?limit=20&cursor=<opaque>`
- **쿼리 파라미터**: 기존 워크플로 목록과 동일한 커서 페이지네이션(`limit` 기본 20, 1~100, `createdAt DESC, scanRunId DESC`).
- **응답**:
  - `200 OK`: `{ "data": { "items": [ScanRunData...], "nextCursor": string | null } }` (DB의 4축 상태·요약·`reportAvailable`·오류·`skipReason`·`freshness`만 반환, S3 호출 없음. `skipped` 행도 목록에 포함)
  - `400 INVALID_LIMIT` / `INVALID_CURSOR`, `401`, `404 WORKFLOW_VERSION_NOT_FOUND`

### 5.3 버전 최신 검사 단건 조회

- `GET /api/workflows/{workflowId}/versions/{versionId}/scans/latest`
- **용도**: 상세 화면 진입 시 선택한 버전의 가장 최근 검사 상태·요약을 한 번의 요청으로 조회한다.
- **공개 전 개인정보 경고(#74)**: `summary.personalDataWarning`은 검사에서 `medium` 등급 개인정보 후보가 확인되면 `true`, 분석할 수 있는 근거에 해당 후보가 없으면 `false`, 파일별 기본 개인정보 규칙이나 Presidio 규칙이 없거나, 해당 규칙의 검사 범위·결과 구조가 불완전하거나, 원문을 읽을 수 없으면 `null`이다. 새 검사 결과는 판별 결과와 판별 시각을 DB에 저장한다. 판별 시각이 없는 이전 완료 검사에 비공개 `assessment`가 있으면 최신 조회 시 소유권 확인 후 원문을 한 번 읽고, `null`을 포함한 판별 결과와 시각을 같은 검사 행에 저장한다(V15). 이후 조회는 DB만 사용한다. 저장소 읽기에 실패하면 판별 시각을 남기지 않으므로 다음 최신 조회에서 다시 시도한다. V16은 이전 판별에서 저장한 `false`와 그 판별 시각을 한 번 초기화한다. 이전 값에는 판별에 사용한 규칙이 기록돼 있지 않아, 비공개 원문이 남은 검사 결과는 다음 최신 조회에서 다시 판별한다. 프론트는 `true`일 때 공개 전 원본 확인 화면에 “개인정보가 포함됐을 수 있습니다”를 표시한다.
- **응답**:
  - `200 OK`: `{ "data": ScanRunData | null }` — 아직 검사 이력이 없는 살아 있는 버전은 `200 OK`와 `{ "data": null }`을 반환한다. 이 기능(#62) 이전에 등록된 버전은 일괄 검사하지 않으므로 수동 검사 전까지 `data: null`일 수 있다. 가장 최근 행이 `skipped`이면 그 행을 반환한다.
  - `401 UNAUTHORIZED`
  - `404 WORKFLOW_VERSION_NOT_FOUND`: 타인 소유·존재하지 않는 워크플로/버전·삭제된 항목·잘못된 UUID

### 5.4 검사 상태 및 요약 단건 조회 (폴링 대상)

- `GET /api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}`
- **프론트 폴링 규칙**: `executionStatus`가 `queued` 또는 `running`이면 **2~3초 간격**으로 재조회하고, 종료 상태(`completed`, `failed`, `timed_out`, `cancelled`, `skipped`)에 도달하면 폴링을 중단한다.
- **응답**:
  - `200 OK`: `ScanRunData` (4축 상태, 버전·해시 정보, DB 요약 `summary`, `reportAvailable`, 실패/시간 초과 시 `error`, `llm` 상태, `skipReason`, `freshness` 포함 — S3 호출 없음).
  - `401 UNAUTHORIZED`
  - `404 SCAN_RUN_NOT_FOUND`: 타인 소유·존재하지 않는 워크플로/버전/검사·서로 다른 버전과 `scanRunId` 조합·삭제된 항목

### 5.5 완료된 검사의 상세 리포트 조회 (`serviceReport`, 지연 조회)

- `GET /api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/report`
- **용도**: 사용자가 "자세히 보기"를 열 때(`reportAvailable == true`) 백엔드가 소유권을 검증한 뒤 DB의 비공개 S3 키로 `serviceReport` 원문을 읽어 반환한다. S3 버킷·키·직접 URL은 브라우저에 노출하지 않는다.
- **참고**: `assessment` 원문(최대 ~2 MiB)도 별도 비공개 S3 객체에 보관해 향후 비교·재검사·온디맨드 LLM·감사에 사용한다.
- **응답**:
  - `200 OK`: `{ "data": { "scanRunId", "workflowId", "workflowVersionId", "versionLabel", "inputSha256", "versions", "serviceReport" } }`
  - `401 UNAUTHORIZED`
  - `404 SCAN_RUN_NOT_FOUND`
  - `409 SCAN_REPORT_NOT_AVAILABLE`: 아직 완료되지 않았거나 저장된 리포트가 없음(`skipped` 포함)
  - `503 STORAGE_UNAVAILABLE`: 비공개 S3 읽기 일시 실패

### 5.6 진행 중인 보안 검사 수동 취소 (#67)

- `POST /api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/cancel`
- **용도**: 소유자가 워크플로나 버전을 삭제하지 않고도 진행 중(`queued`/`running`)인 보안 검사를 직접 취소해 "버전당 진행 중 검사 1건" 제약을 즉시 해제한다.
- **헤더**: `Authorization: Bearer <supabase-access-token>` (필수). `Idempotency-Key`는 받지 않는다(이미 `cancelled`인 실행의 재요청을 `200 OK`로 처리).
- **요청 본문**: 없음
- **동작과 동시성 규칙**:
  - 삭제 시 취소 경로와 같은 잠금 순서(`analysis_jobs` → `analysis_job_attempts` → `scan_runs`)로 상태를 전환해 워커 결과 제출·`ScanLeaseRecovery`·삭제와의 교착을 막는다.
  - 이미 SQS에 발행된 메시지는 회수하지 않으며, 워커의 후속 요청(`GET /file`, `POST /heartbeat`, `PUT /result`)은 기존 `409 TASK_CANCELLED`로 거절된다. 단, 이미 수락된 `attemptId`의 `PUT /result` 재전송은 취소 후에도 7장의 중복 제출 규칙이 우선해 같은 `Idempotency-Key`면 저장된 결과와 같은 `200 OK`, 다른 `Idempotency-Key`면 `409 IDEMPOTENCY_KEY_CONFLICT`를 반환한다. `ScanLeaseRecovery`도 취소된 실행을 재발행하지 않는다.
  - 결과 제출과 취소가 겹치면 먼저 커밋된 쪽이 이긴다(종료 결과가 먼저 커밋되면 취소 `409 SCAN_NOT_CANCELLABLE`, 재시도 가능 오류가 먼저 커밋되어 `queued`로 전이한 경우에는 이어진 취소가 `200 OK`로 성공, 취소가 먼저 커밋되면 결과 제출 `409 TASK_CANCELLED`).
  - 취소 사유 열은 두지 않고 `executionStatus: "cancelled"`만 유지한다(서버 로그 이벤트로 삭제 취소와 소유자 취소를 구분).
- **응답**:
  - `200 OK`: `{ "data": ScanRunData }` — 단건 조회(5.4절)와 같은 형태. 이미 `cancelled`인 실행을 다시 취소하면 상태를 바꾸지 않고 현재 상태로 `200 OK` 반환
  - `401 UNAUTHORIZED`: 토큰 없음·유효하지 않음
  - `404 SCAN_RUN_NOT_FOUND`: 타인 소유·존재하지 않는 워크플로/버전/검사·다른 버전의 `scanRunId`·삭제된 항목·잘못된 UUID
  - `409 SCAN_NOT_CANCELLABLE`: 이미 `completed`, `failed`, `timed_out`, `skipped` 종료 상태라 취소할 수 없음

### 5.7 응답 공통 필드: `skipReason`, `freshness` (#62)

`ScanRunData`(공통 실행 응답)에 아래 두 필드를 **항상 포함**한다. 따라서 `POST .../scans` `202`, 목록 `items`, `latest`, 단건 조회, `POST .../cancel` `200`에 나타나며, 상세 리포트 응답(5.5절)에는 없다. `executionStatus`에는 `skipped`가 추가됐다(4.1절).

| 필드         | 타입                                 | 의미                                                                                                                                              |
| :----------- | :----------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------ |
| `skipReason` | `string \| null`                     | `executionStatus == "skipped"`일 때만 값이 있다. 현재 값은 `file_too_large`(`size_bytes > SCAN_MAX_FILE_BYTES`) 하나이고, 그 외 상태는 `null`이다 |
| `freshness`  | `current` \| `outdated` \| `unknown` | 결과가 현재 엔진·규칙 버전으로 만들어졌는지 나타낸다. 조회 시 계산하며 저장하지 않는다                                                            |

`freshness`는 설정 `SCAN_CURRENT_ENGINE_VERSION`, `SCAN_CURRENT_RULES_VERSION`(워커 배포 시 환경변수로 주입, 비어 있어도 앱은 시작)과 결과의 `versions.engineVersion`·`versions.rulesVersion`(DB의 `engine_version`·`rules_version`)을 비교해 위에서부터 첫 번째로 맞는 규칙을 적용한다.

| 순서 | 조건                                                                                    | `freshness` |
| :--- | :-------------------------------------------------------------------------------------- | :---------- |
| 1    | `executionStatus != "completed"` (`skipped` 포함)                                       | `unknown`   |
| 2    | 설정(`SCAN_CURRENT_ENGINE_VERSION`, `SCAN_CURRENT_RULES_VERSION`) 중 하나라도 비어 있음 | `unknown`   |
| 3    | 결과의 `engineVersion`·`rulesVersion` 중 하나라도 없음                                  | `unknown`   |
| 4    | 엔진·규칙 버전이 모두 설정과 같음                                                       | `current`   |
| 5    | 엔진·규칙 버전 중 하나라도 설정과 다름                                                  | `outdated`  |

- `outdated` 결과는 자동으로 재검사하지 않는다. 사용자가 5.1절의 수동 검사 API로 다시 검사하면 새 `ScanRun`이 생기고 이전 결과는 보존된다.
- `freshness`는 결과의 최신 여부만 나타내며 4축 상태(`analysisCoverage`, 정책 판단)를 바꾸지 않는다.

---

## 6. 워커 내부 API 및 작업 메시지 계약 (Backend ↔ Worker)

### 6.1 SQS 작업 메시지 (`ScanTaskMessage`)

백엔드가 `ScanRun`과 `AnalysisJob`을 DB에 커밋한 뒤 SQS에 발행하는 JSON 메시지다. 같은 큐에 보안 검사와 assessment 비교 메시지가 함께 흐르므로 모든 메시지는 `contractVersion` 다음에 작업 종류 `taskKind`를 가진다. 보안 검사 메시지는 항상 `"taskKind": "security_scan"`이다. 비교 메시지(`assessment_comparison`)는 9.5절을 따른다. 워커는 `taskKind`로 처리 경로를 고른다.

```json
{
  "contractVersion": "1.0.0",
  "taskKind": "security_scan",
  "taskId": "8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
  "attemptId": "11111111-2222-4333-8444-555555555555",
  "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
  "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
  "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "sizeBytes": 1842,
  "attemptNumber": 1,
  "maxAttempts": 3,
  "enqueuedAt": "2026-11-29T00:10:00Z"
}
```

### 6.2 원본 파일 다운로드 및 실행 시작 (`GET /file`)

- `GET /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/file`
- **헤더**: `Authorization: Bearer <worker-service-token>` (필수)
- **동작**:
  1. 백엔드가 `taskId`/`attemptId` 유효성, 워크플로·버전 삭제 여부, 현재 상태를 확인한다.
  2. `queued` 상태이면 한 트랜잭션에서 `running`으로 전환하고 `started_at = now()`, `lease_expires_at = now() + 임대 길이`(`SCAN_LEASE_DURATION`, 기본 60초)를 기록한다. 임대 길이는 설정에 따라 다르므로 워커는 `X-Lease-Expires-At`을 기준으로 판단한다.
  3. S3에서 원본 바이트를 읽어 `application/json` 본문으로 그대로 반환한다.
- **응답 헤더**:
  - `X-Input-Sha256`: 기대 SHA-256 (64자 hex)
  - `X-Lease-Expires-At`: UTC ISO-8601 만료 시각 (예: `2026-11-29T00:11:01Z`)
- **상태 코드**:
  - `200 OK`: 원본 JSON 바이트
  - `401 WORKER_UNAUTHORIZED` / `403 WORKER_FORBIDDEN`: 유효하지 않은 워커 토큰
  - `404 TASK_ATTEMPT_NOT_FOUND`: 없는 작업/시도
  - `409 TASK_CANCELLED` / `TASK_IN_PROGRESS` / `TASK_NOT_RUNNABLE`: 취소된 작업, 유효한 임대에서 실행 중인 시도의 중복 시작, 또는 이미 실행 불가능한 상태의 작업. `TASK_IN_PROGRESS`는 큐에서 재시도한다. 새 백엔드의 `TASK_NOT_RUNNABLE`에는 `X-Attempt-Terminal: true`가 붙어 큐에서 확인할 수 있다. 이전 백엔드가 보낸 같은 오류는 상태를 알 수 없으므로 재시도한다.
  - `410 ATTEMPT_EXPIRED`: 이미 만료되었거나 새 시도로 대체된 `attemptId`
  - `503 STORAGE_UNAVAILABLE`: S3 읽기 일시 실패
- **HEAD**: 상태를 바꾸는 요청이므로 `HEAD /file`은 시도를 시작하지 않고 `405 METHOD_NOT_ALLOWED`(`Allow: GET`)로 거절한다.

### 6.3 임대 연장 (`POST /heartbeat`)

- `POST /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/heartbeat`
- **헤더**: `Authorization: Bearer <worker-service-token>` (필수)
- **호출 주기**: 워커는 `GET /file` 이후 분석이 계속되는 동안 **25초 간격**으로 호출한다(기본 임대 60초 기준). 서버는 매번 서버 시각 + 임대 길이로 연장하고 응답의 `leaseExpiresAt`을 기준으로 삼는다. 임대 유효성은 작업 잠금을 얻은 뒤의 DB 시각으로 판정하므로, 잠금을 기다리는 사이 만료된 임대는 연장하지 않고 `410`으로 거절한다. `409` 또는 `410`을 받으면 진행 중인 분석을 `AbortSignal`로 즉시 중단한다.
- **응답**:
  - `200 OK`: `{ "data": { "taskId": "...", "attemptId": "...", "leaseExpiresAt": "2026-11-29T00:11:26Z" } }`
  - `401` / `403`: 워커 인증 실패
  - `409 TASK_CANCELLED` / `ATTEMPT_NOT_ACTIVE`: 버전 삭제·취소 또는 이미 종료된 작업
  - `410 ATTEMPT_EXPIRED`: 임대가 이미 만료됨

### 6.4 검사 결과 제출 (`PUT /result`)

- `PUT /internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/result`
- **헤더**:
  - `Authorization: Bearer <worker-service-token>` (필수)
  - `Content-Type: application/json` (공백 없는 직렬화 권장, 최대 `SCAN_MAX_RESULT_BYTES`, 기본 `6 MiB`)
  - `Idempotency-Key: <sha256-of-raw-request-body>` (필수, 소문자 hex 64자)
- **요청 본문 공통 필드**:
  - `contractVersion`, `taskId`, `attemptId`, `scanRunId`, `workflowVersionId`, `inputSha256`, `versions`
  - `outcome`: `"completed"` | `"failed"` | `"timed_out"`
  - `outcome == "completed"`일 때: `inspection` (`inspectionVersion: "1.1.0"`, `inputSha256`, `assessment`, `serviceReport`, `llm: { status: "unavailable", code: "disabled", ... }`) 필수
  - `outcome == "failed"` 또는 `"timed_out"`일 때: `error` (`{ code, retryable, location? }`) 필수
- **상태 코드**:
  - `201 Created`: 최초 결과 수락·저장 완료 (응답 본문 `{ "data": { "scanRunId": "...", "executionStatus": "...", "analysisCoverage": "..." } }`)
  - `200 OK`: 이미 수락한 동일 제출(`Idempotency-Key` 일치)의 멱등 재전송
  - `400 BAD_REQUEST` / `422 INVALID_RESULT`: 필수 헤더·스키마 위반
  - `401 WORKER_UNAUTHORIZED` / `403 WORKER_FORBIDDEN`: 워커 인증 실패
  - `404 TASK_ATTEMPT_NOT_FOUND`: 존재하지 않는 작업/시도
  - `409 RESULT_IDENTITY_MISMATCH` / `IDEMPOTENCY_KEY_CONFLICT` / `TASK_CANCELLED` / `ATTEMPT_NOT_ACTIVE`: 해시·버전·실행 ID 불일치, 같은 시도에서 다른 본문 재제출, 작업이 취소/삭제됨, 또는 실행 중이 아닌 시도
  - `410 ATTEMPT_EXPIRED`: 서버/DB 시각 기준 `leaseExpiresAt` 만료 또는 이미 새 시도로 대체된 지연 결과
  - `413 PAYLOAD_TOO_LARGE`: 결과 본문이 최대 크기(`SCAN_MAX_RESULT_BYTES`, 기본 `6 MiB`)를 초과함
  - `415 UNSUPPORTED_MEDIA_TYPE`: `Content-Type`이 `application/json`이 아님
  - `429` / `502` / `503` / `504`: 일시적 서버 오류 (워커가 lease 이내에 같은 바이트·같은 `Idempotency-Key`로 재전송 가능)

---

## 7. 임대 · 재시도 · 중복 · 지연 · 삭제 처리 기준

| 항목                                    | 확정 규칙                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| :-------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **임대(Lease)**                         | `GET /file` 시 임대 길이(`SCAN_LEASE_DURATION`, 기본 `60초`) 부여, `POST /heartbeat`(25초 간격)로 매회 `now() + 임대 길이` 연장. 모든 만료 판정은 작업 잠금을 얻은 뒤의 서버/DB 시각 기준이며, 워커는 응답의 만료 시각을 기준으로 삼는다                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| **최대 시도 횟수**                      | 총 `3회` (최초 `1` + 재시도 `2`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| **재시도 대상 오류**                    | 임대 만료(워커 무응답/강제 종료), `sandbox_unavailable`, `sandbox_failed`, `file_access`, 일시적 네트워크/스토리지 오류 (`retryable: true`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| **비재시도 오류 (즉시 종료)**           | `hash_mismatch`, `file_too_large`, `invalid_utf8`, `invalid_json`, `duplicate_key`, `depth_limit`, `graph_limit`, `invalid_workflow`, `identity_collision`, `broken_connection`, `assessment_output_limit`, `invalid_configuration`, `cancelled` (`retryable: false`). `assessment_timeout`은 180초 분석 한도 초과이므로 즉시 `timed_out`으로 종료한다                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **만료·지연 결과**                      | `leaseExpiresAt` 경과 후 도착한 결과는 재시도 배정 전이라도 `410 ATTEMPT_EXPIRED`로 거절한다. 새 시도가 생성된 뒤 이전 시도의 결과도 `410`으로 거절해 최신 상태를 덮어쓰지 못하게 한다                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **중복 제출 (멱등성)**                  | 이미 수락된 `attemptId`에 동일한 `Idempotency-Key`(본문 SHA-256)로 재전송되면 결과·정책을 다시 적용하지 않고 최초 수락 응답과 같은 `200 OK`를 반환한다. 동시에 들어온 같은 제출도 작업 잠금을 얻은 뒤 시도 상태를 다시 읽어 같은 응답을 받는다. 재시도 발행이 실패해도 수락 응답은 바꾸지 않는다. 다른 `Idempotency-Key`로 재전송되면 `409 IDEMPOTENCY_KEY_CONFLICT`로 거절한다                                                                                                                                                                                                                                                                                                                                                                                                           |
| **워크플로/버전 삭제·소유자 수동 취소** | 소유자가 워크플로 또는 버전을 삭제하면 백엔드가 같은 트랜잭션에서 진행 중(`queued`/`running`) 작업을 `cancelled`로 표시한다. 소유자가 `POST .../scans/{scanRunId}/cancel`로 직접 취소해도 같은 잠금 순서(`analysis_jobs` → `analysis_job_attempts` → `scan_runs`)로 `cancelled`로 전환한다(#67). 이미 SQS에 발행된 메시지는 회수하지 않으며, 이후 워커의 `GET /file`, `POST /heartbeat`, `PUT /result`는 `409 TASK_CANCELLED`로 거절하고 `ScanLeaseRecovery`는 재발행하지 않는다(단, 이미 수락된 `attemptId`의 `PUT /result` 재전송은 중복 제출 규칙이 우선해 같은 `Idempotency-Key`면 `200 OK`, 다른 키면 `409 IDEMPOTENCY_KEY_CONFLICT`)                                                                                                                                                |
| **백엔드 만료 회수**                    | 백엔드 스케줄러가 `running` 상태에서 `lease_expires_at < now()`인 작업과 `SCAN_QUEUED_TIMEOUT`(기본 5분) 동안 시작되지 않은 `queued` 작업을 감지해 `attemptNumber < maxAttempts`이면 새 `attemptId`로 `queued` 재발행하고, 소진 시 `timed_out`으로 마감한다. SQS DLQ에 도달한 메시지도 동일 규칙으로 회수한다                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| **발행 실패 재발행**                    | 최초 검사 요청의 발행 실패 후 실행을 마감하는 조건은 5.1절을 따른다. 발행이 확인되지 않은 `queued` 시도는 `SCAN_DISPATCH_RETRY_DELAY`(기본 1분, `SQS_CALL_TIMEOUT`보다 길고 `SCAN_QUEUED_TIMEOUT`보다 짧아야 함) 뒤 같은 `attemptId`로 다시 발행한다. 미수신 만료는 발행이 확인된 시도면 실제 발행 시각부터 `SCAN_QUEUED_TIMEOUT`이 지난 뒤, 확인되지 않은 시도면 같은 `attemptId` 재발행을 한 번 이상 시도하고 그 뒤 재발행 간격이 더 지난 뒤에만 적용한다. 장애가 길어지면 시도 횟수를 소모해 결국 `timed_out`(`queue_timeout`)으로 마감한다. 같은 시도가 두 번 전달되고 첫 시도가 실행 중이면 두 번째 `GET /file`은 `409 TASK_IN_PROGRESS`이다. 워커는 이 응답을 SQS 실패로 반환해 재전달을 기다린다. 이미 종료된 시도는 `X-Attempt-Terminal: true`가 붙은 `409 TASK_NOT_RUNNABLE`이다 |
| **자동 검사 발행·중복 (#62)**           | 등록 트랜잭션에서 `ScanRun`(+job, 시도 1)을 만들고 커밋 후 전용 실행기(스레드 4, 큐 200)가 SQS로 발행한다. SQS 거부(4xx)·타임아웃·연결 실패·실행기 포화는 등록 `201`을 바꾸지 않고 `queued`로 남기며, `ScanLeaseRecovery`가 `SCAN_DISPATCH_RETRY_DELAY` 뒤 같은 `attemptId`로 재발행한다(시도 소진 시 `timed_out`). "첫 발행 명확 거부 → `failed` + `503`"은 수동 요청에만 적용한다. 같은 `Idempotency-Key`로 등록을 재요청하면 기존 버전만 반환하고 검사를 새로 만들지 않으며, 자동 검사 중 같은 버전의 수동 요청은 `409 SCAN_ALREADY_IN_PROGRESS`다. `skipped` 행은 job·attempt가 없어 회수·재발행 대상이 아니다                                                                                                                                                                        |

---

## 8. 합성 요청·응답 예시

모든 예시는 실제 사용자 데이터·토큰·비밀키를 포함하지 않는 **합성 데이터**다. `inspection`·`assessment`·`serviceReport`·`llm` 예시는 가독성을 위해 핵심 필드만 발췌했으며, 실제 워커 페이로드 전체 구조는 [worker/src/service/inspection.ts](../worker/src/service/inspection.ts)와 [worker/src/contracts/assessment-contract.ts](../worker/src/contracts/assessment-contract.ts)의 strict 스키마를 따른다.

### 시나리오 1: 정상 완료 — 탐지 0건 (`completed` + `checked`)

#### 1-1. 프론트 → 백엔드: 검사 요청

```http
POST /api/workflows/0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10/versions/5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33/scans
Authorization: Bearer <supabase-access-token>
Idempotency-Key: scan-req-0001
```

응답 (`202 Accepted`):

```json
{
  "data": {
    "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
    "versionLabel": "v1",
    "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "versions": null,
    "executionStatus": "queued",
    "analysisCoverage": "unknown",
    "skipReason": null,
    "freshness": "unknown",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": null
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": null,
    "reportAvailable": false,
    "error": null,
    "createdAt": "2026-11-29T00:10:00Z",
    "startedAt": null,
    "finishedAt": null
  }
}
```

#### 1-2. 워커 → 백엔드: 결과 제출 (`PUT /result`)

```http
PUT /internal/worker/v1/tasks/8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/attempts/11111111-2222-4333-8444-555555555555/result
Authorization: Bearer <worker-service-token>
Content-Type: application/json
Idempotency-Key: <sha256-of-raw-request-body>
```

```json
{
  "contractVersion": "1.0.0",
  "taskId": "8a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
  "attemptId": "11111111-2222-4333-8444-555555555555",
  "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
  "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
  "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "versions": {
    "contractVersion": "1.0.0",
    "inspectionVersion": "1.1.0",
    "assessmentVersion": "1.0.0",
    "engineVersion": "0.10.0",
    "rulesVersion": "0.10.0",
    "adapterVersion": "n8n@2.48.7/workflow-json@1"
  },
  "outcome": "completed",
  "inspection": {
    "inspectionVersion": "1.1.0",
    "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "assessment": {
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
      "execution": "not_run",
      "status": "analyzed",
      "decision": "allow"
    },
    "serviceReport": {
      "serviceReportVersion": "1.1.0",
      "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
      "executionStatus": "completed",
      "analysisStatus": "complete",
      "assessmentStatus": "analyzed",
      "staticCoverageStatus": "within_supported_profile",
      "decision": "allow",
      "headline": "지원 범위의 검사 결과와 사용 조건을 확인하세요",
      "counts": {
        "findings": 0,
        "observations": 0,
        "analysisGaps": 0,
        "environmentChecks": 1,
        "scopeNotes": 0
      },
      "omitted": {
        "findings": 0,
        "observations": 0,
        "analysisGaps": 0,
        "environmentChecks": 0,
        "scopeNotes": 0
      },
      "serviceScope": {
        "highRiskFindingCount": 0,
        "sinkReachableGapCount": 0,
        "isolatedGapCount": 0,
        "usageNoticeCount": 1,
        "excludedScopeNoticeCount": 0,
        "securityReviewRequired": false
      },
      "findings": [],
      "analysisGaps": [],
      "environmentChecks": [
        {
          "id": "env-check-01",
          "code": "database_runtime_schema_and_permissions_unverified",
          "title": "실제 실행 권한 확인",
          "explanation": "JSON 설정만으로 실제 DB 권한과 실행 영향을 확인할 수 없습니다.",
          "action": "운영자가 실행 계정의 최소 권한을 확인하세요."
        }
      ],
      "scopeNotes": [],
      "truncated": false
    },
    "llm": {
      "status": "unavailable",
      "code": "disabled",
      "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
    }
  }
}
```

#### 1-3. 프론트 → 백엔드: 완료 상태·요약 조회 (`GET /scans/{scanRunId}`, `200 OK`)

```json
{
  "data": {
    "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
    "versionLabel": "v1",
    "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "versions": {
      "contractVersion": "1.0.0",
      "inspectionVersion": "1.1.0",
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "rulesVersion": "0.10.0",
      "adapterVersion": "n8n@2.48.7/workflow-json@1"
    },
    "executionStatus": "completed",
    "analysisCoverage": "checked",
    "skipReason": null,
    "freshness": "current",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": "allow"
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": {
      "headline": "지원 범위의 검사 결과와 사용 조건을 확인하세요",
      "analysisStatus": "complete",
      "findingCount": 0,
      "highRiskFindingCount": 0,
      "observationCount": 0,
      "analysisGapCount": 0,
      "sinkReachableGapCount": 0,
      "environmentCheckCount": 1,
      "securityReviewRequired": false,
      "personalDataWarning": false
    },
    "reportAvailable": true,
    "error": null,
    "createdAt": "2026-11-29T00:10:00Z",
    "startedAt": "2026-11-29T00:10:01Z",
    "finishedAt": "2026-11-29T00:10:05Z"
  }
}
```

#### 1-4. 프론트 → 백엔드: 상세 리포트 지연 조회 (`GET /scans/{scanRunId}/report`, `200 OK`)

```json
{
  "data": {
    "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
    "versionLabel": "v1",
    "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "versions": {
      "contractVersion": "1.0.0",
      "inspectionVersion": "1.1.0",
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "rulesVersion": "0.10.0",
      "adapterVersion": "n8n@2.48.7/workflow-json@1"
    },
    "serviceReport": {
      "serviceReportVersion": "1.1.0",
      "executionStatus": "completed",
      "analysisStatus": "complete",
      "findings": [],
      "analysisGaps": [],
      "environmentChecks": [
        {
          "id": "env-check-01",
          "code": "database_runtime_schema_and_permissions_unverified",
          "title": "실제 실행 권한 확인",
          "explanation": "JSON 설정만으로 실제 DB 권한과 실행 영향을 확인할 수 없습니다.",
          "action": "운영자가 실행 계정의 최소 권한을 확인하세요."
        }
      ],
      "scopeNotes": [],
      "truncated": false
    }
  }
}
```

---

### 시나리오 2: 부분 분석 / 미지원 항목 포함 (`completed` + `partial`)

탐지가 0건이더라도 `analysisGaps`가 존재하면 `analysisCoverage`는 `"partial"`, `securityReviewRequired`는 `true`로 반환해 프론트가 "안전"으로 오인하지 않게 한다. 상세 카드(`findings`, `analysisGaps` 등)는 `GET /scans/{scanRunId}/report`로 조회한다.

```json
{
  "data": {
    "scanRunId": "22222222-3333-4444-8555-666666666666",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "6e3a8d2b-9c4f-4d7e-b2a1-0f5c3d8e9b44",
    "versionLabel": "v1.1",
    "inputSha256": "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012",
    "versions": {
      "contractVersion": "1.0.0",
      "inspectionVersion": "1.1.0",
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "rulesVersion": "0.10.0",
      "adapterVersion": "n8n@2.48.7/workflow-json@1"
    },
    "executionStatus": "completed",
    "analysisCoverage": "partial",
    "skipReason": null,
    "freshness": "current",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": "inconclusive"
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": {
      "headline": "검사 결과와 분석하지 못한 위치를 확인하세요",
      "analysisStatus": "review_required",
      "findingCount": 1,
      "highRiskFindingCount": 1,
      "observationCount": 0,
      "analysisGapCount": 1,
      "sinkReachableGapCount": 1,
      "environmentCheckCount": 0,
      "securityReviewRequired": true,
      "personalDataWarning": false
    },
    "reportAvailable": true,
    "error": null,
    "createdAt": "2026-11-29T00:15:00Z",
    "startedAt": "2026-11-29T00:15:01Z",
    "finishedAt": "2026-11-29T00:15:08Z"
  }
}
```

---

### 시나리오 3: 분석 실패 (`failed` + `unknown`)

#### 3-1. 워커 → 백엔드: 해시 불일치 실패 제출 (`PUT /result`)

```json
{
  "contractVersion": "1.0.0",
  "taskId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  "attemptId": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
  "scanRunId": "33333333-4444-4555-8666-777777777777",
  "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
  "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "versions": {
    "contractVersion": "1.0.0",
    "inspectionVersion": "1.1.0",
    "assessmentVersion": "1.0.0",
    "engineVersion": "0.10.0",
    "rulesVersion": "0.10.0",
    "adapterVersion": "n8n@2.48.7/workflow-json@1"
  },
  "outcome": "failed",
  "error": {
    "code": "hash_mismatch",
    "retryable": false
  }
}
```

#### 3-2. 프론트 → 백엔드: 실패 조회 응답 (`200 OK`)

```json
{
  "data": {
    "scanRunId": "33333333-4444-4555-8666-777777777777",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
    "versionLabel": "v1",
    "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "versions": {
      "contractVersion": "1.0.0",
      "inspectionVersion": "1.1.0",
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "rulesVersion": "0.10.0",
      "adapterVersion": "n8n@2.48.7/workflow-json@1"
    },
    "executionStatus": "failed",
    "analysisCoverage": "unknown",
    "skipReason": null,
    "freshness": "unknown",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": null
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": null,
    "reportAvailable": false,
    "error": {
      "code": "hash_mismatch",
      "message": "Downloaded workflow bytes did not match the recorded version SHA-256",
      "retryable": false
    },
    "createdAt": "2026-11-29T00:20:00Z",
    "startedAt": "2026-11-29T00:20:01Z",
    "finishedAt": "2026-11-29T00:20:02Z"
  }
}
```

---

### 시나리오 4: 시간 초과 (`timed_out` + `unknown`)

워커가 180초 분석 제한에 도달해 `outcome: "timed_out"`, `error.code: "assessment_timeout"`을 제출하거나, 임대 만료 후 재시도 3회를 모두 소진해 백엔드가 `timed_out`으로 마감한 경우의 프론트 조회 응답이다.

```json
{
  "data": {
    "scanRunId": "44444444-5555-4666-8777-888888888888",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "7f4b9e3c-0d5a-4e8f-83b2-1a6d4e9f0c55",
    "versionLabel": "v1.2",
    "inputSha256": "c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234",
    "versions": {
      "contractVersion": "1.0.0",
      "inspectionVersion": "1.1.0",
      "assessmentVersion": "1.0.0",
      "engineVersion": "0.10.0",
      "rulesVersion": "0.10.0",
      "adapterVersion": "n8n@2.48.7/workflow-json@1"
    },
    "executionStatus": "timed_out",
    "analysisCoverage": "unknown",
    "skipReason": null,
    "freshness": "unknown",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": null
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": null,
    "reportAvailable": false,
    "error": {
      "code": "assessment_timeout",
      "message": "Security scan exceeded the allowed execution time",
      "retryable": false
    },
    "createdAt": "2026-11-29T00:25:00Z",
    "startedAt": "2026-11-29T00:25:01Z",
    "finishedAt": "2026-11-29T00:28:01Z"
  }
}
```

---

### 시나리오 5: 주요 거절·부정 사례 응답 예시

- **타인 버전 검사 요청 (`404 Not Found`)**:

```json
{
  "code": "WORKFLOW_VERSION_NOT_FOUND",
  "message": "Workflow version not found",
  "requestId": "6a9b2c1d-1234-4567-89ab-cdef01234567"
}
```

- **진행 중 검사 중복 요청 (`409 Conflict`)**:

```json
{
  "code": "SCAN_ALREADY_IN_PROGRESS",
  "message": "A security scan is already queued or running for this version",
  "requestId": "7b8c9d0e-1234-4567-89ab-cdef01234567",
  "details": {
    "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
    "executionStatus": "running"
  }
}
```

- **해시 누락 버전 검사 요청 (`409 Conflict`)**:

```json
{
  "code": "VERSION_HASH_UNAVAILABLE",
  "message": "Workflow version has no recorded SHA-256 hash",
  "requestId": "8c9d0e1f-1234-4567-89ab-cdef01234567"
}
```

- **유효하지 않은 워커 토큰 (`401 Unauthorized`)**:

```json
{
  "code": "WORKER_UNAUTHORIZED",
  "message": "Invalid or missing worker service token",
  "requestId": "9d0e1f2a-1234-4567-89ab-cdef01234567"
}
```

- **만료·지연 결과 제출 (`410 Gone`)**:

```json
{
  "code": "ATTEMPT_EXPIRED",
  "message": "Task attempt lease has expired or been superseded",
  "requestId": "0e1f2a3b-1234-4567-89ab-cdef01234567"
}
```

---

### 시나리오 6: 검사 한도 초과로 건너뜀 (`skipped` + `unknown`)

업로드 한도(5 MiB) 이하이지만 검사 한도(`SCAN_MAX_FILE_BYTES`, 기본 256 KiB)를 넘는 파일을 새 버전으로 등록하면 등록 응답은 `201`이고, 자동 검사 대신 `skipped` 행이 남는다. 아래는 그 버전의 `GET /scans/latest` 응답(`200 OK`)이다. job·attempt가 없으므로 `versions`·`summary`가 `null`이고, `startedAt`은 `null`, `finishedAt`은 `createdAt`과 같다. 이 버전의 `GET /scans/{scanRunId}/report`는 `409 SCAN_REPORT_NOT_AVAILABLE`이다.

```json
{
  "data": {
    "scanRunId": "55555555-6666-4777-8888-999999999999",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "workflowVersionId": "8a5c0f4d-1e6b-4f9a-94c3-2b7e5f0a1d66",
    "versionLabel": "v2",
    "inputSha256": "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345a",
    "versions": null,
    "executionStatus": "skipped",
    "analysisCoverage": "unknown",
    "skipReason": "file_too_large",
    "freshness": "unknown",
    "policy": {
      "evaluationStatus": "not_applicable",
      "decision": null,
      "advisoryDecision": null
    },
    "publicationStatus": "private",
    "llm": {
      "status": "not_requested"
    },
    "summary": null,
    "reportAvailable": false,
    "error": null,
    "createdAt": "2026-11-29T00:30:00Z",
    "startedAt": null,
    "finishedAt": "2026-11-29T00:30:00Z"
  }
}
```

---

## 9. 버전 간 보안 변화 비교 (#63)

수정본을 새 버전으로 등록하고 다시 검사한 뒤, 기준 버전과 비교해 이전에 보고된 정적 관찰이 그대로인지, 더 이상 보이지 않는지, 새로 생겼는지를 보여 주는 비동기 API다. 비교 계산은 워커의 `compareAssessment()`([worker/src/assessment/assessment-compare.ts](../worker/src/assessment/assessment-compare.ts), `comparisonVersion: "1.0.0"`)가 하고, 백엔드는 작업을 위임하고 결과의 출력 계약을 검증해 저장한다. 백엔드는 비교를 직접 계산하지 않는다. 구현된 HTTP API의 단일 기준은 `AssessmentComparisonController`·`WorkerComparisonTaskController`의 OpenAPI 어노테이션이며 본 절을 함께 동기화한다.

### 9.1 목적과 해석 주의

- **경고 수나 `not_observed`는 "해결"이 아니다.** 정적 분석은 워크플로를 실행하지 않는다. 경고가 줄었다는 사실만으로 취약점이 해결됐다고, 공격이 차단됐다고, 정상 기능이 보존됐다고 말할 수 없다. 노드가 지원하지 않는 형태로 바뀌어 경고가 사라진 경우나 엔진·규칙 버전이 바뀐 경우도 경고 수만 보면 같은 모양이 되므로, 워커는 판정할 수 없는 변화를 `inconclusive`로 남긴다. 해석의 근거는 [worker/docs/assessment-comparison.md](../worker/docs/assessment-comparison.md)다.
- API 응답·화면·문구에 `not_observed`를 "해결", "고쳐짐", "차단됨"으로 표시하지 않는다. `compared` 상태도 워크플로 전체의 분석 완료나 안전 판정이 아니다.
- `counts`는 이미 보고된 정적 관찰(정보성 포함)의 개수이며 취약점 개수가 아니다.
- 워커 출력의 제한 정보(`limitations`, 9.4절)는 응답에 그대로 싣는다.

### 9.2 비교의 식별과 입력

- **식별**: 비교 실행(`comparisonRunId`)은 방향이 있는 (기준 `ScanRun`, 대상 `ScanRun`) 쌍으로 식별한다. `Idempotency-Key`는 받지 않는다. 쌍이 자연 키다.
- **입력**: 각 버전의 가장 최근 `completed` 검사 실행(`created_at DESC, id DESC`)이다. 비교 입력인 `assessment` 원문이 이미 정리돼 키가 비어 있는 검사는 입력으로 쓰지 않는다. 어느 버전에 새 `completed` 검사가 생기면 다른 쌍이므로 새 비교 실행이 만들어진다.
- **재사용**: 같은 쌍의 `queued`·`running` 실행이 있으면 새로 만들거나 SQS에 발행하지 않고 기존 실행을 `202`로 돌려준다. `completed` 실행이 있으면 발행 없이 `200`으로 돌려준다. 같은 쌍의 이전 실행이 `failed`·`timed_out`·`cancelled`뿐이면 새 실행을 만들어 `202`로 돌려준다(DB의 부분 유일 인덱스가 쌍당 `queued`·`running`·`completed` 한 건만 허용한다).
- 기준 버전 ID는 버전 등록 시 기록하지 않는다. 사용자가 두 버전을 직접 지정한다(기존 `workflow_versions` 변경 없음). 그래프 diff용 `workflow_comparisons`(V5)와 무관하다.
- 비교 실행 ID가 곧 워커 `taskId`다.

### 9.3 사용자 API (Frontend ↔ Backend)

기준 경로는 `/api/workflows/{workflowId}/assessment-comparisons`이며 Supabase 사용자 Bearer JWT가 필수다. 소유자는 토큰에서만 얻는다.

#### 9.3.1 비교 요청

- `POST /api/workflows/{workflowId}/assessment-comparisons`
- **헤더**: `Authorization: Bearer <supabase-access-token>`, `Content-Type: application/json`
- **요청 본문**: `{ "baseVersionId": "<uuid>", "targetVersionId": "<uuid>" }` (둘 다 필수, 같은 워크플로의 서로 다른 버전)
- **응답**:
  - `202 Accepted`: 새 비교 실행을 저장했거나 같은 쌍의 `queued`·`running` 실행을 돌려줬다(재사용 시 발행 없음). 발행 완료를 보장하지 않는다. 발행 결과를 알 수 없는 실패(시간 초과·연결 끊김·SQS 5xx 등) 뒤에도 실행을 보존해 `202`로 답하고, 발행이 확인되지 않은 시도는 회수기가 같은 `attemptId`로 다시 발행한다.
  - `200 OK`: 같은 쌍의 `completed` 실행이 이미 있어 그대로 돌려줬다(발행 없음).
  - `400 BAD_REQUEST`: 본문이 없거나 JSON이 아니다, `baseVersionId`·`targetVersionId`가 없거나 UUID가 아니다.
  - `400 SAME_VERSION_COMPARISON`: 두 버전 ID가 같다.
  - `401 UNAUTHORIZED`: 토큰 없음·유효하지 않음
  - `404 WORKFLOW_NOT_FOUND` / `WORKFLOW_VERSION_NOT_FOUND`: 타인 소유, 존재하지 않음, 삭제됨, 다른 워크플로의 버전, 잘못된 경로 UUID 중 하나. 발행 중 삭제로 실행이 취소된 경우도 `WORKFLOW_VERSION_NOT_FOUND`다.
  - `409 COMPLETED_SCAN_REQUIRED`: 기준 또는 대상 버전에 `completed` 검사가 없다(`failed`·진행 중 검사만 있는 버전 포함). `details.missing`에 `"base"`·`"target"` 중 부족한 쪽이 담긴다.
  - `415 UNSUPPORTED_MEDIA_TYPE`: `Content-Type`이 `application/json`이 아님
  - `503 COMPARISON_DISPATCH_UNAVAILABLE`: 최초 요청이 미확인 상태인 첫 시도를 여전히 맡고 있는 동안 SQS가 발행을 명확히 거부했다(SDK 재시도 없이 4xx). 실행은 `failed`(`error.code = comparison_dispatch_failed`, `retryable: false`)로 보존하므로 같은 쌍을 다시 요청하면 새 실행이 만들어진다. 워커가 이미 시작했거나 회수기가 발행을 넘겨받았다면 이 응답 대신 현재 실행을 `202`로 돌려준다.
- 삭제와의 경합: 요청은 삭제와 같은 잠금 순서(워크플로 행 선잠금)로 소유권·버전 생존을 확인한 뒤 실행을 만든다. 삭제의 취소 처리가 끝난 버전에 새 활성 실행이 커밋되지 않는다.

#### 9.3.2 상태·요약 조회 (폴링 대상)

- `GET /api/workflows/{workflowId}/assessment-comparisons/{comparisonRunId}`
- **프론트 폴링 규칙**: `executionStatus`가 `queued` 또는 `running`이면 2~3초 간격으로 재조회하고 종료 상태(`completed`, `failed`, `timed_out`, `cancelled`)에서 멈춘다.
- **응답**: `200 OK`(`{ "data": ... }`, DB만 조회하며 S3 호출 없음), `401 UNAUTHORIZED`, `404 COMPARISON_NOT_FOUND`(타인 소유·없는 ID·잘못된 UUID·워크플로나 기준·대상 버전 삭제).

응답 `data` 필드

| 필드                                   | 의미                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| :------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `comparisonRunId`, `workflowId`        | 비교 실행·워크플로 ID                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `base`, `target`                       | `{ versionId, versionLabel, scanRunId }`. 입력이 된 버전과 그 `completed` 검사 실행                                                                                                                                                                                                                                                                                                                                                       |
| `executionStatus`                      | `queued`, `running`, `completed`, `failed`, `timed_out`, `cancelled`                                                                                                                                                                                                                                                                                                                                                                      |
| `result`                               | `completed`일 때만 값이 있고 그 밖에는 `null`. `{ comparisonVersion, status, workerStatus, basis, counts, codes, backendCodes, limitations }`. `status`는 서버가 확정한 요약 판정(`compared`·`inconclusive`), `workerStatus`는 워커 원래 판정, `codes`는 워커 전역 사유 코드, `backendCodes`는 서버가 덧붙인 사유 코드(현재 `scan_versions_changed`만, 9.7절), `basis`는 `same_input`·`same_assessment_contract`·`incompatible_or_failed` |
| `result.counts`                        | `beforeFindings`, `afterFindings`, `persisting`, `notObserved`, `newlyObserved`, `inconclusive`                                                                                                                                                                                                                                                                                                                                           |
| `result.codes`                         | 비교 전체의 사유 코드(워커 순서 그대로)                                                                                                                                                                                                                                                                                                                                                                                                   |
| `result.limitations`                   | 고정 값(9.4절)                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `error`                                | `failed`·`timed_out`일 때 `{ code, message, retryable }`, 그 밖에는(`cancelled` 포함) `null`                                                                                                                                                                                                                                                                                                                                              |
| `createdAt`, `startedAt`, `finishedAt` | UTC 시각. 시작 전·종료 전에는 `null`                                                                                                                                                                                                                                                                                                                                                                                                      |

#### 9.3.3 상세 결과 조회 (`comparison`, 지연 조회)

- `GET /api/workflows/{workflowId}/assessment-comparisons/{comparisonRunId}/result`
- 소유권(워크플로·두 버전의 생존 포함)을 확인한 뒤 비공개 S3의 검증 통과한 `comparison` JSON을 그대로 반환한다. S3 버킷·키·직접 URL은 브라우저에 노출하지 않는다.
- **응답**:
  - `200 OK`: `{ "data": { "comparisonRunId": "...", "status": "compared", "backendCodes": [], "comparison": { ... } } }`. `comparison`은 워커 출력 원문이고, `status`·`backendCodes`는 요약과 같은 서버 확정 판정이다(9.7절). 둘이 다르면 `status`를 따른다
  - `401 UNAUTHORIZED`
  - `404 COMPARISON_NOT_FOUND`: 위와 같다. 결과 객체는 기준·대상 버전이 삭제된 뒤에만 정리되므로, 정리된 결과도 이 코드로 응답한다
  - `404 COMPARISON_RESULT_NOT_FOUND`: `completed` 실행인데 결과 객체 키가 없는 경우의 방어 응답. 정상 흐름에서는 발생하지 않는다
  - `409 COMPARISON_NOT_COMPLETED`: 아직 `completed`가 아님
  - `503 STORAGE_UNAVAILABLE`: 비공개 S3 읽기 또는 저장된 JSON 파싱 실패

### 9.4 항목 상태와 제한 정보

`comparison.rechecks`(이전 관찰마다 정확히 한 항목)와 `comparison.newFindings`(이전에 대응하는 관찰이 없는 이후 관찰)의 항목 `status`는 워커 계약 그대로다.

| 항목 상태        | 허용되는 해석                                                                                                                                                    |
| :--------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `persisting`     | 대응하는 정적 관찰이 양쪽에 있다. 같은 비밀 값·실제 수신자·실행 결과라는 뜻은 아니다                                                                             |
| `not_observed`   | 비교 가능한 동일 분석 범위에서 이전 관찰이 다시 나타나지 않았다. 해결·차단·정상 기능 보존을 뜻하지 않는다                                                        |
| `newly_observed` | 양쪽에서 해당 위치를 검사할 수 있었고 이후 보고서에서 새로 관찰됐다                                                                                              |
| `inconclusive`   | 규칙·근거·도구·범위·식별자·파일 대응 때문에 변화의 의미를 판정할 수 없다(미지원 형태로 바뀐 노드, 하위 파일 변경, 엔진·규칙 버전 변경 등). 사유는 항목의 `codes` |

제한 정보는 워커 출력의 고정 값을 응답에 그대로 포함한다. 요약 `result.limitations`와 상세 `comparison`(최상위 `scope`, `execution`, `behaviorPreserved`, `exploitBlocked`, `securityEquivalent`)의 값은 같다. 이 값과 다른 출력은 검증에서 거절한다(9.7절).

```json
{
  "scope": "all_reported_static_findings",
  "execution": "not_run",
  "behaviorPreserved": "not_verified",
  "exploitBlocked": "not_verified",
  "securityEquivalent": "not_claimed"
}
```

### 9.5 SQS 작업 메시지

보안 검사와 같은 큐(`SCAN_QUEUE_URL`)에 발행하며 메시지 종류는 `taskKind`로 구분한다. 백엔드는 `WorkerTaskMessage`(`taskKind`·`taskId`·`attemptId`·`attemptNumber`를 가진 sealed 인터페이스)로 두 종류를 같은 경로(`ScanTaskDispatcher`)로 발행하고, 발행 확인은 종류에 맞는 시도 표(`analysis_job_attempts`, `assessment_comparison_attempts`)의 `dispatched_at`에 기록한다. 로그에는 `taskKind`가 남는다.

| `taskKind`              | 메시지                  | 비고                                                                |
| :---------------------- | :---------------------- | :------------------------------------------------------------------ |
| `security_scan`         | `ScanTaskMessage`       | 6.1절. `contractVersion`은 `1.0.0` 그대로이며 `taskKind`만 추가됐다 |
| `assessment_comparison` | `ComparisonTaskMessage` | `taskId`는 비교 실행 ID. 아래 예시                                  |

```json
{
  "contractVersion": "1.0.0",
  "taskKind": "assessment_comparison",
  "taskId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
  "attemptId": "d2e3f4a5-b6c7-4d8e-9f0a-1b2c3d4e5f60",
  "baseScanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
  "targetScanRunId": "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812",
  "baseInputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
  "targetInputSha256": "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012",
  "attemptNumber": 1,
  "maxAttempts": 3,
  "enqueuedAt": "2026-11-30T00:10:00Z"
}
```

### 9.6 워커 내부 API (Backend ↔ Worker)

기준 경로는 `/internal/worker/v1/comparison-tasks/{taskId}/attempts/{attemptId}`이며 보안 검사의 `/internal/worker/v1/tasks/**`와 같은 서비스 전용 Bearer 토큰(`/internal/**` 보안 체인, 2.2절)을 쓴다. 인증 실패는 `401 WORKER_UNAUTHORIZED` / `403 WORKER_FORBIDDEN`, 없는 작업·시도는 `404 TASK_ATTEMPT_NOT_FOUND`다. 임대·최대 시도·재발행 설정은 보안 검사와 같은 키(`SCAN_LEASE_DURATION`, `SCAN_MAX_ATTEMPTS`, `SCAN_QUEUED_TIMEOUT`, `SCAN_DISPATCH_RETRY_DELAY`)를 공유한다.

```mermaid
sequenceDiagram
    participant FE as Frontend
    participant BE as Spring Boot API + DB
    participant SQS as AWS SQS
    participant WK as Worker Lambda
    participant S3 as Private S3

    FE->>BE: POST /api/workflows/{workflowId}/assessment-comparisons
    BE->>BE: 두 버전의 최신 completed 검사로 쌍 확정, 실행 저장 (queued)
    BE->>SQS: ComparisonTaskMessage 발행
    BE-->>FE: 202 Accepted (comparisonRunId)

    SQS->>WK: 이벤트 트리거 (taskKind = assessment_comparison)
    WK->>BE: GET .../assessments/before
    BE->>S3: 기준 검사의 assessment 읽기
    BE->>BE: queued -> running 전환, 임대 발급
    BE-->>WK: 200 OK (assessment + X-Scan-Run-Id, X-Input-Sha256, X-Lease-Expires-At)
    WK->>BE: GET .../assessments/after
    BE-->>WK: 200 OK (대상 검사의 assessment, 임대 변화 없음)
    WK->>WK: compareAssessment() 계산
    WK->>BE: PUT .../result (Idempotency-Key)
    BE->>BE: 출력 계약·입력 해시 검증, 검사 버전이 다르면 요약 status 조정
    BE->>S3: comparison 비공개 저장 (pending_objects 보호)
    BE-->>WK: 201 Created

    FE->>BE: GET .../assessment-comparisons/{comparisonRunId} (폴링)
    FE->>BE: GET .../{comparisonRunId}/result
```

#### 9.6.1 기준(before) assessment 다운로드와 실행 시작

- `GET .../assessments/before`
- **시작 호출**이다. `queued`이고 실행 가능한 시도만 받는다. 한 트랜잭션에서 `running`으로 전환하고 `started_at`과 임대(`now() + SCAN_LEASE_DURATION`)를 기록한 뒤 기준 검사(`scan_runs.assessment_s3_key`)의 assessment 원문 바이트를 `application/json`으로 그대로 반환한다. S3 읽기는 DB 잠금 밖에서 한다.
- **응답 헤더**: `X-Scan-Run-Id`(기준 검사 실행 ID), `X-Input-Sha256`(그 검사 입력 워크플로 원본의 SHA-256), `X-Lease-Expires-At`(UTC ISO-8601 임대 만료)
- **상태 코드**: `200 OK`, `401`/`403`, `404 TASK_ATTEMPT_NOT_FOUND`, `409 TASK_CANCELLED`(워크플로·버전 삭제 등으로 취소됨) / `TASK_IN_PROGRESS`(유효한 임대에서 이미 실행 중인 시도의 중복 호출) / `TASK_NOT_RUNNABLE`(종료된 시도 등, `X-Attempt-Terminal: true` 포함), `410 ATTEMPT_EXPIRED`, `503 STORAGE_UNAVAILABLE`
- `HEAD`는 상태를 바꾸는 요청이므로 `405 METHOD_NOT_ALLOWED`(`Allow: GET`)로 거절한다.

#### 9.6.2 대상(after) assessment 다운로드

- `GET .../assessments/after`
- `running`이고 임대가 유효한 시도에서만 호출할 수 있다(그 밖에는 `409 ATTEMPT_NOT_ACTIVE`, 만료는 `410 ATTEMPT_EXPIRED`, 취소는 `409 TASK_CANCELLED`). 임대 안에서 반복 호출할 수 있고 임대를 바꾸지 않는다. 응답 헤더 `X-Scan-Run-Id`·`X-Input-Sha256`은 대상 검사의 값이고 `X-Lease-Expires-At`은 현재 임대 만료 시각이다. `HEAD`는 `405`, S3 읽기 실패는 `503 STORAGE_UNAVAILABLE`이다.

#### 9.6.3 임대 연장

- `POST .../heartbeat`: 보안 검사와 같다(6.3절). 매번 `now() + 임대 길이`로 연장하고 `200 OK`로 `{ "data": { "taskId", "attemptId", "leaseExpiresAt" } }`를 돌려주며, `409 TASK_CANCELLED` / `ATTEMPT_NOT_ACTIVE`, `410 ATTEMPT_EXPIRED`를 반환한다.

#### 9.6.4 비교 결과 제출

- `PUT .../result`
- **헤더**: `Authorization: Bearer <worker-service-token>`, `Content-Type: application/json`, `Idempotency-Key: <sha256-of-raw-request-body>`(필수, 소문자 hex 64자, 원본 바이트의 SHA-256과 같아야 함)
- **본문 크기**: 최대 `COMPARISON_MAX_RESULT_BYTES`(기본 `3145728`, 3 MiB). `comparison` 자체는 계약상 2 MiB 이하다.
- **본문 공통 필드**: `contractVersion`(`"1.0.0"`), `taskKind`(`"assessment_comparison"`), `taskId`, `attemptId`(경로 값과 같아야 함), `baseScanRunId`, `targetScanRunId`(작업에 기록된 값과 같아야 함), `outcome`(`completed` | `failed` | `timed_out`)
  - `completed`: `comparison`(객체) 필수
  - `failed`·`timed_out`: `error: { "code": "<소문자 snake_case, 최대 80자>", "retryable": <boolean> }` 필수
- **처리 순서**: 헤더·본문 봉투 검사, 이미 수락한 시도의 멱등 재전송 확인, 실행 중·임대 유효 확인, 식별 확인, 출력 계약 검증, 저장. 같은 시도의 재전송은 임대가 만료된 뒤에도 같은 응답을 받는다. 실행 행을 먼저 잠근 뒤 시도 상태·임대 유효성을 별도 문장으로 읽는다(READ COMMITTED에서 잠금 대기 중 커밋된 변경을 놓치지 않기 위해).
- **상태 코드**:
  - `201 Created`: 최초 결과 수락. `{ "data": { "comparisonRunId": "...", "executionStatus": "completed" | "queued" | "failed" | "timed_out" } }`(재시도로 다시 큐에 넣었으면 `queued`)
  - `200 OK`: 이미 수락한 동일 제출(`Idempotency-Key` 일치)의 멱등 재전송. 최초 응답과 같은 값을 돌려주며 저장·재발행을 다시 하지 않는다.
  - `400 BAD_REQUEST`: `Idempotency-Key` 누락·형식 오류·본문 해시 불일치, JSON이 아닌 본문
  - `401` / `403`: 워커 인증 실패
  - `404 TASK_ATTEMPT_NOT_FOUND`
  - `409 RESULT_IDENTITY_MISMATCH`: 본문 `taskId`·`attemptId`가 경로와 다르거나 `baseScanRunId`·`targetScanRunId`가 작업 기록과 다름. 결과를 저장하지 않는다.
  - `409 IDEMPOTENCY_KEY_CONFLICT`: 이미 수락한 시도에 다른 `Idempotency-Key`로 재제출
  - `409 TASK_CANCELLED` / `ATTEMPT_NOT_ACTIVE`: 취소됐거나 실행 중이 아닌 시도
  - `410 ATTEMPT_EXPIRED`: 임대 만료 또는 새 시도로 대체된 지연 결과
  - `413 PAYLOAD_TOO_LARGE`: 본문이 최대 크기를 초과
  - `415 UNSUPPORTED_MEDIA_TYPE`: `Content-Type`이 `application/json`이 아님
  - `422 INVALID_RESULT`: 본문 봉투 위반(객체가 아님, `contractVersion`·`taskKind`·`outcome` 오류, 필수 필드 누락, `error.code` 형식 오류, `retryable`이 불리언이 아님) 또는 `comparison`의 출력 계약 위반·입력 해시 불일치(9.7절). 두 검사의 버전 차이는 422가 아니라 `201` 수락 후 요약 판정 조정이다. **아무것도 저장하지 않고** 실행은 `running`에 남는다(임대가 만료되면 회수기가 처리).
  - `503 STORAGE_UNAVAILABLE`: 결과 객체 저장 실패
- **`failed`·`timed_out` 처리**:
  - `outcome: "failed"`이고 `error.retryable`이 `true`이며 코드가 `cancelled`·`invalid_configuration`·`comparison_output_limit`이 아니고 남은 시도가 있으면 새 `attemptId`의 `queued` 시도를 만들어 다시 발행한다(응답 `201`, `executionStatus: "queued"`). 재발행이 실패해도 수락 응답은 바꾸지 않으며 미확인 시도는 회수기가 같은 `attemptId`로 다시 보낸다.
  - 그 밖의 `failed`는 실행을 `failed`로 마감한다. `outcome: "timed_out"`은 재시도하지 않고 `timed_out`으로 마감한다. 마감한 실행의 `error.retryable`은 `false`다. 워커가 보낸 자유 문구는 저장하지 않고 코드만 저장하며 `message`는 서버의 고정 문구다.
  - 재시도 소진·마감한 실행도 같은 쌍을 다시 요청하면 새 실행이 만들어진다(9.2절).

### 9.7 결과 검증 (출력 계약)

`outcome: "completed"`의 `comparison`은 저장 전에 `AssessmentComparisonValidator`가 워커의 `assessmentComparisonSchema`(`strictObject`, 값 범위, `.refine` 불변식)와 같은 규칙으로 검증한다. 입력 값은 오류 메시지에 담지 않는다. 비교는 Java에서 다시 계산하지 않고 형태와 불변식만 확인한다.

- **형태**: 정의된 필드만 있어야 하고(추가·누락 필드 거절, `null` 허용 필드도 키는 있어야 함), `comparisonVersion`은 `1.0.0`이며 9.4절의 제한 정보 다섯 값이 고정 값과 같아야 한다. 해시는 소문자 hex 64자, 정수는 JSON 정수 표기, `files`는 18개 이하, 항목(`rechecks`+`newFindings`)은 4,096개 이하, 값은 허용 열거(규칙·분류·심각도·claim·사유 코드 등)에 속해야 한다. compact JSON의 UTF-8 크기는 2 MiB 이하여야 한다.
- **불변식**: 파일 쌍 키 중복 금지, 항목 코드·파일 쌍 코드 중복 금지, `rechecks`는 이전 관찰이 있고 `newly_observed`가 아닌 항목만, `newFindings`는 이후 관찰만 있고 `newly_observed`·`inconclusive`만 허용, 항목 상태와 코드·양쪽 관찰의 일관성(예: `not_observed`는 `observation_not_seen_in_checked_scope` 포함·이후 관찰 없음), 분석 공백 코드가 있는 파일 쌍의 항목은 `inconclusive`만, `counts`는 항목에서 센 값과 정확히 같아야 한다.
- **`basis`·`status`**: `incompatible_or_failed`이면 `status`는 `inconclusive`, 모든 항목은 `inconclusive`, 전역 `codes`는 비어 있지 않아야 한다. 호환 가능한 비교는 두 해시와 `files`가 있어야 하고, 두 해시가 같으면 `same_input`, 다르면 `same_assessment_contract`이며, 항목이나 파일 쌍에 불확실성이 있으면 `inconclusive`, 없으면 `compared`다.
- **백엔드 교차 검증**(워커 출력 계약 밖, 이 실행의 검사 쌍과 대조):
  - `beforeSha256`·`afterSha256`이 `null`이 아니면 각각 기준·대상 검사의 `input_sha256`과 같아야 한다. `null`은 `basis`가 `incompatible_or_failed`일 때만 허용한다.
- 위반은 모두 `422 INVALID_RESULT`이며 S3 객체도 DB 행도 남기지 않는다.
- **검사 버전 차이에 따른 요약 판정 조정**(거절하지 않음): 워커는 assessment 안의 엔진·계약 버전과 파일별 규칙 프로필만 보므로, 검사 실행에 기록된 `engine_version`·`rules_version`·`assessment_version`이 다르더라도 `compared`를 낼 수 있다. 이때 서버는 결과를 받아 저장하되 요약 `result.status`를 `inconclusive`로 낮추고 `result.backendCodes`에 `scan_versions_changed`를 남긴다. `result.workerStatus`는 워커의 원래 판정이며, S3 원문(`GET .../result`의 `comparison`)과 `counts`의 항목 상태는 워커 출력 그대로이며, `GET .../result`도 서버 확정 `status`·`backendCodes`를 함께 반환한다. 요약 판정의 기준은 `result.status`이고, `backendCodes`가 있으면 항목별 `not_observed`도 확정된 변화로 해석하지 않는다. 결과를 거절하면 같은 쌍이 재시도만 반복하다 `timed_out`으로 끝나므로 거절하지 않는다.

### 9.8 임대·재시도·회수·삭제·정리

보안 검사(7절)와 같은 규칙을 따른다. 차이만 적는다.

| 항목               | 규칙                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| :----------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **시도·임대**      | 최대 `SCAN_MAX_ATTEMPTS`(기본 3)회. `GET .../assessments/before`가 `queued -> running`과 임대를 발급하고 `POST .../heartbeat`로 연장한다. 임대 만료 판정은 실행 행 잠금 뒤의 DB 시각 기준이다. 지연·대체된 시도의 결과는 `410 ATTEMPT_EXPIRED`로 거절한다.                                                                                                                                                                                                                          |
| **회수**           | `ComparisonLeaseRecovery`가 `ScanLeaseRecovery`와 같은 방식으로 만료된 `running` 임대와 `SCAN_QUEUED_TIMEOUT` 동안 시작되지 않은 `queued` 실행을 찾아 새 `attemptId`로 다시 `queued`로 만들고 발행한다. 시도를 소진하면 `timed_out`으로 마감한다(`lease_expired`, 큐 대기는 `queue_timeout`). 발행이 확인되지 않은 `queued` 시도는 `SCAN_DISPATCH_RETRY_DELAY` 뒤 같은 `attemptId`로 다시 발행하며 시도 횟수를 쓰지 않는다. 버전·워크플로가 삭제된 실행은 재발행하지 않고 취소한다. |
| **발행 실패**      | 최초 요청의 확정 거부는 9.3.1절. 발행 결과 불명이나 재시도 발행 실패는 실행을 보존한다.                                                                                                                                                                                                                                                                                                                                                                                             |
| **삭제 중 실행**   | 워크플로를 삭제하거나, 기준·대상 어느 쪽이든 비교 입력이 된 버전을 삭제하면 같은 트랜잭션(`WorkflowDeletionEvent`)에서 진행 중(`queued`/`running`) 비교와 그 시도를 `cancelled`로 바꾼다(`ComparisonCancellationListener`). 이후 워커의 `assessments/before`·`after`·`heartbeat`·`result`는 `409 TASK_CANCELLED`, 사용자 조회는 `404 COMPARISON_NOT_FOUND`다. `completed`·`failed` 등 종료된 실행은 취소하지 않는다.                                                                |
| **버전 purge**     | 버전 purge(`WorkflowVersionPurge`)가 그 버전이 기준 또는 대상인 비교 실행의 결과 객체(`result_s3_key`)도 함께 지운다. 객체를 지울 때마다 해당 행의 키를 비우고 실행당 S3 삭제 호출 상한(`MAX_DELETE_CALLS_PER_RUN`)에 포함하며, 모든 객체가 지워진 뒤에야 버전을 purge 완료로 표시한다. 요약(상태·개수)은 DB에 남지만, 버전이 이미 삭제된 상태이므로 실행 조회와 결과 조회는 모두 `404 COMPARISON_NOT_FOUND`다.                                                                     |
| **고아 객체 정리** | `WorkflowObjectCleanup`은 `assessment_comparison_runs.result_s3_key`도 참조로 취급한다. 결과 객체는 `pending_objects`에 먼저 기록한 뒤 업로드하고 실행 행을 커밋할 때 해제한다.                                                                                                                                                                                                                                                                                                     |

### 9.9 저장 경계 (DB와 S3)

| 위치                                                           | 저장 내용                                                                                                                                                                                                                                                                                                                                                                         |
| :------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PostgreSQL `workflow_hub.assessment_comparison_runs` (V11)     | 실행 ID(= `taskId`), 워크플로, 기준·대상 버전과 검사 실행, 실행 상태, 현재 시도·시도 횟수·최대 시도·임대 만료, 완료 요약(`comparison_version`, `comparison_status`, `basis`, 항목 개수, `codes`), `result_s3_key`, 오류(`error_code`, `error_message`, `error_retryable`), 시각. 요약은 `completed`일 때만 있고(`completed`이면 항상 있음) 결과 키는 purge로 먼저 사라질 수 있다. |
| PostgreSQL `workflow_hub.assessment_comparison_attempts` (V11) | 시도 상태(`queued`, `running`, `accepted`, `expired`, `cancelled`), 시작·임대·종료 시각, 결과 `Idempotency-Key`, 수락 시 실행 상태, 발행 시도·확인 시각                                                                                                                                                                                                                           |
| 비공개 S3                                                      | 검증을 통과한 `comparison` JSON(compact). 키는 `comparison-results/{workflowId}/{comparisonRunId}/{attemptId}/{uuid}/comparison.json`이며 같은 시도의 동시 재전송이 서로의 객체를 지우지 않도록 업로드마다 고유 경로를 쓴다. 브라우저에 노출하지 않는다.                                                                                                                          |
| 읽기 전용 입력                                                 | 기존 `scan_runs`의 `assessment_s3_key`, `input_sha256`, `engine_version`, `rules_version`, `assessment_version`. 워커는 이 assessment 원문을 `assessments/before`·`after`로 받는다.                                                                                                                                                                                               |

DB 제약: 기준·대상 버전과 검사 실행은 서로 달라야 하고, 같은 방향 쌍은 `queued`·`running`·`completed` 실행을 최대 1건만 허용하며(부분 유일 인덱스), 요약은 `completed`일 때만 있다.

### 9.10 합성 예시

모든 값은 합성 데이터다. 값은 워커 [fixtures](../backend/src/test/resources/analysis/comparison/README.md)의 형태를 따르지만 실제 워크플로·비밀·개인정보를 포함하지 않는다.

#### 9.10.1 비교 요청과 완료 조회

```http
POST /api/workflows/0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10/assessment-comparisons
Authorization: Bearer <supabase-access-token>
Content-Type: application/json
```

```json
{
  "baseVersionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
  "targetVersionId": "7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44"
}
```

응답 (`202 Accepted`):

```json
{
  "data": {
    "comparisonRunId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "base": {
      "versionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
      "versionLabel": "v1",
      "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba"
    },
    "target": {
      "versionId": "7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44",
      "versionLabel": "v2",
      "scanRunId": "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812"
    },
    "executionStatus": "queued",
    "result": null,
    "error": null,
    "createdAt": "2026-11-30T00:10:00Z",
    "startedAt": null,
    "finishedAt": null
  }
}
```

완료 후 `GET .../assessment-comparisons/{comparisonRunId}` (`200 OK`). 이전 관찰 2건이 `not_observed`로 보이고 1건이 `persisting`이며 1건이 새로 관찰됐다. 이 응답은 취약점이 해결됐다는 뜻이 아니다.

```json
{
  "data": {
    "comparisonRunId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
    "workflowId": "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
    "base": {
      "versionId": "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
      "versionLabel": "v1",
      "scanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba"
    },
    "target": {
      "versionId": "7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44",
      "versionLabel": "v2",
      "scanRunId": "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812"
    },
    "executionStatus": "completed",
    "result": {
      "comparisonVersion": "1.0.0",
      "status": "compared",
      "workerStatus": "compared",
      "basis": "same_assessment_contract",
      "counts": {
        "beforeFindings": 3,
        "afterFindings": 2,
        "persisting": 1,
        "notObserved": 2,
        "newlyObserved": 1,
        "inconclusive": 0
      },
      "codes": [],
      "backendCodes": [],
      "limitations": {
        "scope": "all_reported_static_findings",
        "execution": "not_run",
        "behaviorPreserved": "not_verified",
        "exploitBlocked": "not_verified",
        "securityEquivalent": "not_claimed"
      }
    },
    "error": null,
    "createdAt": "2026-11-30T00:10:00Z",
    "startedAt": "2026-11-30T00:10:02Z",
    "finishedAt": "2026-11-30T00:10:09Z"
  }
}
```

#### 9.10.2 분석 공백으로 `inconclusive`가 된 경우

노드가 지원하지 않는 형태로 바뀌어 경고가 사라진 경우의 요약이다. `not_observed`가 아니라 모든 항목이 `inconclusive`이며 상세 `comparison`의 항목 `codes`에 `coverage_changed`, `scope_not_checked`가 남는다. 엔진·규칙 버전이 다른 두 검사의 비교도 `status: "inconclusive"`다. 워커가 `compared`를 냈더라도 검사 실행의 버전이 다르면 서버가 `backendCodes: ["scan_versions_changed"]`와 함께 낮춘다(9.7절).

```json
{
  "executionStatus": "completed",
  "result": {
    "comparisonVersion": "1.0.0",
    "status": "inconclusive",
    "workerStatus": "inconclusive",
    "basis": "same_assessment_contract",
    "counts": {
      "beforeFindings": 5,
      "afterFindings": 1,
      "persisting": 0,
      "notObserved": 0,
      "newlyObserved": 0,
      "inconclusive": 6
    },
    "codes": [],
    "backendCodes": []
  }
}
```

#### 9.10.3 워커 → 백엔드: 결과 제출 (`PUT .../result`)

```http
PUT /internal/worker/v1/comparison-tasks/c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f/attempts/d2e3f4a5-b6c7-4d8e-9f0a-1b2c3d4e5f60/result
Authorization: Bearer <worker-service-token>
Content-Type: application/json
Idempotency-Key: <sha256-of-raw-request-body>
```

`comparison`은 한 건의 `not_observed` 항목만 가진 최소 예시다(실제 출력은 워커의 `assessmentComparisonSchema`를 따른다).

```json
{
  "contractVersion": "1.0.0",
  "taskKind": "assessment_comparison",
  "taskId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
  "attemptId": "d2e3f4a5-b6c7-4d8e-9f0a-1b2c3d4e5f60",
  "baseScanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
  "targetScanRunId": "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812",
  "outcome": "completed",
  "comparison": {
    "comparisonVersion": "1.0.0",
    "status": "compared",
    "basis": "same_assessment_contract",
    "beforeSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
    "afterSha256": "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012",
    "scope": "all_reported_static_findings",
    "execution": "not_run",
    "behaviorPreserved": "not_verified",
    "exploitBlocked": "not_verified",
    "securityEquivalent": "not_claimed",
    "files": [
      {
        "key": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
        "before": {
          "analysisKey": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
          "inputSha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
          "depth": 0,
          "coverageStatus": "analyzed",
          "policyDecision": "review"
        },
        "after": {
          "analysisKey": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
          "inputSha256": "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012",
          "depth": 0,
          "coverageStatus": "analyzed",
          "policyDecision": "allow"
        },
        "correspondence": "root",
        "codes": []
      }
    ],
    "rechecks": [
      {
        "filePairKey": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
        "before": {
          "id": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
          "ruleId": "CONTENT_SECRET_CANDIDATE",
          "category": "secrets",
          "severity": "high",
          "claim": "candidate",
          "nodeKey": null
        },
        "after": null,
        "status": "not_observed",
        "detailsChanged": false,
        "codes": ["observation_not_seen_in_checked_scope"]
      }
    ],
    "newFindings": [],
    "counts": {
      "beforeFindings": 1,
      "afterFindings": 0,
      "persisting": 0,
      "notObserved": 1,
      "newlyObserved": 0,
      "inconclusive": 0
    },
    "codes": []
  }
}
```

응답 (`201 Created`):

```json
{
  "data": {
    "comparisonRunId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
    "executionStatus": "completed"
  }
}
```

실패 제출 예시(`outcome: "failed"`, 재시도 가능하면 새 시도가 `queued`로 배정되고 응답의 `executionStatus`는 `queued`다):

```json
{
  "contractVersion": "1.0.0",
  "taskKind": "assessment_comparison",
  "taskId": "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
  "attemptId": "d2e3f4a5-b6c7-4d8e-9f0a-1b2c3d4e5f60",
  "baseScanRunId": "9f8e7d6c-5b4a-4321-9876-543210fedcba",
  "targetScanRunId": "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812",
  "outcome": "failed",
  "error": { "code": "comparison_output_limit", "retryable": false }
}
```

#### 9.10.4 주요 거절 응답

- **검사가 없는 버전 (`409 Conflict`)**:

```json
{
  "code": "COMPLETED_SCAN_REQUIRED",
  "message": "Both versions need a completed security scan before they can be compared",
  "requestId": "3f1c0f5e-52a8-4d2b-9a43-6b2f6f8f0c11",
  "details": { "missing": ["target"] }
}
```

- **같은 버전끼리 비교 (`400 Bad Request`)**:

```json
{
  "code": "SAME_VERSION_COMPARISON",
  "message": "baseVersionId and targetVersionId must be different versions",
  "requestId": "4a2d1e6f-63b9-4e3c-8b54-7c3a7a9a1d22"
}
```

- **출력 계약 위반 결과 제출 (`422 Unprocessable Content`)**: 위반 사유만 담고 입력 값은 담지 않는다. 아무것도 저장하지 않는다.

```json
{
  "code": "INVALID_RESULT",
  "message": "comparison violates the output contract: counts do not match the entries",
  "requestId": "5b3e2f7a-74ca-4f4d-9c65-8d4b8b0b2e33"
}
```

## 워크플로 적용 안내 (#92)

검사가 완료되고 다운로드가 허용된 버전의 소유자는 외부 AI 전송에 동의한 뒤 적용 안내를 생성할 수 있다. 생성은 버전당 한 번이며 실패하면 횟수를 소모하지 않는다. 같은 워크플로의 이전 버전 안내를 안내가 없는 새 버전으로 복사할 수 있고, 복사는 AI 생성 횟수를 소모하지 않는다. 작성자가 내용을 수정할 때 비밀값 검사에 통과해야 한다. 공개 버전 상세에는 안내 본문과 AI 생성·작성자 수정 여부가 포함되고, 소유자는 `GET .../guide`로 공개 여부와 관계없이 자신의 안내를 조회한다(없으면 `data: null`). 이미 안내가 있는 버전에서도 생성은 기존 내용을 덮어쓰며(수정본 포함), 프론트엔드가 생성 전에 덮어쓰기 경고를 보여준다. 생성 결과는 출력 토큰 4,000개와 20,000자를 넘으면 실패로 처리하고 횟수를 소모하지 않는다. 정확한 HTTP 요청과 오류 코드는 컨트롤러의 OpenAPI 어노테이션을 따른다.

같은 버전의 안내 작업이 진행 중일 때 생성·복사·수정 요청은 전체 처리 한도나 비밀값 검사보다 먼저 확인해 기다리지 않고 `409 GUIDE_BUSY`를 반환한다. 수정은 비밀값 검사를 트랜잭션 밖에서 실행하므로, 검사 중 안내가 바뀌면 저장하지 않고 `409 GUIDE_CHANGED`를 반환한다. 생성·복사·수정 요청 본문은 모두 1 MiB로 제한한다. 생성이 완료된 버전의 재생성은 `409 GUIDE_ALREADY_GENERATED`로 거절한다. 인스턴스당 생성과 비밀값 검사는 합쳐 최대 4건이며, 생성 중에는 건당 DB 연결 하나를 사용한다.

AI 요청은 허용 목록에 포함된 노드·파라미터·자격 증명 종류와 연결 구조 및 정제된 검사 요약만 보낸다. 원본 값, pinData와 자격 증명 이름은 보내지 않는다. 허용 목록에 없는 종류는 생략되거나 unknown으로 표현되므로 안내가 불완전할 수 있다. 생성 결과는 오류가 있을 수 있으며 검사 결과를 우선한다. 실제 OpenAI 연결과 생성 품질은 배포 환경에서 별도 확인한다.

백엔드는 `OPENAI_API_KEY` 환경 변수와 Gitleaks 실행 파일이 필요하다. Gitleaks 경로는 `GITLEAKS_EXECUTABLE`로 설정할 수 있다(기본값 `gitleaks`). 수정 요청에서 검사기를 실행할 수 없거나 검사에 실패하면 저장하지 않고 오류를 반환한다. 키와 안내 원문을 로그에 남기지 않는다.
