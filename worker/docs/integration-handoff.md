# 초기 검사 결과와 서비스 연결 자료

기존 작업은 [#14](https://github.com/serendipity-sec/workflow-hub/issues/14)·[#18](https://github.com/serendipity-sec/workflow-hub/issues/18), 0.11.0 후속 구현은 [PR #71](https://github.com/serendipity-sec/workflow-hub/pull/71)로 추적한다. 현재 HTTP 작업·검사·비교 API는 [백엔드의 실제 계약](../../docs/SCAN_API_CONTRACT.md)을 따른다. 이 문서의 표시 원칙은 연결된 프론트 화면을 검증했다는 뜻이 아니다. 팀 배포·VPC·IAM·SQS 검증은 로컬 HTTP·격리 시험과 구분한다.

## 워커 호출과 결과

신규 서비스 진입점은 `node dist/cli.js inspect <workflow.json> [evidence.json] [--llm]`이다. 기존 `assess`·`scan`·초기 SQL 명령과 과거 검증 이력은 호환/재현을 위해 보존한다. 신규 서비스가 초기 SQL 전용 `mock-once`를 10개 항목 통합 검사로 사용하면 안 된다.

프로그램 진입점은 `src/service/inspection.ts`의 `inspectFile`, 이미 검사한 결과 표시에는 `presentInspection`이다. 결과는 `inspectionSchema`로 검증한다.

0.9.0–0.11.0은 서비스 묶음·설명을 1.1.0으로 제공하고(`0.10.0`부터 `serviceScope`에 `sinkReachableGapCount`·`isolatedGapCount` 도달성 집계 포함), 과거 0.8.0 및 이전 보고서는 1.0.0 표시를 재현한다. `coverage <assessment.json> [inspection.json]`의 [원인 분류 결과](coverage-causes.md)는 환경·정의 누락·검사기 확장·혼합 원인·지원 범위를 구분하며 원래 판정을 바꾸지 않는다. 1.1.0 화면 분류도 같은 원인 등록부를 사용한다. [0.10.0 성능·범위 기록](performance-and-scope-0.10.0.md)은 과거 결과이며, 현재 결과는 [0.11.0 평가](../validation/security-improvement-20261203/README.md)를 따른다.

| 필드                       | 의미                                                                     |
| -------------------------- | ------------------------------------------------------------------------ |
| `inspectionVersion: 1.1.0` | 엔진 0.9.0–0.11.0의 서비스 전달용 묶음 버전                              |
| `inputSha256`              | 검사한 정확한 원본 바이트의 SHA-256                                      |
| `assessment`               | 10개 범주의 원본 정적 검사·위치·근거·오류·범위·수정 계획                 |
| `serviceReport`            | 고정 한국어 기능 설명, 위험 후보와 관찰, 분석 공백, 환경 확인, 지원 범위 |
| `llm`                      | 선택적 보조 설명 또는 미실행/실패 원인. 검사 판정을 바꾸지 않음          |

별도 AI 보조 검사는 이번 정적 작업 범위에서 보류한다.

원본과 서비스 설명, LLM 문맥은 같은 파일·검사 결과에 결합되며 스키마가 재계산해 검증한다. 모델 설명은 부분 선택한 근거에만 연결한다. 공백 없는 JSON 직렬화 기준으로 전체 결과 약 6MiB를 수용하도록 설계하되 실제 API의 제한과 저장 방식을 확인해 어댑터를 맞춘다. 들여쓰기가 있는 CLI 출력은 더 커질 수 있으므로 기계 전달 시 공백 없는 직렬화와 실제 바이트 수를 사용한다. 검사 입력·도구 제한은 [assessment.md](assessment.md)를 따른다.

## 프론트 표시 원칙 — 항목 4의 워커 출력

1. **어떤 기능인가:** `functions`의 활성 노드 기능과 연결 근거를 표시한다. 실제 업무 목적·실행 성공을 추측하지 않는다.
2. **무엇을 확인/수정할까:** `findings`의 위치·이유·조치·수정 조건을 표시한다. `observations`는 일반 기능 관찰이며 취약점 수로 더하지 않는다.
3. **어디까지 검사했나:** `analysisGaps`는 실제 미지원/한도/누락 정의, `environmentChecks`는 사용 전 주의사항, `scopeNotes`는 개인정보 문맥 모델의 언어·완전성 등 범위 안내다. 실행 환경·권한·정책을 사용자 필수 입력으로 요구하지 않는다. 기존 개인정보·키·민감정보 탐지는 유지한다.
4. **실행 상태:** `executionStatus=completed`와 `analysisStatus=complete`면 “초기 정적 검사 범위 완료”로 표시할 수 있다. `securityReviewRequired=true`면 위험 또는 분석 공백의 검토를 함께 표시한다. `analysisStatus=review_required`면 “검사 완료 · 추가 보안 검토 필요”다. 어느 경우도 초록색 안전 보증으로 바꾸지 않는다. 도구 실패는 `completed_with_errors`, 입력/실행 실패는 `failed`다.
5. **LLM:** `generated`면 “AI가 고른 주요 확인 항목”으로 별도 표시하고 근거 참조를 제공한다. 모델은 기존 근거를 최대 8개 선택하고 워커가 고정 설명을 작성한다(`method: model_selection_with_deterministic_text`). 없으면 고정 설명을 표시한다. 결과는 평문으로 렌더링한다.
6. **수정·재검사:** 지원 수정만 새 파일로 만들고 새 버전으로 등록한다. 이전 승인·근거는 새 해시에 자동 승계하지 않는다. `compare-assessment`와 `diff-definitions` 결과로 경고 변화와 기능/범위 감소를 구분한다.

원시 `partial`은 원본 검사 이력에 보존하고 화면에는 선언한 서비스 범위의 상태를 표시한다. 환경 주의와 문맥 모델 완전성만으로 미완료 처리하지 않지만, 치명적일 수 있는 미해석 경로나 이미 발견한 위험을 범위 밖으로 빼지 않는다. `serviceScope`의 전체 수와 `omitted`를 함께 사용해 카드 한도에서 생략된 위험도 안내한다. 한국어 개인정보 모델 확대는 이번 사용자 결정에 따라 진행하지 않았다.

## 백엔드 연결과 표시 소비자

현재 체크아웃의 `ScanController`, `WorkerTaskController`, `AssessmentComparisonController`, `WorkerComparisonTaskController` 및 OpenAPI를 기준으로 한다. `contracts/openapi.yaml`은 초기 SQL 모의 계약이다. 정적 결과는 작업 API에서 version·scan·원본 해시와 메타데이터 일치를 검증한다. 비교 검증기는 세 확장 규칙 ID를 허용하며 버전 차이를 위험 해소로 해석하지 않는다. 현재 변경에 대한 백엔드 시험 결과는 [검증 기록](../validation/security-improvement-20261203/README.md)을 따른다.

현재 main의 `SecurityCheckPanel.tsx`와 `ScanReportDetail.tsx`는 정적 검사 요청·상태·결과를 소비한다. 이번 작업에서 프론트 변경이나 새 브라우저 통합 검증을 수행하지 않는다.

[Lambda 어댑터](lambda-adapter.md)는 로컬 준비 및 검증 대상으로, 완료 여부는 해당 문서와 검증 기록을 따른다. 실제 팀 환경의 SQS·VPC·IAM·네트워크, S3 객체 수명, 취소·장애 복구와 화면 연결은 배포 환경에서 별도로 검증해야 한다. 로컬 Docker/RIC 결과는 운영 배포 증거가 아니다. 모든 n8n workflow에 대한 완전한 분석을 전제하지 않는다.
