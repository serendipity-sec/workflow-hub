# 평가 비교 픽스처

`AssessmentComparisonValidatorTests`와 평가 비교 API 테스트가 쓰는 합성 입력이다. 모든 파일은 워커의 실제 함수(`assessBytes()`, `compareAssessment()`)로 만든다. 손으로 쓴 JSON이 아니다.

## 픽스처

각 `<이름>.json`은 `{ description, base, target, comparison }`이다. `base`·`target`은 `inputSha256`, `engineVersion`, `rulesVersion`, `assessmentVersion`이고 `comparison`은 `compareAssessment()` 출력 그대로다. `<이름>.base-assessment.json`과 `<이름>.target-assessment.json`은 워커가 입력으로 받는 원본 평가 보고서(compact JSON)다. 백엔드는 이 파일을 테스트에서 워커 대역에 내려준다.

| 이름               | 기준 -> 대상 변경                                                                                  | 비교 결과                                                                                                                                  |
| ------------------ | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `secret-removed`   | 합성 자격 증명 값이 박힌 노드의 `password`를 `={{ $env.DB_PASSWORD }}` 참조로 바꾼다.              | `compared` / `same_assessment_contract`. 비밀 후보 관찰은 `not_observed`, 의존성 관찰은 `persisting`.                                       |
| `unsupported-node` | 경고가 있던 HTTP Request 노드(`allowUnauthorizedCerts: true`)에서 `typeVersion`만 지원하지 않는 99로 바꾼다. 기준과 대상의 다른 값은 같다. | `inconclusive` / `same_assessment_contract`. `rechecks` 5개와 `newFindings` 1개, 총 6개 항목이 모두 `inconclusive`(`coverage_changed`, `scope_not_checked`). `not_observed`는 없다. |
| `engine-changed`   | 기준 보고서가 엔진 0.3.0 형식, 대상 보고서가 엔진 0.10.0이다.                                      | `inconclusive` / `incompatible_or_failed`. 전역 코드 `assessment_engine_changed`, 모든 항목 `inconclusive`.                                 |
| `persisting`       | 노드 배열 순서만 바꾼다(입력 해시는 달라진다).                                                     | `compared` / `same_assessment_contract`. 6개 항목 모두 `persisting`.                                                                        |

`not_observed`는 "검사된 범위에서 더 보이지 않는다"는 뜻이다. 문제가 해결됐다는 뜻이 아니다.

## 알아둘 점

- `rulesVersion`: 워커 평가 보고서에는 최상위 `rulesVersion`이 없다. 스캔 API 계약(`docs/SCAN_API_CONTRACT.md`)의 예시처럼 `engineVersion`과 같은 값을 쓴다.
- `engine-changed`의 기준 보고서는 실제 0.3.0 엔진이 낸 출력이 아니다. 워커 테스트(`worker/test/assessment-compare.test.mjs`의 "이전 엔진" 케이스)와 같은 방식으로 현재 보고서에서 파생했다(`engineVersion`을 0.3.0으로, 확장 규칙을 legacy 집합으로 줄이고, `functionSummary`·`findingPresentation`을 제거). 워커의 보고서 스키마는 통과한다.
- 평가 보고서의 gitleaks·native 도구 결과는 샌드박스를 실행하지 않고 워커 단위 테스트와 같은 합성 값을 넣었다. 평가 시각은 `2026-11-22T00:00:00.000Z`로 고정해 같은 입력이면 같은 출력이 나온다.
- 입력은 모두 합성이다. 실제 토큰·비밀·개인정보는 없다. `secret-removed`의 `password` 값도 가짜 문자열이다.
- 이 파일들은 백엔드의 검증·저장·표시 계약을 확인하는 용도다. 워커 분석의 정확도나 커버리지를 증명하지 않는다. 비교 결과의 의미는 워커 쪽 테스트(`worker/test/assessment-compare.test.mjs`)가 다룬다.

## 다시 만들기

Node 24 이상과 저장소 루트 기준 경로가 필요하다. 생성 스크립트는 워커 빌드 결과(`worker/dist`)를 직접 import하고, 각 비교가 워커의 `assessmentComparisonSchema`를 통과하는지와 위 표의 기대 상태를 확인한 뒤에만 파일을 쓴다. `unsupported-node`는 비교 상태, `rechecks` 5개와 `newFindings` 1개(합계 정확히 6개)를 확인하고, 합친 모든 항목이 `inconclusive`이며 `not_observed`가 하나도 없는지 검사한다.

```sh
npm --prefix worker ci
(cd worker && node node_modules/typescript/bin/tsc)   # 또는 npm --prefix worker run build
node backend/src/test/resources/analysis/comparison/generate-fixtures.mjs
```

워커 코드나 버전이 바뀌면 다시 만들어 diff를 확인하고, 백엔드 테스트(`cd backend && ./gradlew test --tests 'dev.workflowhub.analysis.service.AssessmentComparisonValidatorTests'`)를 실행한다.
