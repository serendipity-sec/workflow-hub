# PR #91 리뷰 후속 검증

대상은 이슈 #90, 리뷰 커밋 `828b1fa`다. 엔진 `0.12.2`와 외부 계약 `1.1.0`을 유지한다. 모든 재현 입력은 합성이며 워크플로·Code·셸·SQL은 실행하지 않는다. JavaScript/Python 파싱과 분석기의 출력만 검사한다.

## 수정한 공통 원인

| 영역           | 수정 및 회귀 대조                                                                                                                                                                                         |
| -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 가드 탐색      | 조회별 완료 노드 메모와 탐색·깊이 한도를 둔다. 25단 합류 그래프, 가드 없는 우회 입력, 순환 및 예산 소진을 검사한다. 한도를 넘으면 차단을 증명하지 않는다.                                                 |
| 가드 바인딩    | 조회 전후 revision을 동기화한다. `enabled=false`에서 만든 캐시를 `true` 변경 후 사용하지 않으며, 조회 도중 입력이 바뀌어도 차단으로 보고하지 않는다.                                                      |
| Code 계약      | v1/v2 및 주 출력만 가드로 인정한다. 비활성·오류 계속·미지원 버전·다른 포트·핀 출력 경로로 차단을 증명하지 않는다.                                                                                         |
| Hash 상태      | `update`는 같은 해시 객체의 출처 상태를 갱신한다. 반환값을 버리는 문장, 별칭, 객체 필드에 보관한 참조, 체인 및 조건부 갱신 후 `digest`에 입력 후보를 보존한다.                                            |
| 노드 설정 참조 | `$node[...].parameter`와 `$(...).params` 안의 식은 소비자 입력 문맥으로 평가한다. 대상 노드와 소비자의 입력이 다른 대조를 포함한다.                                                                       |
| 자기 재진입    | 일반 호출과 같은 제한된 `workflowInputs.value` 매핑을 재사용한다. 바인딩 설정 뒤 revision/valueRevision을 증가시켜 준비 중 임시 Trigger 캐시를 무효화한다. 재진입 미확인 표시는 유지한다.                 |
| 셸 구문        | 따옴표 내부의 `;`, 파이프, 가짜 명령과 실제 실행 구문을 구분한다. 명령·프로세스 치환과 `sh -c` 내부의 실행 파이프는 별도로 검사한다.                                                                      |
| 소스 고정      | 같은 저장소의 전체 SHA checkout이 빌드 전에 성공해야 하는 제한된 `clone && cd && checkout && build` 형태만 고정으로 인정한다. 이후 checkout, 다른 디렉터리, `;`/`                                         |     | `, 단순 체크섬 출력·무관한 서명은 후보를 지우지 않는다. |
| Python SQL     | 일반 `with`/`async with` 대상은 이전 정적 문자열 증명을 무효화하고 외부 입력 후보를 전달한다. 중첩 튜플/리스트 분해 대입은 대응하는 값별로 정적 SQL·출처를 추적한다. 불명확한 분해는 보수적으로 유지한다. |
| 객체 타입      | 나중의 스프레드·계산된 키가 앞선 속성을 덮어쓸 수 있으면 타입을 증명하지 않는다. 마지막에 명시적으로 대입한 배열 및 직접 빈 배열의 기존 증명은 유지한다.                                                  |
| 설정 예시      | 숫자 비밀번호 `000000`과 일반 단어 `SET`은 placeholder로 낮추지 않는다. 확인된 Set placeholder에는 필드명 추론만으로 `secret_candidate`를 다시 붙이지 않는다. 별도 탐지 근거는 유지한다.                  |
| 전송 범위      | `.all().map(...)`의 대표 항목을 내부적으로 `first()`로 읽어도 전송 범위를 첫 항목으로 좁히지 않는다. 출처와 컬렉션 크기 미확인은 보존한다.                                                                |
| 로컬 목적지    | 앞선 가드가 정상 경로를 막아도 직접 설정된 로컬 주소의 `configuration` 근거를 보존한다. 실제 요청·내부망 도달이 확인됐다는 뜻이 아니다.                                                                   |
| 테스트 환경    | Python 회귀는 지정된 `PYTHON` 실행 파일을 우선하며 PATH에 Python이 없는 대조를 포함한다.                                                                                                                  |

## 추가 검증과 반증

main 대비 전체 PR과 신규 파일을 대상으로 Codex `/review`를 실행했다. 추가 지적 두 건은 모두 재현해 수정했다. `alwaysOutputData=true`인 IF는 거절 응답에도 빈 아이템을 true 출력으로 만들 수 있으므로 승인 전용 분기 증명에서 제외한다. 독립 `scan-static`에서도 차단 가드 뒤의 로컬 주소 설정 근거를 유지한다. 각 수정의 정상·부정 대조를 추가해 현재 회귀는 19개 그룹이다.

자기 호출의 명시적 매핑과 준비 중 캐시 문제는 각각 합성 회귀로 재현했다. 특히 수정된 코드에서 자기 재진입 revision 증가 두 줄만 제거한 별도 메모리 모듈을 검사하면, 후속 Code의 비밀 입력 출처가 다시 사라진다. 두 줄을 포함한 원본 모듈은 출처와 `subworkflow_self_reentry_unverified`를 보존한다. 제출 코드를 실행한 실험이 아니다.

스프레드 지적의 예제 `{ value: [], ...{ value: {} } }.value`를 배열로 오판하는 것은 확인했다. 다만 이 MemberExpression 초기화는 소유 배열로 등록되지 않아, 원래 예제로 `length === 0` 가드를 확정하거나 HTTP 검사를 누락시키는 영향까지 재현되지는 않았다. 타입 오류는 수정하고, 원래 예제가 차단 가드가 되지 않는 회귀도 유지한다. 검증하지 못한 영향을 확정한 것으로 보고하지 않는다.

n8n의 핀 출력은 개발·수동 실행에서 노드 실행을 대체하며 운영 실행은 무시한다. 실행 모드가 주어지지 않은 이 정적 프로필은 핀 출력 경로로 모든 실행의 차단을 증명하지 않는다. 기존 `unsupported_config`를 안전 판정으로 바꾸지 않는다.

## 반영하지 않은 호환성 제안

`0.12.1 original`의 확장 진단을 끄라는 지적은 생성 이력과 맞지 않는다.

- 기준 `3c73a41`의 엔진은 `0.12.0`이며 worker 트리에 `0.12.1`이 없다.
- 최초 `0.12.1` 커밋 `7fd7b09`부터 `extendedDiagnostics`와 `groupAnalysisGaps`가 켜져 있다.
- 저장된 original 56개와 precision 56개는 현재 검사기로 각각 56/56 재생됐다. 두 프로필의 확장 진단을 끄면 이 역사적 의미가 바뀐다.
- [PR 답글](https://github.com/serendipity-sec/workflow-hub/pull/91#discussion_r4818222770)에 근거를 남겼으며 CodeRabbit도 재검토 후 해당 지적을 철회했다.

## 검증 범위

후속 경계 검토에서 셸 원문 크기·구문·토큰/명령 예산이 소진되면 `shell_supply_chain_analysis_partial`과 partial coverage가 남도록 추가했다. 설정 예시와 외부 입력이 섞인 분기는 placeholder로 확정하지 않으며, 성공한 `reset --hard`·`switch --detach` 전체 SHA 고정 대조도 유지한다.

`test/pr91-review-findings.test.mjs`의 19개 추가 회귀 그룹을 포함한 Node 24 worker verify가 1,206/1,206 통과했다(실패·skip 0). 최초 16개 그룹과 기존 이슈 회귀·가드·하위 호출 대조 24개도 40/40 통과했다. 변경 전 빌드에서는 최초 추가 회귀 중 14개가 실패했다. Python 헬퍼와 PYTHON 탐색 테스트는 소스 파일을 직접 읽으므로, 이 변경 전 빌드 대조에서는 이미 수정된 소스를 사용했다. 해당 Python 결함의 변경 전 출력은 별도 헬퍼 재현에서 확인했다. 1차 리뷰의 두 추가 사례도 각각 수정 전 실패를 확인했다.

정적 코퍼스 27/27, legacy/current 12/12와 루트 check·tooling 6/6·제목 검사가 통과했다. 저장 결과 157개(original 56·precision 56·후속 45)의 inspection·coverage 재생과 파일 바이트 불변을 확인했다. 고정 Docker 이미지의 실제 도구 8개 사례·격리 9개·실패 경로 4개와 native 프로필 47개 단언도 통과했다. Windows 샌드박스의 junction 권한으로 실패한 기존 테스트는 같은 전수 검사를 일반 권한에서 재실행해 통과했다. 이 문서의 검사 수를 모집단 정밀도·재현율이나 실제 서비스 안전성으로 해석하지 않는다. 실제 팀 API·AWS 배포 검증은 포함하지 않는다.

## 의미 확인 출처

- [Node.js 24 Hash.update](https://nodejs.org/docs/latest-v24.x/api/crypto.html#hashupdatedata-inputencoding): 수신 해시의 입력을 갱신하고 같은 Hash를 반환한다.
- [Python with 문](https://docs.python.org/3.12/reference/compound_stmts.html#the-with-statement), [대입 문](https://docs.python.org/3.12/reference/simple_stmts.html#assignment-statements): 컨텍스트 진입값 대입과 원소별 분해 대입 의미.
- [고정 n8n nodeParameterGetter](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/workflow/src/workflow-data-proxy.ts): 현재 실행 인덱스·소비자 노드·입력으로 파라미터 식을 평가한다.
- [n8n 핀 데이터](https://docs.n8n.io/build/work-with-data/pin-and-mock-data.md): 개발/수동 실행과 운영 실행의 구분.
- [0.12.1 최초 보고서 구현](https://github.com/serendipity-sec/workflow-hub/blob/7fd7b091745602359aa5646a7952916dd43eb730/worker/src/service/service-report.ts): 과거 표시 프로필의 기준.

공식 문서와 고정 소스를 대조했다. n8n 인스턴스에서 임의 워크플로를 실행하거나 외부 셸 명령을 실행한 검증은 아니다.
