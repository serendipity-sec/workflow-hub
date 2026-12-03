# PR #71 리뷰 수정 검증 (2026-12-03)

엔진 0.11.2는 0.11.1의 Codex·CodeRabbit 리뷰에서 별도 합성 사례로 재현한 판정 누락·오탐과 Lambda 취소·전송·빌드 구성을 수정한다. assessment 1.1.0·rules 0.2.0·내부 계약 1.0.0을 유지하며 이전 결과를 새 버전으로 재해석하지 않는다. 업로드한 workflow·Code·표현식과 외부 LLM을 실행하지 않는다.

## 수정과 회귀 범위

- `delete o.p`는 수신 객체와 computed key의 효과를 한 번씩 평가하고 getter를 호출하지 않은 채 현재 own property·descriptor를 제거한다. 확정된 allocation의 alias도 최신 heap을 읽는다. 불확실한 key·수신 객체·여러 allocation 대안은 안전으로 지우지 않는다. 배열 요소 삭제는 빈 슬롯을 만들고 다른 인덱스를 이동시키지 않는다.
- 배열의 확정된 원시값 `length` 대입은 숫자 변환과 잘린 요소 제거를 반영하고 대입식 자체는 원래 RHS를 반환한다. 초기·인덱스 대입의 길이, alias, named property, scalar snapshot과 분기상 수정되지 않은 객체를 유지한다. 잘못된 길이는 예외로, 사용자 정의 변환·알 수 없는 범위는 기존 후보와 진단을 보존한다. 미지원 호출 뒤에는 descriptor와 배열 길이·순서가 불확실함을 반영해 삭제 실패·원소 이동의 후보를 유지한다.
- switch는 미일치 case 식의 효과를 다음 판별로 전달하고 fallthrough에서 selector를 다시 평가하지 않는다. optional delete는 최종 getter를 읽지 않으며, 일반 optional chain도 nullish 단축 경로와 예외 경로를 함께 보존한다.
- 사용하지 않는 하위 호출은 일반 규칙 뒤에 materialize해 큰 매퍼가 별도 Code 전송 근거를 선점하지 않게 한다. 사용하지 않는 자식의 독립 효과도 유지한다.
- 쿼리 이름은 표현식과 URL 인코딩을 구분해 해석하며 원래 쿼리 값의 template hole만 출처로 사용한다. 다른 URL 매개변수의 출처가 고정 쿼리에 섞이지 않는다. 동적 JSON 모드·미확정 이름은 partial로 남긴다. v2 NLP 메타데이터가 잘못되면 해당 모드만 실패하고 기존 Python 근거와 v1 읽기 호환성을 보존한다.
- 재시도는 고정 n8n의 최소 두 시도를 반영한다. Postgres 기본 insert와 활성 executeQuery, SELECT INTO 쓰기, Merge suffix 충돌의 빈 값 보존을 구분한다.
- heartbeat의 terminal API 오류를 실제 분석 자식 프로세스가 일반 취소 오류로 바꾸더라도 controller의 원래 abort 원인을 전파한다. 취소·만료는 ack하고 인증 실패·알 수 없는 conflict는 SQS 부분 실패로 남긴다. 결과는 취소 후 제출하지 않는다.
- 비밀정보 CI 예외는 합성 RIC 및 실제 과거 0.10 보고서 fixture의 재계산한 analysis/node SHA-256 다섯 값에 한정한다. 정확한 파일·필드·값만 예외로 지정했고 다른 파일·다른 필드·미등록 값·같은 줄의 추가 비밀정보 네 대조군은 계속 탐지한다.
- native profile의 이전 검증 입력에 섞여 있던 다른 노드의 필드를 실제 HTTP/command schema로 나눴다. 검토된 enum, 파싱한 문자열의 이름·정확한 span, 원시 technical-context 근거 보존과 unknown 역할 후보 유지를 확인한다. 기존 long-text·예산·격리 검증은 유지한다.

자동 리뷰 본문의 추가 Minor 30개·Nit 6개도 모두 대조했다. 호출별 문맥·얕은 Merge·확인된 매칭 키 부재, 최종 호출 진단과 승인 경로, 정밀 시각 비교·늦은 임대 응답, 비활성 출력·첫 item·Postgres 치환/줄 주석·동적 URL 경로를 수정했다. URL은 원래 표현식 hole만 보존하며 확정 문자 조각의 dot/query/fragment 및 raw TAB/CR/LF 정규화를 반영한다. Trigger 기본 모드는 고정 실행 코드의 passthrough fallback과 대조해 비문제로 확인했고, 실제 과거 소스가 생성한 0.10 보고서의 두 원래 digest로 읽기 호환성을 검증했다. 2773af1의 후속 자동 리뷰 6건과 중복 설계 지적 2건도 대조했다. 호출별 입력 예산 격리·높은 배열 인덱스·불확실한 일반 descriptor·Postgres 활성 매핑·생략된 Merge 옵션·정확한 heap 한도 단언을 보강했다. 쿼리 이름을 원래 hole로만 조립하고 확대 예산도 유지했다. 전체 처리 근거와 미지원 경계는 [추가 리뷰 대조표](pr71-review-body-followup-20261203.md)에 기록한다.

최종 후속 리뷰에서는 독립 호출 예산의 순환 재진입·미완성 자식 캐시·늦은 투영 소진도 회귀로 닫았다. 현재 소스의 Codex 리뷰는 미해결 지적 없음이며, 메모리 내 컴파일·집중 검사 244개와 합성 대조를 통과했다. 통합 검사는 아래와 같이 따로 실행했다.

## 실행 확인

- Node 24.14.0에서 worker `npm ci` 및 `npm run verify`: 1,049개 통과, 실패·skip 0. Windows sandbox의 junction 생성 제한으로 한 차례 실패한 기존 경계 테스트를 그대로 유지하고 호스트 권한에서 전체 검증했다.
- 실제 분석 자식 프로세스로 취소·만료·인증 실패·알 수 없는 conflict를 회귀 검증했다.
- 새 정적 이미지의 native profile: 47개 assertion 통과.
- 새 Lambda 이미지의 실제 RIC: 6회 호출 통과. 반복 검사·실제 native 도구 완료·hash/JSON 오류·비교·다른 큐 거절·Bearer·결과 원문 해시를 확인했다. HTTPS 인증서 검증을 유지하며 미신뢰 CA와 호스트 이름 불일치도 실제 TLS에서 거절했다. RIC의 루트 도구 file 의존성을 제거하고 기본 SDK 빌드 경로로 컴파일했다.
- 최초 r7의 Windows bind mount에서는 상태 파일을 읽는 동안 mock의 원자적 교체가 일시적으로 거절돼 harness가 실패했다. 실패 원본을 보존하고, 교체의 PermissionError만 최대 100회·10ms 간격으로 재시도한 동일 r7 이미지의 별도 실행 6회가 통과했다. 이후 최종 r15 이미지도 위 6회를 통과했다. 지속되는 권한 오류는 예외로 남기며 실제 분석·작업을 재시도한 결과가 아니다.
- 백엔드 `spotlessCheck test bootJar`: 전체 482개 통과, 실패·skip 0. 이후 최종 RIC fixture로 갱신해 같은 Lambda 결과 API 테스트 1개와 빌드를 다시 확인했다. 합산해 483개로 세지 않는다. 루트 형식·도구 6개·PR 제목 검사도 통과했다.
- 고정된 개발 입력 43개를 새 이미지로 재검사했다. 모두 partial/inconclusive이며 Gitleaks·NLP·Python이 각 43회 완료했다. 기존 29명제는 TP10/미탐1/FP0/TN12/U6, 별도 tq 대응 보조 집계는 TP11/미탐0/FP0/TN12/U6으로 유지됐다. 홀드아웃이나 일반 정확도 측정이 아니다.
- source/dependency/dist manifest SHA-256: `682cf113e7136837a672e8c3ba89f93740e6f9de6086263dbd8db9aaf335bce9` (132개 파일).
- 정적 이미지 로컬 ID: `sha256:ed5f3daa15f051980c1fecc70f4c769f3d336c368087b1c553b48b959b8bfdd0`.
- Lambda 이미지 로컬 ID: `sha256:8451415632dcf889e279d9505ed90ab62e2de81d1069b45681cf7a8b2fdcdc6f`.

백엔드의 합성 fixture는 이 실제 RIC 0.11.2 산출물로 갱신했다. workflow bytes와 식별 해시는 그대로이며 이전 S5 fixture와 증거는 별도 보존했다. 상세 출처는 backend fixture의 `lambda-provenance.md`를 따른다. 원본 사용자 workflow·토큰·개인정보를 추가하지 않았다.

## S5 평가와 구분

후속 리뷰의 마지막 간접 호출 사례는 공개 HEAD `0fb446e` 전체 소스를 별도로 컴파일해 대조했다. `Reflect.apply`로 새 객체 별칭을 다른 객체에 넣은 뒤 그 별칭을 수정하는 복합 경로는 두 버전 모두 후보를 놓치고 같은 미지원·부분 분석 진단을 냈다. 중간 미커밋 버전과의 차이를 공개 PR의 새 회귀로 분류하지 않았으며, 이 기존 추적 한계를 안전·완전 분석으로 해석하지 않는다. 합성 양성·음성 대조와 독립 빌드 원본은 `published-head-late-alias-triage.*`에 보존한다.

기존 [S5 기록](security-improvement-20261203/README.md)의 성능 반복 측정과 블라인드 예약 평가 결과는 당시 고정 엔진 0.11.1·이미지에만 해당한다. 이번 수정은 PR 리뷰의 독립 합성 사례에서 나왔으며 열린 holdout을 재실행하거나 라벨을 바꾸지 않았다. S5 수치를 0.11.2의 성능·일반 정확도 측정으로 제시하지 않는다. 실제 AWS/VPC/IAM/SQS·사설 API·프론트 연결은 배포 후 별도 확인한다.

전체 로컬 증거는 저장소 밖 `output/security-worker-pr71-fixes-20261203/`에 보존한다. 이미지 ID는 로컬 식별자이며 ECR registry digest는 업로드 후 확인한다.
