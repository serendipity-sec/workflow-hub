# 정적 검사 Lambda 배포 준비

이 디렉터리는 배포 입력과 절차를 준비한다. 실제 AWS 배포·팀 계정·VPC 경로·SQS 전달 성공을 확인했다는 뜻은 아니다. OpenRouter 보조 검사 및 새 AI API는 이번 배포에 포함하지 않는다. 프론트의 정적 검사 요청·상태·결과 화면은 main의 PR #66에 있으므로 Lambda 연결 후 그 화면의 실제 흐름을 검증한다.

## 이미지

저장소 루트에서 Node 24로 워커를 검증·컴파일한 다음 실행한다. amd64 단일 아키텍처를 사용한다. 기존 Docker용 `Dockerfile.assessment`는 stdin CLI이며 Lambda에 직접 올리는 이미지가 아니다.

```powershell
npm --prefix worker ci
npm --prefix worker run verify
docker build --platform linux/amd64 --provenance=false -f worker/Dockerfile.assessment-runtime -t workflow-worker-assessment-runtime:0.12.4 worker
docker build --platform linux/amd64 --provenance=false -f worker/Dockerfile.lambda --build-arg RUNTIME_IMAGE=workflow-worker-assessment-runtime:0.12.4 -t workflow-worker-lambda:0.12.4 worker
```

`Dockerfile.lambda`의 기본 `RUNTIME_IMAGE`는 과거 태그 `0.11.2`를 가리키므로 위처럼 방금 빌드한 런타임을 명시한다. 이미지 태그는 이름일 뿐이며, 실제 엔진 버전은 배포 후 새 검사 결과의 `versions.engineVersion`으로 확인한다.

`Dockerfile.lambda`는 lock 파일의 공식 `aws-lambda-ric` 3.3.0을 설치하고 `dist/lambda/handler.handler`를 시작한다. 분석은 별도 Node 프로세스(힙 256 MiB, 최대 180초)에서 수행하며 native Gitleaks·Presidio·Python AST를 순차 실행한다. 읽기 전용 root와 `/tmp` 쓰기를 전제로 한다. Docker 데몬이나 소켓이 필요하지 않다.

과거 RIC 빌드 산출물을 재사용할 경우 `RIC_IMAGE`를 이미 확인한 immutable image에 대응하는 로컬 태그로 지정할 수 있다. 검증 기록에 실제 입력 이미지 digest와 RIC 버전을 남긴다. 원격 배포에는 tag 대신 ECR의 `repository@sha256:...`를 사용한다.

## 배포 입력

`lambda-stack.json`은 기존 팀 리소스를 매개변수로 받는 CloudFormation 템플릿이다. NAT, VPC, 백엔드, 큐, 비밀을 새로 만들지 않는다. 함수 1 GiB·210초, 예약 동시성 2, 큐 동시성 2, batch size 1, 부분 실패 응답을 설정한다. 큐 연결은 기본 비활성화다.

| 매개변수                   | 준비할 값                                                                                    |
| -------------------------- | -------------------------------------------------------------------------------------------- |
| ImageUri                   | 팀 계정·같은 리전의 amd64 ECR 이미지 digest                                                  |
| SubnetIds                  | 인터넷/NAT 경로 없는 private subnet                                                          |
| SecurityGroupIds           | 백엔드 private IP/포트로만 egress를 허용한 SG                                                |
| BackendOrigin              | 고정된 내부 HTTPS origin; 인증서 검증 유지                                                   |
| WorkerTokenSecretArn       | JSON `token` 필드가 백엔드 `WORKER_API_TOKENS`와 일치하는 기존 Secrets Manager secret        |
| WorkerTokenSecretVersionId | 토큰 교체 배포 시 적용할 Secrets Manager의 새 버전 ID. 비워 두면 스택이 기본 버전을 조회한다 |
| QueueArn                   | 기존 standard SQS 큐; visibility 1260초 이상, DLQ와 redrive 정책 확인                        |
| QueueKmsKeyArn             | 고객 관리 키로 암호화된 큐라면 해당 키 ARN                                                   |
| EnableQueue                | private 연결·합성 검사 확인 전 false                                                         |

BackendOrigin은 private IP 여부와 관계없이 HTTPS만 허용한다. 백엔드 또는 private reverse proxy가 유효한 인증서를 제공해야 하며 체인·호스트 이름 검증을 끄지 않는다. VPC 내부라는 이유로 Bearer 토큰을 평문 HTTP에 보내지 않는다.

배포 주체는 secret 동적 참조와 ECR/IAM/CloudFormation 작업 권한이 필요하다. 워커 실행 역할에는 DB·S3·OpenRouter 권한을 주지 않는다. 파일은 할당된 내부 API에서 받고 결과도 그 API에 제출한다. `WORKER_API_TOKENS`는 큐·테넌트·시도에 한정되지 않은 기존 서비스 전역 백엔드 워커 자격 증명이므로, 이 자격 증명이 유출되면 네트워크 도달성과 작업·시도 식별자·상태 검사가 맞는 동일 백엔드의 적격 시도에 접근할 수 있다. Lambda 자격 증명은 분석 자식 환경에 전달하지 않지만 프로세스 분리를 독립된 보안 샌드박스로 표현하지 않는다. 배포 경계는 VPC·IAM과 함께 검증해야 한다.

백엔드에서 현재 검사 버전 표시를 활성화할 때는 이 이미지의 실제 출력에 맞춰 `SCAN_CURRENT_ENGINE_VERSION=0.12.4`, `SCAN_CURRENT_RULES_VERSION=0.2.0`을 설정한다. 이는 결과의 `freshness` 표시 기준이며 기존 결과를 새 버전으로 재해석하지 않는다.

### 워커 토큰 교체

먼저 백엔드가 새 토큰과 기존 토큰을 모두 받도록 설정한다. 새 토큰을 Secrets Manager에 저장하고 새 버전 ID를 `WorkerTokenSecretVersionId`로 넘겨 스택을 갱신한다. 스택 갱신 전에는 같은 ARN의 새 값이 워커 환경에 반영되지 않는다. [CloudFormation 동적 참조](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/dynamic-references-secretsmanager.html)

Lambda에서 새 설정의 합성 검사와 비교가 모두 수락되는지 확인한다. `LastUpdateStatus`가 `Successful`이 된 뒤 이전 설정의 실행 제한 시간만큼 두 토큰을 계속 허용한다. 이 템플릿 한도는 210초다. 이전 설정으로 실행을 시작한 호출이 종료될 시간을 준 뒤 기존 토큰을 폐기한다. [Lambda 갱신 중 실행 동작](https://docs.aws.amazon.com/lambda/latest/dg/functions-states.html)

## 활성화 순서

1. 팀 계정·리전, 이미지 digest, private route/SG, backend token, 큐 visibility/DLQ를 대조한다. 개인 AWS 계정으로 대체하지 않는다. 큐 활성화 전에 이 변경의 백엔드를 배포한다. 이 백엔드는 실행 중인 시도의 중복 시작을 `TASK_IN_PROGRESS`로 돌려줘 워커가 SQS 메시지를 재시도하며, 종료된 시도의 `TASK_NOT_RUNNABLE`에는 `X-Attempt-Terminal: true`를 붙인다. 이전 백엔드가 보낸 `TASK_NOT_RUNNABLE`은 실행 중인지 종료됐는지 알 수 없으므로 새 워커가 재시도한다. 혼합 버전에서 이미 종료된 메시지는 DLQ에 쌓일 수 있다. 새 백엔드가 `AssessmentComparisonValidator`의 새 규칙 ID도 허용한다.
2. `EnableQueue=false`로 변경 세트를 검토해 배포한다. 이 저장소 작업에서는 AWS 명령을 실행하지 않았다.
3. 팀의 합성 워크플로만 사용해 내부 API 인증, 파일 hash, 결과 수락·조회, 취소, 중복 전달, timeout 및 비교를 확인한다. 실제 업로드 노드/Code를 실행하지 않는다.
4. 큐 연결을 활성화하고 기존 프론트 화면에서 검사 요청→상태→근거 표시를 확인한다. 이 연결이 확인된 뒤 추가 프론트 작업을 진행한다.
5. 문제가 생기면 event source mapping을 먼저 비활성화한다. 이미 실행 중인 invocation은 즉시 중단되지 않으므로 진행 중 상태와 임대를 확인한다. 검증된 이전 배포가 있을 때만 그 이미지 digest로 되돌린다. 첫 배포에는 이전 이미지가 없으므로 되돌릴 이미지가 있다고 가정하지 말고 mapping을 끈 채 수정 이미지의 합성 검증을 마친다.
6. mapping 비활성화는 백엔드의 새 작업 수락을 멈추지 않는다. 현재 백엔드에는 전체 scan/comparison admission 중단 전용 설정이 없으므로, 운영자가 이미 가진 maintenance/access-routing 제어로 업로드·버전 등록·수동 검사·비교 요청을 중단할 수 있는지 배포 전에 확인한다. 그 제어가 없으면 새 기능을 가정해 진행하지 말고 queue 활성화를 보류한다. 기존 queued/running 작업과 DLQ를 지우거나 완료로 바꾸지 않고, 임대 회수·재발행·시도 소진 상태를 관찰한다. 준비 후 mapping을 재개해도 이미 timeout/취소된 작업이 자동 복구된다고 가정하지 않는다.
7. 백엔드를 이전 버전으로 되돌릴 때는 현재 Lambda 호출과 대기 중인 검사·비교를 먼저 확인한다. 이 워커가 생성하는 새 규칙 ID를 모르는 이전 백엔드는 저장된 assessment를 사용한 비교 결과에 해당 ID가 포함되면 `422`로 거절한다. 따라서 새 규칙 ID를 허용하는 백엔드 버전을 유지하거나, 이전 백엔드에서도 그 ID를 수락하도록 별도로 검증한 뒤 되돌린다. 반대로 assessment 1.0.0만 지원하는 이전 워커(merge-base의 0.10.0)의 비교기는 저장된 `assessmentVersion=1.1.0`을 읽지 못해 해당 비교 입력을 `invalid_before_report` 또는 `invalid_after_report`로 표시하고 판단을 유보한다. 저장된 결과 버전과 같은 합성 데이터로 백엔드·워커 조합의 읽기와 비교를 확인하고, `1.1.0` 결과가 남아 있는 동안 이를 읽을 수 있는 검증된 워커를 유지한다. mapping을 끄는 것만으로 이미 실행 중인 호출이나 저장된 assessment가 사라지지 않는다.

## 근거와 한계

최종 PR #71 r9 로컬 검증 이미지는 `workflow-worker-lambda:pr71-r9-20261203`이며 로컬 image ID는 `sha256:1fe24bf0988597eb6bdf05423ad608493c26d3d83e6ab74f23f034729f376d87`이다. 기본 RIC 빌드 경로로 SDK를 컴파일했으며 HTTPS 합성 백엔드에서 실제 RIC 6회 호출을 통과했다. 엔진 출력은 `0.11.2`, 규칙 출력은 `0.2.0`이다. ECR에 올린 뒤 조회한 실제 registry digest를 `ImageUri`에 사용한다. 로컬 ID를 registry digest로 간주하지 않는다.

기존 S5(0.11.1) 반복 측정에서 개선 버전은 129건 모두 고정 결과와 일치했고 탐지 도구가 완료됐다. 당시 로컬 wall p95 8.660초, 최대 14.884초, cgroup 최대 255.586 MiB였으나 원래 엔진 대비 p95·Node RSS 증가는 남았다. 이 성능 값과 예약 입력 12개의 블라인드 평가는 고정된 S5의 기록이며 0.11.2 측정으로 재사용하지 않는다. 리뷰 수정 후 홀드아웃 재검사나 재라벨링은 하지 않았다. 전체 비용 증가를 해소했다고 표현하지 않으며, 실제 AWS 부하·cold start·동시성은 배포 후 합성 입력으로 확인한다. 당시 바이너리 전달·Calendar 효과·pagination 추적 한계도 [S5 검증 기록](../validation/security-improvement-20261203/README.md)에 남겼다. [리뷰 수정 검증](../validation/security-improvement-20261203/reviews/pr71-review-fixes-20261203.md)을 함께 읽는다.

[Lambda 이미지 요구사항](https://docs.aws.amazon.com/lambda/latest/dg/images-create.html), [SQS 구성과 visibility](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html), [부분 배치 실패](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html)를 기준으로 준비했다. 로컬 Runtime API/RIC 시험은 실제 AWS IAM·VPC·SQS 오케스트레이션이나 Lambda 성능의 증거가 아니다. 코드 계약은 [어댑터](../docs/lambda-adapter.md), 현재 실행 결과는 [리뷰 수정 검증](../validation/security-improvement-20261203/reviews/pr71-review-fixes-20261203.md)을 따른다.

로컬 RIC harness는 로컬 Runtime API의 HTTP와 백엔드 Bearer API의 HTTPS를 분리한다. 합성 임시 CA는 해당 테스트 worker의 `NODE_EXTRA_CA_CERTS`에만 추가하며, 미신뢰 CA와 호스트 이름 불일치의 실제 TLS 실패도 검사한다. POSIX mock 컨테이너만 호스트 출력 소유자의 uid/gid로 실행하며 실제 검사 worker의 uid 65532·읽기 전용 root·capability 제거는 유지한다. Windows 로컬 출력 권한은 POSIX 0755 동작의 증거가 아니므로 동일 harness를 Ubuntu CI에서도 실행한다.

ENI 관리 권한은 Lambda 서비스의 VPC 연결에 필요하지만 함수 코드에도 상속될 수 있다. 역할은 AWS 권고에 따라 동일 함수의 `lambda:SourceFunctionArn`이 있는 EC2 ENI 호출만 명시적으로 Deny한다. 이 조건이 없는 Lambda 서비스의 ENI 관리는 기존 Allow를 유지한다. 함수 ARN은 고정 FunctionName과 pseudo parameter로 구성해 역할→함수→역할의 CloudFormation 순환 참조를 만들지 않는다. 이 구분은 [AWS VPC 보안 권고](https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html#configuration-vpc-security)와 [SourceFunctionArn 계약](https://docs.aws.amazon.com/lambda/latest/dg/permissions-source-function-arn.html)을 따른다. 실제 IAM/VPC 적용 검증은 배포 담당자가 수행한다.
