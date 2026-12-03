# 정적 검사 Lambda 배포 준비

이 디렉터리는 배포 입력과 절차를 준비한다. 실제 AWS 배포·팀 계정·VPC 경로·SQS 전달 성공을 확인했다는 뜻은 아니다. OpenRouter 보조 검사 및 새 AI API는 이번 배포에 포함하지 않는다. 프론트의 정적 검사 요청·상태·결과 화면은 main의 PR #66에 있으므로 Lambda 연결 후 그 화면의 실제 흐름을 검증한다.

## 이미지

저장소 루트에서 Node 24로 워커를 검증·컴파일한 다음 실행한다. amd64 단일 아키텍처를 사용한다. 기존 Docker용 `Dockerfile.assessment`는 stdin CLI이며 Lambda에 직접 올리는 이미지가 아니다.

```powershell
npm --prefix worker ci
npm --prefix worker run verify
docker build --platform linux/amd64 --provenance=false -f worker/Dockerfile.assessment-runtime -t workflow-worker-assessment-runtime:0.11.1 worker
docker build --platform linux/amd64 --provenance=false -f worker/Dockerfile.lambda -t workflow-worker-lambda:0.11.1 worker
```

`Dockerfile.lambda`는 lock 파일의 공식 `aws-lambda-ric` 3.3.0을 설치하고 `dist/lambda/handler.handler`를 시작한다. 분석은 별도 Node 프로세스(힙 256 MiB, 최대 180초)에서 수행하며 native Gitleaks·Presidio·Python AST를 순차 실행한다. 읽기 전용 root와 `/tmp` 쓰기를 전제로 한다. Docker 데몬이나 소켓이 필요하지 않다.

과거 RIC 빌드 산출물을 재사용할 경우 `RIC_IMAGE`를 이미 확인한 immutable image에 대응하는 로컬 태그로 지정할 수 있다. 검증 기록에 실제 입력 이미지 digest와 RIC 버전을 남긴다. 원격 배포에는 tag 대신 ECR의 `repository@sha256:...`를 사용한다.

## 배포 입력

`lambda-stack.json`은 기존 팀 리소스를 매개변수로 받는 CloudFormation 템플릿이다. NAT, VPC, 백엔드, 큐, 비밀을 새로 만들지 않는다. 함수 1 GiB·210초, 예약 동시성 2, 큐 동시성 2, batch size 1, 부분 실패 응답을 설정한다. 큐 연결은 기본 비활성화다.

| 매개변수             | 준비할 값                                                                             |
| -------------------- | ------------------------------------------------------------------------------------- |
| ImageUri             | 팀 계정·같은 리전의 amd64 ECR 이미지 digest                                           |
| SubnetIds            | 인터넷/NAT 경로 없는 private subnet                                                   |
| SecurityGroupIds     | 백엔드 private IP/포트로만 egress를 허용한 SG                                         |
| BackendOrigin        | 고정된 내부 HTTPS origin; 인증서 검증 유지                                            |
| AllowPrivateHttp     | 현재 계약의 private HTTP를 쓸 때만 true; RFC1918 IPv4 literal만 허용                  |
| WorkerTokenSecretArn | JSON `token` 필드가 백엔드 `WORKER_API_TOKENS`와 일치하는 기존 Secrets Manager secret |
| QueueArn             | 기존 standard SQS 큐; visibility 1260초 이상, DLQ와 redrive 정책 확인                 |
| QueueKmsKeyArn       | 고객 관리 키로 암호화된 큐라면 해당 키 ARN                                            |
| EnableQueue          | private 연결·합성 검사 확인 전 false                                                  |

배포 주체는 secret 동적 참조와 ECR/IAM/CloudFormation 작업 권한이 필요하다. 워커 실행 역할에는 DB·S3·OpenRouter 권한을 주지 않는다. 파일은 할당된 내부 API에서 받고 결과도 그 API에 제출한다. Lambda 자격 증명은 분석 자식 환경에 전달하지 않지만 프로세스 분리를 독립된 보안 샌드박스로 표현하지 않는다. 배포 경계는 VPC·IAM과 함께 검증해야 한다.

백엔드에서 현재 검사 버전 표시를 활성화할 때는 이 이미지의 실제 출력에 맞춰 `SCAN_CURRENT_ENGINE_VERSION=0.11.1`, `SCAN_CURRENT_RULES_VERSION=0.2.0`을 설정한다. 이는 결과의 `freshness` 표시 기준이며 기존 결과를 새 버전으로 재해석하지 않는다.

## 활성화 순서

1. 팀 계정·리전, 이미지 digest, private route/SG, backend token, 큐 visibility/DLQ를 대조한다. 개인 AWS 계정으로 대체하지 않는다. 큐 활성화 전에 이 변경에 포함된 백엔드 `AssessmentComparisonValidator`의 새 규칙 ID 허용을 배포한다. 기존 백엔드에서는 새 규칙을 포함한 비교 결과가 거절될 수 있다.
2. `EnableQueue=false`로 변경 세트를 검토해 배포한다. 이 저장소 작업에서는 AWS 명령을 실행하지 않았다.
3. 팀의 합성 워크플로만 사용해 내부 API 인증, 파일 hash, 결과 수락·조회, 취소, 중복 전달, timeout 및 비교를 확인한다. 실제 업로드 노드/Code를 실행하지 않는다.
4. 큐 연결을 활성화하고 기존 프론트 화면에서 검사 요청→상태→근거 표시를 확인한다. 이 연결이 확인된 뒤 추가 프론트 작업을 진행한다.
5. 문제가 생기면 event source mapping을 먼저 비활성화하고 이전 이미지 digest로 되돌린다. 백엔드 lease recovery가 만료 시도를 회수하는지 확인한다.

## 근거와 한계

최종 로컬 검증 이미지는 `workflow-worker-lambda:static-s5-20261203`이며 로컬 image ID는 `sha256:faf3141a339660513d566f53cf018782cc92a789552d789d18c8a17aaa09bfe1`이다. ECR에 올린 뒤 조회한 실제 registry digest를 `ImageUri`에 사용한다. 로컬 ID를 registry digest로 간주하지 않는다. 엔진 출력은 `0.11.1`, 규칙 출력은 `0.2.0`이다.

최종 반복 측정에서 개선 버전은 129건 모두 고정 결과와 일치했고 탐지 도구가 완료됐다. 로컬 wall p95 8.660초, 최대 14.884초, cgroup 최대 255.586 MiB였으나 원래 엔진 대비 p95·Node RSS 증가는 남아 있다. 전체 비용 증가를 해소했다고 표현하지 않으며, 실제 AWS 부하·cold start·동시성은 배포 후 합성 입력으로 확인한다. 예약 입력 12개의 블라인드 평가에서 확인한 바이너리 전달·Calendar 효과·pagination 추적 한계도 [최종 검증 기록](../validation/security-improvement-20261203/README.md)에 남겼다.

[Lambda 이미지 요구사항](https://docs.aws.amazon.com/lambda/latest/dg/images-create.html), [SQS 구성과 visibility](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html), [부분 배치 실패](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html)를 기준으로 준비했다. 로컬 Runtime API/RIC 시험은 실제 AWS IAM·VPC·SQS 오케스트레이션이나 Lambda 성능의 증거가 아니다. 코드 계약은 [어댑터](../docs/lambda-adapter.md), 현재 실행 결과는 [정적 검증 기록](../validation/security-improvement-20261203/README.md)을 따른다.
