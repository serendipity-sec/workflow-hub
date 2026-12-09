# Workflow Hub

외부에서 구한 n8n 워크플로를 내 계정·데이터에 연결하기 전에 위험 근거와 사용 조건을 확인하고, 수정·재검사한 정확한 버전을 고르도록 돕는 서비스입니다.

- 운영 URL: https://app.workflow-hub.site

프론트엔드, 백엔드, 보안 워커는 이 저장소의 `frontend/`, `backend/`, `worker/`에서 관리합니다.

## 서비스 소개

외부 워크플로는 어떤 노드·필드·데이터 흐름이 위험한지 눈에 잘 보이지 않고, 수정본이 다시 안전해졌는지 비교하기도 어렵습니다. Workflow Hub는 다음을 제공합니다.

- 워크플로를 버전별로 보관하고, 원본을 덮어쓰지 않으면서 수정본을 새 버전으로 등록합니다.
- 버전마다 자동으로 보안 검사를 실행하고, 노드·필드·데이터 흐름에 연결된 근거를 보여 줍니다.
- 검사한 정확한 버전만 골라 공개하고, 다른 사용자가 로그인 후 내려받게 합니다.

검사 결과는 확인한 범위의 근거이며 모든 실행 환경에서의 안전을 보증하는 표시가 아닙니다.

## 주요 기능

운영 URL에서 동작을 확인한 기능입니다. 상세 규칙(버전 번호, 삭제·복구, 저장 위치 등)은 [기능별 동작 규칙](docs/FEATURES.md)에 있습니다.

| 화면 경로                                                                            | 설명                                     |
| ------------------------------------------------------------------------------------ | ---------------------------------------- |
| `/`                                                                                  | 홈                                       |
| `/my`, `/my/new`, `/my/:workflowId`                                                  | 내 워크플로 목록·등록·상세 (로그인 필요) |
| `/workflows`, `/workflows/:workflowId`, `/workflows/:workflowId/versions/:versionId` | 공개 목록·상세 (다운로드만 로그인 필요)  |

1. **Google 로그인·로그아웃**: Supabase Auth로 로그인합니다. `/my` 이하 화면은 로그인이 필요합니다.
2. **워크플로 등록과 내 목록·상세**: n8n JSON을 올립니다. 파일 5 MiB, 중첩 깊이 64, 노드 300, 연결 1,500을 넘으면 저장하지 않고 거절합니다.
3. **수정본 비교, 새 버전 등록, 버전 이력**: 새 워크플로는 `v1`이고 수정본을 등록할 때마다 `v2`, `v3`로 올라갑니다.
4. **원본 다운로드와 다운로드 허용·차단**: 소유자가 다운로드를 차단하고 다시 허용할 수 있습니다.
5. **버전·워크플로 삭제와 복구**: 삭제하면 즉시 조회·다운로드·비교에서 빠지며, 기본 7일 안에 복구할 수 있습니다.
6. **자동 보안 검사**: 등록하면 자동으로 검사하고, 수동 검사 요청·결과·상세 보고서·수동 취소를 지원합니다. 검사 한도를 넘는 파일은 `skipped`로 표시합니다.
7. **버전 적용 안내 작성과 AI 생성**: 버전의 적용 안내를 직접 쓰거나 AI(OpenAI)로 생성합니다. 안내를 수정하면 비밀값이 들어 있는지 검사합니다.
8. **버전 공개·철회와 공개 목록**: 내 버전을 공개하고 철회할 수 있으며, 전체 공개 목록·상세를 보고 로그인 후 내려받을 수 있습니다.

## 서비스 구조

![Workflow Hub 운영 아키텍처](docs/images/architecture.png)

AWS ap-northeast-2 리전에 배포되어 있습니다.

### 요청 흐름

- 가비아 DNS의 A 레코드(`app.workflow-hub.site`)가 EC2의 Elastic IP를 가리킵니다. ALB, Route 53, CloudFront는 쓰지 않습니다.
- EC2 t3.micro 1대(Public Subnet)에서 Nginx와 Spring Boot를 함께 실행합니다.
- Nginx `:443`은 Let's Encrypt 인증서로 TLS를 종료합니다. `/`는 React SPA 정적 파일을 제공하고, `/api/*`는 Spring Boot로 프록시하며, `/internal/*`은 403으로 막습니다.
- Spring Boot는 `127.0.0.1:8080` 루프백에서만 실행합니다.
- 브라우저는 Supabase Auth(Google OAuth, PKCE)로 로그인하고, 백엔드는 JWKS로 JWT를 검증합니다.

### 검사 흐름

- 워크플로를 등록하거나 검사를 요청하면 SQS ScanQueue에 작업이 들어갑니다. 재시도를 넘긴 메시지는 DLQ로 이동합니다.
- 큐(batch 1)가 NAT 없는 Private Subnet의 컨테이너 이미지 Lambda(이미지는 ECR)를 트리거합니다. 이 구성은 운영 환경에서 동작을 확인했습니다.
- 워커는 S3에 직접 접근하지 않습니다. 백엔드 내부 API(Nginx `:8443`, 자체 서명 TLS, 워커 보안 그룹 `WorkerSg`만 허용, `/internal/`만 프록시)로 파일을 받고 결과를 제출합니다.

### 외부 서비스

- S3: 비공개 버킷입니다. EC2는 VPC S3 Gateway Endpoint로 접근합니다.
- Supabase PostgreSQL: 백엔드 전용 `workflow_hub` 스키마를 Session Pooler(`:5432`)로 연결하며, Data API에는 노출하지 않습니다.
- OpenAI API: 버전 적용 안내를 AI로 생성할 때 Spring Boot가 호출합니다. 안내를 수정하면 EC2 안에서 Gitleaks로 비밀값을 검사합니다.

## 기술 스택

| 영역     | 기술                                                                                  |
| -------- | ------------------------------------------------------------------------------------- |
| Frontend | React 19, react-router 8, TypeScript, Vite, Vitest, `@supabase/supabase-js`           |
| Backend  | Java 25, Spring Boot 4 (Web MVC, Security, OAuth2 Resource Server, JDBC), Flyway      |
| Worker   | Node.js 24, TypeScript, Zod (`worker/`, 엔진 0.12.3)                                  |
| 테스트   | Vitest, Gradle 테스트와 Testcontainers(PostgreSQL)                                    |
| CI       | GitHub Actions (PR 제목·lint·format·typecheck·test·build, Gitleaks). 자동 배포는 없음 |

| 인프라·외부 서비스      | 용도                                                      |
| ----------------------- | --------------------------------------------------------- |
| AWS EC2, Nginx          | 웹·API 서버 (t3.micro 1대)                                |
| Let's Encrypt           | `:443` TLS 인증서                                         |
| AWS SQS, Lambda, ECR    | 검사 작업 큐(+DLQ)와 컨테이너 이미지 워커                 |
| AWS S3                  | 비공개 원본·검사 결과 저장 (VPC S3 Gateway Endpoint 경유) |
| AWS SSM Parameter Store | 운영 비밀값                                               |
| AWS CloudWatch Alarms   | 보조 감시                                                 |
| Supabase                | Auth(Google OAuth)와 PostgreSQL                           |
| OpenAI API              | 버전 적용 안내 AI 생성                                    |
| 가비아 DNS              | 도메인 A 레코드                                           |

## 운영

### 배포

수동으로 배포합니다. 자동 배포 파이프라인은 없습니다. 배포 순서, 배포 후 확인, 되돌리기는 [수동 배포와 되돌리기](docs/DEPLOY.md)를 따릅니다.

### 비밀값

운영 비밀값은 AWS SSM Parameter Store를 기본으로 사용합니다. 코드·저장소·로그에 비밀값을 두지 않습니다.

### 모니터링

CloudWatch Alarms를 보조 감시 수단으로 설정해 두었습니다. 대시보드, 온콜 같은 상시 모니터링·알림 대응 체계는 없습니다.

### 데이터 보관·삭제

- 원본과 상세 검사 결과(리포트·assessment)는 비공개 S3에, 메타데이터와 검사 요약은 Supabase PostgreSQL에 저장합니다.
- 삭제한 버전·워크플로는 기본 7일(`WORKFLOW_DELETE_GRACE`)의 유예 기간 안에 복구할 수 있고, 이후 S3 원본을 지웁니다.

### 현재 운영 한계

운영에 없는 체계는 숨기지 않고 정리합니다.

| 항목                   | 현재 상태                                                | 영향                                                   |
| ---------------------- | -------------------------------------------------------- | ------------------------------------------------------ |
| 배포                   | 수동 배포. 자동 롤백 없음                                | 배포와 되돌리기는 사람이 직접 수행합니다.              |
| 서버 구성              | EC2 t3.micro 1대 단일 구성                               | 서버를 이중화하지 않았습니다.                          |
| 모니터링               | CloudWatch Alarms만 보조로 사용. 상시 모니터링·온콜 없음 | 알림이 울려도 정해진 대응 체계가 없습니다.             |
| 로그                   | 별도 로그 수집·보관 체계 없음                            | 과거 로그를 모아 조회하는 수단이 없습니다.             |
| DB 백업                | 별도 백업 체계 없음. Supabase Free 요금제 사용           | 아래 요금제 제약을 참고하세요.                         |
| S3 원본 복구           | S3 versioning 미사용                                     | 삭제 유예 7일이 지나 정리된 원본은 복구할 수 없습니다. |
| 장애 대응              | 정해진 장애 대응 절차·연락 경로 없음                     | 장애 시 대응은 사람이 그때그때 판단합니다.             |
| 두 버전 보안 변화 비교 | API만 제공, 화면 미구현                                  | 화면에서는 쓸 수 없습니다.                             |

요금제 제약(Supabase 공식 문서 기준): Free 요금제는 자동 일일 백업을 제공하지 않고([백업 문서](https://supabase.com/docs/guides/platform/backups)), 약 1주 동안 활동이 없으면 프로젝트가 일시 중지될 수 있습니다([일시 중지 문서](https://supabase.com/docs/guides/platform/free-project-pausing)).

## 보안·데이터 처리 원칙

- 업로드한 워크플로·Code 노드·표현식을 서버에서 실행하지 않습니다.
- 사용자 ID는 검증된 토큰에서만 얻습니다. Spring Boot는 Supabase JWT만 검증하며 자체 JWT·세션을 발급하지 않습니다.
- 서비스 데이터 요청은 백엔드를 거칩니다. 브라우저에는 DB 비밀번호, S3 키, service-role 키를 주지 않습니다.
- 검사 결과에도 비밀정보가 있을 수 있어 마스킹과 접근 권한을 함께 설계합니다. 공개는 특정 버전과 공개용 결과만 대상으로 하며 다른 비공개 자료를 자동 공개하지 않습니다.
- 검사 결과는 확인한 범위의 근거이며 안전 보증이 아닙니다. 사용자가 수정한 파일이나 실제 n8n 실행 환경 전체의 안전은 보증하지 않습니다.
- 브라우저에 저장된 토큰은 JavaScript에서 접근할 수 있고, 로그아웃 후에도 이미 발급된 Access Token은 만료 시점까지 유효할 수 있습니다.
- 실제 workflow JSON, 토큰, 비밀키, 개인정보는 샘플·로그·커밋에 넣지 않습니다.

자세한 내용은 [기능별 동작 규칙](docs/FEATURES.md)과 [구조와 인증·데이터 정책](docs/ARCHITECTURE.md)을 참고하세요.

보안 취약점은 공개 이슈에 올리지 말고 [보안 정책](SECURITY.md)의 비공개 제보 절차로 알려 주세요.

## 로컬 개발

### 요구 사항

- Node.js 24
- JDK 25
- 백엔드 실행용 PostgreSQL
- 백엔드 테스트용 Docker 호환 컨테이너 런타임 (실행 상태 필요)

Gradle은 `backend`의 Wrapper(`gradlew`)를 사용하므로 별도 설치가 필요하지 않습니다.

### 저장소 도구와 에이전트 스킬

```sh
# 저장소 루트: 문서/계약 검사 도구
npm ci

# Claude Code가 .agents/skills의 스킬을 읽도록 링크 생성 (클론 후 한 번)
npm run setup:skills
```

스킬 원본은 `.agents/skills/`에 있습니다. `setup:skills`는 `.claude/skills/`에 링크를 만들며, 이 링크는 git에 올리지 않습니다. Windows는 디렉터리 정션을 쓰므로 관리자 권한이 필요 없습니다.

Codex를 쓴다면 `~/.codex/skills/` 아래에도 같은 원본을 연결합니다. 이 연결은 저장소 밖 사용자 설정이라 커밋되지 않습니다. PowerShell 예시(저장소 경로는 본인 환경에 맞게 바꿉니다):

```powershell
$repo = "C:\path\to\workflow-hub"
$codexSkills = "$env:USERPROFILE\.codex\skills"
New-Item -ItemType Directory -Force -Path $codexSkills | Out-Null
foreach ($s in "start-task","finish-task") {
  $link = Join-Path $codexSkills $s
  if (-not (Test-Path $link)) {
    New-Item -ItemType Junction -Path $link -Target "$repo\.agents\skills\$s" | Out-Null
  }
}
```

### 프론트엔드

```sh
cd frontend
npm ci
cp .env.example .env.local
npm run dev
```

`.env.local`에 Supabase URL과 공개용(anon/publishable) 키를 설정합니다. service-role 등 비밀 키는 `VITE_` 변수에 넣지 마세요.

### 백엔드

```sh
cd backend

# macOS/Linux
./gradlew bootRun

# Windows PowerShell
.\gradlew.bat bootRun
```

실행 전에 `backend/.env.example`을 참고해 `DATABASE_URL`(JDBC URL), `DATABASE_USERNAME`, `DATABASE_PASSWORD`, `WORKFLOW_BUCKET`, `SCAN_QUEUE_URL`, `WORKER_API_TOKENS`(로컬에서 S3·SQS·워커를 호출하지 않을 때는 임의 값)을 터미널이나 IDE의 프로세스 환경변수로 지정합니다. Supabase JWT issuer, JWKS 등 인증 설정도 환경변수로 전달합니다. Spring Boot는 `.env` 파일을 자동으로 읽지 않습니다. Flyway 마이그레이션 적용 방식은 [로컬 실행 상세](docs/FEATURES.md#9-로컬-실행-상세)와 [설정 문서](docs/SETUP.md)를 참고하세요.

API 문서는 `API_DOCS_ENABLED=true`로 백엔드를 실행한 뒤 `/swagger-ui.html`에서 확인합니다.

### 보안 워커

저장소 루트에서 `worker/`에 들어가 워커 의존성을 설치하고 합성 사례를 실행합니다.

```sh
cd worker
npm ci
npm run build
node dist/cli.js local fixtures/task.json
```

로컬 CLI와 계약 테스트에는 실제 팀 계정이 필요하지 않습니다. [워커 실행기](worker/docs/runner.md) · [팀 연동 조건](docs/SETUP.md#보안-워커-연동)

### 테스트와 빌드

```sh
# 루트
npm run check
npm run test:tooling

# 루트에서 워커 검사
npm --prefix worker ci
npm --prefix worker run verify

# 프론트엔드 (lint·format·typecheck·test·build)
cd frontend
npm ci
npm run verify
cd ..

# 백엔드 (Windows는 .\gradlew.bat)
cd backend
./gradlew spotlessCheck test bootJar
```

백엔드 테스트는 Testcontainers로 일회용 PostgreSQL을 실행하며 운영 DB나 실제 Supabase 자격 증명은 필요하지 않습니다. 작업에 필요한 검증 범위와 마무리 절차는 현행 [AGENTS.md](AGENTS.md)를 따릅니다.

## 문서

- [기능별 동작 규칙](docs/FEATURES.md)
- [개발 목표·범위·완료 조건](docs/PLAN.md)
- [구조와 인증·데이터 정책](docs/ARCHITECTURE.md)
- [보안 검사 설계안](docs/SECURITY_DESIGN.md)
- [보안 검사 입력·출력·상태 API 계약](docs/SCAN_API_CONTRACT.md)
- [보안 워커의 지원 범위·실행·검증 기록](worker/README.md)
- [차별화 근거와 검증 계획](docs/DIFFERENTIATION.md)
- [외부 연동과 배포 준비](docs/SETUP.md)
- [수동 배포와 되돌리기](docs/DEPLOY.md)
- [보안 정책과 취약점 제보](SECURITY.md)
- [n8n JSON 입력 한도와 측정 기록](docs/INPUT_LIMITS.md)
- [합성 워크플로 샘플](backend/src/test/resources/samples/minimal-workflow.json)

## 기여하기

1. 사람이 이슈에 목적·범위·완료 조건·결정 사항을 기록합니다.
2. 작업자는 현행 [AGENTS.md](AGENTS.md)의 시작·마무리 절차를 따릅니다.
3. 문서의 제안·보류 상태와 구현 완료 상태를 구분하고, 변경 근거와 검증 결과를 남깁니다.
4. 사람이 결과를 확인하고 push·PR·리뷰·merge를 진행합니다.

스킬 경로와 PR 제목 규칙은 현행 [AGENTS.md](AGENTS.md), 자세한 기여 절차는 [CONTRIBUTING.md](CONTRIBUTING.md)를 기준으로 합니다.

## 라이선스

이 프로젝트는 [Apache License 2.0](LICENSE)에 따라 배포됩니다. 추가하는 검사 엔진과 외부 규칙의 사용 조건은 각 의존성의 라이선스에 따라 별도로 확인합니다.
