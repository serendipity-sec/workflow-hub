# 네이티브 개인정보·Python 정적 검사

컨트롤러의 `runNativeInspection(context, options)`는 신뢰된 Python 실행 파일과 저장소의 고정 helper만 호출한다. `analyzeNativeInspection`은 마스킹된 도구 결과를 `pii`, `code_execution`, `output` 규칙으로 변환한다. 일반 제한 분석 자식 안에서 외부 프로그램을 실행하지 않는다. 실제 워크플로·업로드 Python·표현식·가져온 모듈은 실행하지 않는다.

| 구성              | 고정 구성                                  | 역할                                                      |
| ----------------- | ------------------------------------------ | --------------------------------------------------------- |
| Presidio Analyzer | 2.2.366, MIT                               | 개인정보 인식 결과를 유형·필드 인덱스로 반환              |
| spaCy             | 3.8.18, MIT                                | 설치된 영문 모델의 언어 처리                              |
| en_core_web_sm    | 3.8.0, MIT                                 | 영문 PERSON·LOCATION 후보                                 |
| Python AST        | 각 고정 이미지의 Python 버전을 결과에 기록 | Python 코드를 `ast.parse`한 뒤 호출·별칭·입력 영향을 조사 |

라이선스와 버전은 설치 배포물의 metadata로 확인했다. Python 실행 버전은 결과에 기록한다. NLP 의존성과 모델 버전은 helper가 정확히 확인하며, 맞지 않거나 없으면 오류다. 실행 중 패키지·모델 다운로드나 외부 PII 서비스 호출은 없다. 자동 다운로드를 포함하는 `SpacyNlpEngine.load()`는 호출하지 않고 설치된 모델을 직접 읽는다.

## 개인정보 범위

Presidio의 PERSON, LOCATION, EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, IP_ADDRESS 중 점수 0.5 이상인 후보만 받는다. 영문 인명·지역명과 지원 형식의 후보이며 실제 개인의 신원·주소·정보 유효성을 확인한 결과가 아니다. 카드·이메일의 합성 양성과 일반 문장의 음성을 검증했다. 한국 휴대전화 형식 검사는 별도 validator.js 규칙도 유지한다.

모든 NLP 결과에 영문 모델 범위를 표시한다. 한글·CJK·일부 비라틴 문자 범위는 별도의 지원 밖 진단을 남긴다. 이는 완전한 언어 식별기가 아니며 한국어 개인정보 NER나 모든 언어의 지원을 주장하지 않는다. 제한을 넘긴 필드와 남은 범위는 진단으로 표시한다. 템플릿의 일반 단어가 인명·지역명으로 분류되는 오탐도 가능하다.

`PRESIDIO_PII_CANDIDATES` 프로필 1.3.0은 형식 검사와 인명·지역명 검사의 범위를 구분한다. 이메일·전화·카드·IP 형식은 문자열 키·값을 계속 검사한다. PERSON·LOCATION은 구조 키, 노드 ID·타입·표시 이름, 연결 정보와 검토된 schema 선택값에 적용하지 않는다. HTTP의 key/value 역할도 고정 노드·버전·parameter 경로로 구분하며 같은 `lang` 문자열을 실제 데이터로 보내는 경우는 제외하지 않는다. 지원 Code AST의 문자열 리터럴과 template의 literal 부분은 위치 매핑을 보존해 검사하고, 지원 밖 프로그램 문법·불완전 매핑은 구체적 scope 진단으로 남긴다. 전체 Code·SQL·명령·검색식의 의미를 NLP로 해석했다는 뜻이 아니다. 프로그램의 후보 문구를 실제 실행 결과로 승격하지 않는다.

메모와 일반 데이터 값은 인명·지역명 검사를 유지한다. `pinData`의 실제 값과 JSON 문자열 안의 문자열 값도 검사하며, JSON 문자열에서 발견한 후보의 범위는 원본 필드 전체로 표시한다. JSON 키를 인명으로 처리하지 않는다. 템플릿은 `{{ ... }}` 표현식 밖의 문자 부분을 검사하고 `nlp_template_literal_text_only`를 남긴다. 표현식 내부의 인명 리터럴을 완전하게 해석하지 않는다. 대괄호로 감싼 일반 문장을 JSON 오류로 버리지 않는다.

검토된 설명 문맥의 제품명 span은 인접한 설치·API·제품 역할과 사람 문맥의 반례를 함께 확인한다. 원시 후보의 `technical_context`·사유·점수는 보존하며 실제 데이터 필드나 제품명을 사람 이름으로 쓰는 문장은 같은 방식으로 제외하지 않는다. 전역 단어 제외나 짧은 이름 제외를 하지 않는다. 합성 대응 사례는 자연 제품 문맥의 모든 오탐이 해결됐다는 증거가 아니며, 고정 공개 평가의 Pinecone/Gemini 오탐은 별도로 보고한다.

Native 결과 2.0.0은 recognizer·score·field role·disposition·reason·span scope와 Unicode code-point offset을 기록하고, 1.0.0은 별도 decoder로 읽는다. `nativeCandidateTrace`의 UTF-16 offset은 **scalar fieldIndex**를 기준으로 한다. 개인정보 노출을 줄인 서비스 표시 pointer가 parameter container를 가리킬 수 있으므로 그 pointer를 문자열 offset의 기준으로 사용하면 안 된다. 이스케이프된 리터럴처럼 정확한 원문 대응이 안 되면 field-scope로 표시한다.

길이 16,384자의 NLP 창과 256자 겹침을 사용한다. 다른 겹침 창에서 같은 recognizer·role·disposition·종류의 동일 span이 나오면 중복을 제거한다. 포함 관계인 다른 span은 작은 후보가 자기 창의 공백을 제외한 가장자리에 닿는 경우만 전체 후보로 통합하고, 전체 span에 실제로 관측된 점수·사유를 유지한다. 내부의 포함 후보, 서로 다른 위치·종류·인식기·문맥 및 decoded field-scope 결과는 합치지 않는다. [N06 독립 확인](../validation/security-improvement-20261202/native-n06-independent-review.md)은 실제 모델의 합성 경계 사례와 모의 인식기 조건을 구분한다. 다국어 정확도 또는 임의 길이의 모든 이름 인식 보장이 아니다.

## Python 코드 범위

Python 규칙 프로파일 1.1.0은 LangChain `toolCode` 1/1.1/1.2/1.3의 `language: python`과 `pythonCode`도 읽는다. 고정 컨트롤러가 Python Tool에는 `model_tool`, 일반 Code에는 `code` 입력 프로파일을 지정하며 업로드한 메타데이터에서 이 값을 읽지 않는다. Tool의 `_query`와 일반 Code의 `_json`/`_items` 등은 각각의 입력 후보로 분리한다. 실제 모델이 호출한 사실·실제 입력·권한·Python 런타임 가용성은 입증하지 않는다. 고정 Docker 합성 대조에서 `_query`의 셸 호출 후보를 확인하며 원본 Python을 실행하지 않는다.

Code 버전 2의 `python`/`pythonNative`와 `pythonCode` 문자열을 읽는다. import문을 실행하지 않고 모듈 별칭, from-import, 단순 대입의 유한 합류 분석을 수행한다. `_json`, `_input`, `_items`, `_item`, `items`를 입력 후보로 추적한다. Python 입력 API의 실행 환경별 가용성은 이 정적 분석으로 보증하지 않는다.

- `os.system/popen`, 주요 `subprocess` 호출에서 명령 실행 기능과 입력 영향을 구분한다. 리스트 인수·shell=False를 입력 기반 셸 주입으로 자동 분류하지 않는다.
- `eval/exec/compile`과 별칭의 동적 평가, 입력 영향 여부를 구분한다.
- requests/httpx의 직접 요청과 urllib 직접 호출, print/logging, 직접 파일 접근 호출을 찾는다.
- 알려진 DB 연결·커서와 직접 SQL 호출을 추적하고, 리터럴 SQL의 별도 바인딩 인자와 SQL 문자열 자체의 외부 입력을 구분한다. 일반 `with` 바인딩은 이전 상수 증명을 철회하며, 리터럴 튜플 분해는 원소별로 추적한다. 위치를 모르는 분해·인자 펼침은 동적 SQL 후보와 분석 공백으로 남긴다.
- 주석·문자열에 적힌 호출은 호출로 취급하지 않는다. 구문 오류·동적 import·와일드카드 import·분석 제한은 진단이다.

모든 Python 결과는 후보이며 검사 범위는 partial이다. 임의 객체 메서드·렉시컬 재바인딩·분기·함수 간 모든 관계·네이티브 확장·실제 모듈 권한을 완전하게 해석하지 않는다. Python source를 `eval`, `exec`, `compile` 또는 import 대상으로 넘기지 않는다.

엔진 0.12.3의 제한된 합류 분석은 가능한 대입·함수 인자·반환 후보를 합친다. 호출별 상관관계, 클로저 공유 셀, generator 소비·재개, 데코레이터 적용과 클래스 실행 순서는 지원하지 않는다. 해당 구문은 구체적인 분석 공백과 `python_flow_alternatives_uncorrelated` 가정을 남기며, 불명확한 호출 효과로 이전 이름의 상수 증명을 철회한다. 미지원 부분의 알려진 외부 입력 참조는 정보 관찰로 보존하되 특정 SQL·셸로의 전달이나 실제 실행을 증명하지 않는다. [지원 범위 결정과 대조 검증](pr91-review-followup.md)을 따른다.

## 실행·출력 경계

호출은 `python -I -B <고정 helper> <nlp|python>`이며 shell을 쓰지 않는다. 환경변수는 운영체제의 최소 경로만 상속하며 OMP·OpenBLAS·MKL 스레드는 고정값 1로 제한한다. stdin으로 필드 인덱스·문자열과 컨트롤러가 정한 인명 검사 범위를 전달한다. helper stdout은 고정 코드·인덱스·범위·행 번호·버전만 허용한다. 원문·예외 메시지·stderr·인명·주소·토큰·코드를 결과로 전달하지 않는다. 엄격한 스키마와 입력 필드 대응을 다시 검증한다.

서비스 제어기는 NLP와 Python을 별도 프로세스에서 순차 실행해 완료한 결과를 보존한다. 기본 제한은 모드별 60초, stdin 2 MiB, stdout와 stderr 합계 256 KiB다. NLP는 2,048개 필드·총 262,144자를 제한한다. 이 예산 안의 장문은 호출당 최대 16,384자, 앞 구간과 256자 중첩으로 나눈다. 구간 끝의 가까운 공백을 우선하고 원본 위치를 복원한다. 말미를 버리지 않지만 구간보다 긴 문맥의 정확도는 보장하지 않으므로 `nlp_chunked_text_profile`을 남긴다. 합성 검사에서 경계와 말미의 이메일·인명 보존 및 총예산 초과 시 partial을 확인한다. 예산을 초과하는 필드는 `native_input_scope_limit`으로 표시하고 검사하지 않는다. Python은 개별 65,536자·AST 10,000개·대입 전파 8회를 제한한다. 취소·시간·출력 제한은 SIGKILL 뒤 close를 기다리고 오류로 반환한다. 도구 부재나 실패를 발견 0개로 바꾸지 않는다. 개발용 로컬 실행과 네트워크·메모리·프로세스를 제한한 배포 컨테이너 검증은 별개다.

## 검증 재현

단위 검사는 Python 설치 여부와 무관하게 전부 실행한다. 실제 모델의 장문 회귀 검사는 조건부 skip 대신 정식 Docker 검증 단계로 옮겼다. `WORKER_DOCKER_PATH`는 신뢰한 Docker 실행 파일의 절대 경로, `WORKER_ASSESSMENT_IMAGE`는 빌드한 이미지의 불변 `sha256:` ID여야 한다.

```text
npm run build
node --test test/native-inspection.test.mjs
node validation/verify-native-profile.mjs evidence-local/native-profile-results.json
```

Docker 프로필 검증은 기존 18개 조건과 `contextSensitiveShortNameObserved` 기록을 유지한다. 장문 구간 경계·말미의 이메일과 인명, command·metadata의 형식 검사/NER 구분 11개, 단일 필드와 여러 필드 합계의 262,144자 예산 초과·미확인·정리 검증 15개를 더해 총 44개 기능 조건을 기록한다. 모델·도구 부재나 Docker 실패는 이 단계를 실패시키며 건너뛰지 않는다. JSON 스키마·입력 해시·컨테이너 경계 확인도 함께 수행한다.

예산 초과 검사는 정상 파일의 256 KiB 제한보다 큰 네이티브 입력이 필요하므로 동일 이미지·격리 설정에서 고정 합성 필드만 직접 네이티브 컨트롤러에 전달한다. 단일 과대 필드는 발견 0개와 scope-limit/partial, 여러 필드의 합계 초과는 첫 필드 말미 발견 보존과 다음 필드의 명시적 미검사를 확인한다. 임의 워크플로·Code는 실행하지 않는다. 요약 결과 옆의 `.assessment.raw.json` 파일은 합성 assessment의 원본 보고서이며, 요약에 해당 SHA-256을 남긴다. 이전 로컬 Python 검증 기록을 덮어쓰지 않는다.

개발용 Python 검증은 신뢰한 Python 절대 경로를 `WORKER_PYTHON_PATH`에 제공하고 `node validation/verify-native-inspection.mjs <새 결과 경로>`로 별도 실행할 수 있다.

[실행 근거](../validation/native-inspection-results.json)는 합성 텍스트·코드의 후보 유형, 오류 상태, 버전·도구·helper·입력 해시만 보존한다. NER 양성·음성·지원 밖 문자, 이메일·카드 형식, Python 별칭·입력·주석·문자열·고정 명령·구문 오류를 검사했다. 코드에 파일 생성문이 있어도 표식 파일이 생기지 않는 비실행 조건을 검증한다. 실제 사용자 코드의 안전성과 일반 탐지 정확도 평가를 대신하지 않는다.

근거: [Presidio 공식 프로젝트](https://github.com/microsoft/presidio), [spaCy 영문 모델](https://spacy.io/models/en#en_core_web_sm), [Python 3.12 AST](https://docs.python.org/3.12/library/ast.html). 특정 실행 API의 의미는 설치된 고정 버전의 소스에서도 확인했다.

IMAP 검색식의 JSON 파싱·검색 문법 사용은 [고정 n8n EmailReadImap V2 소스](https://github.com/n8n-io/n8n/blob/86dff76e10efba250a4d3e57760e4eb5d2bbea25/packages/nodes-base/nodes/EmailReadImap/v2/EmailReadImapV2.node.ts)에 근거한다. 형식 검사는 유지하며 검색 문자열을 임의 코드로 실행하지 않는다.
