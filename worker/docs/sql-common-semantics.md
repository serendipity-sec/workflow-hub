# SQL Guard·상수 표현식 공통 판정

2026-11-29. `workflow/sql-semantics.ts`의 SQL 정의 해석·문법 분석·숫자 Guard 조건을 기본 `N8N_SQL_TEXT_FLOW`와 확장 `N8N_ADVANCED_SQL`이 함께 사용한다. 두 규칙의 프로필은 1.6.0이다. 입력·공개 schema는 바꾸지 않는다.

기본 규칙의 별도 SELECT/IF 정규식 판정을 제거했다. 지원되는 단일 SQL statement의 비교 값 위치에서, ValueFlow가 같은 valueId의 엄격한 숫자 검증을 보존할 때만 Guard를 인정한다. 다른 필드·실패 출력·우회·원본 직접 참조·검증 뒤 재대입·미지원 버전·느슨한 검증은 해당 증명이 되지 않는다. 기존 ValueFlow가 검토한 IF/filter 버전 범위를 재사용한다. 숫자 증명은 SQL 식별자·인용 문자열·다중 statement·업무 권한의 안전성을 뜻하지 않는다.

`workflow/parameter-template.ts`는 일반 n8n 필드와 SQL의 template 모드를 구분한다. 일반 필드는 선행 `=`가 있어야 보간을 해석하며, SQL은 노드 특성상 marker 없는 template도 분석한다. `=`만 있는 고정 문자열은 동적 입력으로 취급하지 않는다. 상수 표현식은 기존 bounded AST 값 해석이 문자열 상수와 resolved 상태를 제공할 때만 인정한다. 해석된 SQL 문자열 안의 delimiter를 다시 평가하지 않는다. 미지원 표현식·불완전 delimiter는 위험 후보와 분석 공백을 유지한다. 이 모듈은 n8n의 완전한 표현식 파서가 아니다.

명령 실행 규칙도 같은 template 분류와 ValueFlow의 문자열 상수 근거를 사용한다. 고정 명령의 동적 입력 경고는 제거하되 `command_execution_capability`와 런타임 권한 확인 근거는 유지한다. 이 규칙의 프로필은 1.1.0이다. 명령·SQL·업로드 Code는 실행하지 않는다.

합성 회귀는 `test/sql-common-semantics.test.mjs`에 있다. 같은 값 Guard, 다른 필드·분기·우회·원본 재참조·재대입, quoted/structure/multi-statement 문맥, 상수·동적·미지원·malformed 표현식, capability 보존을 함께 확인한다. 기존 회귀와 실제 Phase 0 재검사는 개발용 성능 근거다. 독립 정확도·공격 성공·정상 업무 보존의 실행 검증과 구분한다. 프로필이 다른 결과의 경고 소실만으로 수정 완료를 판정하지 않는다.
