# 보존한 정적 평가 실행기 (2026-12-03)

이 파일들은 이미 리뷰·구조 검증한 로컬 실행기를 서식 정리한 보존본이다.
평가 원본은 `output/security-worker-static-completion-20261203/`에 있다.
`runner-provenance.json`은 실행 원본의 경로·SHA-256·바이트 수와 서식 정리한 사본의 SHA-256을 구분한다. AST의 위치·리터럴 표기·독립된 빈 문장을 제외한 동등성도 확인했다.
워크플로 본문·예약 입력 응답·라벨·분석 결과는 여기에 복사하지 않는다.

- `fetch-static-holdout.mjs`: release와 reservation/protocol/source manifest의
  고정 해시를 확인하고, 승인된 12개 ID를 고정 출처에서 최대 한 번씩 획득한다.
- `validate-labels.mjs`: 독립 blind 라벨의 ID·순서·입력/획득 해시·필수 근거 구조를
  검사한다. 구조 검사는 라벨의 의미적 정확성이나 실제 독립성을 증명하지 않는다.
- `analyze-once.mjs`: release와 모든 고정 입력을 다시 확인하고, frozen 라벨과
  별도 근거 리뷰 후 고정 assessment 이미지를 한 번씩 실행한다. 오류 보고서와
  부분 분석·도구 상태를 남기며, 실제 워크플로·Code·표현식은 실행하지 않는다.

프로토콜은 `worker/validation/security-improvement-20261203/HOLDOUT-PROTOCOL.md`에
같은 내용으로 보존한다. 실제 실행에 사용한 원본 프로토콜 해시는 별도로 기록한다. 외부 모델 호출·AI 예산·LLM 비교는 포함하지 않는다.
이 보존본은 assessment 실행 소스·이미지 변경이 아니며, 당시 고정 S5 manifest에
새 경로가 들어 있었다고 주장하지 않는다. 원래 평가의 실제 실행기 식별은
기록된 원본 해시를 따른다. release 이후 원본 실행기를 바꾸거나 재분석하지 않는다.

## 로컬 경로와 일회성 경계

실행기는 이 작업 환경용이며 범용 배포 도구가 아니다. `fetch`와 `analyze`의
허용 artifact root는 다음 절대 경로에 고정되어 있다.

`C:/Users/andyw/Desktop/serendipity-sec/output/security-worker-static-completion-20261203`

획득·분석 출력은 각각 `acquisition-once`, `analysis-once`다. 새 디렉터리의
배타적 생성은 HTTP 또는 분석 전에 이루어진다. 이미 만든 디렉터리를 지우거나
초기화해 재시도·재획득·재평가하지 않는다. 중단·누락·실패도 기록으로 남긴다.
이것은 로컬 운영 guard이며 관리자 변조나 외부 과거 노출이 없음을 증명하지 않는다.

사본의 상대 경로는 현재 checkout 위치에 따라 달라질 수 있지만, 내부 허용 root는
자동으로 바뀌지 않는다. 실행 중인 평가를 위해 사본 경로를 고치지 않는다. 다른
환경에서 재사용하려면 별도 새 표본과 prospective 프로토콜·리뷰가 필요하다.

## 원래 인수 형태

아래는 인수 문서이며, 이미 수행한 작업을 다시 실행하라는 명령이 아니다.
실제 평가 실행에는 해당 release와 독립 blind label gate가 필요하다.

```text
fetch-static-holdout.mjs <release-path> <release-sha256> <acquisition-once-absolute> [--plan]
validate-labels.mjs <labels-path> <acquisition-json-path> <release-sha256> <new-receipt-path>
analyze-once.mjs <release-path> <release-sha256> <labels-path> <label-receipt-path> <review-path> <analysis-once-absolute>
```

`--plan`은 고정 입력을 검증하지만 네트워크 요청을 하지 않는다. 새 release나
독립성 선언 자체가 독립 리뷰·이전 비노출·암호학적 진정성을 보장하지 않는다.
분석 결과는 frozen 명제의 source·sink·pointer·activation 근거로 별도 판정하며,
단어 일치나 전체 워크플로 안전성으로 승격하지 않는다.
