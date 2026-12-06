# Independent R104–R109 synthetic observations

Independent reviewer model: `gpt-6.1-terra`. All Code strings are synthetic static-analysis inputs; no Code or workflow was executed. The evaluator observations use a synthetic assessment, synthetic holdout-labeled manifest and mock transport. No actual holdout or provider was accessed. These cases do not establish general JavaScript soundness.

## B12 baseline

B12 compiled Code SHA-256 `c20b39be1aa7f966f6cfb572869e4fc38e42a56678f37e00fd62995b133d568f` was measured before replay. R104 catch alias mutation, R105 computed destructuring key effects, R106 sensitive assignment key, and R107 32-level live nested object each returned no secret candidate. Their public variants remained nonsecret; direct secret and public controls behaved as expected.

B12 evaluator SHA-256 `d9a8e24a548be89e4df109712b44bb37a308cf01e00a42379089f59c1f198331` ran the same pinned synthetic holdout-labeled manifest twice with one shared ledger and two different output paths. Both runs succeeded, each producing one mock call and one row. The ledger SHA changed from `4b0691c1bf3c70e940f9d10a688f987c11f778602cbd9a913c7f98a236356f58` to `b73d0ab3d2a20052ee7810fcc2baf41d1e14c545f99867b7dec15903e204765b`, then `b3860784dce2451f3d7e13dc01087b284d7853e2b7d054c5df59760b90b9945e`.

## External replay dependency issue

The prior report omitted that its external replay used an explicit `r99-register.mjs` dependency resolver. With ordinary Node and no preload, exact reviewed script SHA-256 `9bc488219c37bd4bf7751f6092cec0cd1f1d1085382dafd67a45301f65b5465d` failed resolving `zod` before its evaluator check. The reviewed script was reconstructed byte-for-byte from the review log and the failure recorded in external `r109-before-invoked.mjs` and `r109-before-ordinary.log`.

The revised R103 wrapper generates and loads an explicit resolver for its isolated worker and child process. It uses the checkout's installed dependencies; those bytes are not covered by the copied runtime/package/lock source pin. The root agent independently ran the corrected wrapper SHA-256 `58d8a528e61ba297afc50f6c58e37f5a2e7991edb232093e44c83cefe1458df2` under ordinary Node with no external preload or `NODE_OPTIONS`: the duplicate mock made zero calls and preserved the ledger, while the single profile made one call and one row. Evidence is `r109-root-independent.log` in the external output directory. 이후 경로 처리를 `fileURLToPath`로 바꾸고 R108 초기화 선택 옵션을 추가한 현재 스크립트 SHA-256은 `cf2085797f315bae92f073545ed3560110b3d5e34725062a6dfa2ba1b51261cf`이며, 이 최종 바이트의 독립 재확인은 진행 중이다.

## R108 수정 후보

수정 evaluator SHA-256 `f068f30b92397e503538d24871e79f5e87eb67f7d5655ba68b2b105e3ab26ca1`에 합성 원장과 프로토콜 해시를 사용해 명시적으로 registry를 초기화했다. 첫 실행은 모의 호출과 결과 행이 각각 1개였고, 같은 원장과 새 출력 경로를 사용한 두 번째 실행은 `Holdout already reserved`로 거부됐다. 두 번째 모의 호출은 0건이고 원장 SHA는 `b73d0ab3d2a20052ee7810fcc2baf41d1e14c545f99867b7dec15903e204765b`로 유지됐다.

별도 합성 HTTP 500 사례에서는 실제 외부 호출이 없음을 전제로 테스트 원장만 예약액 0 및 회계 완료로 수동 조정했다. 이는 `reconciled_synthetic_zero_charge`라는 시험 가정이며 실제 HTTP 500의 비용이 0이라는 근거가 아니다. 그 후 재실행은 같은 registry 오류로 거부됐고 모의 호출 0건, 조정된 원장 SHA `0ba565b1b53c878a6c9601d8bc220a0a325a6200e5b32f8caa07a8220db1724d` 전후 동일이었다. 첫 실패 후 조정 전에는 회계 불일치가 우선 차단했으므로 그 결과만으로 registry 차단을 주장하지 않는다.

## R104–R107 수정 후보

소스 SHA-256 `8abda19d7c698727285755c07a7e5feea5116a6bd5a96d326f7e656d0074a0d5`, 분리된 컴파일 산출물 SHA-256 `b21324a44285fd92d2578649823f41ff8939546b4f25fa8710fa9e9b80856397`을 확인하고 동일한 합성 사례를 다시 분석했다. 네 위험 사례 모두 `/body/password` 출처와 민감값 후보를 보존했고, 네 공개값 대조군은 민감값으로 표시되지 않았다. 중첩 깊이 31·33·40의 추가 사례에서도 출처를 보존했으며 고정된 공개 속성과 직접 민감값·공개값 대조군도 예상대로 나왔다. Node 24 실행 시 외부 분리 산출물의 의존성을 찾기 위해 `r99-register.mjs`를 명시적으로 사전 로드했다. 이 결과는 고정된 사례의 정적 분석이며 최종 통합 이미지의 결과가 아니다.

## 최종 Code 후보 재확인

소스 SHA-256 `3f90a37b977414bdc0273620ac85f070481426bc4b1cd922d79019cc87f92133`, 별도 컴파일 SHA-256 `5e159da5df3d1f1070bf973df71119a46d3590347d0160ab1bc2205f83279888`에 대해 R104–R107과 공개값 대조군 및 깊이 31·33·40 사례를 다시 분석해 앞의 결과를 확인했다. 추가 합성 사례인 공개 객체와 민감 scalar의 조건부 선택 및 깊이 40 객체와 민감 속성 객체의 조건부 선택도 `/body/password` 출처를 보존했다. 이 검사는 최종 통합 이미지나 전체 언어 의미의 검증이 아니다.

최종 evaluator SHA-256 `8b2f22004ebb276fcbb1bc63b43bb2d5e6971db3b655624d584012123a94a6a2`에서도 합성 원장과 프로토콜로 초기화해 같은 성공 후 재실행 사례를 독립적으로 확인했다. 첫 실행은 모의 호출 1회와 결과 1행, 두 번째 실행은 `Holdout already reserved`, 모의 호출 0회, 첫 실행 후 원장 SHA `b73d0ab3d2a20052ee7810fcc2baf41d1e14c545f99867b7dec15903e204765b` 전후 동일이었다. 앞의 합성 500 후 수동 정산 사례는 별도로 명시된 `f068...` 후보 바이트의 결과다.
