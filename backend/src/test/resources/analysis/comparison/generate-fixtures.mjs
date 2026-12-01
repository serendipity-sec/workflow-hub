// 워커의 실제 assessBytes()/compareAssessment()로 비교 픽스처를 만든다. 사용법은 README.md 참고.
// 입력은 모두 합성 워크플로이고, gitleaks/native 도구 결과는 워커 단위 테스트와 같은 합성 값이다.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const dist = new URL("../../../../../../worker/dist/", import.meta.url);
const load = (path) => import(pathToFileURL(fileURLToPath(new URL(path, dist))));

const { assessBytes } = await load("assessment/assessment-engine.js");
const { assessmentReportSchema, legacyAssessmentExtensionRules } =
  await load("contracts/assessment-contract.js");
const { compareAssessment, assessmentComparisonSchema } = await load(
  "assessment/assessment-compare.js",
);

// 재현 가능한 출력을 위해 평가 시각을 고정한다.
const NOW = "2026-11-22T00:00:00.000Z";

const node = (id, type, version = 1, parameters = {}) => ({
  id,
  name: id,
  type: `n8n-nodes-base.${type}`,
  typeVersion: version,
  parameters,
});
const document = (...nodes) => ({ nodes, connections: {} });
const http = (insecure = true) =>
  node("HTTP", "httpRequest", 4.2, {
    url: "https://synthetic.example.invalid",
    options: { allowUnauthorizedCerts: insecure },
  });

// 샌드박스(gitleaks, native)를 실행하지 않고 워커 테스트와 같은 합성 도구 결과를 넣는다.
function tools() {
  const modes = ["nlp", "python"].map((mode) => ({
    mode,
    status: "completed",
    findings: [],
    diagnostics: [],
    versions: {
      python: "3.12.10",
      presidio: mode === "nlp" ? "2.2.366" : null,
      spacy: mode === "nlp" ? "3.8.18" : null,
      model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
    },
  }));
  return {
    gitleaks: {
      tool: "gitleaks",
      version: "8.30.1",
      status: "completed",
      findings: [],
    },
    native: { tool: "native_inspection", version: "1.0.0", modes },
  };
}

async function report(workflow) {
  const result = await assessBytes(Buffer.from(JSON.stringify(workflow)), {
    now: NOW,
    collectTools: async () => tools(),
  });
  assert.notEqual(result.status, "error", JSON.stringify(result));
  assert.equal(assessmentReportSchema.safeParse(result).success, true);
  return result;
}

// 워커 보고서에는 최상위 rulesVersion이 없다. 스캔 API 계약(SCAN_API_CONTRACT.md)처럼 engineVersion을 쓴다.
const versionsOf = (assessment) => ({
  inputSha256: assessment.inputSha256,
  engineVersion: assessment.engineVersion,
  rulesVersion: assessment.engineVersion,
  assessmentVersion: assessment.assessmentVersion,
});

const findings = (file) =>
  [
    ...(file.base.status === "error" ? [] : file.base.rules),
    ...file.extensionRules,
  ].flatMap((rule) => rule.findings);

// 워커 테스트("이전 엔진 보고서")와 같은 방식으로 0.3.0 형식의 보고서를 만든다.
// 실제 0.3.0 엔진이 낸 출력이 아니라 현재 보고서에서 파생한 값이다.
function asEngine030(current) {
  const historical = structuredClone(current);
  historical.engineVersion = "0.3.0";
  for (const file of historical.files) {
    file.extensionRules = file.extensionRules.filter((rule) =>
      legacyAssessmentExtensionRules.includes(rule.ruleId),
    );
    const remaining = new Set(
      [...file.base.rules, ...file.extensionRules].flatMap((rule) =>
        rule.findings.map((finding) => finding.id),
      ),
    );
    file.policy.findingDecisions = file.policy.findingDecisions.filter(
      (decision) => remaining.has(decision.findingId),
    );
    delete file.functionSummary;
    delete file.findingPresentation;
  }
  assert.equal(assessmentReportSchema.safeParse(historical).success, true);
  return historical;
}

// 원본 보고서는 워커가 내는 compact JSON 그대로, 비교 픽스처는 읽기 쉽게 들여쓴다.
const write = (name, value, indent) =>
  writeFile(`${here}${name}`, `${JSON.stringify(value, null, indent)}\n`);

async function emit(name, description, base, target, check) {
  const comparison = compareAssessment(base, target);
  assert.equal(
    assessmentComparisonSchema.safeParse(comparison).success,
    true,
    `${name}: 워커 스키마 검증 실패`,
  );
  check(comparison);
  await write(
    `${name}.json`,
    {
      description,
      base: versionsOf(base),
      target: versionsOf(target),
      comparison,
    },
    2,
  );
  await write(`${name}.base-assessment.json`, base);
  await write(`${name}.target-assessment.json`, target);
  const statuses = [...comparison.rechecks, ...comparison.newFindings].map(
    (entry) => entry.status,
  );
  console.log(
    `${name}: status=${comparison.status} basis=${comparison.basis} entries=[${statuses}] codes=[${comparison.codes}]`,
  );
}

await mkdir(here, { recursive: true });

// a) 하드코딩 비밀 후보를 참조로 바꾼다 -> not_observed
const secretNode = (password) =>
  node("Database", "noOp", 1, { password });
await emit(
  "secret-removed",
  "대상 버전에서 하드코딩된 합성 자격 증명 값을 환경 변수 참조로 바꿨다. 기준 쪽 비밀 후보 관찰이 검사된 범위에서 더 보이지 않아 not_observed가 된다(해결을 뜻하지 않는다).",
  await report(document(secretNode("synthetic-placeholder-not-a-secret"))),
  await report(document(secretNode("={{ $env.DB_PASSWORD }}"))),
  (comparison) => {
    const entry = comparison.rechecks.find(
      (item) => item.before?.category === "secrets",
    );
    assert.ok(entry, "비밀 후보 관찰이 rechecks에 없다");
    assert.equal(entry.status, "not_observed");
  },
);

// b) 경고가 있던 노드를 지원하지 않는 버전으로 바꾼다 -> inconclusive
// 기준과 같은 http(true)에서 typeVersion만 바꿔 변수를 하나로 통제한다.
const unsupported = http(true);
unsupported.typeVersion = 99;
await emit(
  "unsupported-node",
  "대상 버전에서 경고가 있던 HTTP Request 노드의 typeVersion을 지원하지 않는 값(99)으로 바꿨다. 경고가 사라져도 그 범위를 검사하지 못했으므로 not_observed가 아니라 inconclusive다.",
  await report(document(http(true))),
  await report(document(unsupported)),
  (comparison) => {
    // 전체 결과를 검사한다: 항목 수가 정확히 6개이고 모두 inconclusive여야 한다.
    const entries = [...comparison.rechecks, ...comparison.newFindings];
    assert.equal(comparison.status, "inconclusive");
    assert.equal(comparison.rechecks.length, 5);
    assert.equal(comparison.newFindings.length, 1);
    assert.equal(entries.length, 6);
    for (const item of entries) {
      assert.equal(item.status, "inconclusive");
    }
    assert.ok(
      entries.every((item) => item.status !== "not_observed"),
      "미지원 노드 결과에 not_observed가 있다",
    );
    assert.ok(
      comparison.rechecks.some(
        (item) => item.before?.ruleId === "N8N_TRANSPORT_SETTINGS",
      ),
      "전송 설정 관찰이 rechecks에 없다",
    );
  },
);

// c) 기준 보고서가 이전 엔진(0.3.0) 형식이다 -> 전체 inconclusive
const current = await report(document(http(true)));
await emit(
  "engine-changed",
  "기준 보고서는 엔진 0.3.0 형식(현재 보고서에서 워커 테스트와 같은 방식으로 파생), 대상 보고서는 현재 엔진이다. 엔진이 달라 비교 전체가 inconclusive이며 basis는 incompatible_or_failed다.",
  asEngine030(current),
  await report(document(http(false))),
  (comparison) => {
    assert.equal(comparison.status, "inconclusive");
    assert.ok(comparison.codes.includes("assessment_engine_changed"));
  },
);

// d) 노드 순서만 바뀐다 -> 관찰 유지
const ordered = document(http(true), node("Start", "manualTrigger"));
const reordered = structuredClone(ordered);
reordered.nodes.reverse();
await emit(
  "persisting",
  "대상 버전에서 노드 배열 순서만 바뀌었다. 전송 설정 경고가 양쪽에서 같은 식별자로 관찰되어 persisting이다.",
  await report(ordered),
  await report(reordered),
  (comparison) => {
    const entry = comparison.rechecks.find(
      (item) => item.before?.ruleId === "N8N_TRANSPORT_SETTINGS",
    );
    assert.ok(entry, "전송 설정 관찰이 rechecks에 없다");
    assert.equal(entry.status, "persisting");
  },
);
