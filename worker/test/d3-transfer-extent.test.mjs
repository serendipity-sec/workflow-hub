import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { buildServiceReport } from "../dist/service/service-report.js";

const bytes = (source) =>
  Buffer.from(
    JSON.stringify({
      nodes: [
        {
          id: "in",
          name: "Input",
          type: "n8n-nodes-base.webhook",
          typeVersion: 2.1,
          parameters: {},
        },
        {
          id: "code",
          name: "Code",
          type: "n8n-nodes-base.code",
          typeVersion: 2,
          parameters: { jsCode: source },
        },
      ],
      connections: {
        Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
      },
    }),
  );
const results = (source) => {
  const c = createContext(bytes(source)),
    flow = buildValueFlow(c);
  return { flow, c, rules: analyzeExtendedSinks(c, flow) };
};
const codes = (rules) =>
  rules.flatMap((r) =>
    r.findings.flatMap((f) => f.evidence.map((e) => e.code)),
  );
const tools = async () => ({
  gitleaks: {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  },
  native: {
    tool: "native_inspection",
    version: "2.0.0",
    modes: ["nlp", "python"].map((mode) => ({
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
    })),
  },
});

test("L01 first item alias serialization keeps whole origin scope without claiming all items", () => {
  const source =
    "const first=$input.first().json; const copy=first; console.log(JSON.stringify(copy));";
  const { c, flow, rules } = results(source);
  assert.ok(codes(rules).includes("whole_object_transferred"));
  const log = flow.inspectCodeLogs(c.nodes[1].key, source).arguments[0];
  assert.equal(log.transferExtent.kind, "whole_origin");
  assert.equal(log.transferExtent.serialized, true);
  assert.ok(log.identity);
  assert.equal(log.itemContext?.selector, "first");
});
test("L02 sensitive whole object keeps independent extent; projection is not whole origin", () => {
  const whole = results(
    "const data=$json;data.password=$env.SYNTHETIC_PASSWORD;console.log(data)",
  );
  assert.ok(codes(whole.rules).includes("secret_candidate_transferred"));
  assert.ok(codes(whole.rules).includes("whole_object_transferred"));
  const projected = results("console.log({public:'public'})");
  assert.equal(
    codes(projected.rules).includes("whole_object_transferred"),
    false,
  );
  assert.equal(
    codes(projected.rules).includes("secret_candidate_transferred"),
    false,
  );
});
test("L03 serialization getter has concrete log effect; unknown replacer retains a gap", () => {
  const getter = results(
    "JSON.stringify({get value(){console.log($json.body.password);return 'public'}})",
  );
  assert.ok(codes(getter.rules).includes("secret_candidate_transferred"));
  const source = "JSON.stringify($json, unknownReplacer)";
  const { c, flow } = results(source);
  const inspected = flow.inspectCodeLogs(c.nodes[1].key, source);
  assert.ok(inspected.diagnostics.length > 0);
});
test("D3 service groups same sink sensitivity+extent in one card while raw findings remain", async () => {
  const report = await assessBytes(
    bytes(
      "const data=$json;data.password=$env.SYNTHETIC_PASSWORD;console.log(data)",
    ),
    { collectTools: tools },
  );
  assert.notEqual(report.status, "error");
  const raw = report.files[0].extensionRules.flatMap((r) => r.findings),
    related = raw.filter((f) =>
      f.evidence.some((e) =>
        ["whole_object_transferred", "secret_candidate_transferred"].includes(
          e.code,
        ),
      ),
    );
  assert.ok(related.length >= 2);
  const service = buildServiceReport(report),
    cards = [...service.findings, ...service.observations].filter((c) =>
      related.some((f) => c.reference.id === f.id),
    );
  assert.equal(cards.length, 1);
  assert.ok(cards[0].evidence.some((e) => e.explanation.includes("객체 전체")));
  assert.ok(
    cards[0].evidence.some((e) => e.explanation.includes("비밀정보 후보")),
  );

  // A valid stored assessment can associate its plan only with a grouped fact.
  // Rendering must retain that plan without mutating the raw finding identities.
  const representativeId = cards[0].reference.id;
  const secondaryId = related.find(
    (finding) => finding.id !== representativeId,
  ).id;
  const associatedPlan = report.files[0].remediation.find((plan) =>
    plan.findingIds.includes(secondaryId),
  );
  assert.ok(associatedPlan);
  associatedPlan.findingIds = [secondaryId];
  const before = structuredClone(report);
  const grouped = buildServiceReport(report).findings.find(
    (card) => card.reference.id === representativeId,
  );
  assert.ok(grouped.remediation.some((plan) => plan.id === associatedPlan.id));
  assert.deepEqual(report, before);
  assert.deepEqual(
    report.files[0].extensionRules.flatMap((rule) =>
      rule.findings.map((f) => f.id),
    ),
    raw.map((finding) => finding.id),
  );

  for (const [index, finding] of related.entries()) {
    finding.evidence.push(
      ...Array.from({ length: 70 }, (_, offset) => ({
        ...finding.evidence[0],
        code: `synthetic_group_reason_${index}_${offset}`,
      })),
    );
  }
  const groupedFacts = raw.filter((finding) =>
    finding.evidence.some((e) =>
      [
        "whole_object_transferred",
        "secret_candidate_transferred",
        "personal_data_candidate_transferred",
        "console_output_call_candidate",
      ].includes(e.code),
    ),
  );
  const uniqueEvidenceCount = new Set(
    groupedFacts.flatMap((finding) =>
      finding.evidence.map((e) => JSON.stringify(e)),
    ),
  ).size;
  assert.ok(uniqueEvidenceCount > 132);
  const boundedCard = buildServiceReport(report).findings.find(
    (card) => card.reference.id === representativeId,
  );
  assert.equal(boundedCard.evidence.length, 32);
  assert.equal(boundedCard.omittedEvidence, uniqueEvidenceCount - 32);
  assert.equal(
    boundedCard.evidence.length + boundedCard.omittedEvidence,
    uniqueEvidenceCount,
  );
});
test("D3 generic public console is an observation, and cannot downgrade a merged whole-origin candidate", async () => {
  const publicReport = await assessBytes(
      bytes("console.log({public:'public'})"),
      { collectTools: tools },
    ),
    publicService = buildServiceReport(publicReport);
  const publicLog = publicReport.files[0].extensionRules
    .flatMap((r) => r.findings)
    .find((f) =>
      f.evidence.some((e) => e.code === "console_output_call_candidate"),
    );
  assert.equal(publicLog.severity, "info");
  assert.ok(
    !publicLog.evidence.some((e) => /^transfer_.*_item_scope$/.test(e.code)),
  );
  assert.ok(
    !publicService.observations
      .filter((card) => card.reference.id === publicLog.id)
      .flatMap((card) => card.evidence)
      .some((evidence) => evidence.explanation.includes("item")),
  );
  assert.ok(
    publicService.observations.some((c) => c.reference.id === publicLog.id),
  );
  assert.equal(
    publicService.findings.some((c) => c.reference.id === publicLog.id),
    false,
  );
  const credentialReport = await assessBytes(
    bytes("console.log($env.PASSWORD)"),
    {
      collectTools: tools,
    },
  );
  const credentialLogs = credentialReport.files[0].extensionRules.find(
    (rule) => rule.ruleId === "N8N_EXTENDED_OUTPUT_DATA",
  ).findings;
  assert.ok(
    credentialLogs.some((finding) =>
      finding.evidence.some((e) => e.code === "secret_candidate_transferred"),
    ),
  );
  assert.ok(
    credentialLogs.every((finding) =>
      finding.evidence.every((e) => !/^transfer_.*_item_scope$/.test(e.code)),
    ),
  );
  const wholeReport = await assessBytes(
      bytes("console.log($input.first().json)"),
      { collectTools: tools },
    ),
    wholeService = buildServiceReport(wholeReport);
  const whole = wholeService.findings.filter((c) =>
    c.evidence.some((e) => e.explanation.includes("객체 전체")),
  );
  assert.equal(whole.length, 1);
  assert.equal(whole[0].severity, "medium");
  assert.ok(whole[0].evidence.some((e) => e.explanation.includes("첫 item")));
  assert.equal(
    wholeService.observations.some((c) =>
      c.evidence.some((e) => e.explanation.includes("콘솔 출력")),
    ),
    false,
  );
});
