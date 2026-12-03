import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { analyzeQueryLanguage } from "../dist/rules/query-language.js";
import { analyzeExecutionEffects } from "../dist/rules/execution-effects.js";
import { templateLiteralSegments } from "../dist/workflow/field-semantics.js";
import {
  assessmentError,
  assessmentReportSchema,
} from "../dist/contracts/assessment-contract.js";

const node = (name, type, version, parameters) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion: version,
  parameters,
});
const context = (target) =>
  createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [node("Input", "webhook", 2.1, {}), target],
        connections: {
          Input: { main: [[{ node: target.name, type: "main", index: 0 }]] },
        },
      }),
    ),
  );
const endpoint = "https://docs.google.com/spreadsheets/d/synthetic/gviz/tq";
const query = (config) =>
  analyzeQueryLanguage(
    context(
      node("Query", "httpRequest", 4.2, {
        url: endpoint,
        queryParameters: {
          parameters: [{ name: "tq", value: "={{ $json.body.query }}" }],
        },
        ...config,
      }),
    ),
  )[0];

test("R11 inactive query collections do not become transmitted tq; URL queries remain independent", () => {
  assert.equal(query({ sendQuery: false }).findings.length, 0);
  assert.equal(query({}).findings.length, 0);
  assert.equal(query({ sendQuery: true }).findings.length, 1);
  assert.equal(
    query({
      sendQuery: true,
      specifyQuery: "json",
      jsonQuery: '{"tq":"select A"}',
    }).findings.length,
    0,
  );
  const url = `=${endpoint}?tq={{ $json.body.query }}`;
  assert.equal(query({ sendQuery: false, url }).findings.length, 1);
});

test("R12 template literals obey the native segment limit with explicit partial mapping", () => {
  const atLimit = templateLiteralSegments(
    "=" + "word {{ 1 }}".repeat(255) + "tail",
  );
  assert.equal(atLimit.segments.length, 256);
  assert.equal(atLimit.partial, false);
  const over = templateLiteralSegments(
    "=" + "word {{ 1 }}".repeat(257) + "tail",
  );
  assert.equal(over.segments.length, 256);
  assert.equal(over.partial, true);
  assert.equal(over.segments[0].text, "word ");
});

test("R13 public structured errors are not whole input; real whole origins and sensitive projections survive", () => {
  for (const [jsCode, whole, secret] of [
    ["throw {status:'public'}", false, false],
    ["throw $input.first().json", true, false],
    ["throw {password:$json.body.password}", false, true],
  ]) {
    const result = analyzeExecutionEffects(
      context(node("Code", "code", 2, { jsCode })),
    )[0];
    const codes = result.findings.flatMap((finding) =>
      finding.evidence.map((e) => e.code),
    );
    assert.equal(codes.includes("whole_input_in_custom_error"), whole, jsCode);
    assert.equal(
      codes.includes("secret_candidate_in_custom_error"),
      secret,
      jsCode,
    );
  }
});

test("R15 error headers use current versions and reject mismatched pairs without breaking legacy errors", () => {
  const current = assessmentError("0".repeat(64), "assessment_failed");
  assert.equal(current.assessmentVersion, "1.1.0");
  assert.equal(current.engineVersion, "0.11.1");
  assert.equal(assessmentReportSchema.safeParse(current).success, true);
  assert.equal(
    assessmentReportSchema.safeParse({ ...current, engineVersion: "0.11.0" })
      .success,
    true,
  );
  assert.equal(
    assessmentReportSchema.safeParse({ ...current, engineVersion: "0.10.0" })
      .success,
    false,
  );
  assert.equal(
    assessmentReportSchema.safeParse({ ...current, assessmentVersion: "1.0.0" })
      .success,
    false,
  );
  for (const engineVersion of ["0.3.0", "0.5.0", "0.9.0", "0.10.0"])
    assert.equal(
      assessmentReportSchema.safeParse({
        ...current,
        assessmentVersion: "1.0.0",
        engineVersion,
      }).success,
      true,
    );
});
