import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";
import { analyzeNativeInspection } from "../dist/runtime/native-inspection.js";
import { analyzeCodeLogs } from "../dist/workflow/code-log-flow.js";
import {
  classifyFieldRole,
  programLiteralSegments,
} from "../dist/workflow/field-semantics.js";
import { transferExtentOf } from "../dist/workflow/semantic-contract.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const node = (id, type, typeVersion = 1, parameters = {}) => ({
  id,
  name: id,
  type: type.includes(".") ? type : `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});

const context = (nodes, connections = {}) =>
  createContext(Buffer.from(JSON.stringify({ nodes, connections })));

const fieldAt = (ctx, suffix) => {
  const found = ctx.fields.find(
    (f) => f.kind === "value" && f.pointer.endsWith(suffix),
  );
  assert.ok(found, `Missing field ending with ${suffix}`);
  return found;
};

test("P1-1: pinned field-semantics classify reviewed built-in config/enum fields while leaving unknown versions/nodes unreviewed", () => {
  const ctx = context([
    node("HTTP", "httpRequest", 4.2, {
      method: "POST",
      specifyBody: "json",
      contentType: "json",
      authentication: "none",
      genericAuthType: "httpBearerAuth",
      nodeCredentialType: "httpBearerAuth",
      sendBody: "true",
      specifyHeaders: "json",
    }),
    node("RSS", "rssFeedRead", 1, { url: "https://example.invalid/rss.xml" }),
    node("Discord", "discord", 2, {
      authentication: "webhook",
      resource: "message",
      operation: "send",
      content: "={{ $json.msg }}",
    }),
    node("Code", "code", 2, {
      mode: "runOnceForEachItem",
      language: "javaScript",
      jsCode: "return [];",
    }),
    node("Limit", "limit", 1, { keep: "firstItems" }),
    node("FutureHTTP", "httpRequest", 999, { specifyBody: "json" }),
    node("Community", "n8n-nodes-community.custom", 4.2, {
      specifyBody: "json",
    }),
  ]);

  for (const suffix of [
    "/nodes/0/parameters/method",
    "/nodes/0/parameters/specifyBody",
    "/nodes/0/parameters/contentType",
    "/nodes/0/parameters/authentication",
    "/nodes/0/parameters/genericAuthType",
    "/nodes/0/parameters/nodeCredentialType",
    "/nodes/0/parameters/sendBody",
    "/nodes/0/parameters/specifyHeaders",
    "/nodes/2/parameters/authentication",
    "/nodes/2/parameters/resource",
    "/nodes/2/parameters/operation",
    "/nodes/3/parameters/mode",
    "/nodes/3/parameters/language",
    "/nodes/4/parameters/keep",
  ]) {
    const sem = classifyFieldRole(ctx, fieldAt(ctx, suffix));
    assert.equal(sem.role, "enum_or_selector", suffix);
    assert.equal(sem.support, "reviewed", suffix);
  }
  assert.equal(
    classifyFieldRole(ctx, fieldAt(ctx, "/nodes/1/parameters/url")).role,
    "data_value",
  );
  assert.equal(
    classifyFieldRole(ctx, fieldAt(ctx, "/nodes/2/parameters/content")).role,
    "data_value",
  );
  assert.equal(
    classifyFieldRole(ctx, fieldAt(ctx, "/nodes/5/parameters/specifyBody"))
      .role,
    "unknown",
  );
  assert.equal(
    classifyFieldRole(ctx, fieldAt(ctx, "/nodes/6/parameters/specifyBody"))
      .role,
    "unknown",
  );
});

const python =
  process.env.PYTHON ?? (process.platform === "win32" ? "python" : "python3");
const helper = fileURLToPath(
  new URL("../tools/native-inspection.py", import.meta.url),
);

test("P1-2: JS locale arguments receive js_locale_argument context and are filtered in native NLP without hiding non-locale names", async () => {
  const jsCode = [
    'const dateStr = new Date().toLocaleDateString("ko-KR");',
    'const intlStr = new Intl.DateTimeFormat("en-US").format(new Date());',
    'const person = "Alice Smith";',
    "return [{ json: { dateStr, intlStr, person } }];",
  ].join("\n");

  const extracted = programLiteralSegments(jsCode);
  const ko = extracted.segments.find((s) => s.text === "ko-KR");
  const en = extracted.segments.find((s) => s.text === "en-US");
  const alice = extracted.segments.find((s) => s.text === "Alice Smith");
  assert.equal(ko?.context, "js_locale_argument");
  assert.equal(en?.context, "js_locale_argument");
  assert.equal(alice?.context, undefined);

  const ctx = context([
    node("Code", "code", 2, { jsCode }),
    node("Note", "stickyNote", 1, { content: "Alice Smith" }),
  ]);
  const codeField = fieldAt(ctx, "/nodes/0/parameters/jsCode");
  const noteField = fieldAt(ctx, "/nodes/1/parameters/content");

  // Unit check of analyzeNativeInspection gating:
  const filteredReport = analyzeNativeInspection(ctx, {
    tool: "native_inspection",
    version: "2.0.0",
    modes: [
      {
        mode: "nlp",
        status: "completed",
        versions: {
          python: "3.12.0",
          presidio: "2.2.366",
          spacy: "3.8.18",
          model: "en_core_web_sm@3.8.0",
        },
        diagnostics: [],
        findings: [
          {
            fieldIndex: codeField.index,
            code: "nlp_person_candidate",
            start: ko.start,
            end: ko.end,
            line: 1,
            analysis: {
              recognizerId: "SpacyRecognizer",
              score: 0.85,
              role: "program_literal",
              disposition: "technical_context",
              reasonCode: "reviewed_js_locale_argument",
              spanScope: "exact",
              offsetEncoding: "unicode_code_points",
            },
          },
          {
            fieldIndex: noteField.index,
            code: "nlp_person_candidate",
            start: 0,
            end: 5,
            line: 1,
            analysis: {
              recognizerId: "SpacyRecognizer",
              score: 0.85,
              role: "instruction_prose",
              disposition: "technical_context",
              reasonCode: "reviewed_js_locale_argument",
              spanScope: "exact",
              offsetEncoding: "unicode_code_points",
            },
          },
        ],
      },
    ],
  });
  const piiRule = filteredReport.find(
    (r) => r.ruleId === "PRESIDIO_PII_CANDIDATES",
  );
  assert.ok(piiRule);
  assert.equal(
    piiRule.findings.some((f) => f.location.nodeKey === ctx.nodes[0].key),
    false,
    "reviewed_js_locale_argument on program_literal must filter locale candidate",
  );
  assert.ok(
    piiRule.diagnostics.some(
      (d) =>
        d.code === "nlp_technical_entity_filtered" &&
        d.location.nodeKey === ctx.nodes[0].key,
    ),
  );
  assert.ok(
    piiRule.findings.some((f) => f.location.nodeKey === ctx.nodes[1].key),
    "reviewed_js_locale_argument on instruction_prose must be rejected and retain finding",
  );
  assert.ok(
    piiRule.diagnostics.some(
      (d) =>
        d.code === "native_invalid_report" &&
        d.location.nodeKey === ctx.nodes[1].key,
    ),
  );

  // Also test real Python Presidio execution when presidio-analyzer is present in PYTHON env.
  const payloadSegments = extracted.segments.map((segment) => ({
    ...segment,
    start: Array.from(jsCode.slice(0, segment.start)).length,
    end: Array.from(jsCode.slice(0, segment.end)).length,
  }));
  const pyOut = await new Promise((resolve, reject) => {
    const child = execFile(
      python,
      [helper, "nlp"],
      { timeout: 30000, windowsHide: true, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) reject(new Error(`${err.message}\n${stderr}`));
        else resolve(JSON.parse(stdout));
      },
    );
    child.stdin.end(
      JSON.stringify({
        fields: [
          {
            index: 0,
            value: jsCode,
            namedEntities: "program",
            role: "program_literal",
            literalSegments: payloadSegments,
            mappingPartial: false,
          },
        ],
      }),
    );
  });
  if (pyOut.status === "completed") {
    const aliceStart = Array.from(jsCode.slice(0, alice.start)).length;
    const aliceEnd = Array.from(jsCode.slice(0, alice.end)).length;
    const koFindings = pyOut.findings.filter(
      (f) => f.start >= ko.start && f.end <= ko.end,
    );
    for (const kf of koFindings) {
      assert.equal(kf.analysis?.disposition, "technical_context");
      assert.equal(kf.analysis?.reasonCode, "reviewed_js_locale_argument");
    }
    assert.ok(
      pyOut.findings.some(
        (f) =>
          f.code === "nlp_person_candidate" &&
          f.start >= aliceStart &&
          f.end <= aliceEnd &&
          f.analysis?.disposition === "candidate",
      ),
      "Non-locale Alice Smith literal must still be flagged as candidate",
    );
  }
});

test("P1-3: constructed objects/JSON strings of projected fields report aggregate instead of whole_origin while direct $json keeps whole_origin and fieldPath preserved", () => {
  const ctx = context(
    [
      node("RSS", "rssFeedRead", 1, { url: "https://example.invalid/rss.xml" }),
      node("SendProjected", "httpRequest", 4.2, {
        method: "POST",
        url: "https://example.invalid/hook",
        sendBody: true,
        specifyBody: "json",
        jsonBody: "={{ JSON.stringify({ content: $json.title }) }}",
      }),
      node("SendWhole", "httpRequest", 4.2, {
        method: "POST",
        url: "https://example.invalid/whole",
        sendBody: true,
        specifyBody: "json",
        jsonBody: "={{ JSON.stringify({ payload: $json }) }}",
      }),
    ],
    {
      RSS: {
        main: [
          [
            { node: "SendProjected", type: "main", index: 0 },
            { node: "SendWhole", type: "main", index: 0 },
          ],
        ],
      },
    },
  );
  const flow = buildValueFlow(ctx);
  const projVal = flow.resolve(
    ctx.nodes[1].key,
    "={{ JSON.stringify({ content: $json.title }) }}",
  );
  const wholeVal = flow.resolve(
    ctx.nodes[2].key,
    "={{ JSON.stringify({ payload: $json }) }}",
  );
  const titleVal = flow.resolve(ctx.nodes[1].key, "={{ $json.title }}");

  assert.equal(titleVal.origins[0]?.fieldPath, "/title");
  assert.equal(titleVal.origins[0]?.projectionUnknown, undefined);
  assert.equal(transferExtentOf(projVal).kind, "aggregate");
  assert.equal(transferExtentOf(wholeVal).kind, "whole_origin");

  const egress = analyzeExtendedSinks(ctx, flow).find(
    (r) => r.ruleId === "N8N_EXTENDED_OUTBOUND_DATA",
  );
  const projWholeFinding = egress.findings.some(
    (f) =>
      f.location.nodeKey === ctx.nodes[1].key &&
      f.evidence.some((e) => e.code === "whole_object_transferred"),
  );
  const wholeWholeFinding = egress.findings.some(
    (f) =>
      f.location.nodeKey === ctx.nodes[2].key &&
      f.evidence.some((e) => e.code === "whole_object_transferred"),
  );
  assert.equal(projWholeFinding, false);
  assert.equal(wholeWholeFinding, true);
});

test("P1-4: code-log-flow distinguishes non-overflow candidate summaries from actual refresh/deferred limits", () => {
  const smallCode = [
    "const lines = $input.all().map((item, i) => `${i + 1}. ${item.json.title}`);",
    'return [{ json: { content: lines.join("\\n") } }];',
  ].join("\n");
  const smallResult = analyzeCodeLogs(
    smallCode,
    buildValueFlow(context([node("Start", "manualTrigger")])).resolve(
      "n1",
      "={{ $json }}",
    ),
    {
      literal: (val) => ({
        status: "resolved",
        presence: "present",
        origins: [],
        sensitivity: "public_literal",
        sensitivityClasses: ["public_literal"],
        sensitivityBasis: [],
        trust: "internal",
        transforms: [],
        guards: [],
        paths: [],
        fullObject: typeof val === "object" && val !== null,
        diagnosticCodes: [],
        valueId: String(val),
        constant:
          typeof val === "string" ||
          typeof val === "number" ||
          typeof val === "boolean"
            ? val
            : undefined,
      }),
      unknown: (code, vals = []) => ({
        status: vals.length ? "partial" : "unknown",
        presence: "unknown",
        origins: vals.flatMap((v) => v.origins ?? []),
        sensitivity: "unknown",
        sensitivityClasses: ["unknown"],
        sensitivityBasis: [],
        trust: "unknown",
        transforms: [],
        guards: [],
        paths: [],
        fullObject: false,
        diagnosticCodes: [code],
        valueId: code,
      }),
      join: (vals) => vals[0],
      objectCall: (_nodeKey, base) => base,
      transform: (vals) => vals[0],
      property: (base) => base,
      element: (base) => base,
      append: (items) => items[0],
      write: () => {},
      inputAt: () => ({
        status: "resolved",
        presence: "present",
        origins: [],
        sensitivity: "public_literal",
        sensitivityClasses: ["public_literal"],
        sensitivityBasis: [],
        trust: "internal",
        transforms: [],
        guards: [],
        paths: [],
        fullObject: false,
        diagnosticCodes: [],
        valueId: "in",
      }),
      directReference: () => undefined,
      nodeKey: "n1",
    },
  );
  assert.equal(
    smallResult.diagnostics.includes("code_log_heap_refresh_limit"),
    false,
  );
  assert.equal(
    smallResult.diagnostics.includes("code_log_deferred_candidate_limit"),
    false,
  );
});
