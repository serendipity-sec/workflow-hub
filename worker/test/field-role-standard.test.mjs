import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { classifyFieldRole } from "../dist/workflow/field-semantics.js";
import {
  analyzeNativeInspection,
  nativeNlpScope,
} from "../dist/runtime/native-inspection.js";
import {
  buildServiceReport,
  currentDiagnosticEngine,
} from "../dist/service/service-report.js";
import { buildCoverageExplanation } from "../dist/service/coverage-causes.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";

const noToolFindings = async () => ({
  gitleaks: {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  },
  native: {
    tool: "native_inspection",
    version: "1.0.0",
    modes: ["nlp", "python"].map((mode) => ({
      mode,
      status: "completed",
      findings: [],
      diagnostics:
        mode === "nlp"
          ? [{ fieldIndex: null, code: "nlp_english_model_profile" }]
          : [],
      versions: {
        python: "3.12.0",
        presidio: mode === "nlp" ? "2.2.366" : null,
        spacy: mode === "nlp" ? "3.8.18" : null,
        model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
      },
    })),
  },
});

function contextOf(nodes) {
  return createContext(
    Buffer.from(JSON.stringify({ name: "Role test", nodes, connections: {} })),
  );
}
function node(name, type, typeVersion, parameters, extra = {}) {
  return {
    id: name,
    name,
    type,
    typeVersion,
    position: [0, 0],
    parameters,
    ...extra,
  };
}
function roles(ctx) {
  return (pointer) => {
    const field = ctx.fields.find(
      (item) => item.kind === "value" && item.pointer === pointer,
    );
    assert.ok(field, `expected scalar field at ${pointer}`);
    return {
      ...classifyFieldRole(ctx, field),
      scope: nativeNlpScope(field, ctx),
    };
  };
}

test("#106: node properties outside the n8n node interface stay data for every recognizer", () => {
  const roleOf = roles(
    contextOf([
      node(
        "Note",
        "n8n-nodes-base.stickyNote",
        1,
        { content: "Contact Jane Smith", color: "#FFFFFF" },
        {
          cid: "IkphbmUgU21pdGgi",
          creator: "Jane Smith",
          origin: '{"Jane Smith":"x"}',
          meta: { owner: "Jane Smith" },
        },
      ),
    ]),
  );
  for (const pointer of [
    "/nodes/0/cid",
    "/nodes/0/creator",
    "/nodes/0/meta/owner",
  ]) {
    const role = roleOf(pointer);
    assert.equal(role.role, "data_value", pointer);
    assert.equal(role.reasonCode, "node_unrecognized_property", pointer);
    assert.equal(role.scope, "data", pointer);
  }
  // Interface properties keep their existing roles.
  assert.equal(roleOf("/nodes/0/name").role, "schema_key");
  assert.equal(roleOf("/nodes/0/parameters/content").role, "instruction_prose");
  assert.equal(roleOf("/nodes/0/parameters/content").scope, "prose");
  // A JSON-shaped value keeps whole-text NER, so names in object keys stay visible.
  assert.equal(roleOf("/nodes/0/origin").role, "data_value");
  assert.equal(roleOf("/nodes/0/origin").scope, "data");
});

test("#106: new data fields keep whole-text scope for JSON-shaped values", () => {
  const roleOf = roles(
    contextOf([
      node("HttpTool", "n8n-nodes-base.httpRequestTool", 4.2, {
        toolDescription: '{"Jane Smith":"owner"}',
      }),
      node("Mail", "n8n-nodes-base.emailSend", 2.1, {
        text: '["Jane Smith"]',
      }),
      node("Set", "n8n-nodes-base.set", 3.4, {
        jsonOutput: '{"Jane Smith":"owner"}',
      }),
    ]),
  );
  assert.equal(roleOf("/nodes/0/parameters/toolDescription").scope, "data");
  assert.equal(roleOf("/nodes/1/parameters/text").scope, "data");
  // Existing reviewed data fields keep their JSON value scope.
  assert.equal(roleOf("/nodes/2/parameters/jsonOutput").scope, "json");
});

test("#106: filter condition ids are schema keys only in generated forms", () => {
  const roleOf = roles(
    contextOf([
      node("If", "n8n-nodes-base.if", 2.2, {
        conditions: {
          conditions: [
            { id: "822236b6-3165-4d71-ae54-2797e1e6a226" },
            { id: "condition-2" },
            { id: "Jane Smith" },
            { id: "={{ $json.owner }}" },
            { id: "jane-smith" },
            { id: "seoul" },
            { id: "seoul-1" },
            { id: "jane_1987" },
          ],
        },
      }),
    ]),
  );
  const id = (index) =>
    roleOf(`/nodes/0/parameters/conditions/conditions/${index}/id`);
  assert.equal(id(0).role, "schema_key");
  assert.equal(id(1).role, "schema_key");
  assert.equal(id(2).role, "unknown");
  assert.equal(id(2).scope, "data");
  assert.equal(id(3).role, "template_text");
  for (const index of [4, 5, 6, 7]) {
    assert.equal(id(index).role, "unknown", String(index));
    assert.equal(id(index).scope, "data", String(index));
  }
});

test("#106: sticky notes leave no unresolved role and keep content candidates", () => {
  const ctx = contextOf([
    node(
      "Note",
      "n8n-nodes-base.stickyNote",
      1,
      {
        content: "## Setup\nAsk Jane Smith (jane@example.com) for access.",
        height: 240,
        width: 320,
        color: 5,
      },
      { cid: "Ikphbm", creator: "Jane Smith" },
    ),
    node("Custom", "n8n-nodes-base.stickyNote", 1, { color: "#FFFFFF" }),
  ]);
  // Same selection as the native helper input; an unknown role there is what
  // raises nlp_field_role_unresolved.
  const helperFields = ctx.fields.filter(
    (field) =>
      field.value.trim().length > 0 &&
      (field.kind === "value" || /[@\d:]/.test(field.value)),
  );
  assert.ok(helperFields.length > 0);
  for (const field of helperFields)
    assert.notEqual(
      classifyFieldRole(ctx, field).role,
      "unknown",
      field.pointer,
    );
  // The note body keeps the full prose scope, so every recognizer still runs.
  const content = ctx.fields.find(
    (field) =>
      field.kind === "value" && field.pointer === "/nodes/0/parameters/content",
  );
  assert.equal(classifyFieldRole(ctx, content).role, "instruction_prose");
  assert.equal(nativeNlpScope(content, ctx), "prose");
  const start = content.value.indexOf("Jane Smith");
  const [pii] = analyzeNativeInspection(ctx, {
    tool: "native_inspection",
    version: "2.0.0",
    modes: [
      {
        mode: "nlp",
        status: "completed",
        findings: [
          {
            fieldIndex: content.index,
            code: "nlp_person_candidate",
            start,
            end: start + "Jane Smith".length,
            line: 2,
            analysis: {
              recognizerId: "SpacyRecognizer",
              score: 0.85,
              role: "instruction_prose",
              disposition: "candidate",
              reasonCode: "recognizer_candidate",
              spanScope: "exact",
              offsetEncoding: "unicode_code_points",
            },
          },
        ],
        diagnostics: [],
        versions: {
          python: "3.12.10",
          presidio: "2.2.366",
          spacy: "3.8.18",
          model: "en_core_web_sm@3.8.0",
        },
      },
    ],
  });
  assert.equal(pii.findings.length, 1);
  assert.equal(pii.findings[0].location.nodeKey, ctx.nodes[0].key);
});

test("#106: sticky note colours are selectors only for presets and #RRGGBB", () => {
  const roleOf = roles(
    contextOf([
      node("A", "n8n-nodes-base.stickyNote", 1, { color: "#FCFCFC" }),
      node("B", "n8n-nodes-base.stickyNote", 1, { color: "3" }),
      node("C", "n8n-nodes-base.stickyNote", 1, { color: "Jane Smith" }),
      node("D", "n8n-nodes-base.stickyNote", 2, { color: "#FFFFFF" }),
    ]),
  );
  assert.equal(roleOf("/nodes/0/parameters/color").role, "enum_or_selector");
  assert.equal(roleOf("/nodes/1/parameters/color").role, "enum_or_selector");
  assert.equal(roleOf("/nodes/2/parameters/color").role, "unknown");
  assert.equal(roleOf("/nodes/3/parameters/color").role, "unknown");
});

test("#106: selector fields match only the pinned n8n options and versions", () => {
  const roleOf = roles(
    contextOf([
      node("Pg", "n8n-nodes-base.postgres", 2.6, {
        operation: "executeQuery",
        schema: { mode: "list", value: "public" },
        table: { mode: "name", value: "invoice_activity_log" },
        columns: { mappingMode: "autoMapInputData" },
        options: { queryReplacement: "Jane Smith" },
      }),
      node("PgOld", "n8n-nodes-base.postgres", 1, {
        operation: "executeQuery",
      }),
      node("PgOdd", "n8n-nodes-base.postgres", 2.4, {
        operation: "dropEverything",
      }),
      node("If", "n8n-nodes-base.if", 2.2, {
        conditions: {
          options: { typeValidation: "strict" },
          combinator: "and",
          conditions: [
            {
              id: "condition-1",
              operator: { type: "number", operation: "gte" },
              leftValue: "={{ $json.days }}",
              rightValue: "Jane Smith",
            },
          ],
        },
      }),
      node("Schedule", "n8n-nodes-base.scheduleTrigger", 1.2, {
        rule: {
          interval: [{ field: "cronExpression", expression: "0 9 * * *" }],
        },
      }),
      node("Mail", "n8n-nodes-base.emailSend", 2.1, {
        fromEmail: "user@example.com",
        toEmail: "Jane Smith <jane@example.com>",
        emailFormat: "html",
        operation: "send",
      }),
      node("Tg", "n8n-nodes-base.telegram", 1.2, {
        operation: "sendVideo",
        chatId: "123456789",
        additionalFields: { fileName: "Jane Smith" },
      }),
      node("TgChat", "n8n-nodes-base.telegram", 1.2, {
        resource: "chat",
        operation: "sendMessage",
      }),
      node("Form", "n8n-nodes-base.formTrigger", 2.3, {
        formTitle: "Register",
        responseMode: "lastNode",
        authentication: "basicAuth",
        formFields: {
          values: [
            {
              fieldLabel: "Client name",
              fieldType: "dropdown",
              fieldOptions: { values: [{ option: "telegram" }] },
            },
          ],
        },
      }),
      node("FormOld", "n8n-nodes-base.formTrigger", 2.1, {
        responseMode: "responseNode",
      }),
      node("HttpTool", "n8n-nodes-base.httpRequestTool", 4.2, {
        descriptionType: "manual",
        toolDescription: "Ask Jane Smith",
      }),
      node("Expr", "n8n-nodes-base.postgres", 2.6, {
        operation: "={{ $json.op }}",
      }),
      node("TgExpr", "n8n-nodes-base.telegram", 1.2, {
        text: "={{ $json.msg }}",
      }),
      node("If24", "n8n-nodes-base.if", 2.4, {
        looseTypeValidation: "true",
      }),
    ]),
  );
  const selector = [
    "/nodes/0/parameters/operation",
    "/nodes/0/parameters/schema/mode",
    "/nodes/0/parameters/table/mode",
    "/nodes/0/parameters/columns/mappingMode",
    "/nodes/3/parameters/conditions/options/typeValidation",
    "/nodes/3/parameters/conditions/combinator",
    "/nodes/3/parameters/conditions/conditions/0/operator/type",
    "/nodes/3/parameters/conditions/conditions/0/operator/operation",
    "/nodes/4/parameters/rule/interval/0/field",
    "/nodes/5/parameters/emailFormat",
    "/nodes/5/parameters/operation",
    "/nodes/6/parameters/operation",
    "/nodes/8/parameters/responseMode",
    "/nodes/8/parameters/authentication",
    "/nodes/8/parameters/formFields/values/0/fieldType",
    "/nodes/10/parameters/descriptionType",
  ];
  for (const pointer of selector) {
    const role = roleOf(pointer);
    assert.equal(role.role, "enum_or_selector", pointer);
    assert.equal(role.scope, "metadata", pointer);
  }
  // User-written values keep the full data scope, so named entities are still checked.
  const data = [
    "/nodes/0/parameters/schema/value",
    "/nodes/0/parameters/table/value",
    "/nodes/0/parameters/options/queryReplacement",
    "/nodes/3/parameters/conditions/conditions/0/rightValue",
    "/nodes/4/parameters/rule/interval/0/expression",
    "/nodes/5/parameters/fromEmail",
    "/nodes/5/parameters/toEmail",
    "/nodes/6/parameters/chatId",
    "/nodes/6/parameters/additionalFields/fileName",
    "/nodes/8/parameters/formTitle",
    "/nodes/8/parameters/formFields/values/0/fieldLabel",
    "/nodes/8/parameters/formFields/values/0/fieldOptions/values/0/option",
    "/nodes/10/parameters/toolDescription",
  ];
  for (const pointer of data) {
    const role = roleOf(pointer);
    assert.equal(role.role, "data_value", pointer);
    assert.equal(role.scope, "data", pointer);
  }
  assert.equal(
    roleOf("/nodes/3/parameters/conditions/conditions/0/id").role,
    "schema_key",
  );
  // Wrong version, unlisted value, other resource or an expression stays out of the selector role.
  assert.equal(roleOf("/nodes/1/parameters/operation").role, "unknown");
  assert.equal(roleOf("/nodes/2/parameters/operation").role, "unknown");
  assert.equal(roleOf("/nodes/7/parameters/operation").role, "unknown");
  assert.equal(roleOf("/nodes/9/parameters/responseMode").role, "unknown");
  assert.equal(roleOf("/nodes/11/parameters/operation").role, "template_text");
  // An expression in a data field keeps the template role and scope.
  assert.equal(roleOf("/nodes/12/parameters/text").role, "template_text");
  assert.equal(roleOf("/nodes/12/parameters/text").scope, "template");
  // IF v2.4 uses the same pinned IfV2 description as v2–2.3.
  assert.equal(
    roleOf("/nodes/13/parameters/looseTypeValidation").role,
    "enum_or_selector",
  );
});

test("#106: engine 0.12.4 keeps the 0.12.3 diagnostic profile and saved 0.12.3 reports", async () => {
  assert.equal(currentDiagnosticEngine("0.12.3"), true);
  assert.equal(currentDiagnosticEngine("0.12.4"), true);
  assert.equal(currentDiagnosticEngine("0.12.2"), false);

  const report = await assessBytes(
    Buffer.from(
      JSON.stringify({
        name: "Version test",
        nodes: [
          node("Custom", "communityCustomNode", 1, {
            payload: "={{ $json.x }}",
          }),
        ],
        connections: {},
      }),
    ),
    { collectTools: noToolFindings, now: "2026-12-09T00:00:00.000Z" },
  );
  assert.equal(report.engineVersion, "0.12.4");
  const diagnostic = report.files
    .flatMap((file) => [...file.base.rules, ...file.extensionRules])
    .flatMap((rule) => rule.diagnostics)[0];
  assert.ok(diagnostic, "expected at least one diagnostic");
  diagnostic.code = "code_guard_blocks_normal_path";
  const saved = structuredClone(report);
  saved.engineVersion = "0.12.3";
  const current = buildServiceReport(report);
  const previous = buildServiceReport(saved);
  assert.equal(current.engineVersion, "0.12.4");
  assert.equal(previous.engineVersion, "0.12.3");
  assert.deepEqual(
    { ...current, engineVersion: "x" },
    { ...previous, engineVersion: "x" },
  );
  assert.deepEqual(
    buildCoverageExplanation(report).counts,
    buildCoverageExplanation(saved).counts,
  );
  assert.ok(
    readFileSync(new URL("../package.json", import.meta.url), "utf8").includes(
      '"version": "0.12.4"',
    ),
  );
});
