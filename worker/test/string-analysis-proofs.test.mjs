import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { parse } from "acorn";
import { screenCodeEffects } from "../dist/workflow/code-effect-screen.js";
import { programLiteralSegments } from "../dist/workflow/field-semantics.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { analyzeAdvancedRisks } from "../dist/rules/advanced-risks.js";
import { buildServiceReport } from "../dist/service/service-report.js";
import {
  inspectionSchema,
  presentInspection,
} from "../dist/service/inspection.js";

const ast = (source) =>
  parse(source, { ecmaVersion: "latest", allowReturnOutsideFunction: true });
const formatter = (locale, name = "message") =>
  [
    "const entries = $input.all();",
    `const date = new Date().toLocaleDateString(${JSON.stringify(locale)}, { timeZone: "UTC" });`,
    "const lines = entries.map((entry, index) => `${index + 1}: ${entry.json.title} (${entry.json.link})`);",
    "let " +
      name +
      ' = `${date}: ${entries.length} records` + lines.join("\\n");',
    `${name} += "\\nfooter";`,
    `if (${name}.length > 1600) ${name} = ${name}.slice(0, 1600) + "...";`,
    `return [{ json: { content: ${name} } }];`,
  ].join("\n");

test("string proofs retain primitive types through concatenation and local updates", () => {
  for (const source of [
    'const text = "prefix" + ["value"].join(""); return text.trim();',
    'let text = "prefix"; text += "suffix"; return text.slice(0, 4);',
    'let text = "prefix"; if ($json.flag) text = text.substring(0, 2) + "!"; return text.toUpperCase();',
    'let text = "prefix"; const alias = text; text = alias.concat("suffix"); return text.trim();',
  ])
    assert.equal(screenCodeEffects(ast(source)).pureDataOnly, true, source);
});

test("locale proofs survive independent mutable string formatting", () => {
  for (const [locale, name] of [
    ["ko-KR", "message"],
    ["en-GB", "summary"],
    ["de-DE", "formatted"],
  ]) {
    const source = formatter(locale, name);
    assert.equal(screenCodeEffects(ast(source)).pureDataOnly, true);
    assert.equal(
      programLiteralSegments(source).segments.find(
        (part) => part.text === locale,
      )?.context,
      "js_locale_argument",
    );
  }
});

test("local string proofs keep type changes, invalid writes and unready reads unresolved", () => {
  for (const source of [
    'let text = "prefix"; text = null; return text.slice(0, 2);',
    'let text = "prefix"; text = $json.value; return text.slice(0, 2);',
    'let text = "prefix"; text -= 1; return text.trim();',
    'let text = "prefix"; text++; return text.trim();',
    'const text = "prefix"; text += "suffix"; return text.trim();',
    'const text = text + "suffix"; return text.trim();',
    'const text = later + "suffix"; const later = "prefix"; return text.trim();',
    'let text = "prefix" + missing; return text.trim();',
    'text = "prefix"; let text = "suffix"; return text.trim();',
    'let text = "prefix"; [text] = [null]; return text.trim();',
    'let text = "prefix"; text = other; let other = "suffix"; return text.trim();',
    'const date = new Date(); mutate(date); date.toLocaleString("ko-KR");',
  ])
    assert.equal(screenCodeEffects(ast(source)).pureDataOnly, false, source);
});

test("mutable formatting does not add general logging gaps or lose sensitive origins", () => {
  const source = formatter("fr-FR").replaceAll(
    "entry.json.title",
    "entry.json.password",
  );
  const ctx = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "input",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: { authentication: "none" },
          },
          {
            id: "format",
            name: "Format",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { jsCode: source },
          },
        ],
        connections: {
          Input: { main: [[{ node: "Format", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const code = ctx.nodeByName.get("Format");
  const flow = buildValueFlow(ctx);
  const logs = flow.inspectCodeLogs(code.key, source);
  assert.deepEqual(logs.diagnostics, []);
  assert.deepEqual(logs.throws, []);
  const output = flow.output(code.key, "/content");
  assert.ok(output.sensitivityClasses.includes("secret_candidate"));
  assert.ok(
    output.origins.some(
      (origin) => origin.nodeKey === ctx.nodeByName.get("Input").key,
    ),
  );
});

test("string proof cycles do not hide a later incompatible write", () => {
  for (const source of [
    'let a = ""; let b = a; a = b; a = null; b = a; return b.trim();',
    'let a = ""; let b = a; b = a; b = null; a = b; return a.trim();',
    'let text = ""; text += (text = null); return text.trim();',
  ])
    assert.equal(screenCodeEffects(ast(source)).pureDataOnly, false, source);
});

const contextFor = (jsCode, input = {}) =>
  createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "input",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: { authentication: "none" },
            ...input,
          },
          {
            id: "code",
            name: "Code",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { jsCode },
          },
        ],
        connections: {
          Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        },
      }),
    ),
  );

test("proven string and array lengths preserve dependencies without fictional field projections", () => {
  for (const source of [
    "const rows = $input.all(); return [{ json: { content: rows.length } }];",
    "const text = String($json.body.password); return [{ json: { content: text.length } }];",
  ]) {
    const ctx = contextFor(source);
    const output = buildValueFlow(ctx).output(
      ctx.nodeByName.get("Code").key,
      "/content",
    );
    assert.equal(
      output.diagnosticCodes.includes("field_projection_partial"),
      false,
    );
    assert.ok(
      output.origins.some(
        (origin) => origin.nodeKey === ctx.nodeByName.get("Input").key,
      ),
    );
    if (source.includes("password"))
      assert.ok(output.sensitivityClasses.includes("secret_candidate"));
  }
});

test("pure effect proof avoids redundant execution re-analysis while unknown calls remain inspected", () => {
  const ctx = contextFor(formatter("en-US"));
  const flow = buildValueFlow(ctx);
  analyzeAdvancedRisks(ctx, flow);
  assert.equal(
    flow.diagnostics.some((d) => d.code === "expression_semantics_unsupported"),
    false,
  );
  const unsafe = contextFor(
    "const fn = $json.fn; fn($json.body.password); return [];",
  );
  assert.ok(
    analyzeAdvancedRisks(unsafe, buildValueFlow(unsafe))
      .flatMap((rule) => rule.diagnostics)
      .some((d) => d.code === "javascript_semantics_partially_analyzed"),
  );
});

test("0.12.0 saved projection and inspection replay stay stable after the patch version", async () => {
  const fixture = JSON.parse(
    await readFile(
      new URL("./fixtures/inspection-0.11.2.json", import.meta.url),
      "utf8",
    ),
  );
  // Freeze the original 0.12.0 renderer on an existing synthetic assessment.
  // This is a presentation-profile golden, not a relabeled analyzer run.
  const oldAssessment = {
    ...structuredClone(fixture.assessment),
    engineVersion: "0.12.0",
  };
  const serviceReport = buildServiceReport(oldAssessment);
  assert.equal(
    createHash("sha256").update(JSON.stringify(serviceReport)).digest("hex"),
    "b86ac4b23f6a6ed4d36328e39db649185e2aa3616ba1391fa1874658f4071029",
  );
  const saved = await presentInspection(oldAssessment, { enabled: false });
  assert.equal(
    inspectionSchema.safeParse(JSON.parse(JSON.stringify(saved))).success,
    true,
  );
});

test("input helper calls are observed as data results rather than callable member fields", () => {
  for (const source of [
    formatter("en-US"),
    'const text = $input.all().map(row => `${row.json.title}`).join(""); return [{ json: { content: text } }];',
    "const item = $input.first(); return [{ json: { content: item.json.title } }];",
    "const item = $input.last(); return [{ json: { content: item.json.title } }];",
  ]) {
    const ctx = contextFor(source);
    const flow = buildValueFlow(ctx);
    flow.output(ctx.nodeByName.get("Code").key, "/content");
    assert.equal(
      flow.diagnostics.some(
        (d) => d.code === "expression_semantics_unsupported",
      ),
      false,
    );
  }
  for (const source of [
    "const callable = $input.all; return [{ json: { content: callable } }];",
    "const rows = $input.all(1); return [{ json: { content: rows } }];",
  ]) {
    const unknown = contextFor(source);
    const unknownFlow = buildValueFlow(unknown);
    unknownFlow.output(unknown.nodeByName.get("Code").key, "/content");
    assert.ok(
      unknownFlow.diagnostics.some(
        (d) => d.code === "expression_semantics_unsupported",
      ),
    );
  }
  const custom = contextFor(
    "const rows = $input.all(); const out = $input.all().custom($json.body.password); return [{json:{content:out}}];",
  );
  const customFlow = buildValueFlow(custom);
  const customValue = customFlow.output(
    custom.nodeByName.get("Code").key,
    "/content",
  );
  assert.ok(customValue.sensitivityClasses.includes("secret_candidate"));
  assert.ok(
    customFlow.diagnostics.some(
      (d) => d.code === "code_call_effect_unresolved",
    ),
  );
});

test("runtime-only response fields retain named provenance while opaque transforms stay partial", () => {
  const source =
    "const rows = $input.all(); return rows.map(row => ({ json: { content: row.json.title } }));";
  const ctx = contextFor(source, {
    type: "n8n-nodes-base.rssFeedRead",
    typeVersion: 1,
    parameters: { url: "https://feed.example.invalid/" },
  });
  const value = buildValueFlow(ctx).output(
    ctx.nodeByName.get("Code").key,
    "/content",
  );
  assert.equal(
    value.diagnosticCodes.includes("field_projection_partial"),
    false,
  );
  assert.ok(value.origins.some((origin) => origin.fieldPath === "/title"));
  assert.equal(value.presence, "unknown");
  assert.equal(value.status, "partial");
  assert.equal(value.trust, "external");
  const classified = buildValueFlow(ctx, {
    sourceAnnotations: [
      {
        nodeKey: ctx.nodeByName.get("Input").key,
        fieldPath: "",
        sensitivity: "secret_candidate",
        provenance: "operator",
      },
    ],
  }).output(ctx.nodeByName.get("Code").key, "/content");
  assert.ok(classified.sensitivityClasses.includes("secret_candidate"));
  const opaque = contextFor(source, { type: "community.unknownSource" });
  const opaqueValue = buildValueFlow(opaque).output(
    opaque.nodeByName.get("Code").key,
    "/content",
  );
  assert.ok(opaqueValue.diagnosticCodes.includes("field_projection_partial"));
});
