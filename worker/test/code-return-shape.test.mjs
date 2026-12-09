import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { analyzeExtendedSinks } from "../dist/rules/extended-sinks.js";

// n8n stores a returned object without item keys as the item's `json`
// (`normalizeItems` and the task runners' `extractJsonData` at the pinned
// revision), so only the returned fields reach the next node.
function analyze(jsCode, { mode, sinkText = "={{ $json.entity }}" } = {}) {
  const nodes = [
    {
      id: "input",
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
      parameters: mode ? { mode, jsCode } : { jsCode },
    },
    {
      id: "sink",
      name: "Sink",
      type: "n8n-nodes-base.telegram",
      typeVersion: 1.2,
      parameters: { chatId: "123456789", text: sinkText },
    },
  ];
  const context = createContext(
    Buffer.from(
      JSON.stringify({
        nodes,
        connections: {
          Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
          Code: { main: [[{ node: "Sink", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  const flow = buildValueFlow(context);
  const findingCodes = () =>
    analyzeExtendedSinks(context, flow).flatMap((rule) =>
      rule.findings.flatMap((finding) =>
        finding.evidence.map(({ code }) => code),
      ),
    );
  return {
    output: (field) => flow.output(context.nodeByName.get("Code").key, field),
    // Diagnostics are recorded when a node output is first analyzed.
    codes: () => {
      flow.output(context.nodeByName.get("Code").key, "/value");
      return flow.diagnostics.map(({ code }) => code);
    },
    findingCodes,
  };
}

const secret = (value) => value.sensitivityClasses.includes("secret_candidate");

const tokenCheck = `
const token = $input.item.json.headers['x-tenant-token'];
if (!token) {
  throw new Error('Missing tenant token');
}
return { token, entity: $input.item.json.body.entity };
`;

for (const mode of [undefined, "runOnceForEachItem"]) {
  test(`#106: a returned plain object is the item json (${mode ?? "runOnceForAllItems"})`, () => {
    const run = analyze(tokenCheck, { mode });
    assert.ok(!run.codes().includes("code_return_shape_unresolved"));
    assert.ok(secret(run.output("/token")));
    assert.ok(!secret(run.output("/entity")));
    // Reading the token header no longer marks unrelated returned fields secret.
    assert.ok(!run.findingCodes().includes("secret_candidate_transferred"));
    // A returned token still reaches the sink.
    const leaked = analyze(tokenCheck, {
      mode,
      sinkText: "={{ $json.token }}",
    });
    assert.ok(leaked.findingCodes().includes("secret_candidate_transferred"));
  });
}

test("#106: returned lists of plain objects keep every item", () => {
  for (const jsCode of [
    "return [{ value: 'public' }, { value: $json.body.password }];",
    "return $input.all().map((item) => ({ value: item.json.body.password }));",
  ]) {
    const run = analyze(jsCode);
    assert.ok(!run.codes().includes("code_return_shape_unresolved"), jsCode);
    assert.ok(secret(run.output("/value")), jsCode);
  }
  // Index keys can also be an object that n8n keeps whole as `json`.
  const indexed = analyze(
    "return { 0: { value: 'public' }, 1: { value: $json.body.password } };",
  );
  assert.ok(secret(indexed.output("/value")));
  assert.ok(secret(indexed.output("/1/value")));
});

test("#106: item keys, unknown keys, mixed lists and item-shaped values stay joined", () => {
  for (const jsCode of [
    "return { binary: {}, value: 'public', other: $json.body.password };",
    "return { pairedItem: 0, value: 'public', other: $json.body.password };",
    "return { error: 'x', value: 'public', other: $json.body.password };",
    "return { value: 'public', ...$json.body };",
    "return [{ json: { value: 'public' } }, { value: $json.body.password }];",
    "return { value: 'public', item: { json: {} }, other: $json.body.password };",
  ]) {
    const run = analyze(jsCode);
    assert.ok(run.codes().includes("code_return_shape_unresolved"), jsCode);
    assert.notEqual(run.output("/value").status, "resolved", jsCode);
  }
  // Branches returning `{json}`, a plain object or a list must not keep only one shape.
  for (const jsCode of [
    "if ($json.body.flag) { return { value: 'public' }; } return [{ value: 'a' }, { value: $json.body.password }];",
    "if ($json.body.flag) { return { json: { value: 'public' } }; } return { value: $json.body.password };",
    "if ($json.body.flag) { return [{ json: { value: 'public' } }]; } return [{ value: $json.body.password }];",
  ]) {
    const run = analyze(jsCode);
    assert.ok(secret(run.output("/value")), jsCode);
    assert.ok(run.codes().includes("code_return_shape_unresolved"), jsCode);
  }
  // Plain objects on every branch stay field-precise.
  const branches = analyze(
    "if ($json.body.flag) { return { value: 'public' }; } return { value: $json.body.password };",
  );
  assert.ok(secret(branches.output("/value")));
  assert.ok(!branches.codes().includes("code_return_shape_unresolved"));
  // The joined output keeps a later secret item.
  const mixed = analyze(
    "return [{ json: { value: 'public' } }, { value: $json.body.password }];",
  );
  assert.ok(secret(mixed.output("/value")));
});
