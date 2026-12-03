import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../../dist/workflow/static-context.js";
import { buildValueFlow } from "../../dist/workflow/value-flow.js";
import { analyzeExtendedSinks } from "../../dist/rules/extended-sinks.js";
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: "n8n-nodes-base." + type,
  typeVersion,
  parameters,
});
function context(target) {
  return createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [node("Input", "webhook", {}, 2.1), target],
        connections: {
          Input: { main: [[{ node: target.name, type: "main", index: 0 }]] },
        },
      }),
    ),
  );
}
const secret = (v) => v.sensitivityClasses.includes("secret_candidate");
const codes = (rules) =>
  rules.flatMap((r) =>
    r.findings.flatMap((f) => f.evidence.map((e) => e.code)),
  );

test("PR71 minor: mixed break and continue have no normal continuation", () => {
  for (const [tail, expected] of [
    ["if($json.flag)break;else continue;", false],
    ["if($json.flag)break;else {const x=0;}", true],
  ]) {
    const source = `for(let i=0;i<1;i++){${tail}console.log($json.body.password)}`;
    const c = context(node("Code", "code", { jsCode: source }, 2));
    assert.equal(
      buildValueFlow(c)
        .inspectCodeLogs(c.nodes[1].key, source)
        .arguments.some(secret),
      expected,
    );
  }
});

test("PR71 minor: selectors use the actual call context in all three reference forms", () => {
  const c = context(node("Sink", "noOp"));
  for (const expression of [
    "={{ $input.all() }}",
    "={{ $input.first().json }}",
    "={{ $('Input').first().json }}",
  ]) {
    const values = ["call-a", "call-b"].map((callContext) =>
      buildValueFlow(c, { callContext }).resolve(c.nodes[1].key, expression),
    );
    assert.deepEqual(
      values.map((v) => v.itemContext.callContext),
      ["call-a", "call-b"],
    );
    assert.deepEqual(
      values.map((v) => v.identity.callContextId),
      ["call-a", "call-b"],
    );
    assert.notEqual(
      values[0].itemContext.contextId,
      values[1].itemContext.contextId,
    );
  }
});

test("PR71 minor: webhook response first and all modes expose distinct item scopes", () => {
  for (const [mode, selector] of [
    ["firstIncomingItem", "first"],
    ["allIncomingItems", "all"],
  ]) {
    const c = context(
      node("Response", "respondToWebhook", { respondWith: mode }, 1.4),
    );
    const evidence = codes(analyzeExtendedSinks(c, buildValueFlow(c)));
    assert.ok(evidence.includes(`transfer_${selector}_item_scope`));
    if (selector === "first")
      assert.ok(!evidence.includes("transfer_current_item_scope"));
  }
});

test("PR71 minor: oversized leading comments retain bounded log and policy analysis", () => {
  for (const length of [65000, 66000, 160000])
    for (const sensitive of [true, false]) {
      const source =
        "/*" +
        "x".repeat(length) +
        "*/\nconsole.log(" +
        (sensitive ? "$json.body.password" : "'public'") +
        ")";
      const c = context(node("Code", "code", { jsCode: source }, 2));
      const rules = analyzeExtendedSinks(c, buildValueFlow(c));
      assert.equal(
        codes(rules).includes("secret_candidate_transferred"),
        sensitive,
      );
      assert.ok(
        rules.some((r) =>
          r.diagnostics.some(
            (d) => d.code === "transfer_policy_not_configured",
          ),
        ),
      );
      assert.equal(
        rules.some((r) =>
          r.diagnostics.some((d) => d.code === "code_log_source_limit"),
        ),
        source.length > 65536,
      );
    }
  // Only leading comments can be discarded: strings, executable prefixes and
  // lexically shadowed console bindings do not become direct-log matches.
  for (const source of [
    "const console={log(){}};/*" +
      "x".repeat(66000) +
      "*/console.log($json.body.password)",
    "/*" +
      "x".repeat(66000) +
      "*/const console={log(){}};console.log($json.body.password)",
  ]) {
    const c = context(node("Code", "code", { jsCode: source }, 2));
    assert.equal(
      codes(analyzeExtendedSinks(c, buildValueFlow(c))).includes(
        "secret_candidate_transferred",
      ),
      false,
    );
  }
});

function matchedField({
  key = "x.y",
  setDot = false,
  mergeDot = undefined,
  missing = false,
} = {}) {
  const left = node(
    "Left",
    "set",
    {
      options: { dotNotation: setDot },
      assignments: {
        assignments: [
          {
            id: "id",
            name: missing ? "other" : "x.y",
            value: "match",
            type: "string",
          },
          {
            id: "value",
            name: "value",
            value: "={{ $json.body.password }}",
            type: "string",
          },
        ],
      },
    },
    3.4,
  );
  const right = node(
    "Right",
    "set",
    {
      options: { dotNotation: setDot },
      assignments: {
        assignments: [
          {
            id: "id",
            name: missing ? "other" : "x.y",
            value: "match",
            type: "string",
          },
        ],
      },
    },
    3.4,
  );
  const merge = node(
    "Merge",
    "merge",
    {
      mode: "combine",
      combineBy: "combineByFields",
      fieldsToMatchString: key,
      joinMode: "keepMatches",
      outputDataFrom: "input1",
      options: { disableDotNotation: mergeDot },
    },
    3,
  );
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Input", "webhook", {}, 2.1),
          left,
          right,
          merge,
          node("Sink", "noOp"),
        ],
        connections: {
          Input: {
            main: [
              [
                { node: "Left", type: "main", index: 0 },
                { node: "Right", type: "main", index: 0 },
              ],
            ],
          },
          Left: { main: [[{ node: "Merge", type: "main", index: 0 }]] },
          Right: { main: [[{ node: "Merge", type: "main", index: 1 }]] },
          Merge: { main: [[{ node: "Sink", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  return buildValueFlow(c).resolve(
    c.nodeByName.get("Sink").key,
    "={{ $json.value }}",
  );
}
test("PR71 minor: match lookup preserves literal-key precedence and bounded nested reasoning", () => {
  for (const mergeDot of [true, false, undefined]) {
    assert.ok(
      secret(matchedField({ mergeDot })),
      `literal with disableDotNotation=${mergeDot}`,
    );
  }
  assert.ok(
    secret(matchedField({ setDot: true, mergeDot: false })),
    "nested key with dot notation enabled",
  );
  assert.equal(
    secret(matchedField({ setDot: true, mergeDot: true })),
    false,
    "nested-only key with dot notation disabled is absent",
  );
  assert.equal(
    secret(matchedField({ missing: true, mergeDot: false })),
    false,
    "both literal and supported nested paths absent",
  );
  const complex = matchedField({
    key: 'x["y"]',
    setDot: true,
    mergeDot: false,
  });
  assert.ok(secret(complex), "unmodeled Lodash bracket path retains candidate");
  assert.equal(complex.status, "partial");
});
