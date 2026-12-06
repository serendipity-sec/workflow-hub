import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import {
  guardAppliesToIdentity,
  rebindCall,
} from "../dist/workflow/item-proofs.js";

const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const edge = (name, index = 0) => ({ node: name, type: "main", index });
function guarded(leftValue = "={{ $json.body.id }}") {
  return {
    nodes: [
      node("Input", "webhook", {}, 2.1),
      node(
        "Guard",
        "if",
        {
          conditions: {
            combinator: "and",
            options: {
              version: 2,
              typeValidation: "strict",
              caseSensitive: true,
            },
            conditions: [
              {
                leftValue,
                rightValue: 7,
                operator: { type: "number", operation: "equals" },
              },
            ],
          },
        },
        2.2,
      ),
      node("Sink", "noOp"),
    ],
    connections: {
      Input: { main: [[edge("Guard")]] },
      Guard: { main: [[edge("Sink")]] },
    },
  };
}
function setup(document) {
  const context = createContext(Buffer.from(JSON.stringify(document)));
  const flow = buildValueFlow(context);
  return {
    flow,
    context,
    key: (name) => context.nodeByName.get(name).key,
    read: (expression) =>
      flow.resolve(context.nodeByName.get("Sink").key, `={{ ${expression} }}`),
  };
}
test("F01/F02 first/current/all/index identities never share numeric proof", () => {
  const run = setup(guarded());
  const current = run.read("$json.body.id");
  assert.ok(
    current.guards.some((guard) => guardAppliesToIdentity(current, guard)),
  );
  const selected = [
    "$input.first().json.body.id",
    "$input.all()[0].json.body.id",
    "$input.all()[1].json.body.id",
    "$input.all()",
  ].map(run.read);
  assert.equal(
    new Set([current, ...selected].map((value) => value.identity.itemContextId))
      .size,
    5,
  );
  for (const value of selected) {
    assert.equal(value.guards.length, 0);
    assert.ok(value.origins.length);
  }
  assert.equal(selected[1].itemContext.index, 0);
  assert.equal(selected[2].itemContext.index, 1);
});
test("F01 validating first cannot certify current item", () => {
  const run = setup(guarded("={{ $input.first().json.body.id }}"));
  assert.equal(run.read("$json.body.id").guards.length, 0);
});
test("F03/F04 paired straight path resolves; ambiguous merge cannot borrow proofs", () => {
  const run = setup(guarded());
  const direct = run.read("$('Input').item.json.body.id");
  assert.equal(direct.status, "resolved");
  assert.equal(direct.guards.length, 0);
  const document = guarded();
  document.nodes.splice(2, 0, node("Merge", "merge", { mode: "append" }, 3));
  document.connections.Guard = { main: [[edge("Merge")], [edge("Merge", 1)]] };
  document.connections.Merge = { main: [[edge("Sink")]] };
  const uncertain = setup(document).read("$('Input').item.json.body.id");
  assert.equal(uncertain.status, "partial");
  assert.ok(uncertain.diagnosticCodes.includes("item_lineage_unresolved"));
  assert.ok(uncertain.origins.length);
});

test("F03 reordered, filtered and newly created Code items cannot invent paired-item proof", () => {
  for (const jsCode of [
    "return $input.all().reverse();",
    "return $input.all().filter(item => item.json.body.id > 0);",
    "return [{json:{body:{id:7}}}];",
    "return [{json:{body:{id:7}},pairedItem:{item:0}}];",
  ]) {
    const document = guarded();
    document.nodes.splice(
      2,
      0,
      node("Transform", "code", { mode: "runOnceForAllItems", jsCode }, 2),
    );
    document.connections.Guard = { main: [[edge("Transform")]] };
    document.connections.Transform = { main: [[edge("Sink")]] };
    const value = setup(document).read("$('Input').item.json.body.id");
    assert.equal(value.status, "partial");
    assert.ok(value.diagnosticCodes.includes("item_lineage_unresolved"));
    assert.ok(value.origins.some((origin) => origin.kind === "webhook"));
    assert.equal(value.guards.length, 0);
  }
});
test("F04/F05 bypass append loses universal proof; chosen checked input retains it", () => {
  const document = guarded();
  document.nodes.splice(2, 0, node("Merge", "merge", { mode: "append" }, 3));
  document.connections.Guard = { main: [[edge("Merge")], [edge("Merge", 1)]] };
  document.connections.Merge = { main: [[edge("Sink")]] };
  assert.equal(setup(document).read("$json.body.id").guards.length, 0);
  document.nodes.find((n) => n.name === "Merge").parameters = {
    mode: "chooseBranch",
    useDataOfInput: 1,
  };
  const safe = setup(document).read("$json.body.id");
  assert.ok(safe.guards.some((guard) => guardAppliesToIdentity(safe, guard)));
});
test("F08/F14 execution and future node versions retain origins with no proof", () => {
  for (const change of [
    { alwaysOutputData: true },
    { executeOnce: true },
    { typeVersion: 999 },
  ]) {
    const document = guarded();
    Object.assign(document.nodes[1], change);
    const value = setup(document).read("$json.body.id");
    assert.equal(value.guards.length, 0);
    assert.ok(value.origins.length);
    assert.notEqual(value.status, "resolved");
  }
});
test("call and revision scopes reject reuse of a guard", () => {
  const value = setup(guarded()).read("$json.body.id");
  const guard = value.guards.find((entry) => entry.kind === "number_type");
  assert.ok(guardAppliesToIdentity(value, guard));
  assert.equal(
    guardAppliesToIdentity(
      {
        ...value,
        identity: { ...value.identity, revision: value.identity.revision + 1 },
      },
      guard,
    ),
    false,
  );
  const first = rebindCall(value, "first-call"),
    second = rebindCall(value, "second-call");
  assert.notEqual(first.identity.callContextId, second.identity.callContextId);
  assert.equal(guardAppliesToIdentity(first, guard), false);
});
test("F13 stable node IDs tolerate display renames, array order and harmless field projection", () => {
  const document = guarded();
  const baseline = setup(document).read("$json.body.id");
  document.nodes.reverse();
  for (const current of document.nodes)
    current.name = `Renamed_${current.name}`;
  document.connections = Object.fromEntries(
    Object.entries(document.connections).map(([name, ports]) => [
      `Renamed_${name}`,
      {
        main: ports.main.map((entries) =>
          entries.map((entry) => ({ ...entry, node: `Renamed_${entry.node}` })),
        ),
      },
    ]),
  );
  const context = createContext(Buffer.from(JSON.stringify(document))),
    flow = buildValueFlow(context);
  const renamed = flow.resolve(
    context.nodeByName.get("Renamed_Sink").key,
    "={{ $json.body.id }}",
  );
  assert.equal(renamed.valueId, baseline.valueId);
  assert.deepEqual(renamed.sensitivityClasses, baseline.sensitivityClasses);
  assert.ok(
    renamed.guards.some((guard) => guardAppliesToIdentity(renamed, guard)),
  );
  const projected = guarded();
  projected.nodes.splice(
    2,
    0,
    node(
      "Map",
      "set",
      {
        mode: "raw",
        jsonOutput: "={{ { id: $json.body.id } }}",
      },
      3.4,
    ),
  );
  projected.connections.Guard = { main: [[edge("Map")]] };
  projected.connections.Map = { main: [[edge("Sink")]] };
  const selected = setup(projected).read("$json.id");
  assert.equal(selected.valueId, baseline.valueId);
  assert.ok(
    selected.guards.some((guard) => guardAppliesToIdentity(selected, guard)),
  );
});
test("N07 detector classes survive mapped-field aliases without contaminating siblings", () => {
  const context = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node(
            "Map",
            "set",
            {
              assignments: {
                assignments: [
                  {
                    id: "a",
                    name: "value",
                    value: "Synthetic Person",
                    type: "string",
                  },
                  { id: "b", name: "status", value: "public", type: "string" },
                ],
              },
            },
            3.4,
          ),
          node("Sink", "noOp"),
        ],
        connections: { Map: { main: [[edge("Sink")]] } },
      }),
    ),
  );
  const flow = buildValueFlow(context, {
    sourceAnnotations: [
      {
        nodeKey: context.nodeByName.get("Map").key,
        fieldPath: "/value",
        sensitivity: "pii_candidate",
        provenance: "detector",
      },
      {
        nodeKey: context.nodeByName.get("Map").key,
        fieldPath: "/value",
        sensitivity: "public_literal",
        provenance: "operator",
      },
    ],
  });
  const sink = context.nodeByName.get("Sink").key;
  assert.ok(
    flow
      .resolveExpression(sink, "$json.value")
      .sensitivityClasses.includes("pii_candidate"),
  );
  assert.equal(
    flow
      .resolveExpression(sink, "$json.status")
      .sensitivityClasses.includes("pii_candidate"),
    false,
  );
  const logs = flow.inspectCodeLogs(sink, "const o=$json;console.log(o.value)");
  assert.ok(
    logs.arguments.some((value) =>
      value.sensitivityClasses.includes("pii_candidate"),
    ),
  );
});
