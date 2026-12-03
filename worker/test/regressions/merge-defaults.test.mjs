import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../../dist/workflow/static-context.js";
import { buildValueFlow } from "../../dist/workflow/value-flow.js";

// Conformance expectations transcribed from pinned Merge v3 at 86dff76e:
// combineByPosition, combineByFields and helpers/utils. Synthetic definitions only.
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
function inspect(
  parameters,
  field = "value",
  left = "$json.body.password",
  right = "public",
  leftName = "value",
  rightName = "value",
  matchingIds = true,
) {
  const document = {
    nodes: [
      node("Input", "webhook", {}, 2.1),
      node(
        "Left",
        "set",
        {
          assignments: {
            assignments: [
              {
                id: "a",
                name: leftName,
                value: left.startsWith("$json") ? `={{ ${left} }}` : left,
                type: "string",
              },
            ],
          },
        },
        3.4,
      ),
      node(
        "Right",
        "set",
        {
          assignments: {
            assignments: [
              {
                id: "a",
                name: rightName,
                value: right.startsWith("$json") ? `={{ ${right} }}` : right,
                type: "string",
              },
            ],
          },
        },
        3.4,
      ),
      node("Merge", "merge", parameters, 3),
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
  };
  if (matchingIds && parameters.combineBy === "combineByFields")
    for (const target of document.nodes.filter((n) =>
      ["Left", "Right"].includes(n.name),
    ))
      target.parameters.assignments.assignments.push({
        id: "match",
        name: "id",
        value: "synthetic-match",
        type: "string",
      });
  const context = createContext(Buffer.from(JSON.stringify(document)));
  const flow = buildValueFlow(context);
  return flow.resolve(
    context.nodeByName.get("Sink").key,
    `={{ $json.${field} }}`,
  );
}
const secret = (value) => value.sensitivityClasses.includes("secret_candidate");

test("PR71 R14: omitted Merge method uses runtime fallback without overrideEmpty customizer", () => {
  for (const mergeMode of [undefined, "deepMerge", "shallowMerge"]) {
    const parameters = {
      mode: "combine",
      combineBy: "combineByPosition",
      options: {
        clashHandling: {
          values: {
            resolveClash: "addSuffix",
            overrideEmpty: true,
            ...(mergeMode ? { mergeMode } : {}),
          },
        },
      },
    };
    for (const empty of ["", "={{ null }}"]) {
      const value = inspect(
        parameters,
        "value_1",
        "$json.body.password",
        empty,
        "value",
        "value_1",
      );
      assert.equal(
        secret(value),
        mergeMode !== undefined,
        `${mergeMode}: ${empty}`,
      );
    }
    assert.equal(
      secret(
        inspect(
          parameters,
          "value_1",
          "$json.body.password",
          "public",
          "value",
          "value_1",
        ),
      ),
      false,
    );
  }
});
