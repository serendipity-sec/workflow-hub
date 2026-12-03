import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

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

test("PR71: position suffix collisions honor empty-value preservation", () => {
  const parameters = {
    mode: "combine",
    combineBy: "combineByPosition",
    options: {
      clashHandling: {
        values: {
          resolveClash: "addSuffix",
          mergeMode: "shallowMerge",
          overrideEmpty: true,
        },
      },
    },
  };
  const value = (right) =>
    inspect(
      parameters,
      "value_1",
      "$json.body.password",
      right,
      "value",
      "value_1",
    );
  for (const empty of ["", "={{ null }}", "={{ undefined }}"])
    assert.equal(secret(value(empty)), true, empty);
  for (const nonempty of ["public", "={{ 0 }}", "={{ false }}"])
    assert.equal(secret(value(nonempty)), false, nonempty);
  assert.equal(secret(value("$json.publicValue")), true);
  parameters.options.clashHandling.values.overrideEmpty = false;
  assert.equal(secret(value("")), false);
});
test("F06 position shallow clash selects final field origin, not both stale fields", () => {
  const base = {
    mode: "combine",
    combineBy: "combineByPosition",
    options: { clashHandling: { values: { mergeMode: "shallowMerge" } } },
  };
  assert.equal(secret(inspect(base)), false);
  base.options.clashHandling.values.resolveClash = "preferInput1";
  assert.equal(secret(inspect(base)), true);
  const value = inspect(base);
  assert.equal(value.guards.length, 0);
  assert.ok(value.diagnosticCodes.includes("merge_item_alignment_unverified"));
});
test("F06 suffix follows pinned top-level _1/_2 mapping", () => {
  const parameters = {
    mode: "combine",
    combineBy: "combineByPosition",
    options: { clashHandling: { values: { resolveClash: "addSuffix" } } },
  };
  assert.equal(secret(inspect(parameters, "value_1")), true);
  assert.equal(secret(inspect(parameters, "value_2")), false);
  assert.equal(
    secret(
      inspect(
        parameters,
        "value_1",
        "public",
        "$json.body.password",
        "value",
        "value_1",
      ),
    ),
    true,
  );
  assert.equal(
    secret(
      inspect(
        parameters,
        "value_2",
        "$json.body.password",
        "public",
        "value_2",
        "value",
      ),
    ),
    false,
  );
});
test("F06 deep/override-empty/unpaired uncertainties preserve risk candidates", () => {
  for (const values of [
    { mergeMode: "deepMerge" },
    { mergeMode: "shallowMerge", overrideEmpty: true },
    { resolveClash: "futureMode" },
    { mergeMode: "shallowMerge" },
  ]) {
    const value = inspect({
      mode: "combine",
      combineBy: "combineByPosition",
      options: { includeUnpaired: true, clashHandling: { values } },
    });
    assert.equal(secret(value), true);
    assert.notEqual(value.status, "resolved");
    assert.equal(value.guards.length, 0);
  }
});
test("F07 matching exact key selection retains selected input only; duplicates remain uncertain", () => {
  const parameters = {
    mode: "combine",
    combineBy: "combineByFields",
    fieldsToMatchString: "id",
    joinMode: "keepMatches",
    outputDataFrom: "input2",
    options: { multipleMatches: "all" },
  };
  assert.equal(secret(inspect(parameters)), false);
  parameters.outputDataFrom = "input1";
  const value = inspect(parameters);
  assert.equal(secret(value), true);
  assert.ok(
    value.diagnosticCodes.includes("merge_match_cardinality_unresolved"),
  );
  assert.equal(value.guards.length, 0);
});
test("F07 fuzzy matching and dynamic keys are explicit unsupported semantics with sources", () => {
  for (const extra of [
    { fieldsToMatchString: "={{ $json.key }}" },
    { options: { fuzzyCompare: true } },
  ]) {
    const value = inspect({
      mode: "combine",
      combineBy: "combineByFields",
      fieldsToMatchString: "id",
      ...extra,
    });
    assert.equal(secret(value), true);
    assert.ok(
      value.diagnosticCodes.includes("merge_matching_semantics_unresolved"),
    );
  }
});
test("F07 unmatched enrichment keeps both source alternatives and cannot infer row authority", () => {
  for (const joinMode of [
    "keepEverything",
    "keepNonMatches",
    "enrichInput1",
    "enrichInput2",
  ]) {
    const value = inspect({
      mode: "combine",
      combineBy: "combineByFields",
      fieldsToMatchString: "id",
      joinMode,
      options: { clashHandling: { values: { mergeMode: "shallowMerge" } } },
    });
    assert.equal(secret(value), true);
    assert.equal(value.guards.length, 0);
    assert.notEqual(value.status, "resolved");
  }
});
test("F06 all combinations retains known sources; SQL mode never reuses SQL DB semantics", () => {
  for (const parameters of [
    { mode: "combine", combineBy: "combineAll" },
    {
      mode: "combineBySql",
      query: "SELECT * FROM input1 JOIN input2 ON input1.id=input2.id",
    },
  ]) {
    const value = inspect(parameters);
    assert.equal(secret(value), true);
    assert.equal(value.guards.length, 0);
    assert.notEqual(value.status, "resolved");
  }
});

test("PR71 minor: shallow merge selects the top-level owner before a nested path", () => {
  const parameters = {
    mode: "combine",
    combineBy: "combineByPosition",
    options: { clashHandling: { values: { mergeMode: "shallowMerge" } } },
  };
  assert.equal(
    secret(
      inspect(
        parameters,
        "p.password",
        "$json.body.password",
        "ok",
        "p.password",
        "p.label",
      ),
    ),
    false,
  );
  assert.equal(
    secret(
      inspect(
        parameters,
        "p.password",
        "$json.body.password",
        "ok",
        "p.password",
        "other",
      ),
    ),
    true,
  );
  parameters.options.clashHandling.values.resolveClash = "preferInput1";
  assert.equal(
    secret(
      inspect(
        parameters,
        "p.password",
        "$json.body.password",
        "ok",
        "p.password",
        "p.label",
      ),
    ),
    true,
  );
});

test("PR71 minor: combineAll suffix fields preserve input-specific origins", () => {
  const p = {
    mode: "combine",
    combineBy: "combineAll",
    options: { clashHandling: { values: { resolveClash: "addSuffix" } } },
  };
  assert.equal(
    secret(
      inspect(
        p,
        "label_2",
        "$json.body.password",
        "public",
        "password",
        "label",
      ),
    ),
    false,
  );
  assert.equal(
    secret(
      inspect(
        p,
        "password_1",
        "$json.body.password",
        "public",
        "password",
        "label",
      ),
    ),
    true,
  );
});

test("PR71 minor: keepMatches excludes rows with definitely missing match keys", () => {
  const p = {
    mode: "combine",
    combineBy: "combineByFields",
    fieldsToMatchString: "id",
    joinMode: "keepMatches",
    outputDataFrom: "input1",
  };
  assert.equal(
    secret(
      inspect(
        p,
        "value",
        "$json.body.password",
        "public",
        "value",
        "value",
        false,
      ),
    ),
    false,
  );
  assert.equal(secret(inspect(p)), true);
});
