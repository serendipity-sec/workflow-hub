import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../../dist/workflow/static-context.js";
import { buildValueFlow } from "../../dist/workflow/value-flow.js";
import { analyzeExtendedSinks } from "../../dist/rules/extended-sinks.js";
import { selectItem } from "../../dist/workflow/item-proofs.js";
import {
  candidateWrite,
  maskCandidateWrites,
  mapCandidateWrites,
  remapArrayWriteKeys,
} from "../../dist/workflow/code-write-partitions.js";
const secret = (v) => v.sensitivityClasses.includes("secret_candidate");
const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const edge = (name, index = 0) => ({ node: name, type: "main", index });
function graph(parameters, left, right, response = "firstIncomingItem") {
  const set = (name, fields) =>
    node(
      name,
      "set",
      {
        assignments: {
          assignments: Object.entries(fields).map(([name, value]) => ({
            id: name,
            name,
            value,
            type: "string",
          })),
        },
      },
      3.4,
    );
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Input", "webhook", {}, 2.1),
          set("Left", left),
          set("Right", right),
          node("Merge", "merge", parameters, 3),
          node("Response", "respondToWebhook", { respondWith: response }, 1.4),
        ],
        connections: {
          Input: { main: [[edge("Left"), edge("Right")]] },
          Left: { main: [[edge("Merge", 0)]] },
          Right: { main: [[edge("Merge", 1)]] },
          Merge: { main: [[edge("Response")]] },
        },
      }),
    ),
  );
  return { c, flow: buildValueFlow(c) };
}
function logs(source) {
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Input", "webhook", {}, 2.1),
          node("Code", "code", { jsCode: source }, 2),
        ],
        connections: { Input: { main: [[edge("Code")]] } },
      }),
    ),
  );
  return buildValueFlow(c).inspectCodeLogs(
    c.nodeByName.get("Code").key,
    source,
  );
}
test("R16 candidate metadata survives mask/map and shifts with array rest", () => {
  const original = candidateWrite({ sensitive: true }, ["p", "1001"], 1000);
  const masked = maskCandidateWrites([original], ["q"])[0];
  const mapped = mapCandidateWrites([masked], (value) => ({ ...value }))[0];
  assert.equal(mapped.arrayIndex, 1000);
  assert.deepEqual([...mapped.excludedKeys], ["p", "1001", "q"]);
  assert.deepEqual([...original.excludedKeys], ["p", "1001"]);
  assert.ok(Object.isFrozen(mapped));
  const unknown = candidateWrite({ sensitive: true });
  const rest = remapArrayWriteKeys([mapped, unknown], 999);
  assert.equal(rest[0].arrayIndex, 1);
  assert.deepEqual([...rest[0].excludedKeys], ["2"]);
  assert.equal(remapArrayWriteKeys([mapped, unknown], 1001).length, 1);
  assert.equal(
    remapArrayWriteKeys([mapped, unknown], 1001)[0].arrayIndex,
    undefined,
  );
});
test("exact high array writes respect reads and overwrites before rest", () => {
  const setup = "const a=[];a[128]=$json.body.password;";
  for (const [use, expected] of [
    ["const [first]=a;console.log(first)", false],
    ["console.log(a[128])", true],
    ["const [first,...rest]=a;console.log(rest)", true],
    ["a[128]='public';const [first,...rest]=a;console.log(rest)", false],
  ])
    assert.equal(logs(setup + use).arguments.some(secret), expected, use);
});
test("R16 branch joins preserve exact truncated indices without dropping uncertain writes", () => {
  for (const middle of [
    "if($json.flag){a.note='x'}else{a.note='y'}",
    "if($json.flag){a[1001]='public'}",
    "try{if($json.flag)throw 0}catch{a.note='public'}",
  ]) {
    assert.equal(
      logs(
        `const a=[];a[1000]=$json.body.password;${middle};a.length=0;console.log(a)`,
      ).arguments.some(secret),
      false,
      middle,
    );
  }
  assert.ok(
    logs(
      "const a=[];a[$json.key]=$json.body.password;if($json.flag)a.note='x';a.length=0;console.log(a)",
    ).arguments.some(secret),
  );
  assert.ok(
    logs(
      "const a=[];a[1000]=$json.body.password;if($json.flag)a.note='x';a.length=1001;console.log(a)",
    ).arguments.some(secret),
  );
});
test("R16 nonmatches keep literal suffixed names while matched rows apply suffixes", () => {
  for (const joinMode of ["keepNonMatches", "keepMatches"]) {
    const params = {
      mode: "combine",
      combineBy: "combineByFields",
      fieldsToMatchString: "id",
      joinMode,
      outputDataFrom: "both",
      options: {
        clashHandling: {
          values: { resolveClash: "addSuffix", mergeMode: "shallowMerge" },
        },
      },
    };
    const { c, flow } = graph(
      params,
      { id: "left", label: "public", label_1: "={{ $json.body.password }}" },
      { id: joinMode === "keepMatches" ? "left" : "right", label: "public" },
    );
    const value = flow.resolve(
      c.nodeByName.get("Response").key,
      "={{ $json.label_1 }}",
    );
    assert.equal(secret(value), joinMode === "keepNonMatches", joinMode);
    if (joinMode === "keepMatches")
      assert.ok(
        secret(
          flow.resolve(
            c.nodeByName.get("Response").key,
            "={{ $json.label_1_1 }}",
          ),
        ),
      );
  }
});
test("R16 first item on summarized append is candidate, all items and selected branch retain scope", () => {
  for (const [mode, params, expected] of [
    ["firstIncomingItem", { mode: "append" }, "candidate"],
    ["allIncomingItems", { mode: "append" }, "supported_path"],
    [
      "firstIncomingItem",
      { mode: "chooseBranch", useDataOfInput: 2 },
      "supported_path",
    ],
  ]) {
    const { c, flow } = graph(
      params,
      { label: "public" },
      { token: "={{ $json.body.password }}" },
      mode,
    );
    const findings = analyzeExtendedSinks(c, flow)
      .flatMap((rule) => rule.findings)
      .filter((f) =>
        f.evidence.some((e) => e.code === "secret_candidate_transferred"),
      );
    assert.ok(findings.length, mode);
    assert.ok(
      findings.every((f) => f.claim === expected),
      mode,
    );
    const value = flow.resolve(
      c.nodeByName.get("Response").key,
      "={{ $input.first().json }}",
    );
    if (params.mode === "append") {
      assert.equal(value.status, "partial");
      assert.ok(value.diagnosticCodes.includes("item_order_unverified"));
    }
  }
  const same = graph(
    { mode: "append" },
    { token: "={{ $json.body.password }}" },
    { token: "={{ $json.body.password }}" },
  );
  const summary = same.flow.output(same.c.nodeByName.get("Merge").key, "");
  const all = selectItem(summary, "test", "all");
  assert.equal(all.status, "resolved");
  assert.equal(selectItem(all, "test", "index", 0).status, "partial");
  assert.ok(
    selectItem(all, "test", "first").diagnosticCodes.includes(
      "item_order_unverified",
    ),
  );
  const { c, flow } = graph(
    { mode: "chooseBranch", useDataOfInput: 1 },
    { label: "public" },
    { token: "={{ $json.body.password }}" },
  );
  assert.equal(
    secret(
      flow.resolve(
        c.nodeByName.get("Response").key,
        "={{ $input.first().json }}",
      ),
    ),
    false,
  );
  const codeAppend = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          node("Input", "webhook", {}, 2.1),
          node(
            "Public",
            "set",
            {
              assignments: {
                assignments: [
                  {
                    id: "label",
                    name: "label",
                    value: "public",
                    type: "string",
                  },
                ],
              },
            },
            3.4,
          ),
          node("Merge", "merge", { mode: "append" }, 3),
          node(
            "Code",
            "code",
            { jsCode: "console.log($input.first().json.body.password)" },
            2,
          ),
        ],
        connections: {
          Input: { main: [[edge("Merge", 0)]] },
          Public: { main: [[edge("Merge", 1)]] },
          Merge: { main: [[edge("Code")]] },
        },
      }),
    ),
  );
  const codeFlow = buildValueFlow(codeAppend);
  const log = codeFlow.inspectCodeLogs(
    codeAppend.nodeByName.get("Code").key,
    "console.log($input.first().json.body.password)",
  );
  assert.ok(log.arguments.some(secret));
  assert.ok(log.arguments.some((arg) => arg.status === "partial"));
});

test("field projection preserves first-item order uncertainty without changing the all-items scope", () => {
  const { c, flow } = graph(
    { mode: "append" },
    { label: "={{ $json.body.password }}" },
    { label: "={{ $json.body.password }}" },
  );
  const merge = c.nodeByName.get("Merge").key;
  const summary = flow.output(merge, "");
  const field = (selector) =>
    flow.selectValue(merge, selectItem(summary, merge, selector), ["label"]);
  assert.equal(field("first").status, "partial");
  assert.ok(field("first").diagnosticCodes.includes("item_order_unverified"));
  assert.ok(secret(field("first")));
  assert.equal(
    field("all").status,
    flow.selectValue(merge, summary, ["label"]).status,
  );
  assert.ok(!field("all").diagnosticCodes.includes("item_order_unverified"));
});

test("Merge labels replace the original field only on the populated both-input join", () => {
  const params = {
    mode: "combine",
    combineBy: "combineByFields",
    fieldsToMatchString: "id",
    joinMode: "keepNonMatches",
  };
  for (const [outputDataFrom, expected] of [
    ["both", false],
    ["input1", true],
  ]) {
    const { c, flow } = graph(
      { ...params, outputDataFrom },
      { id: "a", _source: "={{ $json.body.password }}" },
      { id: "b", _source: "public" },
    );
    const value = flow.output(c.nodeByName.get("Merge").key, "/_source");
    assert.equal(secret(value), expected, outputDataFrom);
  }
});
