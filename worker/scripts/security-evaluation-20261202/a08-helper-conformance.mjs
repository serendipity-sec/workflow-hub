/* Authored helper inputs only. No workflow engine, user Code, database or network. */
import assert from "node:assert/strict";
import fs from "node:fs";
import crypto from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const root = "/usr/local/lib/node_modules/n8n/";
let networkAttempts = 0;
globalThis.fetch = async () => {
  networkAttempts++;
  throw Error("network_forbidden");
};
const workflowRoot =
  root + "node_modules/@n8n/n8n-nodes-langchain/dist/nodes/tools/ToolWorkflow/";
const mapperPath =
  root +
  "node_modules/n8n-nodes-base/dist/utils/workflowInputsResourceMapping/GenericFunctions.js";
const v2Path = workflowRoot + "v2/ToolWorkflowV2.node.js";
const servicePath = workflowRoot + "v2/utils/WorkflowToolService.js";
const { ToolWorkflowV2 } = require(v2Path);
const mapper = require(mapperPath);
const moduleSha256 = Object.fromEntries(
  [
    v2Path,
    servicePath,
    mapperPath,
    workflowRoot + "v2/versionDescription.js",
  ].map((p) => [
    p.slice(root.length),
    crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex"),
  ]),
);
const passed = [];
const check = async (name, fn) => {
  await fn();
  passed.push(name);
};
function host(
  parameters,
  version = 2.2,
  inputs = [{ json: { query: "initial" } }],
  calls = [],
) {
  const raw = {
    id: "synthetic-tool",
    name: "SyntheticTool",
    type: "@n8n/n8n-nodes-langchain.toolWorkflow",
    typeVersion: version,
    parameters,
    retryOnFail: false,
  };
  return {
    calls,
    getNode: () => raw,
    getWorkflow: () => ({ id: "synthetic-parent" }),
    getWorkflowDataProxy: () => ({
      $workflow: { id: "synthetic-parent" },
      $execution: { id: "synthetic-parent-execution" },
    }),
    getNodeParameter(name, index, fallback) {
      let v = parameters;
      for (const part of name.split(".")) v = v?.[part];
      return v ?? fallback;
    },
    getInputData: () => inputs,
    cloneWith(options) {
      return host(parameters, version, options.inputData[0], calls);
    },
    async executeWorkflow(info, items, manager, options) {
      calls.push({ info, items: structuredClone(items), options });
      return {
        executionId: "synthetic-child-execution",
        data: [[{ json: { result: "first" } }, { json: { result: "second" } }]],
      };
    },
    addOutputData() {},
    logAiEvent() {},
    getMode: () => "manual",
    getExecutionCancelSignal: () => undefined,
  };
}
const defaults = {
  source: "database",
  workflowId: { __rl: true, value: "fixed-synthetic-child", mode: "id" },
  name: "SyntheticTool",
  description: "Authored helper conformance",
  workflowInputs: {
    mappingMode: "defineBelow",
    schema: [],
    value: { hidden: "authored-hidden-value" },
  },
};
async function invoke(parameters, version = 2.2) {
  const context = host(parameters, version);
  const supplied = await ToolWorkflowV2.prototype.supplyData.call(context, 0);
  const output = await supplied.response.invoke("authored-query");
  assert.equal(context.calls.length, 1);
  assert.equal(context.calls[0].info.id, "fixed-synthetic-child");
  return { output, calls: context.calls };
}
await check("empty_schema_ignores_hidden_workflow_inputs", async () => {
  const { calls } = await invoke(structuredClone(defaults));
  assert.deepEqual(calls[0].items[0].json, { query: "authored-query" });
});
await check(
  "nonempty_schema_maps_fields_over_query_and_removes_declared_fields",
  async () => {
    const p = structuredClone(defaults);
    p.workflowInputs.schema = [
      { displayName: "remove", removed: true },
      { displayName: "payload", type: "any" },
    ];
    p.workflowInputs.value = {
      payload: "authored-fixed",
      remove: "authored-removed",
      query: "authored-override",
    };
    const { calls } = await invoke(p);
    assert.deepEqual(calls[0].items[0].json, {
      query: "authored-override",
      payload: "authored-fixed",
    });
  },
);
await check("nonempty_schema_can_remove_initial_query_field", async () => {
  const p = structuredClone(defaults);
  p.workflowInputs.schema = [{ displayName: "query", removed: true }];
  p.workflowInputs.value = { payload: "authored-fixed" };
  const { calls } = await invoke(p);
  assert.deepEqual(calls[0].items[0].json, { payload: "authored-fixed" });
});
await check("v2_returns_first_item_json_serialized", async () => {
  const { output } = await invoke(structuredClone(defaults), 2);
  assert.equal(typeof output, "string");
  assert.deepEqual(JSON.parse(output), { result: "first" });
});
await check("v2_1_returns_all_item_json_serialized", async () => {
  const { output } = await invoke(structuredClone(defaults), 2.1);
  assert.equal(typeof output, "string");
  assert.deepEqual(JSON.parse(output), [
    { result: "first" },
    { result: "second" },
  ]);
});
await check("v2_2_returns_all_item_json_serialized", async () => {
  const { output } = await invoke(structuredClone(defaults), 2.2);
  assert.equal(typeof output, "string");
  assert.deepEqual(JSON.parse(output), [
    { result: "first" },
    { result: "second" },
  ]);
});
await check(
  "generic_mapper_alone_merges_values_even_when_schema_is_empty",
  async () => {
    const context = host(structuredClone(defaults));
    const result = mapper.getCurrentWorkflowInputData.call(context);
    assert.deepEqual(result[0].json, {
      query: "initial",
      hidden: "authored-hidden-value",
    });
  },
);
await check(
  "schema_number_declaration_does_not_itself_validate_or_convert_value",
  async () => {
    const p = structuredClone(defaults);
    p.workflowInputs.schema = [{ displayName: "payload", type: "number" }];
    p.workflowInputs.value = { payload: "authored-not-a-number" };
    const { calls } = await invoke(p);
    assert.equal(calls[0].items[0].json.payload, "authored-not-a-number");
  },
);
assert.equal(networkAttempts, 0);
console.log(
  JSON.stringify({
    scope:
      "Actual installed official ToolWorkflowV2.supplyData/DynamicTool.invoke/WorkflowToolService/GenericFunctions with authored input and mock executeWorkflow only",
    n8nVersion: require(root + "package.json").version,
    langchainNodesVersion: require(
      root + "node_modules/@n8n/n8n-nodes-langchain/package.json",
    ).version,
    workflowVersion: require(root + "node_modules/n8n-workflow/package.json")
      .version,
    nodeVersion: process.version,
    sourceCommitCompared: "86dff76e10efba250a4d3e57760e4eb5d2bbea25",
    imageSourceCommitEquivalence: "not_established",
    moduleSha256,
    passedCount: passed.length,
    passed,
    networkAttempts,
    realProviderCalls: 0,
    workflowExecution: "not_run",
    mockExecuteWorkflowOnly: true,
  }),
);
