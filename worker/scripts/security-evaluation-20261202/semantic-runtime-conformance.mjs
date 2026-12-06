/* Authored synthetic data only; run in a pinned, offline n8n container. */
import assert from "node:assert/strict";
import fs from "node:fs";
import crypto from "node:crypto";
import { createRequire } from "node:module";
const loadModule = createRequire(import.meta.url);
const root =
  "/usr/local/lib/node_modules/n8n/node_modules/n8n-nodes-base/dist/";
const paths = {
  position: "nodes/Merge/v3/actions/mode/combineByPosition.js",
  matching: "nodes/Merge/v3/actions/mode/combineByFields.js",
  append: "nodes/Merge/v3/actions/mode/append.js",
  trigger:
    "nodes/ExecuteWorkflow/ExecuteWorkflowTrigger/ExecuteWorkflowTrigger.node.js",
  inputs: "utils/workflowInputsResourceMapping/GenericFunctions.js",
};
const modules = Object.fromEntries(
  Object.entries(paths).map(([key, path]) => [key, loadModule(root + path)]),
);
const hashes = Object.fromEntries(
  Object.entries(paths).map(([key, path]) => [
    key,
    crypto
      .createHash("sha256")
      .update(fs.readFileSync(root + path))
      .digest("hex"),
  ]),
);
const item = (json) => ({ json });
function host(parameters, inputs = []) {
  return {
    getNodeParameter(name, index, fallback) {
      let current = parameters;
      for (const part of name.split(".")) current = current?.[part];
      return current ?? fallback;
    },
    getInputData(index = 0) {
      return inputs[index] ?? [];
    },
    getNode() {
      return { typeVersion: 3, name: "Synthetic" };
    },
    getWorkflow() {
      return { id: "synthetic" };
    },
    addExecutionHints() {},
  };
}
async function main() {
  const passed = [];
  const check = async (name, fn) => {
    await fn();
    passed.push(name);
  };
  const shallow = {
    options: { clashHandling: { values: { mergeMode: "shallowMerge" } } },
  };
  await check("position_default_last_input", async () => {
    const [result] = await modules.position.execute.call(host(shallow), [
      [item({ value: "left" })],
      [item({ value: "right" })],
    ]);
    assert.equal(result[0].json.value, "right");
  });
  await check("position_prefer_input_one", async () => {
    const [result] = await modules.position.execute.call(
      host({
        options: {
          clashHandling: {
            values: { mergeMode: "shallowMerge", resolveClash: "preferInput1" },
          },
        },
      }),
      [[item({ value: "left" })], [item({ value: "right" })]],
    );
    assert.equal(result[0].json.value, "left");
  });
  await check("suffix_all_keys_including_existing_suffix", async () => {
    const [result] = await modules.position.execute.call(
      host({
        options: { clashHandling: { values: { resolveClash: "addSuffix" } } },
      }),
      [[item({ value_2: "left" })], [item({ value: "right" })]],
    );
    assert.deepEqual(result[0].json, {
      value_2_1: "left",
      value_2: "right",
      value: "right",
    });
  });
  await check(
    "position_original_preferred_key_overrides_generated_suffix",
    async () => {
      const [result] = await modules.position.execute.call(
        host({
          options: { clashHandling: { values: { resolveClash: "addSuffix" } } },
        }),
        [
          [item({ value: "public" })],
          [item({ value_1: "sensitive-candidate" })],
        ],
      );
      assert.equal(result[0].json.value_1, "sensitive-candidate");
    },
  );
  await check("position_shortest_without_unpaired", async () => {
    const [result] = await modules.position.execute.call(host(shallow), [
      [item({ value: "left" }), item({ value: "left2" })],
      [item({ value: "right" })],
    ]);
    assert.equal(result.length, 1);
  });
  await check("position_unpaired_falls_back_to_existing_input", async () => {
    const [result] = await modules.position.execute.call(
      host({ options: { ...shallow.options, includeUnpaired: true } }),
      [
        [item({ value: "left" }), item({ value: "left2" })],
        [item({ value: "right" })],
      ],
    );
    assert.equal(result.length, 2);
    assert.equal(result[1].json.value, "left2");
  });
  await check("append_retains_distinct_items", async () => {
    const [result] = await modules.append.execute.call(host({}), [
      [item({ value: "left" })],
      [item({ value: "right" })],
    ]);
    assert.deepEqual(
      result.map((entry) => entry.json.value),
      ["left", "right"],
    );
  });
  const matching = {
    advanced: false,
    fieldsToMatchString: "id",
    joinMode: "keepMatches",
    outputDataFrom: "both",
    options: {
      multipleMatches: "all",
      clashHandling: { values: { mergeMode: "shallowMerge" } },
    },
  };
  await check("matching_duplicates_preserve_all_rows", async () => {
    const [result] = await modules.matching.execute.call(host(matching), [
      [item({ id: 7, left: 1 })],
      [item({ id: 7, value: "one" }), item({ id: 7, value: "two" })],
    ]);
    assert.equal(result.length, 2);
    assert.deepEqual(
      result.map((entry) => entry.json.value),
      ["one", "two"],
    );
  });
  await check(
    "matching_input_selection_does_not_merge_other_fields",
    async () => {
      const [result] = await modules.matching.execute.call(
        host({ ...matching, outputDataFrom: "input1" }),
        [[item({ id: 7, value: "left" })], [item({ id: 7, value: "right" })]],
      );
      assert.equal(result[0].json.value, "left");
    },
  );
  await check("matching_exact_no_string_number_coercion", async () => {
    const [result] = await modules.matching.execute.call(host(matching), [
      [item({ id: 7 })],
      [item({ id: "7" })],
    ]);
    assert.equal(result.length, 0);
  });
  await check("matching_keep_everything_retains_unmatched", async () => {
    const [result] = await modules.matching.execute.call(
      host({ ...matching, joinMode: "keepEverything" }),
      [[item({ id: 7, value: "left" })], [item({ id: 8, value: "right" })]],
    );
    assert.equal(result.length, 2);
  });
  await check(
    "resource_mapper_merges_original_and_excludes_removed",
    async () => {
      const result = modules.inputs.getCurrentWorkflowInputData.call(
        host(
          {
            workflowInputs: {
              value: { mapped: "value" },
              schema: [{ displayName: "remove", removed: true }],
            },
          },
          [[item({ original: "kept", remove: "discarded" })]],
        ),
      );
      assert.deepEqual(result[0].json, { original: "kept", mapped: "value" });
    },
  );
  await check("trigger_schema_filters_and_defaults_null", async () => {
    const trigger = new modules.trigger.ExecuteWorkflowTrigger();
    const [result] = await trigger.execute.call(
      host(
        {
          inputSource: "workflowInputs",
          workflowInputs: {
            values: [
              { name: "payload", type: "any" },
              { name: "missing", type: "any" },
            ],
          },
        },
        [[item({ payload: "public", extra: "removed" })]],
      ),
    );
    assert.deepEqual(result[0].json, { payload: "public", missing: null });
  });
  await check("trigger_missing_mode_uses_passthrough_fallback", async () => {
    const trigger = new modules.trigger.ExecuteWorkflowTrigger();
    const [result] = await trigger.execute.call(
      host({}, [[item({ payload: "sensitive-candidate" })]]),
    );
    assert.deepEqual(result[0].json, { payload: "sensitive-candidate" });
  });
  await check("trigger_passthrough_retains_all_fields", async () => {
    const trigger = new modules.trigger.ExecuteWorkflowTrigger();
    const [result] = await trigger.execute.call(
      host({ inputSource: "passthrough" }, [
        [item({ payload: "public", extra: "kept" })],
      ]),
    );
    assert.deepEqual(result[0].json, { payload: "public", extra: "kept" });
  });
  console.log(
    JSON.stringify(
      {
        schemaVersion: "1.0.0",
        inputKind: "authored_synthetic_arrays_only",
        n8nVersion: loadModule("/usr/local/lib/node_modules/n8n/package.json")
          .version,
        sourceCommitCompared: "86dff76e10efba250a4d3e57760e4eb5d2bbea25",
        imageSourceCommitEquivalence: "not_established",
        moduleSha256: hashes,
        passedCount: passed.length,
        passed,
      },
      null,
      2,
    ),
  );
}
main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
