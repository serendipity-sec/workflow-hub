import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createContext } from "../../dist/workflow/static-context.js";
import { buildValueFlow } from "../../dist/workflow/value-flow.js";
import { limits } from "../../dist/contracts/contract.js";

const noisy = Array.from(
  { length: 900 },
  (_, index) => `console.log($json.body.field${index});`,
).join("\n");
const target =
  "const input=$input.first().json;if($json.body.flag){console.log(JSON.stringify(input,null,2));}";
const code = (id, jsCode) => ({
  id,
  name: id,
  type: "n8n-nodes-base.code",
  typeVersion: 2,
  parameters: { jsCode },
});
const heavy = Array.from({ length: 7 }, (_, index) =>
  code(`Noise${index}`, noisy),
);
const workflow = {
  nodes: [
    {
      id: "Input",
      name: "Input",
      type: "n8n-nodes-base.webhook",
      typeVersion: 2.1,
      parameters: {},
    },
    ...heavy,
    code("Target", target),
  ],
  connections: {
    Input: {
      main: [
        [
          ...heavy.map((node) => ({ node: node.name, type: "main", index: 0 })),
          { node: "Target", type: "main", index: 0 },
        ],
      ],
    },
  },
};
const bytes = Buffer.from(JSON.stringify(workflow));
assert.ok(bytes.length <= limits.fileBytes);
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
if (process.argv[2] === "child") {
  const start = performance.now();
  const context = createContext(bytes),
    flow = buildValueFlow(context);
  const order =
    process.argv[3] === "reverse"
      ? [...workflow.nodes.slice(1)].reverse()
      : workflow.nodes.slice(1);
  let retained;
  for (const node of order) {
    const result = flow.inspectCodeLogs(
      context.nodeByName.get(node.name).key,
      node.parameters.jsCode,
    );
    if (node.name === "Target") retained = result;
    else assert.ok(result.diagnostics.includes("code_log_transfer_limit"));
  }
  assert.equal(
    retained.arguments.filter(
      (value) => value.transferExtent?.kind === "whole_origin",
    ).length,
    1,
  );
  assert.equal(retained.arguments[0].itemContext.selector, "first");
  process.stdout.write(
    JSON.stringify({
      order: process.argv[3],
      elapsedMs: performance.now() - start,
      maxRssKiB: process.resourceUsage().maxRSS,
    }),
  );
} else {
  assert.ok(process.argv[2], "Explicit output path required");
  if (existsSync(process.argv[2])) throw new Error("output_already_exists");
  const samples = [];
  for (let index = 0; index < 10; index++) {
    const result = spawnSync(
      process.execPath,
      [
        "--max-old-space-size=96",
        fileURLToPath(import.meta.url),
        "child",
        index % 2 ? "reverse" : "forward",
      ],
      { encoding: "utf8", timeout: 20000, maxBuffer: 1024 * 1024 },
    );
    assert.equal(result.status, 0, result.stderr || String(result.error));
    samples.push(JSON.parse(result.stdout));
  }
  const durations = samples
    .map((sample) => sample.elapsedMs)
    .sort((a, b) => a - b);
  const result = {
    schemaVersion: "1.0.0",
    scope: "synthetic_static_code_effect_budget_only",
    nodeVersion: process.version,
    workflowSha256: sha(bytes),
    workflowBytes: bytes.length,
    nodes: workflow.nodes.length,
    heavyCodeNodes: 7,
    valueFlowSha256: sha(
      readFileSync(
        new URL("../../dist/workflow/value-flow.js", import.meta.url),
      ),
    ),
    perNodeValueRequestBudget: 4096,
    maxNodes: limits.nodes,
    theoreticalAggregateValueRequestBudget: 4096 * limits.nodes,
    childHeapMiB: 96,
    childWallLimitMs: 20000,
    samples,
    p95ElapsedMs: durations[Math.ceil(durations.length * 0.95) - 1],
    maxRssKiB: Math.max(...samples.map((sample) => sample.maxRssKiB)),
    limitations: [
      "Windows local process measurement, not Lambda production p95",
      "Synthetic near-byte-cap input; not a maximum over all graphs",
      "Parses authored Code only; no workflow or Code execution",
      "Ten fresh processes, alternating forward/reverse Code inspection order",
    ],
  };
  writeFileSync(process.argv[2], JSON.stringify(result, null, 2) + "\n", {
    flag: "wx",
  });
  process.stdout.write(
    JSON.stringify({
      samples: samples.length,
      workflowBytes: bytes.length,
      p95ElapsedMs: result.p95ElapsedMs,
      maxRssKiB: result.maxRssKiB,
    }) + "\n",
  );
}
