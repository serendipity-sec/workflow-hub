import assert from "node:assert/strict";
import test from "node:test";
import { analyzeDefinitionRisks } from "../dist/rules/definition-risks.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";

const contextFor = (initializer) =>
  createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            name: "Guard",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: {
              jsCode: `const allowed = ${initializer}; if (allowed.length === 0) throw new Error('blocked'); return $input.all();`,
            },
          },
          {
            name: "Request",
            type: "n8n-nodes-base.httpRequest",
            typeVersion: 4.2,
            parameters: { url: "={{ $json.url }}" },
          },
        ],
        connections: {
          Guard: {
            main: [[{ node: "Request", type: "main", index: 0 }]],
          },
        },
      }),
    ),
  );

test("empty objects cannot establish an empty-array guard or suppress a dynamic destination", () => {
  for (const initializer of ["{}", "{ length: undefined }", "{ other: [] }"]) {
    const context = contextFor(initializer);
    const flow = buildValueFlow(context);
    const request = context.nodeByName.get("Request");
    assert.equal(flow.isBlockedByUpstreamGuard(request.key), undefined);
    assert.ok(
      analyzeDefinitionRisks(context, flow).some((rule) =>
        rule.findings.some(
          (finding) =>
            finding.location.nodeKey === request.key &&
            finding.category === "ssrf" &&
            finding.severity !== "info",
        ),
      ),
      initializer,
    );
  }
});

test("a proven empty array still establishes a stopping normal-path guard", () => {
  const context = contextFor("[]");
  const flow = buildValueFlow(context);
  assert.equal(
    flow.isBlockedByUpstreamGuard(context.nodeByName.get("Request").key)?.key,
    context.nodeByName.get("Guard").key,
  );
});
