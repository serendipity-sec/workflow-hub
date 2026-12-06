import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import {
  planSubworkflows,
  buildSubworkflowFlows,
} from "../dist/assessment/assessment-subworkflows.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { assessmentReportSchema } from "../dist/contracts/assessment-contract.js";
import { parseEvidence } from "../dist/assessment/assessment-evidence.js";
import { createContext } from "../dist/workflow/static-context.js";

const node = (name, type, parameters = {}, typeVersion = 1) => ({
  id: name,
  name,
  type: `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
});
const edge = (name) => ({ node: name, type: "main", index: 0 });
function child(
  code = "console.log($json.payload);return [{json:{result:$json.payload}}];",
) {
  return {
    nodes: [
      node(
        "Trigger",
        "executeWorkflowTrigger",
        {
          inputSource: "workflowInputs",
          workflowInputs: { values: [{ name: "payload", type: "any" }] },
        },
        1.1,
      ),
      node("Body", "code", { mode: "runOnceForAllItems", jsCode: code }, 2),
    ],
    connections: { Trigger: { main: [[edge("Body")]] } },
  };
}
function parent(
  definition = child(),
  values = ["public", "={{ $credentials.apiKey }}"],
  options = {},
) {
  const calls = values.map((payload, index) =>
    node(
      `Call${index}`,
      "executeWorkflow",
      {
        source: "parameter",
        workflowJson: JSON.stringify(definition),
        mode: "each",
        workflowInputs: {
          mappingMode: "defineBelow",
          value: { payload },
          schema: [{ id: "payload", displayName: "payload", type: "any" }],
          attemptToConvertTypes: false,
        },
        options,
      },
      1.4,
    ),
  );
  return {
    nodes: [node("Start", "manualTrigger"), ...calls, node("Sink", "noOp")],
    connections: {
      Start: { main: [calls.map((call) => edge(call.name))] },
      ...Object.fromEntries(
        calls.map((call) => [call.name, { main: [[edge("Sink")]] }]),
      ),
    },
  };
}
function graph(document, evidence) {
  const plan = planSubworkflows(
    Buffer.from(JSON.stringify(document)),
    evidence,
  );
  const graph = buildSubworkflowFlows(plan.inputs, plan.links, () => []);
  return { ...plan, ...graph };
}
const secret = (value) => value.sensitivityClasses.includes("secret_candidate");
test("F09 two calls to one child keep argument, return and log effects separate", () => {
  const run = graph(parent());
  const root = run.inputs[0],
    flow = run.getFlow(root);
  const result = (index) =>
    flow.output(root.context.nodeByName.get(`Call${index}`).key, "result");
  assert.equal(secret(result(0)), false);
  assert.equal(secret(result(1)), true);
  const logs = run.inputs.slice(1).map((input) => {
    const code = input.context.nodeByName.get("Body");
    return run.getFlow(input).inspectCodeLogs(code.key, code.parameters.jsCode);
  });
  assert.equal(logs[0].arguments.some(secret), false);
  assert.equal(logs[1].arguments.some(secret), true);
  assert.notEqual(
    run.links[0].callSummary.contextKey,
    run.links[1].callSummary.contextKey,
  );
  assert.equal(run.inputs[1].inputSha256, run.inputs[2].inputSha256);
});
test("F10 missing and removed mapped fields become null only when absence is established", () => {
  const document = parent(child(), ["={{ $credentials.apiKey }}"]);
  document.nodes[1].parameters.workflowInputs.schema[0].removed = true;
  const run = graph(document),
    root = run.inputs[0];
  const value = run
    .getFlow(root)
    .output(root.context.nodeByName.get("Call0").key, "result");
  assert.equal(secret(value), false);
  const removedBinding = run
    .getFlow(run.inputs[1])
    .output(run.inputs[1].context.nodeByName.get("Trigger").key, "payload");
  assert.equal(removedBinding.constant, null);
  assert.equal(removedBinding.status, "resolved");
  assert.notEqual(value.status, "resolved");
  const missing = parent(child(), ["public"]);
  delete missing.nodes[1].parameters.workflowInputs.value.payload;
  const absent = graph(missing),
    input = absent.inputs[0];
  const missingValue = absent
    .getFlow(input)
    .output(input.context.nodeByName.get("Call0").key, "result");
  assert.equal(secret(missingValue), false);
  const missingBinding = absent
    .getFlow(absent.inputs[1])
    .output(absent.inputs[1].context.nodeByName.get("Trigger").key, "payload");
  assert.equal(missingBinding.constant, null);
  assert.equal(missingBinding.status, "resolved");
  assert.notEqual(missingValue.status, "resolved");
});
test("F10 schema number never creates a numeric protection proof", () => {
  const document = parent(child(), ["={{ $credentials.apiKey }}"]);
  document.nodes[1].parameters.workflowInputs.schema[0].type = "number";
  const run = graph(document),
    root = run.inputs[0];
  const value = run
    .getFlow(root)
    .output(root.context.nodeByName.get("Call0").key, "result");
  assert.equal(secret(value), true);
  assert.equal(value.guards.length, 0);
});
test("F10 absent trigger mode follows execute-time passthrough fallback", () => {
  const definition = child();
  definition.nodes[0].parameters = {};
  for (const version of [1, 1.1, 1.2, 1.3]) {
    definition.nodes[0].typeVersion = version;
    const run = graph(parent(definition, ["={{ $credentials.apiKey }}"])),
      root = run.inputs[0];
    assert.equal(
      secret(
        run
          .getFlow(root)
          .output(root.context.nodeByName.get("Call0").key, "result"),
      ),
      true,
      String(version),
    );
  }
});
test("F11 detached call preserves child effects but returns mapped call input, not child final data", async () => {
  const document = parent(
    child(
      "console.log($json.payload);return [{json:{result:$credentials.childSecret}}];",
    ),
    ["public"],
    { waitForSubWorkflow: false },
  );
  document.nodes[0] = node(
    "Start",
    "set",
    {
      assignments: {
        assignments: [
          { name: "payload", type: "string", value: "caller-public" },
        ],
      },
    },
    3.4,
  );
  const run = graph(document),
    root = run.inputs[0],
    flow = run.getFlow(root),
    call = root.context.nodeByName.get("Call0").key;
  assert.equal(secret(flow.output(call, "result")), false);
  assert.equal(secret(flow.output(call, "payload")), false);
  assert.equal(flow.output(call, "payload").constant, "public");
  assert.equal(run.links[0].callSummary.returnStatus, "detached");
  assert.equal(run.links[0].callSummary.waitsForCompletion, false);
  const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
    collectTools: tools,
  });
  assert.notEqual(report.status, "error");
  assert.ok(
    report.files[1].extensionRules.some((rule) =>
      rule.findings.some((finding) =>
        finding.evidence.some(
          (e) => e.code === "console_output_call_candidate",
        ),
      ),
    ),
  );
});
test("F11 multiple terminals produce a partial return with every candidate source", () => {
  const definition = child("return [{json:{result:'public'}}];");
  definition.nodes.push(
    node(
      "Other",
      "code",
      { jsCode: "return [{json:{result:$credentials.apiKey}}];" },
      2,
    ),
  );
  definition.connections.Trigger.main[0].push(edge("Other"));
  const run = graph(parent(definition, ["public"])),
    root = run.inputs[0];
  const value = run
    .getFlow(root)
    .output(root.context.nodeByName.get("Call0").key, "result");
  assert.equal(secret(value), true);
  assert.notEqual(value.status, "resolved");
  assert.ok(
    run.links[0].callSummary.gaps.includes(
      "subworkflow_terminal_semantics_unresolved",
    ),
  );
});
test("F12 missing definition preserves caller sources with a concrete gap", () => {
  const document = parent(child(), ["={{ $credentials.apiKey }}"]);
  document.nodes[1].parameters = {
    ...document.nodes[1].parameters,
    source: "database",
    workflowId: "missing",
  };
  const run = graph(document),
    root = run.inputs[0];
  const value = run
    .getFlow(root)
    .output(root.context.nodeByName.get("Call0").key, "");
  assert.notEqual(value.status, "resolved");
  assert.ok(run.links[0].codes.includes("subworkflow_definition_not_supplied"));
  assert.equal(secret(value), true);
});

test("F12 dynamic, external, cyclic and bounded child calls retain caller origins without fetching", () => {
  const sensitive = "={{ $credentials.apiKey }}";
  const documents = [];
  for (const [parameters, code] of [
    [
      { source: "database", workflowId: "={{ $json.child }}" },
      "subworkflow_reference_dynamic_or_missing",
    ],
    [
      { source: "parameter", workflowJson: "={{ $json.definition }}" },
      "subworkflow_inline_expression_unresolved",
    ],
    [
      { source: "url", workflowUrl: "https://example.test/child" },
      "subworkflow_external_source_not_fetched",
    ],
    [
      { source: "localFile", workflowPath: "/synthetic/child.json" },
      "subworkflow_external_source_not_fetched",
    ],
  ]) {
    const document = parent(child(), [sensitive]);
    Object.assign(document.nodes[1].parameters, parameters);
    documents.push({ document, code });
  }
  const cyclic = parent(child(), [sensitive]);
  Object.assign(cyclic.nodes[1].parameters, {
    source: "database",
    workflowId: "self",
  });
  const bytes = Buffer.from(JSON.stringify(cyclic));
  const digest = createHash("sha256").update(bytes).digest("hex");
  const evidence = parseEvidence(
    {
      schemaVersion: "1.1.0",
      inputSha256: digest,
      sources: [
        {
          id: "synthetic",
          kind: "declaration",
          method: "user_declaration",
          recordedAt: "2026-12-02T00:00:00.000Z",
        },
      ],
      subworkflows: [
        {
          parentInputSha256: digest,
          callerNodeKey: createContext(bytes).nodeByName.get("Call0").key,
          reference: "self",
          inputSha256: digest,
          content: bytes.toString(),
          workflowVersionId: "synthetic-cycle-v1",
          sourceId: "synthetic",
        },
      ],
    },
    digest,
  );
  documents.push({
    document: cyclic,
    evidence,
    code: "subworkflow_cycle_unresolved",
  });
  let nested = child();
  for (let index = 0; index < 5; index++) nested = parent(nested, [sensitive]);
  documents.push({ document: nested, code: "subworkflow_analysis_limit" });
  documents.push({
    document: parent(child(), Array(12).fill(sensitive)),
    code: "subworkflow_analysis_limit",
  });
  const originalFetch = globalThis.fetch;
  let fetches = 0;
  globalThis.fetch = () => {
    fetches++;
    throw new Error("unexpected_external_fetch");
  };
  try {
    for (const { document, evidence: declared, code } of documents) {
      const run = graph(document, declared);
      const limited = run.links.filter((link) => link.codes.includes(code));
      assert.ok(limited.length > 0, code);
      assert.ok(run.inputs.length <= 9);
      assert.ok(run.inputs.every((input) => input.depth <= 3));
      for (const link of limited) {
        const owner = run.inputs.find(
          (input) => input.analysisKey === link.parentAnalysisKey,
        );
        const value = run.getFlow(owner).output(link.caller.nodeKey, "");
        assert.notEqual(value.status, "resolved");
        assert.ok(
          value.diagnosticCodes.includes(
            "subworkflow_argument_and_return_flow_unresolved",
          ),
        );
        assert.equal(secret(value), true);
        assert.ok(value.origins.length > 0);
        assert.equal(value.guards.length, 0);
      }
    }
    assert.equal(fetches, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
const tools = async () => ({
  gitleaks: {
    tool: "gitleaks",
    version: "8.30.1",
    status: "completed",
    findings: [],
  },
  native: {
    tool: "native_inspection",
    version: "1.0.0",
    modes: ["nlp", "python"].map((mode) => ({
      mode,
      status: "completed",
      findings: [],
      diagnostics: [],
      versions: {
        python: "3.12.10",
        presidio: mode === "nlp" ? "2.2.366" : null,
        spacy: mode === "nlp" ? "3.8.18" : null,
        model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
      },
    })),
  },
});
test("F09/F11 public assessment connects child log effects and emits masked versioned summaries", async () => {
  const report = await assessBytes(Buffer.from(JSON.stringify(parent())), {
    collectTools: tools,
  });
  assert.notEqual(report.status, "error", JSON.stringify(report));
  assert.equal(assessmentReportSchema.safeParse(report).success, true);
  const codes = (file) =>
    file.extensionRules.flatMap((rule) =>
      rule.findings.flatMap((finding) =>
        finding.evidence.map((evidence) => evidence.code),
      ),
    );
  assert.equal(
    codes(report.files[1]).includes("secret_candidate_transferred"),
    false,
  );
  assert.equal(
    codes(report.files[2]).includes("secret_candidate_transferred"),
    true,
  );
  assert.equal(report.subworkflows.length, 2);
  assert.ok(
    report.subworkflows.every(
      (link) => link.callSummary.schemaVersion === "1.0.0",
    ),
  );
  assert.ok(!JSON.stringify(report.subworkflows).includes("payload"));
  const tampered = structuredClone(report);
  tampered.subworkflows[0].callSummary.contextKey =
    report.subworkflows[1].callSummary.contextKey;
  assert.equal(assessmentReportSchema.safeParse(tampered).success, false);
  const wrongCount = structuredClone(report);
  assert.ok(wrongCount.subworkflows[1].callSummary.effectFindingCount > 0);
  wrongCount.subworkflows[1].callSummary.effectFindingCount = 0;
  assert.equal(assessmentReportSchema.safeParse(wrongCount).success, false);
  wrongCount.engineVersion = "0.11.1";
  assert.equal(assessmentReportSchema.safeParse(wrongCount).success, true);
  const withoutSummary = structuredClone(report);
  for (const link of withoutSummary.subworkflows) delete link.callSummary;
  assert.equal(assessmentReportSchema.safeParse(withoutSummary).success, true);
});

test("PR71 minor: final child diagnostics reach executeOnce parent coverage", async () => {
  const definition = child();
  definition.nodes = definition.nodes.filter((node) => node.name !== "Trigger");
  definition.connections = {};
  const document = parent(definition, ["public"]);
  document.nodes[1].executeOnce = true;
  const report = await assessBytes(Buffer.from(JSON.stringify(document)), {
    collectTools: tools,
  });
  assert.notEqual(report.status, "error");
  const link = report.subworkflows[0];
  assert.ok(link.codes.includes("subworkflow_trigger_contract_unresolved"));
  const coverage = report.files[0].extensionRules.find(
    (rule) => rule.ruleId === "N8N_SUBWORKFLOW_DEFINITIONS",
  );
  assert.ok(
    coverage.diagnostics.some(
      (d) => d.code === "subworkflow_trigger_contract_unresolved",
    ),
  );
  assert.equal(report.files[0].policy.decision, "inconclusive");
});
