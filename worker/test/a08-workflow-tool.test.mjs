import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import {
  planSubworkflows,
  buildSubworkflowFlows,
  evidenceForInput,
} from "../dist/assessment/assessment-subworkflows.js";
import { createContext } from "../dist/workflow/static-context.js";
import { parseEvidence } from "../dist/assessment/assessment-evidence.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { assessmentReportSchema } from "../dist/contracts/assessment-contract.js";
const ai = "@n8n/n8n-nodes-langchain.";
const digest = (value) => createHash("sha256").update(value).digest("hex");
const node = (name, type, parameters = {}, version = 1) => ({
  id: name,
  name,
  type: type.includes(".") ? type : "n8n-nodes-base." + type,
  typeVersion: version,
  parameters,
});
const edge = (name, type = "main") => ({ node: name, type, index: 0 });
function child() {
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
      node(
        "Body",
        "code",
        {
          jsCode:
            "console.log($json.payload);return [{json:{result:$json.payload}}];",
        },
        2,
      ),
    ],
    connections: { Trigger: { main: [[edge("Body")]] } },
  };
}
function parent(values = ["public", "={{ $credentials.apiKey }}"]) {
  const tools = values.map((payload, i) =>
    node(
      "Tool" + i,
      ai + "toolWorkflow",
      {
        source: "database",
        workflowId: { __rl: true, value: "fixed-child", mode: "id" },
        workflowInputs: {
          mappingMode: "defineBelow",
          value: { payload },
          schema: [{ id: "payload", displayName: "payload", type: "any" }],
        },
      },
      2.2,
    ),
  );
  return {
    nodes: [
      node(
        "Agent",
        ai + "agent",
        { promptType: "define", text: "Public prompt" },
        2.2,
      ),
      ...tools,
    ],
    connections: Object.fromEntries(
      tools.map((tool) => [
        tool.name,
        { ai_tool: [[edge("Agent", "ai_tool")]] },
      ]),
    ),
  };
}
function graph(document, definition = child(), supply = true) {
  const bytes = Buffer.from(JSON.stringify(document)),
    hash = digest(bytes),
    context = createContext(bytes),
    content = JSON.stringify(definition);
  const evidence = parseEvidence(
    {
      schemaVersion: "1.2.0",
      inputSha256: hash,
      sources: [
        {
          id: "synthetic",
          kind: "declaration",
          method: "user_declaration",
          recordedAt: "2026-12-02T00:00:00.000Z",
        },
      ],
      subworkflows: supply
        ? context.nodes
            .filter((n) => n.type === ai + "toolWorkflow")
            .map((n) => ({
              parentInputSha256: hash,
              callerNodeKey: n.key,
              reference: "fixed-child",
              inputSha256: digest(content),
              content,
              workflowVersionId: "synthetic-child-v1",
              sourceId: "synthetic",
            }))
        : [],
    },
    hash,
  );
  const plan = planSubworkflows(bytes, evidence);
  return {
    ...plan,
    ...buildSubworkflowFlows(plan.inputs, plan.links, () => []),
    bytes,
    evidence,
  };
}
const secret = (value) => value.sensitivityClasses.includes("secret_candidate");
function bound(run, index = 0) {
  const input = run.inputs[index + 1];
  return run
    .getFlow(input)
    .output(input.context.nodeByName.get("Trigger").key, "payload");
}

test("A08 fixed supplied Workflow Tool definitions keep two static callsites and child effects isolated", () => {
  const run = graph(parent());
  assert.equal(run.inputs.length, 3);
  assert.equal(
    run.links.every(
      (l) =>
        l.source === "supplied_definition" &&
        l.status === "definition_analyzed",
    ),
    true,
  );
  assert.equal(secret(bound(run, 0)), false);
  assert.equal(secret(bound(run, 1)), true);
  assert.equal(run.inputs[1].inputSha256, run.inputs[2].inputSha256);
  assert.notEqual(run.inputs[1].analysisKey, run.inputs[2].analysisKey);
  for (const [i, input] of run.inputs.slice(1).entries()) {
    const code = input.context.nodeByName.get("Body");
    assert.equal(
      run
        .getFlow(input)
        .inspectCodeLogs(code.key, code.parameters.jsCode)
        .arguments.some(secret),
      i === 1,
    );
  }
});

test("A08 child return is possible Agent influence with unknown shape and no protection or invocation proof", () => {
  const run = graph(parent()),
    root = run.inputs[0],
    flow = run.getFlow(root);
  const value = flow.output(root.context.nodeByName.get("Agent").key, "output");
  assert.equal(secret(value), true);
  assert.notEqual(value.status, "resolved");
  assert.equal(value.fieldsComplete, false);
  assert.equal(value.guards.length, 0);
  assert.ok(
    value.diagnosticCodes.includes("workflow_tool_response_possible_influence"),
  );
  assert.ok(
    run.links.every(
      (l) =>
        l.callSummary.returnStatus === "unresolved" &&
        l.callSummary.evidenceLevel === "static_possible",
    ),
  );
  assert.ok(
    run.links.every((l) =>
      l.callSummary.gaps.includes(
        "workflow_tool_conditional_callsite_not_invocation",
      ),
    ),
  );
});

test("A08 empty schema ignores hidden mapped credentials and model query retains explicit unknown provenance", () => {
  const doc = parent(["={{ $credentials.apiKey }}"]);
  doc.nodes[1].parameters.workflowInputs.schema = [];
  const run = graph(doc);
  const value = bound(run);
  assert.equal(secret(value), false);
  assert.ok(value.origins.some((origin) => origin.kind === "model_generated"));
  assert.notEqual(value.status, "resolved");
  assert.equal(run.links[0].callSummary.inputBindingCount, 0);
});

test("A08 fromAI formal argument remains model-generated, unknown and without numeric/schema protection", () => {
  const doc = parent(["={{ $fromAI('payload', 'untrusted text', 'number') }}"]);
  doc.nodes[1].parameters.workflowInputs.schema[0].type = "number";
  const run = graph(doc),
    value = bound(run);
  assert.ok(value.origins.some((origin) => origin.kind === "model_generated"));
  assert.notEqual(value.status, "resolved");
  assert.equal(value.guards.length, 0);
  assert.ok(
    run.links[0].callSummary.gaps.includes(
      "workflow_tool_model_argument_unverified",
    ),
  );
});

test("A08 removed values stay absent and unsupported conversion retains known sensitive origin", () => {
  const removed = parent(["={{ $credentials.apiKey }}"]);
  removed.nodes[1].parameters.workflowInputs.schema[0].removed = true;
  assert.equal(secret(bound(graph(removed))), false);
  const convert = parent(["={{ $credentials.apiKey }}"]);
  convert.nodes[1].parameters.workflowInputs.attemptToConvertTypes = true;
  const run = graph(convert);
  assert.equal(secret(bound(run)), true);
  assert.equal(bound(run).guards.length, 0);
  assert.ok(
    run.links[0].callSummary.gaps.includes(
      "subworkflow_type_conversion_unresolved",
    ),
  );
});

test("A08 dynamic, missing, unsupported and malformed target contracts remain concrete gaps without fetching", () => {
  for (const [patch, version, code] of [
    [
      { workflowId: { value: "={{ $json.id }}" } },
      2.2,
      "subworkflow_reference_dynamic_or_missing",
    ],
    [{}, 2.2, "subworkflow_definition_not_supplied"],
    [{}, 1.3, "subworkflow_profile_unsupported"],
    [
      { workflowId: "fixed-child" },
      2.2,
      "subworkflow_reference_dynamic_or_missing",
    ],
    [{ source: "url" }, 2.2, "subworkflow_external_source_not_fetched"],
  ]) {
    const doc = parent(["public"]);
    Object.assign(doc.nodes[1].parameters, patch);
    doc.nodes[1].typeVersion = version;
    const run = graph(doc, child(), false);
    assert.equal(run.inputs.length, 1);
    assert.ok(run.links[0].codes.includes(code));
    assert.equal(run.links[0].childAnalysisKey, null);
  }
});

test("A08 inline child definitions are parsed as data and Tool ignores ExecuteWorkflow detached options", () => {
  const doc = parent(["={{ $credentials.apiKey }}"]);
  Object.assign(doc.nodes[1].parameters, {
    source: "parameter",
    workflowJson: JSON.stringify(child()),
    options: { waitForSubWorkflow: false },
    mode: "once",
  });
  const run = graph(doc, child(), false);
  assert.equal(run.links[0].source, "inline_definition");
  assert.equal(secret(bound(run)), true);
  const root = run.inputs[0];
  run.getFlow(root).output(root.context.nodeByName.get("Tool0").key, "");
  assert.equal(run.links[0].callSummary.waitsForCompletion, true);
  assert.equal(run.links[0].callSummary.returnStatus, "unresolved");
});

test("A08 shared tool records unresolved Agent call-context while preserving known input sensitivity", () => {
  const doc = parent(["={{ $credentials.apiKey }}"]);
  doc.nodes.push(
    node(
      "OtherAgent",
      ai + "agent",
      { promptType: "define", text: "Other public prompt" },
      2.2,
    ),
  );
  doc.connections.Tool0.ai_tool[0].push(edge("OtherAgent", "ai_tool"));
  const run = graph(doc);
  assert.equal(secret(bound(run)), true);
  assert.ok(
    run.links[0].callSummary.gaps.includes(
      "workflow_tool_shared_agent_context_unresolved",
    ),
  );
  assert.equal(run.inputs.length, 2);
});

test("A08 disabled Tool is not a child call or Agent return influence", () => {
  const doc = parent(["={{ $credentials.apiKey }}"]);
  doc.nodes[1].disabled = true;
  const run = graph(doc),
    root = run.inputs[0];
  assert.equal(run.links[0].status, "disabled");
  assert.equal(run.inputs.length, 1);
  assert.equal(
    secret(
      run
        .getFlow(root)
        .output(root.context.nodeByName.get("Agent").key, "output"),
    ),
    false,
  );
});

test("A08 node-scoped approval declarations stay root-only across supplied child contexts", () => {
  const run = graph(parent(["public"])),
    root = run.inputs[0],
    tool = root.context.nodeByName.get("Tool0"),
    agent = root.context.nodeByName.get("Agent");
  const scope = {
    inputSha256: root.inputSha256,
    agentNodeKey: agent.key,
    toolNodeKey: tool.key,
    operation: "subworkflow",
    callContextRef: root.analysisKey,
    logicalOperationRef: "logical-1",
    argumentRef: "private-arguments",
    subjectRef: "subject-1",
    policyRef: "policy-1",
  };
  const binding = {
    ...scope,
    id: "binding-1",
    sourceId: "synthetic",
    decision: "approved",
    issuedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-02T00:00:00.000Z",
    maxUses: 2,
    retryApproval: "same_arguments",
  };
  const attempt = {
    ...scope,
    id: "attempt-1",
    sourceId: "synthetic",
    bindingId: "binding-1",
    attemptedAt: "2026-01-01T01:00:00.000Z",
    useIndex: 1,
  };
  const evidence = parseEvidence(
    {
      ...run.evidence,
      declaredApprovalBindings: [binding],
      declaredApprovalAttempts: [attempt],
    },
    root.inputSha256,
  );
  assert.equal(evidenceForInput(root, evidence), evidence);
  assert.equal(evidence.declaredApprovalBindings.length, 1);
  assert.equal(evidence.declaredApprovalAttempts.length, 1);
  const childEvidence = evidenceForInput(run.inputs[1], evidence);
  assert.equal(childEvidence.declaredApprovalBindings, undefined);
  assert.equal(childEvidence.declaredApprovalAttempts, undefined);
  assert.deepEqual(childEvidence.aiApprovals, []);
});

const collectTools = async () => ({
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
        python: "3.11.2",
        presidio: mode === "nlp" ? "2.2.366" : null,
        spacy: mode === "nlp" ? "3.8.18" : null,
        model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
      },
    })),
  },
});
test("A08 actual assessment retains child log effects and valid existing call-summary contract", async () => {
  const run = graph(parent(["={{ $credentials.apiKey }}"]));
  const report = assessmentReportSchema.parse(
    await assessBytes(run.bytes, {
      collectTools,
      evidenceBytes: Buffer.from(JSON.stringify(run.evidence)),
    }),
  );
  assert.notEqual(report.status, "error");
  assert.equal(report.execution, "not_run");
  assert.equal(report.files.length, 2);
  assert.ok(report.subworkflows[0].callSummary.effectFindingCount > 0);
  assert.ok(
    report.files[1].extensionRules
      .flatMap((rule) => rule.findings)
      .some((finding) =>
        finding.evidence.some(
          (evidence) => evidence.code === "secret_candidate_transferred",
        ),
      ),
  );
});

test("A08 explicit public Set projection after a child log keeps return and log effects separate", () => {
  const definition = child();
  definition.nodes[1].parameters.jsCode =
    "console.log($json.payload);return items;";
  definition.nodes.push(
    node(
      "PublicReturn",
      "set",
      {
        assignments: {
          assignments: [{ name: "result", type: "string", value: "public" }],
        },
        includeOtherFields: false,
      },
      3.4,
    ),
  );
  definition.connections.Body = { main: [[edge("PublicReturn")]] };
  const run = graph(parent(["={{ $credentials.apiKey }}"]), definition),
    root = run.inputs[0],
    body = run.inputs[1].context.nodeByName.get("Body");
  assert.equal(
    run
      .getFlow(run.inputs[1])
      .inspectCodeLogs(body.key, body.parameters.jsCode)
      .arguments.some(secret),
    true,
  );
  assert.equal(
    secret(
      run
        .getFlow(root)
        .output(root.context.nodeByName.get("Agent").key, "output"),
    ),
    false,
  );
});

test("A08 supplied definition evidence cannot be borrowed by another Tool callsite and mismatched child bytes reject", async () => {
  const run = graph(parent());
  const onlyFirst = {
    ...run.evidence,
    subworkflows: run.evidence.subworkflows.slice(0, 1),
  };
  const plan = planSubworkflows(run.bytes, onlyFirst);
  assert.equal(plan.inputs.length, 2);
  assert.equal(plan.links[0].status, "definition_analyzed");
  assert.equal(plan.links[1].status, "unresolved");
  assert.ok(
    plan.links[1].codes.includes("subworkflow_definition_not_supplied"),
  );
  const bad = structuredClone(run.evidence);
  bad.subworkflows[0].inputSha256 = "a".repeat(64);
  const report = await assessBytes(run.bytes, {
    collectTools,
    evidenceBytes: Buffer.from(JSON.stringify(bad)),
  });
  assert.equal(report.status, "error");
  assert.equal(report.code, "invalid_evidence");
});

test("A08 unsupported Agent profile and disabled approval route remain explicit gaps", () => {
  const doc = parent(["={{ $credentials.apiKey }}"]);
  doc.nodes[0].typeVersion = 3.1;
  const run = graph(doc);
  bound(run);
  assert.ok(
    run.links[0].callSummary.gaps.includes(
      "workflow_tool_agent_contract_unreviewed",
    ),
  );
  const routed = parent(["public"]);
  routed.nodes.push({
    ...node("Barrier", ai + "chatHitlTool", {}, 1.3),
    disabled: true,
  });
  routed.connections.Tool0.ai_tool = [[edge("Barrier", "ai_tool")]];
  routed.connections.Barrier = { ai_tool: [[edge("Agent", "ai_tool")]] };
  const route = graph(routed);
  bound(route);
  assert.ok(
    route.links[0].callSummary.gaps.includes(
      "workflow_tool_typed_route_unreviewed",
    ),
  );
});

test("A08 actual assessment keeps public and formal model inputs distinct from known secret transfers", async () => {
  for (const value of ["public", "={{ $fromAI('payload') }}"]) {
    const run = graph(parent([value]));
    const report = assessmentReportSchema.parse(
      await assessBytes(run.bytes, {
        collectTools,
        evidenceBytes: Buffer.from(JSON.stringify(run.evidence)),
      }),
    );
    assert.notEqual(report.status, "error");
    assert.equal(report.files.length, 2);
    assert.equal(
      report.files[1].extensionRules
        .flatMap((rule) => rule.findings)
        .some((f) =>
          f.evidence.some((e) => e.code === "secret_candidate_transferred"),
        ),
      false,
    );
    assert.equal(report.execution, "not_run");
  }
});

test("R80 mapped overflow keeps late credentials and missing projections structurally incomplete", () => {
  for (const count of [129, 257, 4097]) {
    const doc = parent(["public"]);
    doc.nodes[1].parameters.workflowInputs.value = Object.fromEntries([
      ...Array.from({ length: count - 1 }, (_, i) => ["public" + i, "public"]),
      ["payload", "={{ $credentials.apiKey }}"],
    ]);
    const run = graph(doc),
      value = bound(run);
    assert.equal(secret(value), true);
    assert.notEqual(value.status, "resolved");
    assert.equal(value.guards.length, 0);
    assert.ok(
      run.links[0].callSummary.gaps.includes("subworkflow_binding_limit"),
    );
  }
  const publicDoc = parent(["public"]);
  publicDoc.nodes[1].parameters.workflowInputs.value = Object.fromEntries(
    Array.from({ length: 129 }, (_, i) => ["public" + i, "public"]),
  );
  const value = bound(graph(publicDoc));
  assert.equal(secret(value), false);
  assert.notEqual(value.status, "resolved");
});

test("R80 trigger-schema overflow preserves requested known origins without asserting missing tail fields absent", () => {
  const definition = child();
  definition.nodes[0].parameters.workflowInputs.values = [
    ...Array.from({ length: 128 }, (_, i) => ({
      name: "public" + i,
      type: "any",
    })),
    { name: "payload", type: "any" },
  ];
  const run = graph(parent(["={{ $credentials.apiKey }}"]), definition),
    value = bound(run);
  assert.equal(secret(value), true);
  assert.notEqual(value.status, "resolved");
  assert.equal(value.guards.length, 0);
  assert.ok(
    run.links[0].callSummary.gaps.includes("subworkflow_binding_limit"),
  );
  const projected = run
    .getFlow(run.inputs[1])
    .output(run.inputs[1].context.nodeByName.get("Trigger").key, "");
  assert.equal(projected.fieldsComplete, false);
});

test("R81 removed mapped credentials are absent from whole-object child provenance, including overflow", () => {
  for (const overflow of [false, true]) {
    const doc = parent(["={{ $credentials.apiKey }}"]);
    if (overflow)
      doc.nodes[1].parameters.workflowInputs.value = {
        ...Object.fromEntries(
          Array.from({ length: 128 }, (_, i) => ["public" + i, "public"]),
        ),
        payload: "={{ $credentials.apiKey }}",
      };
    doc.nodes[1].parameters.workflowInputs.schema[0].removed = true;
    const definition = child();
    definition.nodes[0].parameters = { inputSource: "passthrough" };
    definition.nodes[1].parameters.jsCode = "console.log($json);return items;";
    const run = graph(doc, definition),
      input = run.inputs[1],
      trigger = input.context.nodeByName.get("Trigger"),
      body = input.context.nodeByName.get("Body");
    assert.equal(secret(run.getFlow(input).output(trigger.key, "")), false);
    assert.equal(
      run
        .getFlow(input)
        .inspectCodeLogs(body.key, body.parameters.jsCode)
        .arguments.some(secret),
      false,
    );
  }
  const retained = graph(parent(["={{ $credentials.apiKey }}"]));
  assert.equal(secret(bound(retained)), true);
});

test("R82 unresolved child Tool and Agent returns keep active known arguments without borrowing hidden/removed/public values", () => {
  for (const mode of ["missing", "dynamic", "cycle", "limit"]) {
    const doc = parent(
      mode === "limit"
        ? [...Array(8).fill("public"), "={{ $credentials.apiKey }}"]
        : ["={{ $credentials.apiKey }}"],
    );
    if (mode === "dynamic")
      doc.nodes[1].parameters.workflowId = { value: "={{ $json.child }}" };
    if (mode === "limit")
      for (const tool of doc.nodes.slice(1))
        Object.assign(tool.parameters, {
          source: "parameter",
          workflowJson: JSON.stringify(child()),
        });
    const run = graph(doc, mode === "cycle" ? doc : child(), mode === "cycle");
    const root = run.inputs[0],
      flow = run.getFlow(root),
      tool = root.context.nodeByName.get(mode === "limit" ? "Tool8" : "Tool0");
    const value = flow.output(tool.key, "");
    assert.equal(secret(value), true, mode);
    assert.notEqual(value.status, "resolved");
    assert.equal(value.guards.length, 0);
    assert.ok(
      value.diagnosticCodes.includes("workflow_tool_child_output_unresolved"),
    );
    assert.equal(
      secret(flow.output(root.context.nodeByName.get("Agent").key, "output")),
      true,
      mode,
    );
  }
  for (const mode of ["inactive", "removed", "public"]) {
    const doc = parent([
      mode === "public" ? "public" : "={{ $credentials.apiKey }}",
    ]);
    if (mode === "inactive") doc.nodes[1].parameters.workflowInputs.schema = [];
    if (mode === "removed")
      doc.nodes[1].parameters.workflowInputs.schema[0].removed = true;
    const run = graph(doc, child(), false),
      root = run.inputs[0],
      flow = run.getFlow(root);
    assert.equal(
      secret(flow.output(root.context.nodeByName.get("Tool0").key, "")),
      false,
      mode,
    );
    assert.equal(
      secret(flow.output(root.context.nodeByName.get("Agent").key, "output")),
      false,
      mode,
    );
  }
});

function manyTerminalChild(count, privateIndex) {
  const trigger = node(
    "Trigger",
    "executeWorkflowTrigger",
    { inputSource: "passthrough" },
    1.1,
  );
  const outputs = Array.from({ length: count }, (_, i) =>
    node(
      "Return" + i,
      "set",
      {
        assignments: {
          assignments: [
            {
              name: "result",
              type: "string",
              value:
                i === privateIndex ? "={{ $credentials.apiKey }}" : "public",
            },
          ],
        },
        includeOtherFields: false,
      },
      3.4,
    ),
  );
  return {
    nodes: [trigger, ...outputs],
    connections: { Trigger: { main: [outputs.map((n) => edge(n.name))] } },
  };
}

test("R87 return tails beyond64 retain credential origin with no complete shape or guard", () => {
  for (const count of [65, 127])
    for (const kind of ["workflowTool", "executeWorkflow"]) {
      const definition = manyTerminalChild(count, count - 1),
        doc = parent(["public"]);
      if (kind === "executeWorkflow")
        Object.assign(doc.nodes[1], {
          type: "n8n-nodes-base.executeWorkflow",
          typeVersion: 1.4,
          parameters: {
            source: "parameter",
            workflowJson: JSON.stringify(definition),
          },
        });
      const run = graph(doc, definition, kind === "workflowTool"),
        root = run.inputs[0],
        value = run
          .getFlow(root)
          .output(root.context.nodeByName.get("Tool0").key, "");
      assert.equal(secret(value), true, kind + "/" + count);
      assert.ok(
        value.origins.some(
          (origin) =>
            origin.kind === "credential" &&
            origin.contextId === run.inputs[1].analysisKey,
        ),
      );
      assert.notEqual(value.status, "resolved");
      assert.equal(value.fieldsComplete, false);
      assert.equal(value.guards.length, 0);
      assert.ok(
        run.links[0].callSummary.gaps.includes("subworkflow_terminal_limit"),
      );
      if (kind === "executeWorkflow") {
        const selected = run
          .getFlow(root)
          .output(root.context.nodeByName.get("Tool0").key, "result");
        assert.equal(secret(selected), true);
        assert.equal(selected.guards.length, 0);
        assert.notEqual(selected.status, "resolved");
      }
      if (kind === "workflowTool")
        assert.equal(
          secret(
            run
              .getFlow(root)
              .output(root.context.nodeByName.get("Agent").key, "output"),
          ),
          true,
        );
    }
  for (const count of [64, 65]) {
    const run = graph(parent(["public"]), manyTerminalChild(count, -1)),
      root = run.inputs[0],
      value = run
        .getFlow(root)
        .output(root.context.nodeByName.get("Tool0").key, "");
    assert.equal(secret(value), false);
    assert.equal(
      run.links[0].callSummary.gaps.includes("subworkflow_terminal_limit"),
      count > 64,
    );
  }
});

test("R88 unrelated disabled and unsupported tools cannot consume the eligible Workflow Tool prefix", () => {
  for (const type of ["other", "disabled", "unsupported"]) {
    const doc = parent(["={{ $credentials.apiKey }}"]);
    const distractors = Array.from({ length: 64 }, (_, i) =>
      type === "other"
        ? node(
            "Other" + i,
            "httpRequestTool",
            { url: "https://example.invalid" },
            4.2,
          )
        : {
            ...node(
              "Other" + i,
              ai + "toolWorkflow",
              {
                workflowInputs: {
                  schema: [{ displayName: "payload" }],
                  value: { payload: "public" },
                },
              },
              type === "unsupported" ? 99 : 2.2,
            ),
            ...(type === "disabled" ? { disabled: true } : {}),
          },
    );
    doc.nodes.splice(1, 0, ...distractors);
    doc.connections = Object.fromEntries([
      ...distractors.map((n) => [
        n.name,
        { ai_tool: [[edge("Agent", "ai_tool")]] },
      ]),
      ...Object.entries(doc.connections),
    ]);
    const run = graph(doc, child(), false),
      root = run.inputs[0],
      flow = run.getFlow(root),
      value = flow.output(root.context.nodeByName.get("Agent").key, "output");
    assert.equal(secret(value), true, type);
    assert.ok(value.origins.some((origin) => origin.kind === "credential"));
    assert.equal(value.guards.length, 0);
    assert.equal(
      value.diagnosticCodes.includes("workflow_tool_influence_limit"),
      false,
      type,
    );
  }
});

test("R88 eligible tool overflow preserves tail credentials and public or inactive controls remain nonsecret", () => {
  for (const count of [65, 127])
    for (const control of ["private", "public", "inactive"]) {
      const values = [
        ...Array(count - 1).fill("public"),
        control === "public" ? "public" : "={{ $credentials.apiKey }}",
      ];
      const doc = parent(values);
      if (control === "inactive")
        doc.nodes.at(-1).parameters.workflowInputs.schema = [];
      const run = graph(doc, child(), false),
        root = run.inputs[0],
        value = run
          .getFlow(root)
          .output(root.context.nodeByName.get("Agent").key, "output");
      assert.equal(secret(value), control === "private", control + "/" + count);
      if (control === "private")
        assert.ok(
          value.origins.some(
            (origin) =>
              origin.kind === "credential" &&
              origin.nodeKey ===
                root.context.nodeByName.get("Tool" + (count - 1)).key,
          ),
        );
      assert.ok(
        value.diagnosticCodes.includes("workflow_tool_influence_limit"),
      );
      assert.notEqual(value.status, "resolved");
      assert.equal(value.fieldsComplete, false);
      assert.equal(value.guards.length, 0);
    }
});
for (const kind of ["executeWorkflow", "workflowTool", "agent"]) {
  test(
    "R97 disabled child terminal retains upstream credential for " +
      kind +
      " without shape or Guard proof",
    () => {
      for (const disabled of [false, true])
        for (const sensitive of [true, false]) {
          const definition = manyTerminalChild(1, sensitive ? 0 : -1);
          definition.nodes.push({ ...node("DisabledEnd", "noOp"), disabled });
          definition.connections.Return0 = { main: [[edge("DisabledEnd")]] };
          const doc = parent(["public"]);
          if (kind === "executeWorkflow")
            Object.assign(doc.nodes[1], {
              type: "n8n-nodes-base.executeWorkflow",
              typeVersion: 1.4,
              parameters: {
                source: "parameter",
                workflowJson: JSON.stringify(definition),
              },
            });
          const run = graph(doc, definition, kind !== "executeWorkflow"),
            root = run.inputs[0],
            flow = run.getFlow(root),
            child = run.inputs[1];
          const value = flow.output(
            root.context.nodeByName.get(kind === "agent" ? "Agent" : "Tool0")
              .key,
            kind === "agent" ? "output" : "",
          );
          assert.equal(
            secret(value),
            sensitive,
            kind + "/disabled=" + disabled + "/secret=" + sensitive,
          );
          assert.equal(value.guards.length, 0);
          if (sensitive)
            assert.ok(
              value.origins.some(
                (origin) =>
                  origin.kind === "credential" &&
                  origin.nodeKey ===
                    child.context.nodeByName.get("Return0").key &&
                  origin.contextId === child.analysisKey &&
                  origin.fieldPath === "/credentials/apiKey",
              ),
            );
          if (disabled) {
            assert.notEqual(value.status, "resolved");
            assert.equal(value.fieldsComplete, false);
            assert.ok(
              value.diagnosticCodes.includes(
                "node_execution_semantics_unresolved",
              ),
            );
            assert.ok(
              run.links[0].callSummary.gaps.includes(
                "subworkflow_terminal_semantics_unresolved",
              ),
            );
            assert.notEqual(run.links[0].callSummary.returnStatus, "connected");
            const projected = flow.output(
              root.context.nodeByName.get(kind === "agent" ? "Agent" : "Tool0")
                .key,
              kind === "agent" ? "output.result" : "result",
            );
            assert.equal(secret(projected), sensitive);
            assert.equal(projected.guards.length, 0);
            assert.notEqual(projected.status, "resolved");
          }
        }
    },
  );
}
test("R97 disabled terminal's inactive assignment cannot invent credential from public upstream", () => {
  const definition = manyTerminalChild(1, -1);
  definition.nodes.push({
    ...node(
      "DisabledEnd",
      "set",
      {
        assignments: {
          assignments: [
            {
              name: "result",
              type: "string",
              value: "={{ $credentials.inactiveSecret }}",
            },
          ],
        },
        includeOtherFields: false,
      },
      3.4,
    ),
    disabled: true,
  });
  definition.connections.Return0 = { main: [[edge("DisabledEnd")]] };
  const run = graph(parent(["public"]), definition),
    root = run.inputs[0];
  for (const name of ["Tool0", "Agent"]) {
    const value = run
      .getFlow(root)
      .output(
        root.context.nodeByName.get(name).key,
        name === "Agent" ? "output" : "",
      );
    assert.equal(secret(value), false);
    assert.equal(value.guards.length, 0);
    assert.notEqual(value.status, "resolved");
  }
});
test("R97 actual static assessment retains returned child credential at parent logs with public negative controls", async () => {
  for (const kind of ["executeWorkflow", "agent"])
    for (const sensitive of [true, false]) {
      const definition = manyTerminalChild(1, sensitive ? 0 : -1);
      definition.nodes.push({ ...node("DisabledEnd", "noOp"), disabled: true });
      definition.connections.Return0 = { main: [[edge("DisabledEnd")]] };
      const doc = parent(["public"]);
      if (kind === "executeWorkflow")
        Object.assign(doc.nodes[1], {
          type: "n8n-nodes-base.executeWorkflow",
          typeVersion: 1.4,
          parameters: {
            source: "parameter",
            workflowJson: JSON.stringify(definition),
          },
        });
      doc.nodes.push(
        node(
          "ParentLog",
          "code",
          {
            jsCode:
              kind === "agent"
                ? "console.log($json.output);return [{json:{ok:true}}];"
                : "console.log($json.result);return [{json:{ok:true}}];",
          },
          2,
        ),
      );
      doc.connections[kind === "agent" ? "Agent" : "Tool0"] = {
        ...(doc.connections[kind === "agent" ? "Agent" : "Tool0"] ?? {}),
        main: [[edge("ParentLog")]],
      };
      const run = graph(doc, definition, kind !== "executeWorkflow");
      const report = assessmentReportSchema.parse(
        await assessBytes(run.bytes, {
          collectTools,
          evidenceBytes: Buffer.from(JSON.stringify(run.evidence)),
        }),
      );
      assert.notEqual(report.status, "error");
      assert.equal(report.execution, "not_run");
      const rootFindings = report.files[0].extensionRules.flatMap(
        (rule) => rule.findings,
      );
      const transfers = rootFindings.filter(
        (finding) =>
          finding.location.pointer === "/nodes/2/parameters/jsCode" &&
          finding.evidence.some(
            (evidence) => evidence.code === "secret_candidate_transferred",
          ),
      );
      assert.equal(
        transfers.length > 0,
        sensitive,
        kind + "/secret=" + sensitive,
      );
    }
});
