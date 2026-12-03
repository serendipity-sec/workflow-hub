import assert from "node:assert/strict";
import test from "node:test";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { createHash } from "node:crypto";
import {
  parseEvidence,
  assessmentEvidenceSchema,
} from "../dist/assessment/assessment-evidence.js";
import { compareDeclaredApproval } from "../dist/workflow/approval-binding.js";
import { analyzeToolEffects } from "../dist/rules/execution-effects.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
import { assessBytes } from "../dist/assessment/assessment-engine.js";

function approvalFixture(transform = (value) => value) {
  const ai = "@n8n/n8n-nodes-langchain.";
  const bytes = Buffer.from(
    JSON.stringify(
      transform({
        nodes: [
          {
            id: "tool",
            name: "Tool",
            type: "n8n-nodes-base.httpRequestTool",
            typeVersion: 4.2,
            parameters: { url: "https://example.test", method: "POST" },
          },
          {
            id: "approval",
            name: "Approval",
            type: ai + "chatHitlTool",
            typeVersion: 1.3,
            parameters: {},
          },
          {
            id: "agent",
            name: "Agent",
            type: ai + "agent",
            typeVersion: 3.1,
            parameters: {},
          },
        ],
        connections: {
          Tool: {
            ai_tool: [[{ node: "Approval", type: "ai_tool", index: 0 }]],
          },
          Approval: {
            ai_tool: [[{ node: "Agent", type: "ai_tool", index: 0 }]],
          },
        },
      }),
    ),
  );
  const context = createContext(bytes),
    inputSha256 = createHash("sha256").update(bytes).digest("hex");
  const actual = {
    inputSha256,
    callContextRef: createHash("sha256")
      .update(`root:${inputSha256}`)
      .digest("hex"),
    agentNodeKey: context.nodeByName.get("Agent").key,
    toolNodeKey: context.nodeByName.get("Tool").key,
    operation: "POST",
  };
  const scope = {
    ...actual,
    logicalOperationRef: "logical-1",
    argumentRef: "argument-private-ref",
    subjectRef: "subject-private-ref",
    policyRef: "policy-1",
  };
  const binding = {
    id: "binding-1",
    sourceId: "declared",
    ...scope,
    decision: "approved",
    issuedAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-02T00:00:00.000Z",
    maxUses: 2,
    retryApproval: "same_arguments",
  };
  const attempt = {
    id: "attempt-1",
    sourceId: "declared",
    bindingId: binding.id,
    ...scope,
    attemptedAt: "2026-01-01T01:00:00.000Z",
    useIndex: 1,
  };
  const raw = {
    schemaVersion: "1.2.0",
    inputSha256,
    sources: [
      {
        id: "declared",
        kind: "declaration",
        method: "user_declaration",
        recordedAt: "2026-01-01T00:00:00.000Z",
      },
    ],
    declaredApprovalBindings: [binding],
    declaredApprovalAttempts: [attempt],
    effectPolicies: [
      {
        nodeKey: actual.toolNodeKey,
        sourceId: "declared",
        requireApproval: true,
      },
    ],
  };
  const inspect = (value = raw, metadata = actual) =>
    ruleResultSchema.parse(
      analyzeToolEffects(
        context,
        buildValueFlow(context),
        parseEvidence(value, inputSha256),
        metadata,
      )[0],
    );
  return { raw, binding, attempt, actual, inspect, inputSha256, bytes };
}
test("A04 actual assessment adapter binds evidence to current file and static call context", async () => {
  const { raw, bytes } = approvalFixture();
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
          python: "3.12.10",
          presidio: mode === "nlp" ? "2.2.366" : null,
          spacy: mode === "nlp" ? "3.8.18" : null,
          model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
        },
      })),
    },
  });
  for (const changedContext of [false, true]) {
    const supplied = structuredClone(raw);
    if (changedContext) {
      supplied.declaredApprovalBindings[0].callContextRef = "foreign-context";
      supplied.declaredApprovalAttempts[0].callContextRef = "foreign-context";
    }
    const report = await assessBytes(bytes, {
      collectTools,
      evidenceBytes: Buffer.from(JSON.stringify(supplied)),
    });
    assert.notEqual(report.status, "error", JSON.stringify(report));
    const result = report.files[0].extensionRules.find(
      (rule) => rule.ruleId === "N8N_TOOL_EFFECT_ARGUMENTS",
    );
    assert.equal(
      evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
      !changedContext,
    );
    assert.equal(
      evidenceCodes(result).includes(
        "required_tool_declared_approval_binding_mismatch_candidate",
      ),
      changedContext,
    );
    assert.ok(
      result.diagnostics.some(
        (value) =>
          value.code === "approval_runtime_arguments_and_call_unverified",
      ),
    );
    assert.equal(
      JSON.stringify(report).includes("argument-private-ref"),
      false,
    );
  }
});
const evidenceCodes = (result) =>
  result.findings.flatMap((finding) =>
    finding.evidence.map((value) => value.code),
  );

test("PR71 minor: an unsupported intermediate route cannot declare approval binding coherence", () => {
  for (const [type, supported] of [
    ["n8n-nodes-base.wait", false],
    ["@n8n/n8n-nodes-langchain.chatHitlTool", true],
  ]) {
    const fixture = approvalFixture((document) => {
      document.nodes[1].type = type;
      return document;
    });
    const result = fixture.inspect();
    assert.equal(
      evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
      supported,
    );
    if (!supported)
      assert.ok(
        result.diagnostics.some(
          (d) =>
            d.code === "approval_route_profile_unresolved" ||
            d.code === "approval_barrier_profile_unresolved",
        ),
      );
  }
});
test("A04 same opaque binding is declared coherence with runtime subject and arguments unverified", () => {
  const { inspect } = approvalFixture(),
    result = inspect();
  assert.ok(
    evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
  );
  assert.ok(
    evidenceCodes(result).includes(
      "opaque_argument_reference_equality_declared_only",
    ),
  );
  for (const code of [
    "approval_subject_and_runtime_enforcement_unverified",
    "approval_runtime_arguments_and_call_unverified",
    "approval_current_freshness_revocation_and_use_count_unverified",
  ])
    assert.ok(result.diagnostics.some((value) => value.code === code));
  assert.equal(
    result.findings.some((value) => value.claim === "supported_path"),
    false,
  );
  assert.equal(JSON.stringify(result).includes("argument-private-ref"), false);
  assert.equal(JSON.stringify(result).includes("subject-private-ref"), false);
});
test("A04 an attempt for a shared tool's first agent is not replayed against its second agent", () => {
  const { inspect, raw, attempt } = approvalFixture((document) => {
    document.nodes.push({
      ...document.nodes[2],
      id: "agent-other",
      name: "AgentOther",
    });
    document.connections.Approval.ai_tool[0].push({
      node: "AgentOther",
      type: "ai_tool",
      index: 0,
    });
    return document;
  });
  const result = inspect();
  assert.ok(
    evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
  );
  assert.equal(
    evidenceCodes(result).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
    false,
  );
  raw.declaredApprovalAttempts = [
    {
      ...attempt,
      agentNodeKey: createHash("sha256").update("agent-other").digest("hex"),
    },
  ];
  const changed = inspect(raw);
  assert.equal(
    evidenceCodes(changed).includes("tool_approval_declared_binding_matches"),
    false,
  );
  assert.ok(
    evidenceCodes(changed).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
  );
});
test("A04 a changed supported tool route cannot borrow the first tool's binding", () => {
  const { inspect, raw, attempt, actual } = approvalFixture((document) => {
    document.nodes.push({
      ...document.nodes[0],
      id: "tool-other",
      name: "ToolOther",
    });
    document.connections.ToolOther = {
      ai_tool: [[{ node: "Approval", type: "ai_tool", index: 0 }]],
    };
    return document;
  });
  const otherKey = createHash("sha256").update("tool-other").digest("hex");
  raw.effectPolicies.push({ ...raw.effectPolicies[0], nodeKey: otherKey });
  raw.declaredApprovalAttempts = [{ ...attempt, toolNodeKey: otherKey }];
  const result = inspect(raw);
  assert.equal(
    evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
    false,
  );
  assert.ok(
    result.findings.some(
      (value) =>
        value.location.nodeKey === otherKey &&
        value.evidence.some(
          (e) =>
            e.code ===
            "required_tool_declared_approval_binding_mismatch_candidate",
        ),
    ),
  );
  assert.equal(
    result.findings.some(
      (value) =>
        value.location.nodeKey === actual.toolNodeKey &&
        value.evidence.some(
          (e) =>
            e.code ===
            "required_tool_declared_approval_binding_mismatch_candidate",
        ),
    ),
    false,
  );
});
test("A04 unsupported agent/tool versions cannot produce a matching scope conclusion", () => {
  for (const index of [0, 2]) {
    const { inspect } = approvalFixture((document) => {
      document.nodes[index].typeVersion = 999;
      return document;
    });
    const result = inspect();
    assert.equal(
      evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
      false,
    );
    assert.ok(
      result.diagnostics.some(
        (value) =>
          value.code === "declared_approval_actual_route_semantics_unresolved",
      ),
    );
  }
});
test("A04 changed argument/tool/agent/operation/subject/workflow/context/logical-policy scope cannot borrow a binding", () => {
  for (const [field, value] of Object.entries({
    argumentRef: "changed",
    operation: "GET",
    subjectRef: "changed",
    inputSha256: "f".repeat(64),
    callContextRef: "changed",
    logicalOperationRef: "changed",
    policyRef: "changed",
  })) {
    const { raw, attempt, inspect } = approvalFixture();
    raw.declaredApprovalAttempts = [{ ...attempt, [field]: value }];
    const result = inspect(raw);
    assert.equal(
      evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
      false,
      field,
    );
    assert.ok(
      evidenceCodes(result).includes(
        "required_tool_declared_approval_binding_mismatch_candidate",
      ),
      field,
    );
    assert.ok(
      result.diagnostics.some(
        (value) =>
          value.code.startsWith("declared_approval_") &&
          value.code.endsWith("mismatch"),
      ),
      field,
    );
  }
});
test("A04 changed binding tool/agent mismatches the attempt's actual route; absent attempt routes remain gaps", () => {
  for (const field of ["toolNodeKey", "agentNodeKey"]) {
    const { raw, binding, attempt, inspect } = approvalFixture();
    raw.declaredApprovalBindings = [{ ...binding, [field]: "f".repeat(64) }];
    const mismatch = inspect(raw);
    assert.ok(
      evidenceCodes(mismatch).includes(
        "required_tool_declared_approval_binding_mismatch_candidate",
      ),
    );
    raw.declaredApprovalBindings = [binding];
    raw.declaredApprovalAttempts = [{ ...attempt, [field]: "f".repeat(64) }];
    const unresolved = inspect(raw);
    assert.equal(
      evidenceCodes(unresolved).includes(
        "required_tool_declared_approval_binding_mismatch_candidate",
      ),
      false,
    );
    assert.equal(
      evidenceCodes(unresolved).includes(
        "tool_approval_declared_binding_matches",
      ),
      false,
    );
    assert.ok(
      unresolved.diagnostics.some(
        (value) => value.code === "declared_approval_attempt_route_unresolved",
      ),
    );
  }
});
test("A04 matching declarations still check actual typed route/hash/context and missing subject", () => {
  const { binding, attempt, actual } = approvalFixture();
  for (const field of [
    "agentNodeKey",
    "toolNodeKey",
    "inputSha256",
    "callContextRef",
    "operation",
  ])
    assert.equal(
      compareDeclaredApproval(binding, attempt, {
        ...actual,
        [field]: field === "operation" ? "GET" : "different",
      }).status,
      "mismatch",
      field,
    );
  assert.equal(
    compareDeclaredApproval(binding, attempt, {
      ...actual,
      operation: "unknown",
    }).status,
    "unresolved",
  );
  const missing = compareDeclaredApproval(
    { ...binding, subjectRef: undefined },
    { ...attempt, subjectRef: undefined },
    actual,
  );
  assert.equal(missing.status, "unresolved");
  assert.ok(missing.reasonCodes.includes("declared_approval_subject_unbound"));
  assert.equal(
    compareDeclaredApproval(binding, attempt, {
      agentNodeKey: actual.agentNodeKey,
      toolNodeKey: actual.toolNodeKey,
      operation: actual.operation,
    }).status,
    "unresolved",
  );
});
test("A04 mismatch without a required policy stays a diagnostic rather than a policy violation", () => {
  const { raw, attempt, inspect } = approvalFixture();
  raw.effectPolicies = [];
  raw.declaredApprovalAttempts = [{ ...attempt, argumentRef: "changed" }];
  const result = inspect(raw);
  assert.equal(
    evidenceCodes(result).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
    false,
  );
  assert.ok(
    result.diagnostics.some(
      (value) => value.code === "declared_approval_argument_ref_mismatch",
    ),
  );
});
test("E06 declarative validity, denial, retry policy and use limits are compared separately", () => {
  const { binding, attempt, actual } = approvalFixture();
  assert.equal(
    compareDeclaredApproval(binding, { ...attempt, useIndex: 2 }, actual)
      .status,
    "matches",
  );
  for (const [b, a, reason] of [
    [
      binding,
      { ...attempt, useIndex: 3 },
      "declared_approval_use_limit_exceeded",
    ],
    [
      { ...binding, retryApproval: "every_attempt" },
      { ...attempt, useIndex: 2 },
      "declared_approval_retry_requires_new_binding",
    ],
    [
      binding,
      { ...attempt, attemptedAt: binding.expiresAt },
      "declared_approval_expired",
    ],
    [
      binding,
      { ...attempt, attemptedAt: "2025-12-31T23:59:59.000Z" },
      "declared_approval_not_yet_valid",
    ],
    [{ ...binding, decision: "denied" }, attempt, "declared_approval_denied"],
  ]) {
    const result = compareDeclaredApproval(b, a, actual);
    assert.equal(result.status, "mismatch");
    assert.ok(result.reasonCodes.includes(reason));
    assert.equal(result.evidenceLevel, "declared");
  }
});
test("E06 binding cannot weaken the per-tool declared retry policy", () => {
  const { raw, attempt, inspect } = approvalFixture();
  raw.effectPolicies[0].retryApproval = "every_attempt";
  raw.declaredApprovalAttempts = [{ ...attempt, useIndex: 2 }];
  const result = inspect(raw);
  assert.equal(
    evidenceCodes(result).includes("tool_approval_declared_binding_matches"),
    false,
  );
  assert.ok(
    result.diagnostics.some(
      (value) => value.code === "declared_approval_retry_policy_mismatch",
    ),
  );
  assert.ok(
    evidenceCodes(result).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
  );
});
test("R83 a fresh every-attempt binding satisfies a reuse-permitting tool policy", () => {
  const { raw, binding, attempt, inspect } = approvalFixture();
  raw.effectPolicies[0].retryApproval = "same_arguments";
  raw.declaredApprovalBindings = [
    { ...binding, retryApproval: "every_attempt" },
  ];
  const fresh = inspect(raw);
  assert.ok(
    evidenceCodes(fresh).includes("tool_approval_declared_binding_matches"),
  );
  assert.equal(
    evidenceCodes(fresh).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
    false,
  );
  raw.declaredApprovalAttempts = [{ ...attempt, useIndex: 2 }];
  assert.ok(
    evidenceCodes(inspect(raw)).includes(
      "required_tool_declared_approval_binding_mismatch_candidate",
    ),
  );
});
test("A04 evidence1.2 strict bounded refs and provenance coexist with legacy1.0/1.1 decoding", () => {
  const { raw, inputSha256, binding, attempt } = approvalFixture();
  for (const version of ["1.0.0", "1.1.0"]) {
    const old = { schemaVersion: version, inputSha256, sources: raw.sources };
    assert.equal(parseEvidence(old, inputSha256).schemaVersion, version);
    assert.equal(
      assessmentEvidenceSchema.safeParse({ ...raw, schemaVersion: version })
        .success,
      false,
    );
  }
  for (const change of [
    { declaredApprovalBindings: [{ ...binding, verified: true }] },
    { declaredApprovalBindings: Array(65).fill(binding) },
    { declaredApprovalBindings: [binding, binding] },
    { declaredApprovalBindings: [{ ...binding, expiresAt: binding.issuedAt }] },
    { declaredApprovalAttempts: [{ ...attempt, sourceId: "missing" }] },
    { declaredApprovalBindings: [{ ...binding, sourceId: "missing" }] },
    { declaredApprovalAttempts: [{ ...attempt, bindingId: "missing" }] },
    { declaredApprovalAttempts: [attempt, { ...attempt, id: "attempt-2" }] },
    {
      declaredApprovalAttempts: [
        attempt,
        {
          ...attempt,
          id: "attempt-2",
          useIndex: 2,
          attemptedAt: "2026-01-01T00:30:00.000Z",
        },
      ],
    },
  ])
    assert.throws(() => parseEvidence({ ...raw, ...change }, inputSha256));
  assert.throws(() => parseEvidence(raw, "f".repeat(64)));
  assert.equal(parseEvidence(raw, inputSha256).schemaVersion, "1.2.0");
});

function code(source) {
  const c = createContext(
    Buffer.from(
      JSON.stringify({
        nodes: [
          {
            id: "Input",
            name: "Input",
            type: "n8n-nodes-base.webhook",
            typeVersion: 2.1,
            parameters: {},
          },
          {
            id: "Code",
            name: "Code",
            type: "n8n-nodes-base.code",
            typeVersion: 2,
            parameters: { jsCode: source },
          },
        ],
        connections: {
          Input: { main: [[{ node: "Code", type: "main", index: 0 }]] },
        },
      }),
    ),
  );
  return buildValueFlow(c).inspectCodeLogs(
    c.nodeByName.get("Code").key,
    source,
  );
}
const sensitive = (value) =>
  value.sensitivityClasses.includes("secret_candidate");
function candidateWithGap(source, gap) {
  const result = code(source);
  assert.ok(
    result.arguments.some(
      (value) =>
        sensitive(value) &&
        value.origins.some(
          (origin) =>
            origin.kind === "webhook" && origin.fieldPath === "/body/password",
        ),
    ),
  );
  assert.ok(result.diagnostics.includes(gap), result.diagnostics.join(","));
  assert.ok(result.arguments.length <= 128);
  const normal = code(source.replaceAll("$json.body.password", "'public'"));
  assert.equal(normal.arguments.some(sensitive), false);
  assert.ok(normal.diagnostics.includes(gap));
}
test("C01 custom iterator spread preserves known data with an explicit effect gap", () => {
  candidateWithGap(
    "const iterable={p:$json.body.password,[Symbol.iterator](){return [][Symbol.iterator]()}};console.log(...iterable)",
    "code_log_iterator_effect_unresolved",
  );
  const dormant = code(
    "const iterable={[Symbol.iterator](){console.log($json.body.password);return [][Symbol.iterator]()}};console.log('public')",
  );
  assert.equal(dormant.arguments.some(sensitive), false);
  const supported = code("console.log(...['public',$json.body.password])");
  assert.ok(supported.arguments.some(sensitive));
  assert.equal(
    supported.diagnostics.includes("code_log_iterator_effect_unresolved"),
    false,
  );
});
test("C01 for-of retains RHS candidates without claiming custom iterator execution", () => {
  candidateWithGap(
    "const iterable={p:$json.body.password,[Symbol.iterator](){return [][Symbol.iterator]()}};for(const x of iterable){console.log(x)}",
    "code_log_iterator_effect_unresolved",
  );
});
test("C06 Proxy and prototype effects remain unsupported with known target origins", () => {
  candidateWithGap(
    "const p=new Proxy({p:$json.body.password},{get(t,k){return t[k]}});console.log(p.p)",
    "code_log_proxy_effect_unresolved",
  );
  candidateWithGap(
    "const p=Object.create({p:$json.body.password});console.log(p.p)",
    "code_log_prototype_effect_unresolved",
  );
  assert.equal(
    code(
      "const handler={get(){console.log($json.body.password);return 'public'}};console.log('public')",
    ).arguments.some(sensitive),
    false,
  );
});
test("C06 dynamic ordinary and accessor reads keep candidates and explicit uncertainty", () => {
  candidateWithGap(
    "const o={p:$json.body.password};console.log(o[$json.body.key])",
    "code_log_dynamic_property_unresolved",
  );
  candidateWithGap(
    "const o={get p(){return $json.body.password}};console.log(o[$json.body.key])",
    "code_log_dynamic_accessor_unresolved",
  );
  const exact = code("const o={p:'public'};console.log(o.p)");
  assert.equal(exact.arguments.some(sensitive), false);
  assert.equal(
    exact.diagnostics.includes("code_log_dynamic_property_unresolved"),
    false,
  );
});
