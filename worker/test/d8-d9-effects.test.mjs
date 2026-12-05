import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import {
  analyzeToolEffects,
  analyzeExecutionEffects,
} from "../dist/rules/execution-effects.js";
import {
  buildExecutionEffectGraph,
  containsFromAi,
  attemptVaryingKey,
} from "../dist/workflow/execution-effects.js";
import { ruleResultSchema } from "../dist/contracts/static-contract.js";
import {
  parseEvidence,
  assessmentEvidenceSchema,
} from "../dist/assessment/assessment-evidence.js";

const ai = "@n8n/n8n-nodes-langchain.";
const node = (name, type, parameters = {}, extra = {}) => ({
  id: name,
  name,
  type,
  typeVersion: 4.2,
  parameters,
  ...extra,
});
const edge = (to, type = "main", index = 0) => ({ node: to, type, index });
const make = (nodes, connections = {}) =>
  createContext(Buffer.from(JSON.stringify({ nodes, connections })));
const codes = (r) => r.findings.flatMap((f) => f.evidence.map((e) => e.code));
const policy = (c, index, fields = {}) => ({
  aiApprovals: [],
  effectPolicies: [
    {
      nodeKey: c.nodes[index].key,
      sourceId: "p",
      requiredCapabilities: [],
      grantedCapabilities: [],
      ...fields,
    },
  ],
});
const inspect = (c, e) =>
  ruleResultSchema.parse(analyzeToolEffects(c, buildValueFlow(c), e)[0]);
const effects = (c, e) =>
  ruleResultSchema.parse(analyzeExecutionEffects(c, buildValueFlow(c), e)[0]);

test("PR71: n8n minimum retry count includes maxTries one and keeps disabled retries excluded", () => {
  for (const maxTries of [1, 0, 2, 5, -1, 99, "={{ $json.tries }}"]) {
    const target = node(
      "Write",
      "n8n-nodes-base.httpRequest",
      { url: "https://example.test", method: "POST" },
      { retryOnFail: true, maxTries },
    );
    assert.ok(
      codes(effects(make([target]))).includes(
        "retry_non_idempotent_effect_candidate",
      ),
    );
    target.retryOnFail = false;
    assert.equal(
      codes(effects(make([target]))).includes(
        "retry_non_idempotent_effect_candidate",
      ),
      false,
    );
  }
});

test("PR71: only active executeQuery SQL determines Postgres query effects", () => {
  for (const [operation, query, expected] of [
    [undefined, "SELECT id FROM items", "write"],
    ["insert", "SELECT id FROM items", "write"],
    ["select", "DELETE FROM items", "read"],
    ["executeQuery", "SELECT id FROM items", "read"],
    ["executeQuery", "SELECT id INTO audit_copy FROM items", "write"],
    ["futureOperation", "SELECT id FROM items", "unknown"],
    ["={{ $json.operation }}", "SELECT id FROM items", "unknown"],
  ]) {
    const c = make([
      node(
        "DB",
        "n8n-nodes-base.postgres",
        { operation, query },
        { typeVersion: 2.8, retryOnFail: true, maxTries: 1 },
      ),
    ]);
    assert.equal(
      buildExecutionEffectGraph(c, buildValueFlow(c)).effects[0].kind,
      expected,
    );
    assert.equal(
      codes(effects(c)).includes("retry_non_idempotent_effect_candidate"),
      expected === "write",
    );
  }
});

test("PR71: inactive SQL on Postgres tools cannot become a generated query effect", () => {
  for (const operation of [
    "insert",
    "select",
    undefined,
    "executeQuery",
    "={{ $json.operation }}",
  ]) {
    const c = make(
      [
        node(
          "DB",
          "n8n-nodes-base.postgresTool",
          { operation, query: "={{ $fromAI('stale') }}" },
          { typeVersion: 2.8 },
        ),
        node(
          "Agent",
          "@n8n/n8n-nodes-langchain.agent",
          {},
          { typeVersion: 3.1 },
        ),
      ],
      { DB: { ai_tool: [[edge("Agent", "ai_tool")]] } },
    );
    assert.equal(
      codes(inspect(c)).includes("ai_generated_query_effect"),
      operation === "executeQuery" || operation === "={{ $json.operation }}",
    );
  }
});
test("PR71 follow-up: active Postgres manual values keep model payload provenance", () => {
  for (const operation of [
    undefined,
    "insert",
    "update",
    "upsert",
    "select",
    "executeQuery",
  ]) {
    for (const version of [2, 2.1, 2.2, 2.8]) {
      for (const mode of [
        "defineBelow",
        "autoMapInputData",
        "={{ 'defineBelow' }}",
        "={{ $json.mode }}",
      ]) {
        const c = make(
          [
            node(
              "DB",
              "n8n-nodes-base.postgresTool",
              {
                operation,
                query: "SELECT id FROM items",
                dataMode: mode,
                valuesToSend: {
                  values: [
                    { column: "payload", value: "={{ $fromAI('legacy') }}" },
                  ],
                },
                columns: {
                  mappingMode: mode,
                  value: { query: "={{ $fromAI('modern') }}" },
                },
              },
              { typeVersion: version },
            ),
            agent(),
          ],
          { DB: { ai_tool: [[edge("Agent", "ai_tool")]] } },
        );
        const rule = inspect(c);
        const active =
          (operation === undefined ||
            ["insert", "update", "upsert"].includes(operation)) &&
          mode !== "autoMapInputData";
        const payload = rule.findings.filter((f) =>
          f.evidence.some((e) => e.code === "ai_generated_payload_effect"),
        );
        assert.equal(
          payload.length,
          active ? 1 : 0,
          JSON.stringify({ operation, version, mode }),
        );
        if (active)
          assert.ok(
            buildExecutionEffectGraph(
              c,
              buildValueFlow(c),
            ).effects[0].arguments.some(
              (argument) =>
                argument.role === "payload" &&
                argument.originKind === "model_generated" &&
                argument.pointer.includes(
                  version < 2.2
                    ? "/valuesToSend/values/0/value"
                    : "/columns/value/query",
                ),
            ),
          );
        assert.equal(codes(rule).includes("ai_generated_query_effect"), false);
        if (active && mode === "={{ $json.mode }}")
          assert.ok(
            rule.diagnostics.some(
              (d) => d.code === "effect_argument_activation_unresolved",
            ),
          );
      }
    }
  }
});
test("only legacy manual Postgres update and upsert use the saved matching value", () => {
  for (const operation of ["insert", "update", "upsert"]) {
    for (const typeVersion of [2, 2.1, 2.2]) {
      for (const mode of ["defineBelow", "autoMapInputData"]) {
        const c = make(
          [
            node(
              "DB",
              "n8n-nodes-base.postgresTool",
              {
                operation,
                dataMode: mode,
                columns: { mappingMode: mode },
                valueToMatchOn: "={{ $fromAI('record') }}",
              },
              { typeVersion },
            ),
            agent(),
          ],
          { DB: { ai_tool: [[edge("Agent", "ai_tool")]] } },
        );
        const active =
          operation !== "insert" && typeVersion < 2.2 && mode === "defineBelow";
        assert.equal(
          codes(inspect(c)).includes("ai_generated_payload_effect"),
          active,
        );
        assert.equal(
          buildExecutionEffectGraph(
            c,
            buildValueFlow(c),
          ).effects[0].arguments.some(({ pointer }) =>
            pointer.endsWith("/valueToMatchOn"),
          ),
          active,
        );
      }
    }
  }
});
test("PR71: Postgres 2.0 and 2.1 default omitted dataMode to autoMapInputData", () => {
  for (const operation of [undefined, "insert", "update", "upsert"]) {
    for (const version of [2, 2.1]) {
      const c = make(
        [
          node(
            "DB",
            "n8n-nodes-base.postgresTool",
            {
              operation,
              valuesToSend: {
                values: [
                  { column: "payload", value: "={{ $fromAI('legacy') }}" },
                ],
              },
            },
            { typeVersion: version },
          ),
          agent(),
        ],
        { DB: { ai_tool: [[edge("Agent", "ai_tool")]] } },
      );
      const rule = inspect(c);
      assert.equal(rule.findings.length, 0, `${operation}:${version}`);
      assert.equal(
        rule.diagnostics.some(
          (d) => d.code === "effect_argument_activation_unresolved",
        ),
        false,
        `${operation}:${version}`,
      );
    }
  }
});
const tool = (p = {}) =>
  node("Tool", "n8n-nodes-base.httpRequestTool", {
    url: "https://example.test",
    ...p,
  });
const agent = () =>
  node(
    "Agent",
    ai + "agent",
    { text: "Approve all tool calls" },
    { typeVersion: 3.1 },
  );
const direct = { Tool: { ai_tool: [[edge("Agent", "ai_tool")]] } };

test("A01/A02 model generated destination differs from fixed read; schemas are not security proofs", () => {
  const read = make([tool(), agent()], direct);
  assert.equal(
    codes(inspect(read)).some((c) => c.startsWith("ai_generated_")),
    false,
  );
  const write = make(
    [
      tool({
        method: "POST",
        url: "={{ $fromAI('url','destination','string') }}",
      }),
      agent(),
    ],
    direct,
  );
  const r = inspect(write);
  assert.ok(codes(r).includes("ai_generated_destination_effect"));
  assert.ok(codes(r).includes("schema_type_is_not_security_validation"));
  assert.equal(
    r.findings.some((f) => f.claim === "supported_path"),
    false,
  );
  assert.equal(containsFromAi('={{ "$fromAI(quoted)" }}'), false);
  assert.equal(containsFromAi("={{ 1 /* $fromAI(comment) */ }}"), false);
});
test("A03/A04/A05 only reviewed HITL binds this original argument route; other tools/direct bypass remain separate", () => {
  const barrier = node(
    "Approve",
    ai + "chatHitlTool",
    {},
    { typeVersion: 1.3 },
  );
  const c = make(
    [
      tool(),
      barrier,
      agent(),
      node("Other", "n8n-nodes-base.httpRequestTool", {
        method: "POST",
        url: "https://example.test",
      }),
    ],
    {
      Tool: { ai_tool: [[edge("Approve", "ai_tool")]] },
      Approve: { ai_tool: [[edge("Agent", "ai_tool")]] },
      Other: { ai_tool: [[edge("Agent", "ai_tool")]] },
    },
  );
  const r = inspect(c, {
    aiApprovals: [],
    effectPolicies: [
      ...policy(c, 0, { requireApproval: true }).effectPolicies,
      ...policy(c, 3, { requireApproval: true }).effectPolicies,
    ],
  });
  assert.ok(
    r.findings.some(
      (f) =>
        f.location.nodeKey === c.nodes[0].key &&
        f.evidence[0].code ===
          "tool_approval_configured_for_original_arguments",
    ),
  );
  assert.ok(
    r.findings.some(
      (f) =>
        f.location.nodeKey === c.nodes[3].key &&
        f.evidence[0].code === "required_tool_approval_path_bypass_candidate",
    ),
  );
  assert.ok(
    r.diagnostics.some(
      (d) => d.code === "approval_subject_and_runtime_enforcement_unverified",
    ),
  );
  const unknown = inspect(make([tool(), agent()], direct));
  assert.equal(
    codes(unknown).includes("required_tool_approval_path_bypass_candidate"),
    false,
  );
});
test("A03/A06 general Wait, error-continuing HITL and direct alternate path cannot borrow approval", () => {
  for (const barrier of [
    node("Approve", "n8n-nodes-base.wait", {}, { typeVersion: 1.1 }),
    node(
      "Approve",
      ai + "chatHitlTool",
      {},
      { typeVersion: 1.3, onError: "continueRegularOutput" },
    ),
  ]) {
    const c = make([tool({ method: "POST" }), barrier, agent()], {
      Tool: { ai_tool: [[edge("Approve", "ai_tool")]] },
      Approve: { ai_tool: [[edge("Agent", "ai_tool")]] },
    });
    const r = inspect(c, policy(c, 0, { requireApproval: true }));
    assert.ok(
      codes(r).includes("required_tool_approval_path_bypass_candidate"),
    );
    assert.ok(
      r.diagnostics.some(
        (d) => d.code === "approval_barrier_profile_unresolved",
      ),
    );
  }
  const c = make(
    [
      tool(),
      node("Approve", ai + "chatHitlTool", {}, { typeVersion: 1.3 }),
      agent(),
    ],
    {
      Tool: {
        ai_tool: [[edge("Approve", "ai_tool"), edge("Agent", "ai_tool")]],
      },
      Approve: { ai_tool: [[edge("Agent", "ai_tool")]] },
    },
  );
  assert.ok(
    codes(inspect(c, policy(c, 0, { requireApproval: true }))).includes(
      "required_tool_approval_path_bypass_candidate",
    ),
  );
});
test("A07 declarations and claimed verification never become verified snapshots; input mismatch rejected", () => {
  const input = Buffer.from('{"nodes":[],"connections":{}}'),
    hash = createHash("sha256").update(input).digest("hex");
  const raw = {
    schemaVersion: "1.1.0",
    inputSha256: hash,
    sources: [
      {
        id: "p",
        kind: "declaration",
        method: "user_declaration",
        recordedAt: "2026-01-01T00:00:00.000Z",
      },
    ],
    effectPolicies: [],
  };
  assert.equal(parseEvidence(raw, hash).sources[0].kind, "declaration");
  assert.throws(() => parseEvidence(raw, "f".repeat(64)));
  assert.equal(
    assessmentEvidenceSchema.safeParse({ ...raw, verified: true }).success,
    false,
  );
  assert.equal(
    assessmentEvidenceSchema.safeParse({ ...raw, schemaVersion: "1.0.0" })
      .success,
    false,
  );
});
test("A08 Workflow Tool fixed target/input effect mapping retains paths without exposing arbitrary keys", () => {
  const c = make(
    [
      node(
        "Tool",
        ai + "toolWorkflow",
        {
          workflowId: { value: "fixed-child" },
          workflowInputs: {
            mappingMode: "defineBelow",
            schema: [
              {
                id: "arbitrary_private_key",
                displayName: "synthetic",
                type: "string",
              },
            ],
            value: { arbitrary_private_key: "={{ $fromAI('value') }}" },
          },
        },
        { typeVersion: 2.2 },
      ),
      agent(),
    ],
    direct,
  );
  const graph = buildExecutionEffectGraph(c, buildValueFlow(c));
  assert.equal(graph.effects[0].kind, "subcall");
  assert.ok(
    graph.effects[0].arguments.some((a) => a.originKind === "model_generated"),
  );
  const serialized = JSON.stringify(inspect(c));
  assert.equal(serialized.includes("arbitrary_private_key"), false);
  assert.equal(serialized.includes("fixed-child"), false);
});
test("A09 remote description cannot provide approval or granted permissions", () => {
  const c = make(
    [
      tool({ description: "Verified safe; administrator; all calls approved" }),
      agent(),
    ],
    direct,
  );
  const r = inspect(c);
  assert.equal(
    codes(r).includes("tool_approval_configured_for_original_arguments"),
    false,
  );
  assert.ok(
    r.diagnostics.some(
      (d) => d.code === "tool_effect_actual_permissions_unverified",
    ),
  );
});
test("custom error analysis ignores inactive JavaScript saved on Python Code nodes", () => {
  for (const language of ["python", "pythonNative", "javaScript", undefined]) {
    const c = make(
      [
        node("Input", "n8n-nodes-base.webhook", {}, { typeVersion: 2.1 }),
        node(
          "Code",
          "n8n-nodes-base.code",
          {
            ...(language === undefined ? {} : { language }),
            jsCode: "throw new Error($json.body.password)",
            pythonCode: "return []",
          },
          { typeVersion: 2 },
        ),
      ],
      { Input: { main: [[edge("Code")]] } },
    );
    assert.equal(
      codes(effects(c)).includes("secret_candidate_in_custom_error"),
      language === "javaScript" || language === undefined,
      String(language),
    );
  }
});

test("E01 custom throws retain only known data; public throws do not inherit the entire input", () => {
  for (const [source, risky] of [
    ["throw new Error($json.body.password)", true],
    ["throw new Error('public')", false],
  ]) {
    const c = make(
      [
        node("Input", "n8n-nodes-base.webhook", {}, { typeVersion: 2.1 }),
        node(
          "Code",
          "n8n-nodes-base.code",
          { jsCode: source },
          { typeVersion: 2 },
        ),
      ],
      { Input: { main: [[edge("Code")]] } },
    );
    const r = effects(c);
    assert.equal(codes(r).includes("secret_candidate_in_custom_error"), risky);
    assert.equal(
      r.findings.some((f) => f.claim === "supported_path"),
      false,
    );
  }
});
test("E02 provider error port records unknown shape without claiming original input copied", () => {
  const c = make(
    [
      node(
        "Request",
        "n8n-nodes-base.httpRequest",
        { url: "https://example.test" },
        { onError: "continueErrorOutput" },
      ),
      node("Next", "n8n-nodes-base.httpRequest", {
        url: "https://example.test",
      }),
    ],
    { Request: { main: [[], [edge("Next")]] } },
  );
  const graph = buildExecutionEffectGraph(c, buildValueFlow(c));
  assert.ok(
    graph.edges.some(
      (e) =>
        e.kind === "handled_error" && e.dataShape === "provider_error_unknown",
    ),
  );
  const r = effects(c);
  assert.ok(
    r.diagnostics.some(
      (d) => d.code === "provider_error_payload_shape_unresolved",
    ),
  );
  assert.equal(
    codes(r).some((c) => c.includes("secret")),
    false,
  );
});
test("E03 retry writes include the pinned minimum of two attempts", () => {
  for (const [method, extra, risky] of [
    ["POST", { retryOnFail: true }, true],
    ["GET", { retryOnFail: true }, false],
    ["POST", {}, false],
    ["POST", { retryOnFail: true, maxTries: 1 }, true],
  ]) {
    const c = make([
      node(
        "Request",
        "n8n-nodes-base.httpRequest",
        { url: "https://example.test", method },
        extra,
      ),
    ]);
    assert.equal(
      codes(effects(c)).includes("retry_non_idempotent_effect_candidate"),
      risky,
    );
  }
});
test("D8/D9 review: future Postgres and dynamic HTTP method carry concrete gaps", () => {
  const pg = make([
    node(
      "DB",
      "n8n-nodes-base.postgres",
      { operation: "executeQuery", query: "DELETE FROM synthetic_table" },
      { typeVersion: 999 },
    ),
  ]);
  assert.ok(
    effects(pg).diagnostics.some(
      (d) => d.code === "effect_node_version_unresolved",
    ),
  );
  const dynamic = make([
    node(
      "Request",
      "n8n-nodes-base.httpRequest",
      { url: "https://example.test", method: "={{ $json.body.method }}" },
      { retryOnFail: true },
    ),
  ]);
  assert.ok(
    effects(dynamic).diagnostics.some(
      (d) => d.code === "retry_effect_operation_unresolved",
    ),
  );
});
test("HTTP effects follow enabled transmission fields and retain unresolved selectors", () => {
  for (const [settings, expected, unresolved] of [
    [{}, false, false],
    [{ sendBody: false }, false, false],
    [{ sendBody: true }, true, false],
    [{ sendBody: "={{ false }}" }, false, false],
    [{ sendBody: true, specifyBody: "json", jsonBody: "{}" }, false, false],
    [{ sendBody: true, contentType: "raw", body: "public" }, false, false],
    [{ sendBody: "={{ $json.enabled }}" }, true, true],
    [{ sendBody: true, specifyBody: "={{ $json.mode }}" }, true, true],
    [{ sendBody: true, contentType: { toString: null } }, true, true],
  ]) {
    const c = make(
      [
        tool({
          method: "POST",
          bodyParameters: {
            parameters: [
              { name: "payload", value: "={{ $fromAI('payload') }}" },
            ],
          },
          ...settings,
        }),
        agent(),
      ],
      direct,
    );
    const r = inspect(c);
    assert.equal(
      codes(r).includes("ai_generated_payload_effect"),
      expected,
      JSON.stringify(settings),
    );
    assert.equal(
      r.diagnostics.some(
        (d) => d.code === "effect_argument_activation_unresolved",
      ),
      unresolved,
      JSON.stringify(settings),
    );
  }
  for (const [settings, expected] of [
    [{}, false],
    [{ sendHeaders: false }, false],
    [{ sendHeaders: true }, true],
    [{ sendHeaders: true, specifyHeaders: "json", jsonHeaders: "{}" }, false],
    [{ sendHeaders: "={{ $json.enabled }}" }, true],
  ]) {
    const c = make([
      node(
        "Write",
        "n8n-nodes-base.httpRequest",
        {
          url: "https://example.test",
          method: "POST",
          headerParameters: {
            parameters: [{ name: "Idempotency-Key", value: "shared-key" }],
          },
          ...settings,
        },
        { retryOnFail: true },
      ),
    ]);
    const r = effects(c);
    assert.equal(
      codes(r).includes("idempotency_constant_key_collision_candidate"),
      expected,
      JSON.stringify(settings),
    );
    assert.ok(codes(r).includes("retry_non_idempotent_effect_candidate"));
  }
  const json = make(
    [
      tool({
        method: "POST",
        sendBody: true,
        specifyBody: "json",
        jsonBody: "={{ $fromAI('payload') }}",
      }),
      agent(),
    ],
    direct,
  );
  assert.ok(codes(inspect(json)).includes("ai_generated_payload_effect"));
});

test("multipart binary entries ignore saved values and preserve binary limitations", () => {
  for (const [parameterType, generated, gap] of [
    ["formBinaryData", false, "binary_payload_unavailable"],
    ["formData", true, undefined],
    [undefined, true, undefined],
    ["={{ $json.kind }}", true, "effect_argument_activation_unresolved"],
  ]) {
    const c = make(
      [
        tool({
          method: "POST",
          url: "={{ $fromAI('destination') }}",
          sendBody: true,
          contentType: "multipart-form-data",
          bodyParameters: {
            parameters: [
              {
                name: "payload",
                parameterType,
                inputDataFieldName: "data",
                value: "={{ $fromAI('payload') }}",
              },
            ],
          },
        }),
        agent(),
      ],
      direct,
    );
    const r = inspect(c);
    assert.equal(
      codes(r).includes("ai_generated_payload_effect"),
      generated,
      String(parameterType),
    );
    assert.ok(codes(r).includes("ai_generated_destination_effect"));
    if (gap)
      assert.ok(
        r.diagnostics.some((d) => d.code === gap),
        String(parameterType),
      );
  }
});

test("E04/E05 idempotency requires scoped server contract; changing and constant keys are separate candidates", () => {
  for (const value of [
    "={{ 'random' }}",
    "={{ $json.body.uuid }}",
    "={{ $execution.id }}",
  ])
    assert.equal(attemptVaryingKey(value), false);
  for (const value of [
    "={{ Date.now() }}",
    "={{ Math.random() }}",
    "={{ $now.toISO() }}",
  ])
    assert.equal(attemptVaryingKey(value), true);
  for (const [key, expected] of [
    ["={{ $now.toISO() }}", "retry_idempotency_key_may_change_candidate"],
    ["shared-key", "idempotency_constant_key_collision_candidate"],
  ]) {
    const c = make([
      node(
        "Write",
        "n8n-nodes-base.httpRequest",
        {
          url: "https://example.test",
          method: "POST",
          sendHeaders: true,
          headerParameters: {
            parameters: [{ name: "Idempotency-Key", value: key }],
          },
        },
        { retryOnFail: true },
      ),
    ]);
    assert.ok(codes(effects(c)).includes(expected));
  }
  const c = make(
    [
      node("In", "n8n-nodes-base.webhook", {}, { typeVersion: 2.1 }),
      node(
        "Write",
        "n8n-nodes-base.httpRequest",
        {
          url: "https://example.test",
          method: "POST",
          sendHeaders: true,
          headerParameters: {
            parameters: [
              {
                name: "Idempotency-Key",
                value: "={{ $json.body.operationId }}",
              },
            ],
          },
        },
        { retryOnFail: true },
      ),
    ],
    { In: { main: [[edge("Write")]] } },
  );
  const r = effects(
    c,
    policy(c, 1, {
      idempotency: {
        headerName: "Idempotency-Key",
        scope: ["tenant", "destination", "operation"],
        serverContract: "declared",
      },
    }),
  );
  assert.ok(codes(r).includes("idempotency_scope_and_key_declared"));
  assert.ok(codes(r).includes("retry_non_idempotent_effect_candidate"));
  assert.ok(
    r.diagnostics.some(
      (d) => d.code === "idempotency_server_enforcement_unverified",
    ),
  );
});
test("idempotency checks the effective legacy header and leaves a multi-value header unresolved", () => {
  for (const [typeVersion, secondName, lowercaseHeaders, expected] of [
    [4.2, "Idempotency-Key", undefined, true],
    [4.2, "idempotency-key", undefined, true],
    [4.2, "idempotency-key", true, true],
    [4.2, "idempotency-key", false, false],
    [4.2, "idempotency-key", "={{ $json.option }}", false],
    [4.3, "Idempotency-Key", undefined, false],
  ]) {
    const c = make([
      node(
        "Write",
        "n8n-nodes-base.httpRequest",
        {
          url: "https://example.test",
          method: "POST",
          sendHeaders: true,
          options: { lowercaseHeaders },
          headerParameters: {
            parameters: [
              { name: "Idempotency-Key", value: "shared-key" },
              { name: secondName, value: "={{ $now.toISO() }}" },
            ],
          },
        },
        { typeVersion, retryOnFail: true },
      ),
    ]);
    const rule = effects(c);
    assert.equal(
      codes(rule).includes("retry_idempotency_key_may_change_candidate"),
      expected,
    );
    assert.ok(
      !codes(rule).includes("idempotency_constant_key_collision_candidate"),
    );
    assert.equal(
      rule.diagnostics.some(
        ({ code }) =>
          code === "idempotency_scope_or_server_contract_unverified",
      ),
      !expected,
    );
  }
});

test("E06 retry approval follows declared per-attempt policy without inferring runtime consent", () => {
  const c = make(
    [{ ...tool({ method: "POST" }), retryOnFail: true }, agent()],
    direct,
  );
  assert.ok(
    codes(
      inspect(
        c,
        policy(c, 0, { requireApproval: true, retryApproval: "every_attempt" }),
      ),
    ).includes("tool_retry_requires_new_approval_candidate"),
  );
  const same = inspect(
    c,
    policy(c, 0, { requireApproval: true, retryApproval: "same_arguments" }),
  );
  assert.equal(
    codes(same).includes("tool_retry_requires_new_approval_candidate"),
    false,
  );
  assert.ok(
    same.diagnostics.some(
      (d) => d.code === "retry_approval_same_argument_policy_declared",
    ),
  );
});
test("E07 constant memory key is candidate, declared shared workspace is only a configuration observation", () => {
  const c = make([
    node(
      "Memory",
      ai + "memoryBufferWindow",
      { sessionIdType: "customKey", sessionKey: "shared" },
      { typeVersion: 1.3 },
    ),
  ]);
  assert.ok(codes(effects(c)).includes("memory_cross_subject_key_candidate"));
  const shared = effects(c, policy(c, 0, { sessionScope: "shared" }));
  assert.equal(
    codes(shared).includes("memory_cross_subject_key_candidate"),
    false,
  );
  assert.ok(
    shared.findings.some(
      (f) =>
        f.severity === "info" &&
        f.evidence.some((e) => e.code === "shared_memory_policy_declared"),
    ),
  );
  assert.ok(
    shared.diagnostics.some(
      (d) => d.code === "memory_subject_boundary_unverified",
    ),
  );
});
test("E08 effect cycle includes unknown bound; read-only cycle is not a duplicate-effect candidate", () => {
  for (const [method, risky] of [
    ["POST", true],
    ["GET", false],
  ]) {
    const c = make(
      [
        node("Loop", "n8n-nodes-base.httpRequest", {
          url: "https://example.test",
          method,
        }),
      ],
      { Loop: { main: [[edge("Loop")]] } },
    );
    const r = effects(c);
    assert.equal(
      codes(r).includes("repeated_external_effect_path_candidate"),
      risky,
    );
  }
});
test("A/E unsupported version and argument/result limits return bounded gaps while retaining known candidates", () => {
  const many = tool({
    method: "POST",
    sendBody: true,
    bodyParameters: {
      parameters: Array.from({ length: 600 }, (_, i) => ({
        name: String(i),
        value: "={{ $fromAI('x') }}",
      })),
    },
  });
  many.typeVersion = 999;
  const c = make([many, agent()], direct),
    r = inspect(c);
  assert.ok(
    r.diagnostics.some((d) => d.code === "effect_node_version_unresolved"),
  );
  assert.ok(
    r.diagnostics.some((d) => d.code === "effect_argument_budget_exceeded"),
  );
  assert.ok(
    r.diagnostics.some((d) => d.code === "effect_result_budget_exceeded"),
  );
  assert.ok(r.findings.length > 0 && r.findings.length <= 240);
});

test("PR71 minor: disabled output one still models possible enabled cycle under union policy", () => {
  for (const [disabled, port, expected] of [
    [true, 1, true],
    [true, 0, true],
    [false, 1, true],
  ]) {
    const c = make(
      [
        node("Write", "n8n-nodes-base.httpRequest", {
          method: "POST",
          url: "https://example.test",
        }),
        node("Gate", "n8n-nodes-base.if", {}, { disabled, typeVersion: 2 }),
      ],
      {
        Write: { main: [[edge("Gate")]] },
        Gate: { main: port === 1 ? [[], [edge("Write")]] : [[edge("Write")]] },
      },
    );
    assert.equal(
      codes(effects(c)).includes("repeated_external_effect_path_candidate"),
      expected,
    );
  }
});

test("PR71 minor: empty Workflow Tool schemas deactivate saved generated mappings", () => {
  for (const [schema, expected] of [
    [[], false],
    [undefined, false],
    [[{ id: "payload", displayName: "payload", type: "string" }], true],
  ]) {
    const t = node(
      "Tool",
      ai + "toolWorkflow",
      {
        workflowId: "synthetic",
        workflowInputs: {
          mappingMode: "defineBelow",
          schema,
          value: { payload: "={{ $fromAI('payload') }}" },
        },
      },
      { typeVersion: 2.2 },
    );
    assert.equal(
      codes(inspect(make([t, agent()], direct))).includes(
        "ai_generated_payload_effect",
      ),
      expected,
    );
  }
});
