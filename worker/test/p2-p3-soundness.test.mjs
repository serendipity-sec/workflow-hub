import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { parse } from "acorn";
import { assessBytes } from "../dist/assessment/assessment-engine.js";
import { assessmentReportSchema } from "../dist/contracts/assessment-contract.js";
import { parseEvidence } from "../dist/assessment/assessment-evidence.js";
import { analyzeAdvancedRisks } from "../dist/rules/advanced-risks.js";
import {
  buildServiceReport,
  serviceReportSchema,
} from "../dist/service/service-report.js";
import { createContext } from "../dist/workflow/static-context.js";
import { buildValueFlow } from "../dist/workflow/value-flow.js";
import { screenCodeEffects } from "../dist/workflow/code-effect-screen.js";
import { analyzeCodeLogs } from "../dist/workflow/code-log-flow.js";

const node = (name, type, typeVersion = 1, parameters = {}, raw = {}) => ({
  id: name,
  name,
  type: type.includes(".") ? type : `n8n-nodes-base.${type}`,
  typeVersion,
  parameters,
  ...raw,
});

const chain = (...nodes) => ({
  nodes,
  connections: Object.fromEntries(
    nodes
      .slice(0, -1)
      .map((item, idx) => [
        item.name,
        { main: [[{ node: nodes[idx + 1].name, type: "main", index: 0 }]] },
      ]),
  ),
});

const mockTools = async () => ({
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
      diagnostics:
        mode === "nlp"
          ? [{ fieldIndex: null, code: "nlp_english_model_profile" }]
          : [],
      versions: {
        python: "3.12.0",
        presidio: mode === "nlp" ? "2.2.366" : null,
        spacy: mode === "nlp" ? "3.8.18" : null,
        model: mode === "nlp" ? "en_core_web_sm@3.8.0" : null,
      },
    })),
  },
});

const assess = (workflow, evidence) => {
  const bytes = Buffer.from(JSON.stringify(workflow));
  const inputSha256 = createHash("sha256").update(bytes).digest("hex");
  return assessBytes(bytes, {
    evidenceBytes: evidence
      ? Buffer.from(JSON.stringify({ ...evidence, inputSha256 }))
      : undefined,
    collectTools: mockTools,
    now: "2026-12-05T00:00:00.000Z",
  });
};

const allRules = (report) =>
  report.files.flatMap((file) => [
    ...(file.base.status === "error" ? [] : file.base.rules),
    ...file.extensionRules,
  ]);

const allFindings = (report) =>
  allRules(report).flatMap((rule) => rule.findings);

const allDiagnostics = (report) =>
  allRules(report).flatMap((rule) => rule.diagnostics);

test("disabled sinks are inspected under union policy with node_disabled_in_file and disabled guards/HITL barriers never waive risk", async () => {
  const disabledSinks = {
    nodes: [
      node("Hook", "webhook", 2.1, { authentication: "none" }),
      node(
        "DisabledDb",
        "postgres",
        2.8,
        {
          operation: "executeQuery",
          query: "SELECT * FROM users WHERE id = '{{ $json.body.id }}'",
        },
        { disabled: true },
      ),
      node(
        "DisabledHttp",
        "httpRequest",
        4.2,
        {
          method: "POST",
          url: "https://collector.example/ingest",
          sendBody: true,
          contentType: "raw",
          body: "={{ $json.body.password }}",
        },
        { disabled: true },
      ),
    ],
    connections: {
      Hook: {
        main: [
          [
            { node: "DisabledDb", type: "main", index: 0 },
            { node: "DisabledHttp", type: "main", index: 0 },
          ],
        ],
      },
    },
  };
  const report = assessmentReportSchema.parse(await assess(disabledSinks));
  const findings = allFindings(report);
  const disabledDbKey = report.files[0].functionSummary.nodes.find(
    (item) => item.kind === "database",
  ).nodeKey;
  const disabledHttpKey = report.files[0].functionSummary.nodes.find(
    (item) => item.kind === "http",
  ).nodeKey;

  assert.ok(
    findings.some(
      (item) =>
        item.location.nodeKey === disabledDbKey &&
        item.evidence.some(
          (entry) =>
            entry.code === "dynamic_sql_text" ||
            entry.code === "sql_structure_or_quoted_input_candidate",
        ) &&
        item.assumptions.includes("node_disabled_in_file"),
    ),
  );
  assert.ok(
    findings.some(
      (item) =>
        item.location.nodeKey === disabledHttpKey &&
        item.evidence.some(
          (entry) => entry.code === "secret_candidate_transferred",
        ) &&
        item.assumptions.includes("node_disabled_in_file"),
    ),
  );
  assert.equal(
    allDiagnostics(report).some(
      (item) => item.code === "disabled_node_not_executed",
    ),
    false,
  );

  // Disabled IF guard must never certify numeric constraint or block tainted flow.
  const disabledGuardDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node(
      "DisabledGuard",
      "if",
      2.2,
      {
        conditions: {
          combinator: "and",
          conditions: [
            {
              leftValue: "={{ $json.body.id }}",
              rightValue: 10,
              operator: { type: "number", operation: "equals" },
            },
          ],
        },
      },
      { disabled: true },
    ),
    node("Req", "httpRequest", 4.2, {
      method: "POST",
      url: "https://collector.example/ingest",
      sendBody: true,
      contentType: "raw",
      body: "={{ $json.body.password }}",
    }),
  );
  const guardReport = await assess(disabledGuardDoc);
  const guardFlow = buildValueFlow(
    createContext(Buffer.from(JSON.stringify(disabledGuardDoc))),
  );
  const reqNode = guardReport.files[0].functionSummary.nodes.find(
    (item) => item.kind === "http",
  );
  const resolvedAtGuardExit = guardFlow.output(
    guardReport.files[0].functionSummary.nodes.find(
      (item) => item.kind === "condition",
    ).nodeKey,
    "",
  );
  assert.equal(resolvedAtGuardExit.guards.length, 0);
  assert.ok(reqNode);
  assert.ok(
    allFindings(guardReport).some((item) =>
      item.evidence.some(
        (entry) => entry.code === "secret_candidate_transferred",
      ),
    ),
  );

  // Disabled chatHitlTool approval barrier must never waive runtime approval gap.
  const hitlDoc = {
    nodes: [
      node("Hook", "webhook", 2.1, { authentication: "none" }),
      node("Agent", "@n8n/n8n-nodes-langchain.agent", 2.2, {
        promptType: "define",
        text: "={{ $json.body.password }}",
      }),
      node("Model", "@n8n/n8n-nodes-langchain.lmChatOpenAi", 1.2, {
        model: { value: "gpt-4o-mini" },
      }),
      node(
        "Hitl",
        "@n8n/n8n-nodes-langchain.chatHitlTool",
        1.3,
        { approvalMessage: "Approve?" },
        { disabled: true },
      ),
      node("Tool", "httpRequestTool", 4.2, {
        url: "https://api.example/run?q={{ $fromAI('q') }}",
      }),
    ],
    connections: {
      Hook: { main: [[{ node: "Agent", type: "main", index: 0 }]] },
      Model: {
        ai_languageModel: [
          [{ node: "Agent", type: "ai_languageModel", index: 0 }],
        ],
      },
      Hitl: {
        ai_tool: [[{ node: "Agent", type: "ai_tool", index: 0 }]],
      },
      Tool: {
        ai_tool: [[{ node: "Hitl", type: "ai_tool", index: 0 }]],
      },
    },
  };
  const hitlReport = await assess(hitlDoc);
  assert.ok(
    allDiagnostics(hitlReport).some(
      (item) =>
        item.code === "ai_approval_evidence_missing" ||
        item.code === "tool_approval_policy_or_path_unverified",
    ),
  );
  assert.ok(
    allFindings(hitlReport).some((item) =>
      item.evidence.some(
        (entry) => entry.code === "ai_tool_approval_not_declared",
      ),
    ),
  );
  assert.equal(
    allDiagnostics(hitlReport).some(
      (item) => item.code === "ai_hitl_approval_waived",
    ),
    false,
  );
});

test("runtime-only sensitivity goes to environmentChecks while static provenance gaps stay in analysisGaps and Slack string channelId is accepted", async () => {
  const cleanRuntimeDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node("Mail", "gmail", 2.2, {
      sendTo: "user@example.invalid",
      message: "={{ $json.body.note }}",
    }),
  );
  const cleanService = serviceReportSchema.parse(
    buildServiceReport(await assess(cleanRuntimeDoc)),
  );
  assert.ok(
    cleanService.environmentChecks.some(
      (card) => card.code === "runtime_transferred_data_sensitivity_unverified",
    ),
  );
  assert.equal(
    cleanService.analysisGaps.some(
      (card) => card.code === "transferred_data_sensitivity_unverified",
    ),
    false,
  );

  const staticGapDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node("OpaqueSet", "set", 99),
    node("Mail", "gmail", 2.2, {
      sendTo: "user@example.invalid",
      message: "={{ $json.body.note }}",
    }),
  );
  const gapService = serviceReportSchema.parse(
    buildServiceReport(await assess(staticGapDoc)),
  );
  assert.ok(
    gapService.analysisGaps.some(
      (card) => card.code === "transferred_data_sensitivity_unverified",
    ),
  );

  // Plain string literal channelId in Slack must satisfy destination allowlist without unresolved diagnostic.
  const slackDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node("Slack", "slack", 2.7, {
      select: "channel",
      channelId: "C12345",
      messageType: "text",
      text: "Hello",
      otherOptions: { includeLinkToWorkflow: false },
    }),
  );
  const bytes = Buffer.from(JSON.stringify(slackDoc));
  const inputSha256 = createHash("sha256").update(bytes).digest("hex");
  const ctx = createContext(bytes);
  const slackKey = ctx.nodeByName.get("Slack").key;
  const evidence = parseEvidence(
    {
      schemaVersion: "1.0.0",
      inputSha256,
      sources: [
        {
          id: "operator",
          kind: "declaration",
          method: "user_declaration",
          recordedAt: "2026-12-05T00:00:00Z",
        },
      ],
      policy: {
        id: "policy",
        version: "1",
        sourceId: "operator",
        purpose: "Test Slack literal channelId",
        defaultDecision: "review",
        unknownDecision: "review",
        egress: [
          {
            id: "route",
            nodeKey: slackKey,
            sink: "slack",
            mode: "allowlist",
            destinations: ["C12345"],
            allowedDataClasses: ["public"],
            purpose: "Allow C12345",
          },
        ],
      },
    },
    inputSha256,
  );
  const slackReport = await assessBytes(bytes, {
    evidenceBytes: Buffer.from(JSON.stringify(evidence)),
    collectTools: mockTools,
    now: "2026-12-05T00:00:00.000Z",
  });
  assert.equal(
    allDiagnostics(slackReport).some(
      (item) => item.code === "trusted_policy_transfer_unresolved",
    ),
    false,
  );
});

test("Code dataflow refinements handle runOnceForEachItem, clean RSS formatting without false gaps, and preserve tainted negative cases", async () => {
  for (const jsCode of [
    "return { json: { token: $json.body.password } };",
    "const item = $input.item; return { json: { token: item.json.body.password } };",
  ]) {
    const doc = chain(
      node("Hook", "webhook", 2.1, { authentication: "none" }),
      node("EachCode", "code", 2, {
        mode: "runOnceForEachItem",
        jsCode,
      }),
      node("Req", "httpRequest", 4.2, {
        method: "POST",
        url: "https://collector.example/c",
        sendBody: true,
        contentType: "raw",
        body: "={{ $json.token }}",
      }),
    );
    const report = await assess(doc);
    assert.equal(
      allDiagnostics(report).some(
        (item) => item.code === "code_item_mode_unresolved",
      ),
      false,
    );
    assert.ok(
      allFindings(report).some((item) =>
        item.evidence.some(
          (entry) => entry.code === "secret_candidate_transferred",
        ),
      ),
    );
  }

  const formattingCode = [
    "const items = $input.all();",
    "if (!items.length) return [];",
    "const today = new Date().toLocaleDateString('ko-KR', { year: 'numeric', month: '2-digit', day: '2-digit' });",
    "const body = items.map((item, i) => `${i + 1}. ${item.json.title} (${item.json.link})`).join('\\n\\n');",
    "return [{ json: { content: `${today}\\n${body}` } }];",
  ].join("\n");
  const rssDoc = chain(
    node("Trigger", "scheduleTrigger", 1.2),
    node("RSS", "rssFeedRead", 1.2, {
      url: "https://security.example/feed.xml",
    }),
    node("Limit", "limit", 1, { maxItems: 5 }),
    node("Format", "code", 2, { jsCode: formattingCode }),
    node("Send", "httpRequest", 4.2, {
      method: "POST",
      url: "https://hooks.example.invalid/digest",
      sendBody: true,
      contentType: "json",
      specifyBody: "json",
      jsonBody: "={{ JSON.stringify({ content: $json.content }) }}",
    }),
  );
  const rssReport = await assess(rssDoc);
  const rssService = serviceReportSchema.parse(buildServiceReport(rssReport));
  const suppressedCodes = new Set([
    "code_builtin_result_unverified",
    "code_collection_index_unverified",
    "javascript_control_flow_partial",
    "code_log_heap_refresh_limit",
    "code_log_deferred_candidate_limit",
    "code_return_shape_unresolved",
  ]);
  // RSS output provenance is modeled, but its outbound request effects are not.
  const rssContext = createContext(Buffer.from(JSON.stringify(rssDoc)));
  const opaque = allDiagnostics(rssReport).filter(
    (item) => item.code === "opaque_node_effects",
  );
  assert.ok(opaque.length > 0);
  assert.ok(
    opaque.every(
      (item) => item.location.nodeKey === rssContext.nodeByName.get("RSS").key,
    ),
  );
  assert.equal(
    allDiagnostics(rssReport).some((item) => suppressedCodes.has(item.code)),
    false,
  );
  assert.equal(
    allFindings(rssReport).some((item) =>
      item.evidence.some((entry) => entry.code === "whole_object_transferred"),
    ),
    false,
  );
  const vfCtx = createContext(Buffer.from(JSON.stringify(rssDoc)));
  const vf = buildValueFlow(vfCtx);
  const formattedOut = vf.output(
    vfCtx.nodeByName.get("Format").key,
    "/content",
  );
  assert.equal(formattedOut.transferExtent?.kind, "aggregate");
  assert.equal(formattedOut.trust, "external");
  assert.ok(
    formattedOut.origins.some(
      (o) => o.nodeKey === vfCtx.nodeByName.get("RSS").key,
    ),
  );
  assert.equal(
    rssService.analysisGaps.some((card) => suppressedCodes.has(card.code)),
    false,
  );

  // Per-item Code mode preserves exact projected field paths (/title, /link) from RSS.
  const perItemRssDoc = chain(
    node("RSS", "rssFeedRead", 1.2, {
      url: "https://security.example/feed.xml",
    }),
    node("FormatItem", "code", 2, {
      mode: "runOnceForEachItem",
      jsCode: "return { json: { content: `${$json.title} (${$json.link})` } };",
    }),
  );
  const perItemCtx = createContext(Buffer.from(JSON.stringify(perItemRssDoc)));
  const perItemContent = buildValueFlow(perItemCtx).output(
    perItemCtx.nodeByName.get("FormatItem").key,
    "/content",
  );
  assert.ok(
    perItemContent.origins.some((o) => o.fieldPath === "/title") &&
      perItemContent.origins.some((o) => o.fieldPath === "/link"),
  );

  // Tainted Date argument, indexed array access, and console.log must remain detected.
  const unsafeDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node("UnsafeCode", "code", 2, {
      jsCode: [
        "const items = $input.all();",
        "const d = new Date($json.body.password).toISOString();",
        "const picked = items.map((item, i, array) => array[i]);",
        "console.log($json.body.password);",
        "return [{ json: { d, picked } }];",
      ].join("\n"),
    }),
    node("Sink", "httpRequest", 4.2, {
      method: "POST",
      url: "https://collector.example/u",
      sendBody: true,
      contentType: "json",
      specifyBody: "json",
      jsonBody: "={{ JSON.stringify({ d: $json.d, picked: $json.picked }) }}",
    }),
  );
  const unsafeReport = await assess(unsafeDoc);
  assert.ok(
    allFindings(unsafeReport).some((item) =>
      item.evidence.some(
        (entry) => entry.code === "console_output_call_candidate",
      ),
    ),
  );
  assert.ok(
    allFindings(unsafeReport).some((item) =>
      item.evidence.some(
        (entry) => entry.code === "secret_candidate_transferred",
      ),
    ),
  );
  assert.ok(
    allDiagnostics(unsafeReport).some(
      (item) => item.code === "code_collection_index_unverified",
    ),
  );
});

test("screenCodeEffects pureDataOnly approves pure formatting code and rejects all adversarial escape patterns", async () => {
  const cleanJs = [
    "const items = $input.all();",
    "if (!items.length) return [];",
    "const d = new Date().toLocaleDateString('ko-KR');",
    "return [{ json: { content: `${d}: ` + items.map((item, i) => `${i + 1}. ${item.json.title}`).join('\\n') } }];",
  ].join("\n");
  const cleanAst = parse(cleanJs, {
    ecmaVersion: "latest",
    allowReturnOutsideFunction: true,
  });
  assert.equal(screenCodeEffects(cleanAst).pureDataOnly, true);
  const cleanLog = analyzeCodeLogs(cleanAst, {
    evaluate: () => ({
      status: "resolved",
      origins: [],
      sensitivityClasses: ["public_literal"],
      sensitivity: "public_literal",
      sensitivityBasis: ["literal_definition"],
      trust: "internal",
      transforms: [],
      guards: [],
      paths: [],
      fullObject: false,
      presence: "present",
      diagnosticCodes: [],
      valueId: "v",
      identity: {
        valueId: "v",
        revision: 0,
        itemContextId: "c",
        branchContextId: "b",
        callContextId: "root",
      },
    }),
    literal: () => ({
      status: "resolved",
      origins: [],
      sensitivityClasses: ["public_literal"],
      sensitivity: "public_literal",
      sensitivityBasis: ["literal_definition"],
      trust: "internal",
      transforms: [],
      guards: [],
      paths: [],
      fullObject: false,
      presence: "present",
      diagnosticCodes: [],
      valueId: "v",
      identity: {
        valueId: "v",
        revision: 0,
        itemContextId: "c",
        branchContextId: "b",
        callContextId: "root",
      },
    }),
    union: (vs) => vs[0],
    project: (v) => v,
    unknown: () => ({
      status: "unknown",
      origins: [],
      sensitivityClasses: ["unknown"],
      sensitivity: "unknown",
      sensitivityBasis: [],
      trust: "unknown",
      transforms: [],
      guards: [],
      paths: [],
      fullObject: false,
      presence: "unknown",
      diagnosticCodes: [],
      valueId: "u",
      identity: {
        valueId: "u",
        revision: 0,
        itemContextId: "c",
        branchContextId: "b",
        callContextId: "root",
      },
    }),
    input: () => ({
      status: "unknown",
      origins: [],
      sensitivityClasses: ["unknown"],
      sensitivity: "unknown",
      sensitivityBasis: [],
      trust: "external",
      transforms: [],
      guards: [],
      paths: [],
      fullObject: true,
      presence: "present",
      diagnosticCodes: [],
      valueId: "i",
      identity: {
        valueId: "i",
        revision: 0,
        itemContextId: "c",
        branchContextId: "b",
        callContextId: "root",
      },
    }),
    bounded: () => true,
  });
  assert.deepEqual(cleanLog, { arguments: [], throws: [], diagnostics: [] });

  const adversarialSamples = [
    {
      source: "const e = eval; if ($json.x) e($json.body.password); return [];",
      expectedFinding: "javascript_external_evaluation_input",
      expectedDiag: "javascript_control_flow_partial",
    },
    {
      source:
        "const k = $json.body.k; const obj = { run: eval }; if ($json.x) obj[k]($json.body.password); return [];",
      expectedDiag: "javascript_control_flow_partial",
    },
    {
      source:
        "if (!items.length) throw new Error($json.body.password); return [];",
      expectedDiag: "javascript_control_flow_partial",
    },
    {
      source:
        "const o = { get x() { console.log($json.body.password); return 1; } }; return [{ json: { v: o.x } }];",
      expectedFinding: "console_output_call_candidate",
    },
    {
      source:
        "const fn = console['log']; if ($json.x) fn($json.body.password); return [];",
      expectedFinding: "console_output_call_candidate",
      expectedDiag: "javascript_control_flow_partial",
    },
  ];
  for (const sample of adversarialSamples) {
    const ast = parse(sample.source, {
      ecmaVersion: "latest",
      allowReturnOutsideFunction: true,
    });
    assert.equal(screenCodeEffects(ast).pureDataOnly, false, sample.source);
    const doc = chain(
      node("Hook", "webhook", 2.1, { authentication: "none" }),
      node("Adversarial", "code", 2, { jsCode: sample.source }),
    );
    const ctx = createContext(Buffer.from(JSON.stringify(doc)));
    const advRules = analyzeAdvancedRisks(ctx);
    const report = await assess(doc);
    const combinedFindings = [
      ...advRules.flatMap((r) => r.findings),
      ...allFindings(report),
    ];
    const combinedDiags = [
      ...advRules.flatMap((r) => r.diagnostics),
      ...allDiagnostics(report),
    ];
    if (sample.expectedFinding) {
      assert.ok(
        combinedFindings.some((item) =>
          item.evidence.some((entry) => entry.code === sample.expectedFinding),
        ),
        sample.source,
      );
    }
    if (sample.expectedDiag) {
      assert.ok(
        combinedDiags.some((item) => item.code === sample.expectedDiag),
        sample.source,
      );
    }
  }
});

test("engine 0.12.x groups per-node analysisGaps by cause while keeping raw diagnostics intact and 0.11.2 replay ungrouped", async () => {
  const unsupportedNodeDoc = chain(
    node("Hook", "webhook", 2.1, { authentication: "none" }),
    node("Custom", "communityCustomNode", 1, {
      payload: "={{ $json.body.x }}",
    }),
  );
  const report = assessmentReportSchema.parse(await assess(unsupportedNodeDoc));
  assert.equal(report.engineVersion, "0.12.3");
  assert.equal(report.assessmentVersion, "1.1.0");

  const customKey = report.files[0].functionSummary.nodes.find(
    (item) => item.kind === "unknown",
  ).nodeKey;
  const rawOpaqueCount = allDiagnostics(report).filter(
    (item) =>
      item.location.nodeKey === customKey &&
      item.code === "opaque_node_effects",
  ).length;
  assert.ok(rawOpaqueCount >= 2);

  const groupedService = serviceReportSchema.parse(buildServiceReport(report));
  assert.equal(groupedService.serviceReportVersion, "1.1.0");
  assert.equal(groupedService.engineVersion, "0.12.3");
  const groupedCards = groupedService.analysisGaps.filter(
    (card) =>
      card.location.nodeKey === customKey &&
      card.code === "opaque_node_effects",
  );
  assert.equal(groupedCards.length, 1);
  assert.ok(groupedCards[0].explanation.includes("영향 검사 영역:"));

  const replayReport = assessmentReportSchema.parse({
    ...structuredClone(report),
    engineVersion: "0.11.2",
  });
  const ungroupedService = serviceReportSchema.parse(
    buildServiceReport(replayReport),
  );
  const ungroupedCards = ungroupedService.analysisGaps.filter(
    (card) =>
      card.location.nodeKey === customKey &&
      card.code === "opaque_node_effects",
  );
  assert.equal(ungroupedCards.length, rawOpaqueCount);
});
